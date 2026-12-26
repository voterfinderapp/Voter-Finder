import 'dotenv/config';
import express, { type Response } from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import { revokeSessionToken, signSessionToken } from './src/lib/session.ts';
import { isSupabaseConfigured, SupabaseNotConfiguredError } from './src/lib/supabase.ts';
import {
  claimInitialSuperAdmin,
  clearAllUserActivities,
  createOrUpdateAccount,
  deleteAccountByUid,
  deleteUserActivity,
  deleteVoterById,
  ensureSeeded,
  findAccountByLoginIdentifier,
  getAccountByUid,
  getAllAccounts,
  getAllUserActivities,
  getAllVoters,
  getMasterSlipConfig,
  getVoterById,
  hashSecret,
  needsOwnerPasswordSetup,
  recordUserLoginActivity,
  recordUserLogoutActivity,
  recordUserSearchActivity,
  renameAccountUid,
  sanitizeAccount,
  saveMasterSlipConfig,
  setAccountStatus,
  upsertVoter,
  verifyEnvSecret,
  verifySecret,
  type DbAccount,
} from './src/db/repository.ts';
import {
  clampWardsToParent,
  extractAccountWards,
  getEffectiveAccountScope,
  isSafeImageDataUrl,
  isVoterInScope,
} from './src/lib/scope.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env['PORT'] || 3000);

app.disable('x-powered-by');
app.use(express.json({ limit: '5mb' }));

async function resolveCallerAccount(req: AuthRequest, res: Response): Promise<DbAccount | null> {
  await ensureSeeded();
  const uid = req.user!.uid;
  const acc = await getAccountByUid(uid);
  if (!acc) {
    res.status(401).json({ error: 'অ্যাকাউন্ট খুঁজে পাওয়া যায়নি। আবার লগইন করুন।' });
    return null;
  }
  return acc;
}

function sendServerError(res: Response, err: unknown, fallback: string) {
  if (err instanceof SupabaseNotConfiguredError) {
    res.status(err.statusCode).json({ error: err.message, code: 'SUPABASE_NOT_CONFIGURED' });
    return;
  }
  console.error(fallback, err);
  const msg = err instanceof Error ? err.message : fallback;
  res.status(500).json({ error: msg });
}

// Public: check whether Supabase is configured and whether first-run Super Admin password setup is pending
app.get('/api/auth/setup-status', async (_req, res) => {
  try {
    if (!isSupabaseConfigured()) {
      res.json({ configured: false, needsOwnerSetup: false });
      return;
    }
    await ensureSeeded();
    const needsSetup = await needsOwnerPasswordSetup();
    res.json({ configured: true, needsOwnerSetup: needsSetup });
  } catch (err) {
    if (err instanceof SupabaseNotConfiguredError) {
      res.json({ configured: false, needsOwnerSetup: false });
      return;
    }
    console.error('Setup status check failed:', err);
    res.json({ configured: true, needsOwnerSetup: false, schemaError: true });
  }
});

// Public ONE-TIME bootstrap: claim initial Super Admin UID & password (locks permanently once claimed)
app.post('/api/auth/setup-owner', async (req, res) => {
  try {
    await ensureSeeded();
    const canClaim = await needsOwnerPasswordSetup();
    if (!canClaim) {
      res.status(403).json({ error: 'Super Admin ইতিমধ্যে সেটআপ করা হয়েছে।' });
      return;
    }
    const uid = String(req.body?.uid || '').trim();
    const name = String(req.body?.name || '').trim();
    const password = String(req.body?.password || '');

    if (!uid || uid.length < 3 || uid.length > 64) {
      res.status(400).json({ error: 'সঠিক Super Admin UID বা Email লিখুন (কমপক্ষে ৩ অক্ষর)।' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে।' });
      return;
    }

    const updated = await claimInitialSuperAdmin(uid, name, hashSecret(password));
    const token = signSessionToken(updated.uid, updated.role);
    res.status(201).json({ token, account: sanitizeAccount(updated) });
  } catch (err) {
    sendServerError(res, err, 'Failed to set up Super Admin');
  }
});

// Public: UID/Email + Password login
app.post('/api/auth/login', async (req, res) => {
  try {
    await ensureSeeded();
    const identifier = String(req.body?.uid || req.body?.username || '').trim();
    const password = String(req.body?.password || '');

    if (!identifier || !password) {
      res.status(400).json({ error: 'Email / UID ও পাসওয়ার্ড লিখুন।' });
      return;
    }

    const account = await findAccountByLoginIdentifier(identifier);
    if (!account) {
      res.status(401).json({ error: 'সঠিক Email / UID ও পাসওয়ার্ড দিন!' });
      return;
    }

    const envSaPass = process.env['SUPERADMIN_PASSWORD']?.trim();
    const matchesEnvOverride =
      account.role === 'superadmin' && Boolean(envSaPass) && verifyEnvSecret(password, envSaPass!);
    const matchesStoredHash = verifySecret(password, account.passwordHash);

    if (!matchesEnvOverride && !matchesStoredHash) {
      res.status(401).json({ error: 'সঠিক Email / UID ও পাসওয়ার্ড দিন!' });
      return;
    }

    if (account.status === 'pending') {
      const msg =
        account.role === 'user'
          ? 'আপনার অ্যাকাউন্টটি এখনো অ্যাডমিনের অনুমোদনের অপেক্ষায় রয়েছে!'
          : 'আপনার অ্যাডমিন অ্যাকাউন্টটি এখনো অনুমোদনের অপেক্ষায় রয়েছে!';
      res.status(403).json({ error: msg, status: 'pending' });
      return;
    }
    if (account.status !== 'active') {
      res.status(403).json({ error: 'এই অ্যাকাউন্টটি বর্তমানে নিষ্ক্রিয় রয়েছে!', status: account.status });
      return;
    }

    const token = signSessionToken(account.uid, account.role);
    if (account.role === 'admin' || account.role === 'user') {
      await recordUserLoginActivity(account);
    }
    res.json({ token, account: sanitizeAccount(account) });
  } catch (err) {
    sendServerError(res, err, 'Login failed');
  }
});

// Public: Admin / User self-signup (always pending status, never superadmin)
app.post('/api/auth/register', async (req, res) => {
  try {
    await ensureSeeded();
    const body = req.body ?? {};
    const role = body.role === 'admin' ? 'admin' : body.role === 'user' ? 'user' : null;
    if (!role) {
      res.status(400).json({ error: 'বৈধ অ্যাকাউন্ট ধরণ নির্বাচন করুন।' });
      return;
    }

    const emailUid = String(body.email || body.uid || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(emailUid)) {
      res.status(400).json({ error: 'সঠিক Email ID লিখুন।' });
      return;
    }

    const existingAll = await getAllAccounts();
    if (
      existingAll.some(
        (a) => a.uid.toLowerCase() === emailUid || (a.email && a.email.toLowerCase() === emailUid),
      )
    ) {
      res.status(409).json({ error: 'এই Email (UID) ইতিমধ্যে ব্যবহৃত হয়েছে! অন্য একটি Email দিন।' });
      return;
    }

    const name = String(body.name || '').trim();
    const phone = String(body.phone || '').trim();
    const password = String(body.password || '');
    if (!name || !/^[0-9+\-\s]{10,15}$/.test(phone)) {
      res.status(400).json({ error: 'সঠিক নাম ও মোবাইল নম্বর দিন।' });
      return;
    }

    let adminPinHash: string | null = null;
    let adminUid: string | null = null;
    let assignedDivision = String(body.assignedDivision || 'ALL');
    let assignedDistrict = String(body.assignedDistrict || 'ALL');
    let assignedUpazila = String(body.assignedUpazila || 'ALL');
    let assignedAreaType = String(body.assignedAreaType || 'ALL');
    let assignedUnion = String(body.assignedUnion || 'ALL');
    let assignedWards: string[] | 'ALL' = Array.isArray(body.assignedWards)
      ? body.assignedWards.map((w: unknown) => String(w).trim()).filter(Boolean)
      : 'ALL';

    if (role === 'admin') {
      if (password.length < 12 || password.length > 16) {
        res.status(400).json({ error: 'পাসওয়ার্ড অবশ্যই ১২ থেকে ১৬ অক্ষরের হতে হবে!' });
        return;
      }
      if (!/[A-Z]/.test(password)) {
        res.status(400).json({ error: 'পাসওয়ার্ডে অন্তত ১টি বড় হাতের অক্ষর (A-Z) থাকতে হবে!' });
        return;
      }
      if (!/[^A-Za-z0-9]/.test(password)) {
        res.status(400).json({ error: 'পাসওয়ার্ডে অন্তত ১টি স্পেশাল ক্যারেক্টার থাকতে হবে!' });
        return;
      }
      if ((password.match(/[0-9]/g) || []).length <= 2) {
        res.status(400).json({ error: 'পাসওয়ার্ডে কমপক্ষে ৩টি সংখ্যা থাকতে হবে!' });
        return;
      }
      const pin = String(body.adminPin || '').trim();
      if (!/^\d{6,8}$/.test(pin)) {
        res.status(400).json({ error: 'Admin Pin অবশ্যই ৬ থেকে ৮ সংখ্যার হতে হবে।' });
        return;
      }
      adminPinHash = hashSecret(pin);
    } else {
      if (password.length < 6) {
        res.status(400).json({ error: 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে!' });
        return;
      }
      const code = String(body.adminCode || '').trim().toLowerCase();
      if (!code) {
        res.status(400).json({ error: 'Admin Code লিখুন।' });
        return;
      }
      const targetAdmin = existingAll.find(
        (a) =>
          a.role === 'admin' &&
          (a.uid.toLowerCase() === code ||
            (a.email && a.email.toLowerCase() === code) ||
            a.username.toLowerCase() === code),
      );
      adminUid = targetAdmin ? targetAdmin.uid : code;
      if (targetAdmin) {
        assignedDivision = targetAdmin.assignedDivision;
        assignedDistrict = targetAdmin.assignedDistrict;
        assignedUpazila = targetAdmin.assignedUpazila;
        assignedAreaType = targetAdmin.assignedAreaType;
        assignedUnion = targetAdmin.assignedUnion;
        const parentWards = extractAccountWards(targetAdmin);
        assignedWards = Array.isArray(parentWards) ? [...parentWards] : 'ALL';
      }
    }

    const created = await createOrUpdateAccount({
      uid: emailUid,
      username: emailUid,
      email: emailUid,
      passwordHash: hashSecret(password),
      role,
      name,
      dob: body.dob ? String(body.dob).trim() : null,
      phone,
      adminUid,
      adminPinHash,
      assignedDivision,
      assignedDistrict,
      assignedUpazila,
      assignedAreaType,
      assignedUnion,
      assignedWards,
      assignedWard: Array.isArray(assignedWards) ? assignedWards.join(', ') : 'ALL',
      status: 'pending',
      avatarInitial: name.charAt(0),
    });

    res.status(201).json({ account: sanitizeAccount(created) });
  } catch (err) {
    sendServerError(res, err, 'Failed to register account');
  }
});

app.post('/api/auth/logout', async (req, res) => {
  try {
    const header = req.headers.authorization;
    if (header && header.startsWith('Bearer ')) {
      const token = header.slice('Bearer '.length).trim();
      const payload = revokeSessionToken(token);
      if (payload && (payload.role === 'admin' || payload.role === 'user')) {
        await recordUserLogoutActivity(payload.uid);
      }
    }
  } catch {
    // Logout should always succeed client-side even if activity recording fails
  }
  res.json({ ok: true });
});

// Get currently authenticated user's profile
app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    res.json({ account: sanitizeAccount(caller) });
  } catch (err) {
    sendServerError(res, err, 'Failed to load profile');
  }
});

// Change Super Admin UID
app.patch('/api/me/uid', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.role !== 'superadmin' || caller.status !== 'active') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const newUid = String(req.body?.newUid || '').trim();
    if (!newUid || newUid.length < 3 || newUid.length > 64) {
      res.status(400).json({ error: 'বৈধ নতুন UID লিখুন।' });
      return;
    }
    if (newUid === caller.uid) {
      const token = signSessionToken(caller.uid, caller.role);
      res.json({ token, account: sanitizeAccount(caller) });
      return;
    }
    const all = await getAllAccounts();
    if (all.some((a) => a.uid.toLowerCase() === newUid.toLowerCase() && a.uid !== caller.uid)) {
      res.status(409).json({ error: 'এই UID ইতিমধ্যে ব্যবহৃত হয়েছে!' });
      return;
    }
    const updated = await renameAccountUid(caller.uid, newUid);
    if (!updated) {
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    const token = signSessionToken(updated.uid, updated.role);
    res.json({ token, account: sanitizeAccount(updated) });
  } catch (err) {
    sendServerError(res, err, 'Failed to update UID');
  }
});

// List voters scoped by role/area/ward
app.get('/api/voters', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'অ্যাকাউন্টটি সক্রিয় নয়।' });
      return;
    }
    const allAccs = await getAllAccounts();
    const parentAdmin =
      caller.role === 'user' ? allAccs.find((a) => a.uid === caller.adminUid) ?? null : null;
    const scope = getEffectiveAccountScope(caller, parentAdmin);
    const voters = await getAllVoters();
    const scoped = voters.filter((v) => isVoterInScope(v, scope));
    res.json({ voters: scoped });
  } catch (err) {
    sendServerError(res, err, 'Failed to fetch voters');
  }
});

// Create or update voter
app.post('/api/voters', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || (caller.role !== 'superadmin' && caller.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const b = req.body ?? {};
    const required = ['serialNo', 'voterNo', 'name', 'guardian', 'dob', 'district', 'upazila', 'union', 'ward', 'address', 'center'];
    for (const key of required) {
      if (!String(b[key] || '').trim()) {
        res.status(400).json({ error: 'সকল প্রয়োজনীয় ভোটার তথ্য পূরণ করুন।' });
        return;
      }
    }

    const record = {
      id: b.id ? String(b.id).trim() : `V-${Date.now()}`,
      serialNo: String(b.serialNo).trim(),
      voterNo: String(b.voterNo).trim(),
      name: String(b.name).trim(),
      nameEn: b.nameEn ? String(b.nameEn).trim() : String(b.name).trim(),
      gType: b.gType === 'স্বামী' ? 'স্বামী' : 'পিতা',
      guardian: String(b.guardian).trim(),
      guardianEn: b.guardianEn ? String(b.guardianEn).trim() : String(b.guardian).trim(),
      mother: b.mother ? String(b.mother).trim() : '',
      dob: String(b.dob).trim(),
      district: String(b.district).trim(),
      upazila: String(b.upazila).trim(),
      union: String(b.union).trim(),
      ward: String(b.ward).trim(),
      address: String(b.address).trim(),
      center: String(b.center).trim(),
      createdByUid: caller.uid,
    };

    const scope = getEffectiveAccountScope(caller);
    if (caller.role !== 'superadmin' && !isVoterInScope(record, scope)) {
      res.status(403).json({ error: 'এই এলাকার ভোটার পরিবর্তন করার অনুমতি নেই।' });
      return;
    }

    const saved = await upsertVoter(record);
    res.json({ voter: saved });
  } catch (err) {
    sendServerError(res, err, 'Failed to save voter');
  }
});

// Delete voter
app.delete('/api/voters/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || (caller.role !== 'superadmin' && caller.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const id = String(req.params['id'] || '').trim();
    const target = await getVoterById(id);
    if (!target) {
      res.status(404).json({ error: 'Voter not found' });
      return;
    }
    const scope = getEffectiveAccountScope(caller);
    if (caller.role !== 'superadmin' && !isVoterInScope(target, scope)) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    await deleteVoterById(id);
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err, 'Failed to delete voter');
  }
});

// List accounts
app.get('/api/accounts', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const all = await getAllAccounts();
    if (caller.role === 'superadmin') {
      res.json({ accounts: all.map(sanitizeAccount) });
      return;
    }
    if (caller.role === 'admin') {
      const visible = all.filter((a) => a.role === 'user' && a.adminUid === caller.uid);
      res.json({ accounts: visible.map(sanitizeAccount) });
      return;
    }
    res.status(403).json({ error: 'Forbidden' });
  } catch (err) {
    sendServerError(res, err, 'Failed to fetch accounts');
  }
});

// Create or update Admin / User account
app.post('/api/accounts', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || (caller.role !== 'superadmin' && caller.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const b = req.body ?? {};
    const editUid = b.editUid ? String(b.editUid).trim() : '';
    const role = b.role === 'admin' ? 'admin' : b.role === 'user' ? 'user' : null;
    if (!role) {
      res.status(400).json({ error: 'বৈধ role নির্বাচন করুন।' });
      return;
    }
    if (caller.role === 'admin' && role !== 'user') {
      res.status(403).json({ error: 'শুধুমাত্র ইউজার তৈরি/এডিট করা যাবে।' });
      return;
    }

    const emailUid = String(b.email || b.uid || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(emailUid)) {
      res.status(400).json({ error: 'UID হিসেবে একটি বৈধ Email লিখুন!' });
      return;
    }
    const name = String(b.name || '').trim();
    if (!name) {
      res.status(400).json({ error: 'পূর্ণ নাম লিখুন।' });
      return;
    }

    const all = await getAllAccounts();
    if (all.some((a) => a.uid.toLowerCase() === emailUid && a.uid !== editUid)) {
      res.status(409).json({ error: 'এই Email (UID) ইতিমধ্যে ব্যবহৃত হয়েছে!' });
      return;
    }

    const oldRecord = editUid ? all.find((a) => a.uid === editUid) ?? null : null;
    if (oldRecord && oldRecord.role === 'superadmin') {
      res.status(403).json({ error: 'Cannot modify superadmin here' });
      return;
    }
    if (caller.role === 'admin' && oldRecord && oldRecord.adminUid !== caller.uid) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }

    const rawPassword = typeof b.password === 'string' ? b.password : '';
    if (!oldRecord && rawPassword.length < 6) {
      res.status(400).json({ error: 'নতুন অ্যাকাউন্টের জন্য কমপক্ষে ৬ অক্ষরের পাসওয়ার্ড দিন।' });
      return;
    }
    if (oldRecord && rawPassword && rawPassword.length < 6) {
      res.status(400).json({ error: 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে।' });
      return;
    }

    let adminUid: string | null = null;
    let assignedDivision = String(b.assignedDivision || 'ALL');
    let assignedDistrict = String(b.assignedDistrict || 'ALL');
    let assignedUpazila = String(b.assignedUpazila || 'ALL');
    let assignedAreaType = String(b.assignedAreaType || 'ALL');
    let assignedUnion = String(b.assignedUnion || 'ALL');
    let assignedWards: string[] | 'ALL' = Array.isArray(b.assignedWards)
      ? b.assignedWards.map((w: unknown) => String(w).trim()).filter(Boolean)
      : 'ALL';

    if (role === 'user') {
      const targetAdminUid = caller.role === 'admin' ? caller.uid : String(b.adminUid || '');
      const parentAdmin = all.find((a) => a.uid === targetAdminUid && a.role === 'admin') ?? null;
      adminUid = parentAdmin ? parentAdmin.uid : targetAdminUid || null;
      if (parentAdmin) {
        assignedDivision = parentAdmin.assignedDivision;
        assignedDistrict = parentAdmin.assignedDistrict;
        assignedUpazila = parentAdmin.assignedUpazila;
        assignedAreaType = parentAdmin.assignedAreaType;
        assignedUnion = parentAdmin.assignedUnion;
        assignedWards = clampWardsToParent(assignedWards, extractAccountWards(parentAdmin));
      }
    }

    if (editUid && editUid !== emailUid && oldRecord) {
      await renameAccountUid(editUid, emailUid);
    }

    const saved = await createOrUpdateAccount({
      uid: emailUid,
      username: emailUid,
      email: emailUid,
      passwordHash: rawPassword ? hashSecret(rawPassword) : oldRecord?.passwordHash ?? null,
      role,
      name,
      dob: oldRecord?.dob ?? null,
      phone: b.phone ? String(b.phone).trim() : '',
      adminUid,
      adminPinHash: oldRecord?.adminPinHash ?? null,
      assignedDivision,
      assignedDistrict,
      assignedUpazila,
      assignedAreaType,
      assignedUnion,
      assignedWards,
      assignedWard: Array.isArray(assignedWards) ? assignedWards.join(', ') : 'ALL',
      status: oldRecord ? oldRecord.status : 'active',
      avatarInitial: name.charAt(0),
    });

    // Cascade admin area/ward changes to subordinate users
    if (role === 'admin') {
      const freshAll = await getAllAccounts();
      const subs = freshAll.filter(
        (u) => u.role === 'user' && (u.adminUid === editUid || u.adminUid === emailUid),
      );
      for (const su of subs) {
        const clamped = clampWardsToParent(extractAccountWards(su), assignedWards);
        await createOrUpdateAccount({
          ...su,
          adminUid: emailUid,
          assignedDivision,
          assignedDistrict,
          assignedUpazila,
          assignedAreaType,
          assignedUnion,
          assignedWards: clamped,
          assignedWard: Array.isArray(clamped) ? clamped.join(', ') : 'ALL',
        });
      }
    }

    res.json({ account: sanitizeAccount(saved) });
  } catch (err) {
    sendServerError(res, err, 'Failed to save account');
  }
});

// Toggle account status (active <-> paused, pending -> active)
app.patch('/api/accounts/:uid/status', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || (caller.role !== 'superadmin' && caller.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const uid = String(req.params['uid'] || '').trim();
    const target = await getAccountByUid(uid);
    if (!target || target.role === 'superadmin') {
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    if (caller.role === 'admin' && (target.role !== 'user' || target.adminUid !== caller.uid)) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const nextStatus = target.status === 'active' ? 'paused' : 'active';
    const updated = await setAccountStatus(uid, nextStatus);
    res.json({ account: updated ? sanitizeAccount(updated) : null });
  } catch (err) {
    sendServerError(res, err, 'Failed to update status');
  }
});

// Delete account
app.delete('/api/accounts/:uid', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || (caller.role !== 'superadmin' && caller.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const uid = String(req.params['uid'] || '').trim();
    const target = await getAccountByUid(uid);
    if (!target || target.role === 'superadmin') {
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    if (caller.role === 'admin' && (target.role !== 'user' || target.adminUid !== caller.uid)) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    await deleteAccountByUid(uid);
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err, 'Failed to delete account');
  }
});

// Get master slip config
app.get('/api/slip-config', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const config = await getMasterSlipConfig();
    res.json({ config });
  } catch (err) {
    sendServerError(res, err, 'Failed to load slip config');
  }
});

// Save master slip config
app.put('/api/slip-config', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || (caller.role !== 'superadmin' && caller.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const b = req.body ?? {};
    const templateId = Math.min(6, Math.max(1, Number(b.templateId) || 1));
    const orientation = b.orientation === 'landscape' ? 'landscape' : 'portrait';
    const candidatePhoto = b.candidatePhoto ? String(b.candidatePhoto) : null;
    const markaPhoto = b.markaPhoto ? String(b.markaPhoto) : null;

    if (!isSafeImageDataUrl(candidatePhoto) || !isSafeImageDataUrl(markaPhoto)) {
      res.status(400).json({ error: 'অবৈধ ছবির ফরম্যাট বা সাইজ অনেক বড়।' });
      return;
    }

    const saved = await saveMasterSlipConfig({
      templateId,
      orientation,
      electionTitle: String(b.electionTitle || '').trim(),
      candidateName: String(b.candidateName || '').trim(),
      candidateRole: String(b.candidateRole || '').trim(),
      markaName: String(b.markaName || '').trim(),
      markaPreset: String(b.markaPreset || 'pineapple').trim(),
      slogan: String(b.slogan || '').trim(),
      candidatePhoto,
      markaPhoto,
    });
    res.json({ config: saved });
  } catch (err) {
    sendServerError(res, err, 'Failed to save slip config');
  }
});

// Log compact searched serial numbers for active admin / user (no full voter data stored)
app.post('/api/activities/search', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    if (caller.role === 'admin' || caller.role === 'user') {
      await recordUserSearchActivity(caller, req.body?.serials);
    }
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err, 'Failed to record search activity');
  }
});

// Super Admin ONLY: list consolidated admin/user activities
app.get('/api/activities', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || caller.role !== 'superadmin') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const activities = await getAllUserActivities();
    res.json({ activities });
  } catch (err) {
    sendServerError(res, err, 'Failed to load user activities');
  }
});

// Super Admin ONLY: delete a single account's activity row
app.delete('/api/activities/:uid', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || caller.role !== 'superadmin') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const uid = String(req.params['uid'] || '').trim();
    if (!uid) {
      res.status(400).json({ error: 'বৈধ UID দিন।' });
      return;
    }
    await deleteUserActivity(uid);
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err, 'Failed to delete user activity');
  }
});

// Super Admin ONLY: clear all activity rows to free storage
app.delete('/api/activities', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active' || caller.role !== 'superadmin') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    await clearAllUserActivities();
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err, 'Failed to clear user activities');
  }
});

async function startServer() {
  if (process.env['NODE_ENV'] !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Voter Find server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
