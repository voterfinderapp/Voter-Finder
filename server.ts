import 'dotenv/config';
import express, { type Response } from 'express';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import { revokeSessionToken, signSessionToken } from './src/lib/session.ts';
import { isSupabaseConfigured, SupabaseNotConfiguredError } from './src/lib/supabase.ts';
import {
  isValidEmail,
  isValidOtpCode,
  matchesAdminIdentity,
  validateStrongPassword,
} from './src/lib/auth-validation.ts';
import {
  resendAdminSignupOtp,
  sendAdminForgotOtp,
  sendAdminSignupOtp,
  verifySupabaseEmailOtp,
  type EmailOtpType,
} from './src/lib/email-otp.ts';
import {
  claimInitialSuperAdmin,
  clearAllUserActivities,
  createOrUpdateAccount,
  deleteAccountByUid,
  deleteSlipConfigForAdmin,
  deleteUserActivity,
  deleteVoterById,
  countVotersForScope,
  ensureSeeded,
  findAccountByLoginIdentifier,
  getAccountByUid,
  getAllAccounts,
  getAllUserActivities,
  getSlipConfigForAdmin,
  getVoterById,
  hashSecret,
  migrateSlipConfigAdminUid,
  needsOwnerPasswordSetup,
  queryVotersPaginated,
  recordUserLoginActivity,
  recordUserLogoutActivity,
  recordUserSearchActivity,
  renameAccountUid,
  sanitizeAccount,
  saveSlipConfigForAdmin,
  setAccountStatus,
  updateAccountPasswordHash,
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
  resolveSlipOwnerUid,
  resolveSlipSaveTarget,
} from './src/lib/scope.ts';
import {
  getDefaultVoterDataFilter,
  normalizeGender,
  normalizeSortMode,
  resolvePagination,
  type VoterGender,
  type VoterSortMode,
} from './src/lib/voter-query.ts';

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

// Public: User self-signup (no email OTP required for User; Admin MUST use OTP-verified signup routes)
app.post('/api/auth/register', async (req, res) => {
  try {
    await ensureSeeded();
    const body = req.body ?? {};
    if (body.role === 'admin') {
      res.status(403).json({ error: 'Admin সাইনআপের জন্য ইমেইল OTP ভেরিফিকেশন বাধ্যতামূলক!' });
      return;
    }
    const role = body.role === 'user' ? 'user' : null;
    if (!role) {
      res.status(400).json({ error: 'বৈধ অ্যাকাউন্ট ধরণ নির্বাচন করুন।' });
      return;
    }

    const emailUid = String(body.email || body.uid || '').trim().toLowerCase();
    if (!isValidEmail(emailUid)) {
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
    const adminUid = targetAdmin ? targetAdmin.uid : code;
    let assignedDivision = String(body.assignedDivision || 'ALL');
    let assignedDistrict = String(body.assignedDistrict || 'ALL');
    let assignedUpazila = String(body.assignedUpazila || 'ALL');
    let assignedAreaType = String(body.assignedAreaType || 'ALL');
    let assignedUnion = String(body.assignedUnion || 'ALL');
    let assignedWards: string[] | 'ALL' = Array.isArray(body.assignedWards)
      ? body.assignedWards.map((w: unknown) => String(w).trim()).filter(Boolean)
      : 'ALL';
    if (targetAdmin) {
      assignedDivision = targetAdmin.assignedDivision;
      assignedDistrict = targetAdmin.assignedDistrict;
      assignedUpazila = targetAdmin.assignedUpazila;
      assignedAreaType = targetAdmin.assignedAreaType;
      assignedUnion = targetAdmin.assignedUnion;
      const parentWards = extractAccountWards(targetAdmin);
      assignedWards = Array.isArray(parentWards) ? [...parentWards] : 'ALL';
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
      adminPinHash: null,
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

// ============================================================
// ADMIN EMAIL OTP VERIFICATION (Signup & Forgot Password)
// Plaintext passwords/pins are hashed immediately & never stored.
// ============================================================
const OTP_TTL_MS = 15 * 60 * 1000;
const OTP_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;

interface PendingAdminSignupChallenge {
  challengeId: string;
  email: string;
  otpType: EmailOtpType;
  expiresAt: number;
  lastSentAt: number;
  attempts: number;
  draft: {
    name: string;
    dob: string;
    phone: string;
    passwordHash: string;
    adminPinHash: string;
    assignedDivision: string;
    assignedDistrict: string;
    assignedUpazila: string;
    assignedAreaType: string;
    assignedUnion: string;
    assignedWards: string[] | 'ALL';
  };
}

interface PendingAdminForgotChallenge {
  challengeId: string;
  email: string;
  accountUid: string;
  newPasswordHash: string;
  otpType: EmailOtpType;
  expiresAt: number;
  lastSentAt: number;
  attempts: number;
}

const pendingSignupChallenges = new Map<string, PendingAdminSignupChallenge>();
const pendingForgotChallenges = new Map<string, PendingAdminForgotChallenge>();

function pruneOtpChallenges() {
  const now = Date.now();
  for (const [id, ch] of pendingSignupChallenges) {
    if (ch.expiresAt <= now) pendingSignupChallenges.delete(id);
  }
  for (const [id, ch] of pendingForgotChallenges) {
    if (ch.expiresAt <= now) pendingForgotChallenges.delete(id);
  }
}

function getCooldownRemainingSec(lastSentAt: number): number {
  const rem = OTP_COOLDOWN_MS - (Date.now() - lastSentAt);
  return rem > 0 ? Math.ceil(rem / 1000) : 0;
}

// Step 1: Validate Admin Signup details & send Email OTP via Supabase Auth
app.post('/api/auth/admin/signup/request-otp', async (req, res) => {
  try {
    pruneOtpChallenges();
    await ensureSeeded();
    const body = req.body ?? {};

    const name = String(body.name || '').trim();
    const dob = String(body.dob || '').trim();
    const phone = String(body.phone || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const confirmPassword = typeof body.confirmPassword === 'string' ? body.confirmPassword : password;
    const pin = String(body.adminPin || '').trim();

    if (!name) {
      res.status(400).json({ error: 'পূর্ণ নাম লিখুন।' });
      return;
    }
    if (!dob) {
      res.status(400).json({ error: 'জন্ম তারিখ (DOB) নির্বাচন করুন।' });
      return;
    }
    if (!/^[0-9+\-\s]{10,15}$/.test(phone)) {
      res.status(400).json({ error: 'সঠিক মোবাইল নম্বর লিখুন।' });
      return;
    }
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'সঠিক Email ID লিখুন।' });
      return;
    }
    const pwdCheck = validateStrongPassword(password);
    if (!pwdCheck.ok) {
      res.status(400).json({ error: pwdCheck.error });
      return;
    }
    if (password !== confirmPassword) {
      res.status(400).json({ error: 'পাসওয়ার্ড ও কনফার্ম পাসওয়ার্ড মিলছে না!' });
      return;
    }
    if (!/^\d{6,8}$/.test(pin)) {
      res.status(400).json({ error: 'Admin Pin অবশ্যই ৬ থেকে ৮ সংখ্যার হতে হবে।' });
      return;
    }

    const existingAll = await getAllAccounts();
    if (
      existingAll.some(
        (a) => a.uid.toLowerCase() === email || (a.email && a.email.toLowerCase() === email),
      )
    ) {
      res.status(409).json({ error: 'এই Email (UID) ইতিমধ্যে ব্যবহৃত হয়েছে! অন্য একটি Email দিন।' });
      return;
    }

    // Cooldown check per email
    for (const [id, ch] of pendingSignupChallenges) {
      if (ch.email === email) {
        const waitSec = getCooldownRemainingSec(ch.lastSentAt);
        if (waitSec > 0) {
          res.status(429).json({ error: `অনুগ্রহ করে ${waitSec} সেকেন্ড পর আবার OTP পাঠান।` });
          return;
        }
        pendingSignupChallenges.delete(id);
      }
    }

    const { otpType } = await sendAdminSignupOtp(email);
    const assignedWards: string[] | 'ALL' = Array.isArray(body.assignedWards)
      ? body.assignedWards.map((w: unknown) => String(w).trim()).filter(Boolean)
      : 'ALL';

    const challengeId = randomUUID();
    const now = Date.now();
    pendingSignupChallenges.set(challengeId, {
      challengeId,
      email,
      otpType,
      expiresAt: now + OTP_TTL_MS,
      lastSentAt: now,
      attempts: 0,
      draft: {
        name,
        dob,
        phone,
        passwordHash: hashSecret(password),
        adminPinHash: hashSecret(pin),
        assignedDivision: String(body.assignedDivision || 'ALL'),
        assignedDistrict: String(body.assignedDistrict || 'ALL'),
        assignedUpazila: String(body.assignedUpazila || 'ALL'),
        assignedAreaType: String(body.assignedAreaType || 'ALL'),
        assignedUnion: String(body.assignedUnion || 'ALL'),
        assignedWards,
      },
    });

    res.json({ challengeId, email, expiresIn: Math.floor(OTP_TTL_MS / 1000), cooldownSeconds: 60 });
  } catch (err) {
    sendServerError(res, err, 'Failed to send admin signup OTP');
  }
});

// Step 2: Verify Email OTP & finalize pending Admin account creation
app.post('/api/auth/admin/signup/verify-otp', async (req, res) => {
  try {
    pruneOtpChallenges();
    await ensureSeeded();
    const challengeId = String(req.body?.challengeId || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const otp = String(req.body?.otp || '').trim();

    if (!challengeId || !isValidEmail(email)) {
      res.status(400).json({ error: 'ভেরিফিকেশন সেশন সঠিক নয়। আবার সাইনআপ শুরু করুন।' });
      return;
    }
    if (!isValidOtpCode(otp)) {
      res.status(400).json({ error: 'সঠিক ৬-৮ ডিজিটের OTP কোড লিখুন।' });
      return;
    }

    const challenge = pendingSignupChallenges.get(challengeId);
    if (!challenge || challenge.email !== email || challenge.expiresAt <= Date.now()) {
      res.status(400).json({ error: 'OTP সেশনের মেয়াদ শেষ হয়ে গেছে। আবার চেষ্টা করুন।' });
      return;
    }
    if (challenge.attempts >= OTP_MAX_ATTEMPTS) {
      pendingSignupChallenges.delete(challengeId);
      res.status(429).json({ error: 'অনেকবার ভুল OTP দেওয়া হয়েছে। আবার সাইনআপ শুরু করুন।' });
      return;
    }

    const verifyRes = await verifySupabaseEmailOtp(email, otp, challenge.otpType);
    if (!verifyRes.ok) {
      challenge.attempts += 1;
      res.status(400).json({ error: verifyRes.error });
      return;
    }

    const existingAll = await getAllAccounts();
    if (
      existingAll.some(
        (a) => a.uid.toLowerCase() === email || (a.email && a.email.toLowerCase() === email),
      )
    ) {
      pendingSignupChallenges.delete(challengeId);
      res.status(409).json({ error: 'এই Email (UID) ইতিমধ্যে ব্যবহৃত হয়েছে!' });
      return;
    }

    const d = challenge.draft;
    const created = await createOrUpdateAccount({
      uid: email,
      username: email,
      email,
      passwordHash: d.passwordHash,
      role: 'admin',
      name: d.name,
      dob: d.dob,
      phone: d.phone,
      adminUid: null,
      adminPinHash: d.adminPinHash,
      assignedDivision: d.assignedDivision,
      assignedDistrict: d.assignedDistrict,
      assignedUpazila: d.assignedUpazila,
      assignedAreaType: d.assignedAreaType,
      assignedUnion: d.assignedUnion,
      assignedWards: d.assignedWards,
      assignedWard: Array.isArray(d.assignedWards) ? d.assignedWards.join(', ') : 'ALL',
      status: 'pending',
      avatarInitial: d.name.charAt(0),
    });

    pendingSignupChallenges.delete(challengeId);
    res.status(201).json({ account: sanitizeAccount(created) });
  } catch (err) {
    sendServerError(res, err, 'Failed to verify admin signup OTP');
  }
});

// Step 1: Verify Admin identity (Name, DOB, Mobile, Email) & strong new password, then send Forgot OTP
app.post('/api/auth/admin/forgot/request-otp', async (req, res) => {
  try {
    pruneOtpChallenges();
    await ensureSeeded();
    const body = req.body ?? {};

    const name = String(body.name || '').trim();
    const dob = String(body.dob || '').trim();
    const phone = String(body.phone || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const newPassword = String(body.newPassword || '');
    const confirmPassword =
      typeof body.confirmPassword === 'string' ? body.confirmPassword : newPassword;

    if (!name || !dob || !phone || !isValidEmail(email)) {
      res.status(400).json({ error: 'সঠিক নাম, জন্ম তারিখ, মোবাইল নম্বর ও ইমেইল দিন।' });
      return;
    }

    const pwdCheck = validateStrongPassword(newPassword);
    if (!pwdCheck.ok) {
      res.status(400).json({ error: pwdCheck.error });
      return;
    }
    if (newPassword !== confirmPassword) {
      res.status(400).json({ error: 'নতুন পাসওয়ার্ড ও কনফার্ম পাসওয়ার্ড মিলছে না!' });
      return;
    }

    for (const [id, ch] of pendingForgotChallenges) {
      if (ch.email === email) {
        const waitSec = getCooldownRemainingSec(ch.lastSentAt);
        if (waitSec > 0) {
          res.status(429).json({ error: `অনুগ্রহ করে ${waitSec} সেকেন্ড পর আবার OTP পাঠান।` });
          return;
        }
        pendingForgotChallenges.delete(id);
      }
    }

    const all = await getAllAccounts();
    const matchedAdmin = all.find((acc) => matchesAdminIdentity(acc, { name, dob, phone, email }));
    if (!matchedAdmin) {
      res.status(400).json({
        error: 'তথ্য মিলছে না! শুধুমাত্র Admin অ্যাকাউন্টের সঠিক নাম, জন্ম তারিখ, মোবাইল নম্বর ও ইমেইল দিন।',
      });
      return;
    }

    const { otpType } = await sendAdminForgotOtp(email);
    const challengeId = randomUUID();
    const now = Date.now();
    pendingForgotChallenges.set(challengeId, {
      challengeId,
      email,
      accountUid: matchedAdmin.uid,
      newPasswordHash: hashSecret(newPassword),
      otpType,
      expiresAt: now + OTP_TTL_MS,
      lastSentAt: now,
      attempts: 0,
    });

    res.json({ challengeId, email, expiresIn: Math.floor(OTP_TTL_MS / 1000), cooldownSeconds: 60 });
  } catch (err) {
    sendServerError(res, err, 'Failed to send admin forgot-password OTP');
  }
});

// Step 2: Verify Reset Password OTP & apply hashed new password to Admin account
app.post('/api/auth/admin/forgot/verify-otp', async (req, res) => {
  try {
    pruneOtpChallenges();
    await ensureSeeded();
    const challengeId = String(req.body?.challengeId || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const otp = String(req.body?.otp || '').trim();

    if (!challengeId || !isValidEmail(email)) {
      res.status(400).json({ error: 'রিসেট সেশন সঠিক নয়। আবার চেষ্টা করুন।' });
      return;
    }
    if (!isValidOtpCode(otp)) {
      res.status(400).json({ error: 'সঠিক ৬-৮ ডিজিটের OTP কোড লিখুন।' });
      return;
    }

    const challenge = pendingForgotChallenges.get(challengeId);
    if (!challenge || challenge.email !== email || challenge.expiresAt <= Date.now()) {
      res.status(400).json({ error: 'OTP সেশনের মেয়াদ শেষ হয়ে গেছে। আবার চেষ্টা করুন।' });
      return;
    }
    if (challenge.attempts >= OTP_MAX_ATTEMPTS) {
      pendingForgotChallenges.delete(challengeId);
      res.status(429).json({ error: 'অনেকবার ভুল OTP দেওয়া হয়েছে। আবার চেষ্টা করুন।' });
      return;
    }

    const verifyRes = await verifySupabaseEmailOtp(email, otp, challenge.otpType);
    if (!verifyRes.ok) {
      challenge.attempts += 1;
      res.status(400).json({ error: `${verifyRes.error} পাসওয়ার্ড পরিবর্তন হয়নি।` });
      return;
    }

    const target = await getAccountByUid(challenge.accountUid);
    if (!target || target.role !== 'admin') {
      pendingForgotChallenges.delete(challengeId);
      res.status(404).json({ error: 'অ্যাডমিন অ্যাকাউন্ট খুঁজে পাওয়া যায়নি।' });
      return;
    }

    await updateAccountPasswordHash(target.uid, challenge.newPasswordHash);
    pendingForgotChallenges.delete(challengeId);
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err, 'Failed to verify admin forgot-password OTP');
  }
});

// Resend OTP for active Admin signup or forgot-password challenge (60s cooldown)
app.post('/api/auth/admin/otp/resend', async (req, res) => {
  try {
    pruneOtpChallenges();
    const challengeId = String(req.body?.challengeId || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const purpose = req.body?.purpose === 'forgot' ? 'forgot' : 'signup';

    if (!challengeId || !isValidEmail(email)) {
      res.status(400).json({ error: 'সেশন সঠিক নয়। আবার চেষ্টা করুন।' });
      return;
    }

    if (purpose === 'signup') {
      const ch = pendingSignupChallenges.get(challengeId);
      if (!ch || ch.email !== email || ch.expiresAt <= Date.now()) {
        res.status(400).json({ error: 'OTP সেশনের মেয়াদ শেষ হয়ে গেছে। আবার সাইনআপ শুরু করুন।' });
        return;
      }
      const waitSec = getCooldownRemainingSec(ch.lastSentAt);
      if (waitSec > 0) {
        res.status(429).json({ error: `অনুগ্রহ করে ${waitSec} সেকেন্ড অপেক্ষা করুন।` });
        return;
      }
      const { otpType } = await resendAdminSignupOtp(email, ch.otpType);
      ch.otpType = otpType;
      ch.lastSentAt = Date.now();
      ch.expiresAt = Date.now() + OTP_TTL_MS;
      ch.attempts = 0;
      res.json({ ok: true, cooldownSeconds: 60 });
      return;
    }

    const ch = pendingForgotChallenges.get(challengeId);
    if (!ch || ch.email !== email || ch.expiresAt <= Date.now()) {
      res.status(400).json({ error: 'OTP সেশনের মেয়াদ শেষ হয়ে গেছে। আবার চেষ্টা করুন।' });
      return;
    }
    const waitSec = getCooldownRemainingSec(ch.lastSentAt);
    if (waitSec > 0) {
      res.status(429).json({ error: `অনুগ্রহ করে ${waitSec} সেকেন্ড অপেক্ষা করুন।` });
      return;
    }
    const { otpType } = await sendAdminForgotOtp(email);
    ch.otpType = otpType;
    ch.lastSentAt = Date.now();
    ch.expiresAt = Date.now() + OTP_TTL_MS;
    ch.attempts = 0;
    res.json({ ok: true, cooldownSeconds: 60 });
  } catch (err) {
    sendServerError(res, err, 'Failed to resend admin OTP');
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

// Fast head-only count for caller's scoped voters (zero row payload on login)
app.get('/api/voters/count', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'অ্যাকাউন্টটি সক্রিয় নয়।' });
      return;
    }
    const parentAdmin =
      caller.role === 'user' && caller.adminUid ? await getAccountByUid(caller.adminUid) : null;
    const scope = getEffectiveAccountScope(caller, parentAdmin);
    const total = await countVotersForScope(scope);
    res.json({ total });
  } catch (err) {
    sendServerError(res, err, 'Failed to count voters');
  }
});

// Server-side scoped voter search & paginated listing
app.get('/api/voters', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'অ্যাকাউন্টটি সক্রিয় নয়।' });
      return;
    }
    const parentAdmin =
      caller.role === 'user' && caller.adminUid ? await getAccountByUid(caller.adminUid) : null;
    const scope = getEffectiveAccountScope(caller, parentAdmin);

    const qs = req.query;
    const mode = String(qs['mode'] || 'data').trim().toLowerCase() === 'search' ? 'search' : 'data';
    const isFieldUser = caller.role === 'user';

    const { page, pageSize } = resolvePagination(qs['page'], qs['pageSize']);
    const reqDivision = !isFieldUser ? String(qs['division'] || '').trim() : '';
    const reqDistrict = !isFieldUser ? String(qs['district'] || '').trim() : '';
    const reqUpazila = !isFieldUser ? String(qs['upazila'] || '').trim() : '';
    const reqUnion = !isFieldUser ? String(qs['union'] || '').trim() : '';
    let reqWard = !isFieldUser ? String(qs['ward'] || '').trim() : '';

    const qName = String(qs['name'] || '').trim();
    const qGuardian = String(qs['guardian'] || '').trim();
    const qDob = String(qs['dob'] || '').trim();
    const qGeneral = String(qs['q'] || '').trim();

    const rawGender = String(qs['gender'] || '').trim();
    const rawSort = String(qs['sort'] || '').trim();
    const hasExplicitFilter = Boolean(rawGender || rawSort);

    let effectiveGender: VoterGender | '' = normalizeGender(rawGender) || '';
    let effectiveSort: VoterSortMode = normalizeSortMode(rawSort, 'created_asc');
    let appliedDefaultMode: 'superadmin-default' | 'admin-default' | 'custom' = 'custom';
    let defaultWard = '';

    if (mode === 'data' && !hasExplicitFilter) {
      const defaults = getDefaultVoterDataFilter(caller.role, scope);
      appliedDefaultMode = defaults.mode;
      effectiveSort = defaults.sort;
      if (caller.role === 'admin') {
        effectiveGender = defaults.gender;
        if (!reqWard) {
          reqWard = defaults.ward;
          defaultWard = defaults.ward;
        }
      } else {
        effectiveGender = '';
      }
    } else if (mode === 'search' && !rawSort) {
      effectiveSort = 'serial_asc';
    }

    const result = await queryVotersPaginated({
      scope,
      division: reqDivision,
      district: reqDistrict,
      upazila: reqUpazila,
      union: reqUnion,
      ward: reqWard,
      gender: effectiveGender,
      qName,
      qGuardian,
      qDob,
      qGeneral,
      sort: effectiveSort,
      page,
      pageSize,
    });

    res.json({
      voters: result.voters,
      total: result.total,
      page: result.page,
      pageSize: result.pageSize,
      totalPages: result.totalPages,
      genderColumnMissing: Boolean(result.genderColumnMissing),
      appliedDefaults: {
        mode: appliedDefaultMode,
        gender: effectiveGender,
        sort: effectiveSort,
        ward: defaultWard || reqWard || '',
      },
    });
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
      gender: normalizeGender(b.gender),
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
      if (role === 'admin') {
        await migrateSlipConfigAdminUid(editUid, emailUid);
      }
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
    if (target.role === 'admin') {
      await deleteSlipConfigForAdmin(uid);
    }
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err, 'Failed to delete account');
  }
});

// Get slip config (default demo for superadmin, own custom or fallback for admin, parent admin's or fallback for user)
app.get('/api/slip-config', requireAuth, async (req: AuthRequest, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const requestedAdminUid = typeof req.query['adminUid'] === 'string' ? req.query['adminUid'].trim() : '';
    let targetAdminUid = resolveSlipOwnerUid(caller, requestedAdminUid);
    const aliases: string[] = [];

    if (targetAdminUid !== 'default') {
      if (caller.role === 'superadmin') {
        const targetAcc =
          (await getAccountByUid(targetAdminUid)) ??
          (await findAccountByLoginIdentifier(targetAdminUid));
        if (!targetAcc || targetAcc.role !== 'admin') {
          res.status(404).json({ error: 'অ্যাডমিন খুঁজে পাওয়া যায়নি।' });
          return;
        }
        aliases.push(targetAdminUid, targetAcc.username, targetAcc.email || '');
        targetAdminUid = targetAcc.uid;
      } else if (caller.role === 'admin') {
        aliases.push(caller.username, caller.email || '');
        targetAdminUid = caller.uid;
      } else {
        const parentAcc =
          (await getAccountByUid(targetAdminUid)) ??
          (await findAccountByLoginIdentifier(targetAdminUid));
        if (parentAcc) {
          aliases.push(targetAdminUid, parentAcc.username, parentAcc.email || '');
          targetAdminUid = parentAcc.uid;
        }
      }
    }

    const { config, isCustom } = await getSlipConfigForAdmin(targetAdminUid, aliases);
    res.json({ config, isCustom, targetAdminUid });
  } catch (err) {
    sendServerError(res, err, 'Failed to load slip config');
  }
});

// Save slip config (superadmin can save default or any admin's custom slip; admin can save strictly their own)
app.put('/api/slip-config', requireAuth, async (req: AuthRequest, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  try {
    const caller = await resolveCallerAccount(req, res);
    if (!caller) return;
    if (caller.status !== 'active') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const b = req.body ?? {};
    let targetAdminUid = resolveSlipSaveTarget(
      caller,
      typeof b.adminUid === 'string' ? b.adminUid : undefined,
    );
    if (!targetAdminUid) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    if (caller.role === 'superadmin' && targetAdminUid !== 'default') {
      const targetAcc =
        (await getAccountByUid(targetAdminUid)) ??
        (await findAccountByLoginIdentifier(targetAdminUid));
      if (!targetAcc || targetAcc.role !== 'admin') {
        res.status(404).json({ error: 'অ্যাডমিন খুঁজে পাওয়া যায়নি।' });
        return;
      }
      targetAdminUid = targetAcc.uid;
    }
    const templateId = Math.min(18, Math.max(1, Number(b.templateId) || 1));
    const secondaryTemplateId = Math.min(
      18,
      Math.max(1, Number(b.secondaryTemplateId) || (templateId === 1 ? 2 : 1)),
    );
    const orientation = b.orientation === 'landscape' ? 'landscape' : 'portrait';
    const candidatePhoto = b.candidatePhoto ? String(b.candidatePhoto) : null;
    const markaPhoto = b.markaPhoto ? String(b.markaPhoto) : null;

    if (!isSafeImageDataUrl(candidatePhoto) || !isSafeImageDataUrl(markaPhoto)) {
      res.status(400).json({ error: 'অবৈধ ছবির ফরম্যাট বা সাইজ অনেক বড়।' });
      return;
    }

    const saved = await saveSlipConfigForAdmin(targetAdminUid, {
      templateId,
      secondaryTemplateId,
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
    res.json({ config: saved, isCustom: targetAdminUid !== 'default', targetAdminUid });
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
