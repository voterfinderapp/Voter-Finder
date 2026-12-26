import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { getSupabaseClient, SupabaseNotConfiguredError } from '../lib/supabase.ts';
import {
  formatActivityScopeSummary,
  mergeSearchedSerials,
  sanitizeSerialList,
} from '../lib/activity.ts';

export interface DbUser {
  id: number;
  uid: string;
  email: string;
  displayName: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface DbAccount {
  uid: string;
  firebaseUid: string | null;
  username: string;
  email: string | null;
  passwordHash: string | null;
  role: string;
  name: string;
  dob: string | null;
  phone: string | null;
  adminUid: string | null;
  adminPinHash: string | null;
  assignedDivision: string;
  assignedDistrict: string;
  assignedUpazila: string;
  assignedAreaType: string;
  assignedUnion: string;
  assignedWards: string[] | 'ALL';
  assignedWard: string;
  status: string;
  avatarInitial: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface DbVoter {
  id: string;
  serialNo: string;
  voterNo: string;
  name: string;
  nameEn: string | null;
  gType: string;
  guardian: string;
  guardianEn: string | null;
  mother: string | null;
  dob: string;
  district: string;
  upazila: string;
  union: string;
  ward: string;
  address: string;
  center: string;
  createdByUid: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface DbSlipConfig {
  adminUid: string;
  templateId: number;
  orientation: string;
  electionTitle: string;
  candidateName: string;
  candidateRole: string;
  markaName: string;
  markaPreset: string;
  slogan: string;
  candidatePhoto: string | null;
  markaPhoto: string | null;
  updatedAt: Date;
}

export interface DbUserActivity {
  uid: string;
  role: string;
  name: string;
  assignedScope: string;
  lastLoginAt: Date | null;
  lastLogoutAt: Date | null;
  lastSearchAt: Date | null;
  loginCount: number;
  searchCount: number;
  searchedSerials: string[];
  updatedAt: Date;
}

export type AccountInsert = {
  uid: string;
  firebaseUid?: string | null;
  username: string;
  email?: string | null;
  passwordHash?: string | null;
  role: string;
  name: string;
  dob?: string | null;
  phone?: string | null;
  adminUid?: string | null;
  adminPinHash?: string | null;
  assignedDivision?: string;
  assignedDistrict?: string;
  assignedUpazila?: string;
  assignedAreaType?: string;
  assignedUnion?: string;
  assignedWards?: string[] | 'ALL';
  assignedWard?: string;
  status?: string;
  avatarInitial?: string;
};

export type VoterInsert = {
  id: string;
  serialNo: string;
  voterNo: string;
  name: string;
  nameEn?: string | null;
  gType?: string;
  guardian: string;
  guardianEn?: string | null;
  mother?: string | null;
  dob: string;
  district: string;
  upazila: string;
  union: string;
  ward: string;
  address: string;
  center: string;
  createdByUid?: string | null;
};

export type SlipConfigInsert = Omit<DbSlipConfig, 'adminUid' | 'updatedAt'>;

export const DEFAULT_SLIP_CONFIG = {
  adminUid: 'default',
  templateId: 1,
  orientation: 'portrait',
  electionTitle: 'ইউনিয়ন পরিষদ সাধারণ নির্বাচন ২০২৬',
  candidateName: 'হাজী আব্দুল করিম',
  candidateRole: 'চেয়ারম্যান পদপ্রার্থী',
  markaName: 'আনারস মার্কা',
  markaPreset: 'pineapple',
  slogan: 'সৎ, যোগ্য ও জনবান্ধব নেতৃত্বের প্রতীক — আনারস মার্কায় ভোট দিন',
  candidatePhoto: null as string | null,
  markaPhoto: null as string | null,
};

const SEED_ACCOUNTS: AccountInsert[] = [
  {
    uid: 'SPR 1234',
    username: 'SPR 1234',
    email: null,
    role: 'superadmin',
    name: 'মোঃ রফিকুল ইসলাম',
    phone: '01811-000001',
    assignedDivision: 'ALL',
    assignedDistrict: 'ALL',
    assignedUpazila: 'ALL',
    assignedAreaType: 'ALL',
    assignedUnion: 'ALL',
    assignedWards: 'ALL',
    assignedWard: 'ALL',
    status: 'active',
    avatarInitial: 'R',
  },
  {
    uid: 'admin1@voterfind.com',
    username: 'admin1@voterfind.com',
    email: 'admin1@voterfind.com',
    role: 'admin',
    name: 'হাজী আব্দুল করিম',
    phone: '01812-222333',
    assignedDivision: 'চট্টগ্রাম (Chattogram)',
    assignedDistrict: 'চট্টগ্রাম (Chattogram)',
    assignedUpazila: 'সাতকানিয়া (Satkania)',
    assignedAreaType: 'ALL',
    assignedUnion: 'ALL',
    assignedWards: 'ALL',
    assignedWard: 'ALL',
    status: 'active',
    avatarInitial: 'আ',
  },
  {
    uid: 'admin2@voterfind.com',
    username: 'admin2@voterfind.com',
    email: 'admin2@voterfind.com',
    role: 'admin',
    name: 'মোঃ সাইফুল আলম',
    phone: '01715-444555',
    assignedDivision: 'ঢাকা (Dhaka)',
    assignedDistrict: 'ঢাকা (Dhaka)',
    assignedUpazila: 'সাভার (Savar)',
    assignedAreaType: 'ALL',
    assignedUnion: 'ALL',
    assignedWards: 'ALL',
    assignedWard: 'ALL',
    status: 'active',
    avatarInitial: 'সা',
  },
  {
    uid: 'user1@voterfind.com',
    username: 'user1@voterfind.com',
    email: 'user1@voterfind.com',
    role: 'user',
    name: 'মোঃ তারেক হাসান',
    phone: '01844-556677',
    adminUid: 'admin1@voterfind.com',
    assignedDivision: 'চট্টগ্রাম (Chattogram)',
    assignedDistrict: 'চট্টগ্রাম (Chattogram)',
    assignedUpazila: 'সাতকানিয়া (Satkania)',
    assignedAreaType: 'ALL',
    assignedUnion: 'ALL',
    assignedWards: 'ALL',
    assignedWard: 'ALL',
    status: 'active',
    avatarInitial: 'তা',
  },
  {
    uid: 'user2@voterfind.com',
    username: 'user2@voterfind.com',
    email: 'user2@voterfind.com',
    role: 'user',
    name: 'ফারহানা আক্তার',
    phone: '01911-889900',
    adminUid: 'admin1@voterfind.com',
    assignedDivision: 'চট্টগ্রাম (Chattogram)',
    assignedDistrict: 'চট্টগ্রাম (Chattogram)',
    assignedUpazila: 'সাতকানিয়া (Satkania)',
    assignedAreaType: 'ALL',
    assignedUnion: 'ALL',
    assignedWards: 'ALL',
    assignedWard: 'ALL',
    status: 'active',
    avatarInitial: 'ফা',
  },
];

const SEED_VOTERS: VoterInsert[] = [
  {
    id: 'V-1001',
    serialNo: '0001',
    voterNo: '150922001001',
    name: 'মোঃ আব্দুল মান্নান',
    nameEn: 'Abdul Mannan',
    gType: 'পিতা',
    guardian: 'মরহুম হাজী নুরুল ইসলাম',
    guardianEn: 'Nurul Islam',
    mother: 'আমেনা বেগম',
    dob: '14/05/1984',
    district: 'চট্টগ্রাম (Chattogram)',
    upazila: 'সাতকানিয়া (Satkania)',
    union: 'সাতকানিয়া সদর',
    ward: 'ওয়ার্ড ০১',
    address: 'হাজী পাড়া, বাড়ি নং ১৪, ডাকঘর: সাতকানিয়া, উপজেলা: সাতকানিয়া, জেলা: চট্টগ্রাম',
    center: 'সাতকানিয়া মডেল সরকারি প্রাথমিক বিদ্যালয়',
  },
  {
    id: 'V-1002',
    serialNo: '0002',
    voterNo: '150922001002',
    name: 'জান্নাতুল ফেরদৌস',
    nameEn: 'Jannatul Ferdous',
    gType: 'স্বামী',
    guardian: 'মোঃ আব্দুল মান্নান',
    guardianEn: 'Abdul Mannan',
    mother: 'রেহেনা আক্তার',
    dob: '22/09/1989',
    district: 'চট্টগ্রাম (Chattogram)',
    upazila: 'সাতকানিয়া (Satkania)',
    union: 'সাতকানিয়া সদর',
    ward: 'ওয়ার্ড ০১',
    address: 'হাজী পাড়া, বাড়ি নং ১৪, ডাকঘর: সাতকানিয়া, উপজেলা: সাতকানিয়া, জেলা: চট্টগ্রাম',
    center: 'সাতকানিয়া মডেল সরকারি প্রাথমিক বিদ্যালয়',
  },
  {
    id: 'V-1003',
    serialNo: '0003',
    voterNo: '150922002001',
    name: 'মোঃ মাহবুবুর রহমান',
    nameEn: 'Mahbubur Rahman',
    gType: 'পিতা',
    guardian: 'মোঃ সোলায়মান',
    guardianEn: 'Solaiman',
    mother: 'রওশন আরা',
    dob: '25/04/1987',
    district: 'চট্টগ্রাম (Chattogram)',
    upazila: 'সাতকানিয়া (Satkania)',
    union: 'কেওচিয়া',
    ward: 'ওয়ার্ড ০১',
    address: 'তেমুহনী উত্তর পাড়া, ডাকঘর: কেওচিয়া, উপজেলা: সাতকানিয়া, জেলা: চট্টগ্রাম',
    center: 'কেওচিয়া সরকারি প্রাথমিক বিদ্যালয়',
  },
  {
    id: 'V-1004',
    serialNo: '0004',
    voterNo: '150955001001',
    name: 'মোঃ শহিদুল ইসলাম',
    nameEn: 'Shahidul Islam',
    gType: 'পিতা',
    guardian: 'মোঃ আবুল বশর',
    guardianEn: 'Abul Bashar',
    mother: 'জয়নব বেগম',
    dob: '12/01/1986',
    district: 'চট্টগ্রাম (Chattogram)',
    upazila: 'লোহাগাড়া (Lohagara)',
    union: 'আমিরাবাদ',
    ward: 'ওয়ার্ড ০১',
    address: 'আমিরাবাদ বাজার সংলগ্ন পূর্ব পাড়া, উপজেলা: লোহাগাড়া, জেলা: চট্টগ্রাম',
    center: 'আমিরাবাদ জনকল্যাণ উচ্চ বিদ্যালয়',
  },
  {
    id: 'V-1005',
    serialNo: '0005',
    voterNo: '260911001001',
    name: 'মোঃ কামরুল ইসলাম',
    nameEn: 'Kamrul Islam',
    gType: 'পিতা',
    guardian: 'মোঃ আব্দুল জলিল',
    guardianEn: 'Abdul Jalil',
    mother: 'নূরজাহান বেগম',
    dob: '15/08/1990',
    district: 'ঢাকা (Dhaka)',
    upazila: 'সাভার (Savar)',
    union: 'আশুলিয়া',
    ward: 'ওয়ার্ড ০১',
    address: 'জিরাবো রোড, বাড়ি নং ২৩, আশুলিয়া, উপজেলা: সাভার, জেলা: ঢাকা',
    center: 'আশুলিয়া উচ্চ বিদ্যালয় কেন্দ্র',
  },
];

type RawRow = Record<string, unknown>;

function toDate(value: unknown): Date {
  if (value instanceof Date) return value;
  if (typeof value === 'string' && value) {
    const d = new Date(value);
    if (!Number.isNaN(d.getTime())) return d;
  }
  return new Date();
}

function toWards(value: unknown): string[] | 'ALL' {
  if (Array.isArray(value)) {
    return value.map((w) => String(w).trim()).filter(Boolean);
  }
  return 'ALL';
}

function mapAccountRow(row: RawRow): DbAccount {
  return {
    uid: String(row['uid'] ?? ''),
    firebaseUid: row['firebase_uid'] ? String(row['firebase_uid']) : null,
    username: String(row['username'] ?? ''),
    email: row['email'] ? String(row['email']) : null,
    passwordHash: row['password_hash'] ? String(row['password_hash']) : null,
    role: String(row['role'] ?? 'user'),
    name: String(row['name'] ?? ''),
    dob: row['dob'] ? String(row['dob']) : null,
    phone: row['phone'] ? String(row['phone']) : null,
    adminUid: row['admin_uid'] ? String(row['admin_uid']) : null,
    adminPinHash: row['admin_pin_hash'] ? String(row['admin_pin_hash']) : null,
    assignedDivision: String(row['assigned_division'] ?? 'ALL'),
    assignedDistrict: String(row['assigned_district'] ?? 'ALL'),
    assignedUpazila: String(row['assigned_upazila'] ?? 'ALL'),
    assignedAreaType: String(row['assigned_area_type'] ?? 'ALL'),
    assignedUnion: String(row['assigned_union'] ?? 'ALL'),
    assignedWards: toWards(row['assigned_wards']),
    assignedWard: String(row['assigned_ward'] ?? 'ALL'),
    status: String(row['status'] ?? 'pending'),
    avatarInitial: String(row['avatar_initial'] ?? 'V'),
    createdAt: toDate(row['created_at']),
    updatedAt: toDate(row['updated_at']),
  };
}

function toAccountRow(data: AccountInsert): RawRow {
  const row: RawRow = {
    uid: data.uid,
    username: data.username,
    email: data.email ?? null,
    role: data.role,
    name: data.name,
    dob: data.dob ?? null,
    phone: data.phone ?? null,
    admin_uid: data.adminUid ?? null,
    assigned_division: data.assignedDivision ?? 'ALL',
    assigned_district: data.assignedDistrict ?? 'ALL',
    assigned_upazila: data.assignedUpazila ?? 'ALL',
    assigned_area_type: data.assignedAreaType ?? 'ALL',
    assigned_union: data.assignedUnion ?? 'ALL',
    assigned_wards: data.assignedWards ?? 'ALL',
    assigned_ward: data.assignedWard ?? 'ALL',
    status: data.status ?? 'pending',
    avatar_initial: data.avatarInitial ?? 'V',
    updated_at: new Date().toISOString(),
  };
  if (data.firebaseUid !== undefined) {
    row['firebase_uid'] = data.firebaseUid;
  }
  if (data.passwordHash !== undefined) {
    row['password_hash'] = data.passwordHash;
  }
  if (data.adminPinHash !== undefined) {
    row['admin_pin_hash'] = data.adminPinHash;
  }
  return row;
}

function mapVoterRow(row: RawRow): DbVoter {
  return {
    id: String(row['id'] ?? ''),
    serialNo: String(row['serial_no'] ?? ''),
    voterNo: String(row['voter_no'] ?? ''),
    name: String(row['name'] ?? ''),
    nameEn: row['name_en'] ? String(row['name_en']) : null,
    gType: String(row['g_type'] ?? 'পিতা'),
    guardian: String(row['guardian'] ?? ''),
    guardianEn: row['guardian_en'] ? String(row['guardian_en']) : null,
    mother: row['mother'] ? String(row['mother']) : null,
    dob: String(row['dob'] ?? ''),
    district: String(row['district'] ?? ''),
    upazila: String(row['upazila'] ?? ''),
    union: String(row['union'] ?? ''),
    ward: String(row['ward'] ?? ''),
    address: String(row['address'] ?? ''),
    center: String(row['center'] ?? ''),
    createdByUid: row['created_by_uid'] ? String(row['created_by_uid']) : null,
    createdAt: toDate(row['created_at']),
    updatedAt: toDate(row['updated_at']),
  };
}

function toVoterRow(data: VoterInsert): RawRow {
  return {
    id: data.id,
    serial_no: data.serialNo,
    voter_no: data.voterNo,
    name: data.name,
    name_en: data.nameEn ?? null,
    g_type: data.gType ?? 'পিতা',
    guardian: data.guardian,
    guardian_en: data.guardianEn ?? null,
    mother: data.mother ?? null,
    dob: data.dob,
    district: data.district,
    upazila: data.upazila,
    union: data.union,
    ward: data.ward,
    address: data.address,
    center: data.center,
    created_by_uid: data.createdByUid ?? null,
    updated_at: new Date().toISOString(),
  };
}

function mapSlipConfigRow(row: RawRow): DbSlipConfig {
  return {
    adminUid: String(row['admin_uid'] ?? 'default'),
    templateId: Number(row['template_id'] ?? 1),
    orientation: String(row['orientation'] ?? 'portrait'),
    electionTitle: String(row['election_title'] ?? DEFAULT_SLIP_CONFIG.electionTitle),
    candidateName: String(row['candidate_name'] ?? DEFAULT_SLIP_CONFIG.candidateName),
    candidateRole: String(row['candidate_role'] ?? DEFAULT_SLIP_CONFIG.candidateRole),
    markaName: String(row['marka_name'] ?? DEFAULT_SLIP_CONFIG.markaName),
    markaPreset: String(row['marka_preset'] ?? DEFAULT_SLIP_CONFIG.markaPreset),
    slogan: String(row['slogan'] ?? DEFAULT_SLIP_CONFIG.slogan),
    candidatePhoto: row['candidate_photo'] ? String(row['candidate_photo']) : null,
    markaPhoto: row['marka_photo'] ? String(row['marka_photo']) : null,
    updatedAt: toDate(row['updated_at']),
  };
}

function rethrowSafe(context: string, error: unknown): never {
  if (error instanceof SupabaseNotConfiguredError) {
    throw error;
  }
  const msgText =
    typeof error === 'object' && error !== null && 'message' in error
      ? String((error as { message?: unknown }).message ?? '')
      : String(error ?? '');
  if (/<title>.*404.*<\/title>|Error 404 \(Not Found\)/i.test(msgText)) {
    console.error(context, 'Non-Supabase 404 HTML response — check SUPABASE_URL in Settings -> Secrets.');
    throw new SupabaseNotConfiguredError(
      'SUPABASE_URL ভুল দেওয়া হয়েছে (404 পাওয়া গেছে)! Settings → Secrets-এ SUPABASE_URL হিসেবে https://dzqylppujlytuisvanzz.supabase.co দিন।',
    );
  }
  if (/relation .* does not exist|Could not find the table/i.test(msgText)) {
    console.error(context, msgText.slice(0, 240));
    throw new Error(
      'Supabase-এ টেবিল তৈরি করা হয়নি! Supabase SQL Editor-এ supabase/schema.sql চালিয়ে Run করুন।',
      { cause: error },
    );
  }
  console.error(context, msgText ? msgText.slice(0, 300) : error);
  throw new Error('Supabase ডাটাবেস অপারেশন ব্যর্থ হয়েছে। অনুগ্রহ করে supabase/schema.sql ও Secrets যাচাই করুন।', {
    cause: error,
  });
}

let seedPromise: Promise<void> | null = null;

export function hashSecret(secret: string): string {
  const salt = randomBytes(16).toString('hex');
  const derived = scryptSync(secret, salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

export function verifySecret(plain: string, storedHash: string | null | undefined): boolean {
  if (!plain || !storedHash) return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, hex] = parts;
  if (!salt || !hex) return false;
  try {
    const derived = scryptSync(plain, salt, 32);
    const expected = Buffer.from(hex, 'hex');
    return derived.length === expected.length && timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function verifyEnvSecret(plain: string, expected: string): boolean {
  if (!plain || !expected) return false;
  const a = createHash('sha256').update(plain, 'utf8').digest();
  const b = createHash('sha256').update(expected, 'utf8').digest();
  return timingSafeEqual(a, b);
}

export function sanitizeAccount(acc: DbAccount) {
  const { adminPinHash: _pin, passwordHash: _pwd, ...safe } = acc;
  return safe;
}

export async function ensureSeeded(): Promise<void> {
  if (!seedPromise) {
    seedPromise = (async () => {
      try {
        const supabase = getSupabaseClient();

        const { count: accCount, error: accCountErr } = await supabase
          .from('accounts')
          .select('uid', { count: 'exact', head: true });
        if (accCountErr) throw accCountErr;
        if ((accCount ?? 0) === 0) {
          const { error: accSeedErr } = await supabase
            .from('accounts')
            .upsert(SEED_ACCOUNTS.map((a) => toAccountRow(a)), { onConflict: 'uid', ignoreDuplicates: true });
          if (accSeedErr) throw accSeedErr;
        }

        const { count: voterCount, error: voterCountErr } = await supabase
          .from('master_voters')
          .select('id', { count: 'exact', head: true });
        if (voterCountErr) throw voterCountErr;
        if ((voterCount ?? 0) === 0) {
          const { error: voterSeedErr } = await supabase
            .from('master_voters')
            .upsert(SEED_VOTERS.map(toVoterRow), { onConflict: 'id', ignoreDuplicates: true });
          if (voterSeedErr) throw voterSeedErr;
        }

        const { error: slipSeedErr } = await supabase
          .from('slip_configs')
          .upsert(
            {
              admin_uid: DEFAULT_SLIP_CONFIG.adminUid,
              template_id: DEFAULT_SLIP_CONFIG.templateId,
              orientation: DEFAULT_SLIP_CONFIG.orientation,
              election_title: DEFAULT_SLIP_CONFIG.electionTitle,
              candidate_name: DEFAULT_SLIP_CONFIG.candidateName,
              candidate_role: DEFAULT_SLIP_CONFIG.candidateRole,
              marka_name: DEFAULT_SLIP_CONFIG.markaName,
              marka_preset: DEFAULT_SLIP_CONFIG.markaPreset,
              slogan: DEFAULT_SLIP_CONFIG.slogan,
              candidate_photo: DEFAULT_SLIP_CONFIG.candidatePhoto,
              marka_photo: DEFAULT_SLIP_CONFIG.markaPhoto,
            },
            { onConflict: 'admin_uid', ignoreDuplicates: true },
          );
        if (slipSeedErr) throw slipSeedErr;
      } catch (error) {
        seedPromise = null;
        rethrowSafe('Supabase seed failed:', error);
      }
    })();
  }
  return seedPromise;
}

export async function getAllAccounts(): Promise<DbAccount[]> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase.from('accounts').select('*');
    if (error) throw error;
    return (data ?? []).map((row) => mapAccountRow(row as RawRow));
  } catch (error) {
    rethrowSafe('Failed to list accounts:', error);
  }
}

export async function getAccountByUid(uid: string): Promise<DbAccount | null> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase.from('accounts').select('*').eq('uid', uid).maybeSingle();
    if (error) throw error;
    return data ? mapAccountRow(data as RawRow) : null;
  } catch (error) {
    rethrowSafe('Failed to fetch account:', error);
  }
}

export async function findAccountByLoginIdentifier(identifier: string): Promise<DbAccount | null> {
  const needle = identifier.trim().toLowerCase();
  if (!needle) return null;
  const all = await getAllAccounts();
  return (
    all.find(
      (a) =>
        a.uid.toLowerCase() === needle ||
        a.username.toLowerCase() === needle ||
        (a.email ? a.email.toLowerCase() === needle : false),
    ) ?? null
  );
}

export async function needsOwnerPasswordSetup(): Promise<boolean> {
  if (process.env['SUPERADMIN_PASSWORD']?.trim()) {
    return false;
  }
  const all = await getAllAccounts();
  const superAdmins = all.filter((a) => a.role === 'superadmin');
  if (superAdmins.length === 0) return true;
  return !superAdmins.some((a) => Boolean(a.passwordHash));
}

export async function claimInitialSuperAdmin(
  uidInput: string,
  nameInput: string,
  passwordHash: string,
): Promise<DbAccount> {
  const all = await getAllAccounts();
  const existingSa = all.find((a) => a.role === 'superadmin');
  if (existingSa) {
    const cleanUid = uidInput.trim() || existingSa.uid;
    let target = existingSa;
    if (cleanUid !== existingSa.uid) {
      const renamed = await renameAccountUid(existingSa.uid, cleanUid);
      if (renamed) target = renamed;
    }
    const cleanName = nameInput.trim() || target.name;
    const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleanUid);
    return createOrUpdateAccount({
      ...target,
      name: cleanName,
      email: isEmail ? cleanUid.toLowerCase() : target.email,
      passwordHash,
      status: 'active',
      avatarInitial: cleanName.charAt(0).toUpperCase(),
    });
  }

  const cleanUid = uidInput.trim();
  const cleanName = nameInput.trim() || 'Super Admin';
  const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleanUid);
  return createOrUpdateAccount({
    uid: cleanUid,
    username: cleanUid,
    email: isEmail ? cleanUid.toLowerCase() : null,
    passwordHash,
    role: 'superadmin',
    name: cleanName,
    assignedDivision: 'ALL',
    assignedDistrict: 'ALL',
    assignedUpazila: 'ALL',
    assignedAreaType: 'ALL',
    assignedUnion: 'ALL',
    assignedWards: 'ALL',
    assignedWard: 'ALL',
    status: 'active',
    avatarInitial: cleanName.charAt(0).toUpperCase(),
  });
}

export async function createOrUpdateAccount(data: AccountInsert): Promise<DbAccount> {
  try {
    const supabase = getSupabaseClient();
    const { data: saved, error } = await supabase
      .from('accounts')
      .upsert(toAccountRow(data), { onConflict: 'uid' })
      .select()
      .single();
    if (error) throw error;
    return mapAccountRow(saved as RawRow);
  } catch (error) {
    rethrowSafe('Failed to save account:', error);
  }
}

export async function renameAccountUid(oldUid: string, newUid: string): Promise<DbAccount | null> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase.rpc('rename_account_uid', {
      p_old_uid: oldUid,
      p_new_uid: newUid,
    });
    if (error) throw error;
    if (!data) return null;
    const row = Array.isArray(data) ? data[0] : data;
    return row ? mapAccountRow(row as RawRow) : null;
  } catch (error) {
    rethrowSafe('Failed to rename account UID:', error);
  }
}

export async function deleteAccountByUid(uid: string): Promise<void> {
  try {
    const supabase = getSupabaseClient();
    const { error } = await supabase.from('accounts').delete().eq('uid', uid);
    if (error) throw error;
  } catch (error) {
    rethrowSafe('Failed to delete account:', error);
  }
}

export async function setAccountStatus(uid: string, status: string): Promise<DbAccount | null> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase
      .from('accounts')
      .update({ status, updated_at: new Date().toISOString() })
      .eq('uid', uid)
      .select()
      .maybeSingle();
    if (error) throw error;
    return data ? mapAccountRow(data as RawRow) : null;
  } catch (error) {
    rethrowSafe('Failed to update account status:', error);
  }
}

export async function getAllVoters(): Promise<DbVoter[]> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase.from('master_voters').select('*');
    if (error) throw error;
    return (data ?? []).map((row) => mapVoterRow(row as RawRow));
  } catch (error) {
    rethrowSafe('Failed to list voters:', error);
  }
}

export async function getVoterById(id: string): Promise<DbVoter | null> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase.from('master_voters').select('*').eq('id', id).maybeSingle();
    if (error) throw error;
    return data ? mapVoterRow(data as RawRow) : null;
  } catch (error) {
    rethrowSafe('Failed to fetch voter:', error);
  }
}

export async function upsertVoter(data: VoterInsert): Promise<DbVoter> {
  try {
    const supabase = getSupabaseClient();
    const { data: saved, error } = await supabase
      .from('master_voters')
      .upsert(toVoterRow(data), { onConflict: 'id' })
      .select()
      .single();
    if (error) throw error;
    return mapVoterRow(saved as RawRow);
  } catch (error) {
    rethrowSafe('Failed to save voter:', error);
  }
}

export async function deleteVoterById(id: string): Promise<void> {
  try {
    const supabase = getSupabaseClient();
    const { error } = await supabase.from('master_voters').delete().eq('id', id);
    if (error) throw error;
  } catch (error) {
    rethrowSafe('Failed to delete voter:', error);
  }
}

export async function getMasterSlipConfig(): Promise<DbSlipConfig> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase
      .from('slip_configs')
      .select('*')
      .eq('admin_uid', 'default')
      .maybeSingle();
    if (error) throw error;
    if (data) return mapSlipConfigRow(data as RawRow);

    const { data: created, error: createErr } = await supabase
      .from('slip_configs')
      .upsert(
        {
          admin_uid: DEFAULT_SLIP_CONFIG.adminUid,
          template_id: DEFAULT_SLIP_CONFIG.templateId,
          orientation: DEFAULT_SLIP_CONFIG.orientation,
          election_title: DEFAULT_SLIP_CONFIG.electionTitle,
          candidate_name: DEFAULT_SLIP_CONFIG.candidateName,
          candidate_role: DEFAULT_SLIP_CONFIG.candidateRole,
          marka_name: DEFAULT_SLIP_CONFIG.markaName,
          marka_preset: DEFAULT_SLIP_CONFIG.markaPreset,
          slogan: DEFAULT_SLIP_CONFIG.slogan,
          candidate_photo: DEFAULT_SLIP_CONFIG.candidatePhoto,
          marka_photo: DEFAULT_SLIP_CONFIG.markaPhoto,
          updated_at: new Date().toISOString(),
        },
        { onConflict: 'admin_uid' },
      )
      .select()
      .single();
    if (createErr) throw createErr;
    return mapSlipConfigRow(created as RawRow);
  } catch (error) {
    rethrowSafe('Failed to fetch slip config:', error);
  }
}

export async function saveMasterSlipConfig(data: SlipConfigInsert): Promise<DbSlipConfig> {
  try {
    const supabase = getSupabaseClient();
    const { data: saved, error } = await supabase
      .from('slip_configs')
      .upsert(
        {
          admin_uid: 'default',
          template_id: data.templateId,
          orientation: data.orientation,
          election_title: data.electionTitle,
          candidate_name: data.candidateName,
          candidate_role: data.candidateRole,
          marka_name: data.markaName,
          marka_preset: data.markaPreset,
          slogan: data.slogan,
          candidate_photo: data.candidatePhoto,
          marka_photo: data.markaPhoto,
          updated_at: new Date().toISOString(),
        },
        { onConflict: 'admin_uid' },
      )
      .select()
      .single();
    if (error) throw error;
    return mapSlipConfigRow(saved as RawRow);
  } catch (error) {
    rethrowSafe('Failed to save slip config:', error);
  }
}

function toNullableDate(value: unknown): Date | null {
  if (!value) return null;
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (typeof value === 'string') {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  return null;
}

function isMissingActivityTableError(error: unknown): boolean {
  const msgText =
    typeof error === 'object' && error !== null && 'message' in error
      ? String((error as { message?: unknown }).message ?? '')
      : String(error ?? '');
  return /relation .*user_activities.* does not exist|Could not find the table.*user_activities/i.test(msgText);
}

function mapActivityRow(row: RawRow): DbUserActivity {
  return {
    uid: String(row['uid'] ?? ''),
    role: String(row['role'] ?? 'user'),
    name: String(row['name'] ?? ''),
    assignedScope: String(row['assigned_scope'] ?? ''),
    lastLoginAt: toNullableDate(row['last_login_at']),
    lastLogoutAt: toNullableDate(row['last_logout_at']),
    lastSearchAt: toNullableDate(row['last_search_at']),
    loginCount: Number(row['login_count'] ?? 0) || 0,
    searchCount: Number(row['search_count'] ?? 0) || 0,
    searchedSerials: sanitizeSerialList(row['searched_serials'], 200),
    updatedAt: toDate(row['updated_at']),
  };
}

export async function recordUserLoginActivity(acc: DbAccount): Promise<void> {
  if (acc.role !== 'admin' && acc.role !== 'user') return;
  try {
    const supabase = getSupabaseClient();
    const nowIso = new Date().toISOString();
    const { data: existing, error: readErr } = await supabase
      .from('user_activities')
      .select('login_count, searched_serials, search_count, last_search_at, last_logout_at')
      .eq('uid', acc.uid)
      .maybeSingle();
    if (readErr) throw readErr;

    const prev = (existing as RawRow | null) ?? null;
    const { error: writeErr } = await supabase.from('user_activities').upsert(
      {
        uid: acc.uid,
        role: acc.role,
        name: acc.name,
        assigned_scope: formatActivityScopeSummary(acc),
        last_login_at: nowIso,
        last_logout_at: prev ? prev['last_logout_at'] ?? null : null,
        last_search_at: prev ? prev['last_search_at'] ?? null : null,
        login_count: (Number(prev?.['login_count'] ?? 0) || 0) + 1,
        search_count: Number(prev?.['search_count'] ?? 0) || 0,
        searched_serials: sanitizeSerialList(prev?.['searched_serials'], 200),
        updated_at: nowIso,
      },
      { onConflict: 'uid' },
    );
    if (writeErr) throw writeErr;
  } catch (error) {
    if (isMissingActivityTableError(error)) {
      console.warn('user_activities table not created yet — run updated supabase/schema.sql to enable activity tracking.');
      return;
    }
    console.error('Failed to record login activity:', error instanceof Error ? error.message.slice(0, 200) : error);
  }
}

export async function recordUserLogoutActivity(uid: string): Promise<void> {
  if (!uid) return;
  try {
    const supabase = getSupabaseClient();
    const nowIso = new Date().toISOString();
    const { error } = await supabase
      .from('user_activities')
      .update({ last_logout_at: nowIso, updated_at: nowIso })
      .eq('uid', uid);
    if (error) throw error;
  } catch (error) {
    if (isMissingActivityTableError(error)) return;
    console.error('Failed to record logout activity:', error instanceof Error ? error.message.slice(0, 200) : error);
  }
}

export async function recordUserSearchActivity(acc: DbAccount, rawSerials: unknown): Promise<void> {
  if (acc.role !== 'admin' && acc.role !== 'user') return;
  const incoming = sanitizeSerialList(rawSerials);
  if (incoming.length === 0) return;

  try {
    const supabase = getSupabaseClient();
    const nowIso = new Date().toISOString();
    const { data: existing, error: readErr } = await supabase
      .from('user_activities')
      .select('login_count, searched_serials, search_count, last_login_at, last_logout_at')
      .eq('uid', acc.uid)
      .maybeSingle();
    if (readErr) throw readErr;

    const prev = (existing as RawRow | null) ?? null;
    const mergedSerials = mergeSearchedSerials(prev?.['searched_serials'], incoming);

    const { error: writeErr } = await supabase.from('user_activities').upsert(
      {
        uid: acc.uid,
        role: acc.role,
        name: acc.name,
        assigned_scope: formatActivityScopeSummary(acc),
        last_login_at: prev ? prev['last_login_at'] ?? nowIso : nowIso,
        last_logout_at: prev ? prev['last_logout_at'] ?? null : null,
        last_search_at: nowIso,
        login_count: Number(prev?.['login_count'] ?? 0) || 1,
        search_count: (Number(prev?.['search_count'] ?? 0) || 0) + 1,
        searched_serials: mergedSerials,
        updated_at: nowIso,
      },
      { onConflict: 'uid' },
    );
    if (writeErr) throw writeErr;
  } catch (error) {
    if (isMissingActivityTableError(error)) return;
    console.error('Failed to record search activity:', error instanceof Error ? error.message.slice(0, 200) : error);
  }
}

export async function getAllUserActivities(): Promise<DbUserActivity[]> {
  try {
    const supabase = getSupabaseClient();
    const { data, error } = await supabase
      .from('user_activities')
      .select('*')
      .order('updated_at', { ascending: false });
    if (error) throw error;
    return (data ?? []).map((row) => mapActivityRow(row as RawRow));
  } catch (error) {
    if (isMissingActivityTableError(error)) {
      throw new Error(
        'user_activities টেবিল এখনো তৈরি করা হয়নি! Supabase SQL Editor-এ নতুন supabase/schema.sql রান করুন।',
        { cause: error },
      );
    }
    rethrowSafe('Failed to fetch user activities:', error);
  }
}

export async function deleteUserActivity(uid: string): Promise<void> {
  try {
    const supabase = getSupabaseClient();
    const { error } = await supabase.from('user_activities').delete().eq('uid', uid);
    if (error) throw error;
  } catch (error) {
    if (isMissingActivityTableError(error)) return;
    rethrowSafe('Failed to delete user activity:', error);
  }
}

export async function clearAllUserActivities(): Promise<void> {
  try {
    const supabase = getSupabaseClient();
    const { error } = await supabase.from('user_activities').delete().neq('uid', '');
    if (error) throw error;
  } catch (error) {
    if (isMissingActivityTableError(error)) return;
    rethrowSafe('Failed to clear user activities:', error);
  }
}
