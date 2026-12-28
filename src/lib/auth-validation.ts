export interface PasswordCheckResult {
  minLen: boolean;
  hasLower: boolean;
  hasUpper: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
}

export interface PasswordValidationResult {
  ok: boolean;
  error?: string;
  checks: PasswordCheckResult;
}

const BN_TO_EN_DIGITS: Record<string, string> = {
  '০': '0',
  '১': '1',
  '২': '2',
  '৩': '3',
  '৪': '4',
  '৫': '5',
  '৬': '6',
  '৭': '7',
  '৮': '8',
  '৯': '9',
};

export function toEnglishDigits(raw: string | null | undefined): string {
  if (!raw) return '';
  return String(raw).replace(/[০-৯]/g, (c) => BN_TO_EN_DIGITS[c] ?? c);
}

export function getPasswordChecks(password: string): PasswordCheckResult {
  const value = typeof password === 'string' ? password : '';
  return {
    minLen: value.length > 6 && value.length <= 128,
    hasLower: /[a-z]/.test(value),
    hasUpper: /[A-Z]/.test(value),
    hasDigit: /[0-9]/.test(value),
    hasSymbol: /[^A-Za-z0-9\s]/.test(value),
  };
}

export function validateStrongPassword(password: string): PasswordValidationResult {
  const value = typeof password === 'string' ? password : '';
  const checks = getPasswordChecks(value);

  if (value.length <= 6) {
    return { ok: false, error: 'পাসওয়ার্ড অবশ্যই ৬ অক্ষরের বেশি (কমপক্ষে ৭ অক্ষর) হতে হবে!', checks };
  }
  if (value.length > 128) {
    return { ok: false, error: 'পাসওয়ার্ড অনেক দীর্ঘ (সর্বোচ্চ ১২৮ অক্ষর)।', checks };
  }
  if (!checks.hasLower) {
    return { ok: false, error: 'পাসওয়ার্ডে অন্তত ১টি ছোট হাতের অক্ষর (a-z) থাকতে হবে!', checks };
  }
  if (!checks.hasUpper) {
    return { ok: false, error: 'পাসওয়ার্ডে অন্তত ১টি বড় হাতের অক্ষর (A-Z) থাকতে হবে!', checks };
  }
  if (!checks.hasDigit) {
    return { ok: false, error: 'পাসওয়ার্ডে অন্তত ১টি সংখ্যা (0-9) থাকতে হবে!', checks };
  }
  if (!checks.hasSymbol) {
    return { ok: false, error: 'পাসওয়ার্ডে অন্তত ১টি সিম্বল (@#$!%* ইত্যাদি) থাকতে হবে!', checks };
  }
  return { ok: true, checks };
}

export function isValidEmail(raw: string | null | undefined): boolean {
  const clean = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(clean);
}

export function isValidOtpCode(raw: string | null | undefined): boolean {
  const clean = toEnglishDigits(raw).trim();
  return /^\d{6,8}$/.test(clean);
}

export function normalizeName(raw: string | null | undefined): string {
  if (!raw) return '';
  return String(raw).trim().replace(/\s+/g, ' ').toLowerCase();
}

export function normalizePhone(raw: string | null | undefined): string {
  if (!raw) return '';
  const digits = toEnglishDigits(raw).replace(/\D/g, '');
  if (!digits) return '';
  // Normalize Bangladeshi country code (+880 / 880) to local 01XXXXXXXXX format when present
  if (digits.length === 13 && digits.startsWith('880')) {
    return digits.slice(2);
  }
  if (digits.length === 14 && digits.startsWith('00880')) {
    return digits.slice(4);
  }
  return digits;
}

export function normalizeDob(raw: string | null | undefined): string {
  if (!raw) return '';
  const clean = toEnglishDigits(raw).trim();
  if (!clean) return '';

  // YYYY-MM-DD or YYYY/MM/DD
  const isoMatch = clean.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$/);
  if (isoMatch) {
    const [, y, m, d] = isoMatch;
    return `${y}-${m!.padStart(2, '0')}-${d!.padStart(2, '0')}`;
  }

  // DD/MM/YYYY or DD-MM-YYYY
  const dmyMatch = clean.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$/);
  if (dmyMatch) {
    const [, d, m, y] = dmyMatch;
    return `${y}-${m!.padStart(2, '0')}-${d!.padStart(2, '0')}`;
  }

  return clean.toLowerCase();
}

export interface AdminIdentityCandidate {
  uid: string;
  role: string;
  name: string;
  dob: string | null;
  phone: string | null;
  email: string | null;
  username: string;
}

export interface AdminIdentityInput {
  name: string;
  dob: string;
  phone: string;
  email: string;
}

export function matchesAdminIdentity(
  account: AdminIdentityCandidate | null | undefined,
  input: AdminIdentityInput,
): boolean {
  if (!account || account.role !== 'admin') return false;

  const targetEmail = (input.email || '').trim().toLowerCase();
  if (!isValidEmail(targetEmail)) return false;

  const accEmails = [account.email, account.uid, account.username]
    .map((v) => (v ? v.trim().toLowerCase() : ''))
    .filter(Boolean);
  if (!accEmails.includes(targetEmail)) return false;

  const inputName = normalizeName(input.name);
  const accName = normalizeName(account.name);
  if (!inputName || !accName || inputName !== accName) return false;

  const inputDob = normalizeDob(input.dob);
  const accDob = normalizeDob(account.dob);
  if (!inputDob || !accDob || inputDob !== accDob) return false;

  const inputPhone = normalizePhone(input.phone);
  const accPhone = normalizePhone(account.phone);
  if (!inputPhone || !accPhone || inputPhone !== accPhone) return false;

  return true;
}
