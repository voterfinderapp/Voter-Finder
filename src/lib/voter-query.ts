import { extractWardNumber, type EffectiveScope } from './scope.ts';

export type VoterGender = 'male' | 'female';
export type VoterSortMode = 'created_asc' | 'serial_asc' | 'serial_desc';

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

const EN_TO_BN_DIGITS: Record<string, string> = {
  '0': '০',
  '1': '১',
  '2': '২',
  '3': '৩',
  '4': '৪',
  '5': '৫',
  '6': '৬',
  '7': '৭',
  '8': '৮',
  '9': '৯',
};

export function toEnDigits(str: string | null | undefined): string {
  if (!str) return '';
  return String(str).replace(/[০-৯]/g, (c) => BN_TO_EN_DIGITS[c] ?? c);
}

export function toBnDigits(str: string | null | undefined): string {
  if (!str) return '';
  return String(str).replace(/[0-9]/g, (c) => EN_TO_BN_DIGITS[c] ?? c);
}

export function normalizeGender(value: unknown): VoterGender | null {
  if (typeof value !== 'string') return null;
  const v = value.trim().toLowerCase();
  if (!v) return null;
  if (v === 'male' || v === 'm' || v === 'পুরুষ' || v === 'ছেলে' || v === 'purush') {
    return 'male';
  }
  if (
    v === 'female' ||
    v === 'f' ||
    v === 'মহিলা' ||
    v === 'নারী' ||
    v === 'মেয়ে' ||
    v === 'mohila'
  ) {
    return 'female';
  }
  return null;
}

export function genderLabelBn(value: unknown): string {
  const g = normalizeGender(value);
  if (g === 'male') return 'পুরুষ';
  if (g === 'female') return 'মহিলা';
  return '';
}

/**
 * Strips PostgREST filter control characters so user input cannot break or
 * inject clauses into `.or(...)` / `.ilike(...)` expressions.
 */
export function sanitizePostgrestFilterTerm(value: string | null | undefined): string {
  if (!value) return '';
  return String(value)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[,()*%\\]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 100);
}

/**
 * Builds a safe SQL ILIKE pattern for Bengali/English location labels so
 * optional chandrabindu (`ঁ`), parenthetical English, and suffixes like
 * ইউনিয়ন/পৌরসভা/সদর match legacy and new rows in Postgres directly.
 */
export function buildGeoIlikePattern(label: string | null | undefined): string | null {
  if (!label || label === 'ALL') return null;
  const core = String(label)
    .trim()
    .replace(/\(.*?\)/g, ' ')
    .replace(
      /সিটি কর্পোরেশন|ইউনিয়ন|ইউনিয়ন|পৌরসভা|থানা|জেলা|বিভাগ|উপজেলা|সদর|pourashava|union|city corporation|thana|sadar/gi,
      ' ',
    )
    .replace(/[^\p{L}\p{M}\p{N}\s'-]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const safe = sanitizePostgrestFilterTerm(core);
  if (!safe) return null;
  // Allow optional chandrabindu anywhere it appears in the label or core.
  const wildcarded = safe.replace(/ঁ/g, '%').replace(/%/g, '%');
  return `%${wildcarded}%`;
}

/**
 * Generates exact/prefixed PostgREST `.or()` clauses matching a single ward
 * number in Bengali or English without colliding (e.g., ward 1 will not match
 * ward 10, 11, or 12).
 */
export function buildWardOrClause(wardInput: string | null | undefined): string | null {
  if (!wardInput || wardInput === 'ALL') return null;
  const numStr = extractWardNumber(wardInput);
  if (!numStr || !/^\d+$/.test(numStr)) return null;
  const num = parseInt(numStr, 10);
  if (Number.isNaN(num) || num <= 0 || num > 200) return null;

  const en = String(num);
  const enPad = en.padStart(2, '0');
  const bn = toBnDigits(en);
  const bnPad = toBnDigits(enPad);

  const exactVals = Array.from(new Set([en, enPad, bn, bnPad]));
  const clauses: string[] = exactVals.map((val) => `ward.eq.${val}`);

  // Common ward label patterns: "১ নং ওয়ার্ড", "1 নং ওয়ার্ড", "ওয়ার্ড ০১", "Ward 01"
  const prefixes = [
    `${bn} নং%`,
    `${en} নং%`,
    `${bnPad} নং%`,
    `${enPad} নং%`,
    `ওয়ার্ড ${bn}`,
    `ওয়ার্ড ${bnPad}`,
    `ওয়ার্ড ${en}`,
    `ওয়ার্ড ${enPad}`,
    `ওয়ার্ড ${bn}`,
    `ওয়ার্ড ${bnPad}`,
    `ওয়ার্ড ${en}`,
    `ওয়ার্ড ${enPad}`,
    `ward ${en}`,
    `ward ${enPad}`,
    `ward-${en}`,
    `ward-${enPad}`,
  ];
  for (const p of prefixes) {
    clauses.push(`ward.ilike.${p}`);
  }
  return Array.from(new Set(clauses)).join(',');
}

export function resolvePagination(rawPage: unknown, rawPageSize: unknown): {
  page: number;
  pageSize: number;
  from: number;
  to: number;
} {
  const parsedPage = Number.parseInt(String(rawPage ?? '1'), 10);
  const parsedSize = Number.parseInt(String(rawPageSize ?? '50'), 10);
  const page = Number.isFinite(parsedPage) && parsedPage >= 1 ? parsedPage : 1;
  const pageSize =
    Number.isFinite(parsedSize) && parsedSize >= 1 ? Math.min(parsedSize, 100) : 50;
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;
  return { page, pageSize, from, to };
}

export function parseSerialSortNumber(serialNo: string | null | undefined): number {
  const en = toEnDigits(serialNo);
  const match = en.match(/\d+/);
  return match ? parseInt(match[0], 10) : Number.MAX_SAFE_INTEGER;
}

export function compareSerialNo(
  aSerial: string | null | undefined,
  bSerial: string | null | undefined,
  dir: 'asc' | 'desc',
): number {
  const aNum = parseSerialSortNumber(aSerial);
  const bNum = parseSerialSortNumber(bSerial);
  const diff = aNum !== bNum ? aNum - bNum : String(aSerial || '').localeCompare(String(bSerial || ''));
  return dir === 'desc' ? -diff : diff;
}

export function pickFirstAssignedWard(scope: EffectiveScope): string {
  if (scope.wards !== 'ALL' && Array.isArray(scope.wards) && scope.wards.length > 0) {
    const cleaned = scope.wards.map((w) => String(w).trim()).filter(Boolean);
    if (cleaned.length > 0) return cleaned[0]!;
  }
  return '১ নং ওয়ার্ড';
}

export interface DefaultVoterDataFilter {
  mode: 'superadmin-default' | 'admin-default';
  sort: VoterSortMode;
  gender: VoterGender | '';
  ward: string;
}

export function getDefaultVoterDataFilter(
  role: string | null | undefined,
  scope: EffectiveScope,
): DefaultVoterDataFilter {
  if (role === 'admin') {
    return {
      mode: 'admin-default',
      sort: 'serial_asc',
      gender: 'male',
      ward: pickFirstAssignedWard(scope),
    };
  }
  return {
    mode: 'superadmin-default',
    sort: 'created_asc',
    gender: '',
    ward: '',
  };
}

export function normalizeSortMode(value: unknown, fallback: VoterSortMode): VoterSortMode {
  if (value === 'serial_asc' || value === 'serial_desc' || value === 'created_asc') {
    return value;
  }
  return fallback;
}
