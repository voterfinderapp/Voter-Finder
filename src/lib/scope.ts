export interface AccountScopeInput {
  uid: string;
  role: string;
  adminUid?: string | null;
  assignedDivision?: string | null;
  assignedDistrict?: string | null;
  assignedUpazila?: string | null;
  assignedAreaType?: string | null;
  assignedUnion?: string | null;
  assignedWards?: string[] | 'ALL' | null;
  assignedWard?: string | null;
}

export interface VoterScopeInput {
  district?: string | null;
  upazila?: string | null;
  union?: string | null;
  ward?: string | null;
}

export interface EffectiveScope {
  division: string;
  district: string;
  upazila: string;
  areaType: string;
  union: string;
  wards: string[] | 'ALL';
}

export const ROLE_ALLOWED_SECTIONS: Record<string, readonly string[]> = {
  superadmin: ['search', 'voter-data', 'admin-control', 'user-control', 'user-activities', 'slip-design'],
  admin: ['search', 'voter-data', 'user-control', 'slip-design'],
  user: ['search'],
};

export function canAccessSection(role: string | null | undefined, sectionId: string): boolean {
  const allowed = ROLE_ALLOWED_SECTIONS[role || 'user'] ?? ROLE_ALLOWED_SECTIONS['user']!;
  return allowed.includes(sectionId);
}

// Complete mapping of Bangladesh's 64 districts to their 8 divisions (English & Bengali)
const DISTRICT_TO_DIVISION_PAIRS: ReadonlyArray<[string, string, string]> = [
  // Chattogram
  ['cumilla', 'কুমিল্লা', 'চট্টগ্রাম (Chattogram)'],
  ['feni', 'ফেনী', 'চট্টগ্রাম (Chattogram)'],
  ['brahmanbaria', 'ব্রাহ্মণবাড়িয়া', 'চট্টগ্রাম (Chattogram)'],
  ['rangamati', 'রাঙ্গামাটি', 'চট্টগ্রাম (Chattogram)'],
  ['noakhali', 'নোয়াখালী', 'চট্টগ্রাম (Chattogram)'],
  ['chandpur', 'চাঁদপুর', 'চট্টগ্রাম (Chattogram)'],
  ['lakshmipur', 'লক্ষ্মীপুর', 'চট্টগ্রাম (Chattogram)'],
  ['chattogram', 'চট্টগ্রাম', 'চট্টগ্রাম (Chattogram)'],
  ["cox's bazar", 'কক্সবাজার', 'চট্টগ্রাম (Chattogram)'],
  ['khagrachhari', 'খাগড়াছড়ি', 'চট্টগ্রাম (Chattogram)'],
  ['bandarban', 'বান্দরবান', 'চট্টগ্রাম (Chattogram)'],
  // Rajshahi
  ['sirajganj', 'সিরাজগঞ্জ', 'রাজশাহী (Rajshahi)'],
  ['pabna', 'পাবনা', 'রাজশাহী (Rajshahi)'],
  ['bogura', 'বগুড়া', 'রাজশাহী (Rajshahi)'],
  ['rajshahi', 'রাজশাহী', 'রাজশাহী (Rajshahi)'],
  ['natore', 'নাটোর', 'রাজশাহী (Rajshahi)'],
  ['joypurhat', 'জয়পুরহাট', 'রাজশাহী (Rajshahi)'],
  ['chapainawabganj', 'চাঁপাইনবাবগঞ্জ', 'রাজশাহী (Rajshahi)'],
  ['naogaon', 'নওগাঁ', 'রাজশাহী (Rajshahi)'],
  // Khulna
  ['jashore', 'যশোর', 'খুলনা (Khulna)'],
  ['satkhira', 'সাতক্ষীরা', 'খুলনা (Khulna)'],
  ['meherpur', 'মেহেরপুর', 'খুলনা (Khulna)'],
  ['narail', 'নড়াইল', 'খুলনা (Khulna)'],
  ['chuadanga', 'চুয়াডাঙ্গা', 'খুলনা (Khulna)'],
  ['kushtia', 'কুষ্টিয়া', 'খুলনা (Khulna)'],
  ['magura', 'মাগুরা', 'খুলনা (Khulna)'],
  ['khulna', 'খুলনা', 'খুলনা (Khulna)'],
  ['bagerhat', 'বাগেরহাট', 'খুলনা (Khulna)'],
  ['jhenaidah', 'ঝিনাইদহ', 'খুলনা (Khulna)'],
  // Barishal
  ['jhalokati', 'ঝালকাঠি', 'বরিশাল (Barishal)'],
  ['patuakhali', 'পটুয়াখালী', 'বরিশাল (Barishal)'],
  ['pirojpur', 'পিরোজপুর', 'বরিশাল (Barishal)'],
  ['barishal', 'বরিশাল', 'বরিশাল (Barishal)'],
  ['bhola', 'ভোলা', 'বরিশাল (Barishal)'],
  ['barguna', 'বরগুনা', 'বরিশাল (Barishal)'],
  // Sylhet
  ['sylhet', 'সিলেট', 'সিলেট (Sylhet)'],
  ['moulvibazar', 'মৌলভীবাজার', 'সিলেট (Sylhet)'],
  ['habiganj', 'হবিগঞ্জ', 'সিলেট (Sylhet)'],
  ['sunamganj', 'সুনামগঞ্জ', 'সিলেট (Sylhet)'],
  // Dhaka
  ['narsingdi', 'নরসিংদী', 'ঢাকা (Dhaka)'],
  ['gazipur', 'গাজীপুর', 'ঢাকা (Dhaka)'],
  ['shariatpur', 'শরীয়তপুর', 'ঢাকা (Dhaka)'],
  ['narayanganj', 'নারায়ণগঞ্জ', 'ঢাকা (Dhaka)'],
  ['tangail', 'টাঙ্গাইল', 'ঢাকা (Dhaka)'],
  ['kishoreganj', 'কিশোরগঞ্জ', 'ঢাকা (Dhaka)'],
  ['manikganj', 'মানিকগঞ্জ', 'ঢাকা (Dhaka)'],
  ['dhaka', 'ঢাকা', 'ঢাকা (Dhaka)'],
  ['munshiganj', 'মুন্সীগঞ্জ', 'ঢাকা (Dhaka)'],
  ['rajbari', 'রাজবাড়ী', 'ঢাকা (Dhaka)'],
  ['madaripur', 'মাদারীপুর', 'ঢাকা (Dhaka)'],
  ['gopalganj', 'গোপালগঞ্জ', 'ঢাকা (Dhaka)'],
  ['faridpur', 'ফরিদপুর', 'ঢাকা (Dhaka)'],
  // Rangpur
  ['panchagarh', 'পঞ্চগড়', 'রংপুর (Rangpur)'],
  ['dinajpur', 'দিনাজপুর', 'রংপুর (Rangpur)'],
  ['lalmonirhat', 'লালমনিরহাট', 'রংপুর (Rangpur)'],
  ['nilphamari', 'নীলফামারী', 'রংপুর (Rangpur)'],
  ['gaibandha', 'গাইবান্ধা', 'রংপুর (Rangpur)'],
  ['thakurgaon', 'ঠাকুরগাঁও', 'রংপুর (Rangpur)'],
  ['rangpur', 'রংপুর', 'রংপুর (Rangpur)'],
  ['kurigram', 'কুড়িগ্রাম', 'রংপুর (Rangpur)'],
  // Mymensingh
  ['sherpur', 'শেরপুর', 'ময়মনসিংহ (Mymensingh)'],
  ['mymensingh', 'ময়মনসিংহ', 'ময়মনসিংহ (Mymensingh)'],
  ['jamalpur', 'জামালপুর', 'ময়মনসিংহ (Mymensingh)'],
  ['netrokona', 'নেত্রকোণা', 'ময়মনসিংহ (Mymensingh)'],
];

export function resolveDivisionForDistrict(districtLabel: string | null | undefined): string | null {
  if (!districtLabel) return null;
  const low = String(districtLabel).trim().toLowerCase();
  const bn = low.split('(')[0].trim();
  for (const [en, bnName, divLabel] of DISTRICT_TO_DIVISION_PAIRS) {
    if (low.includes(en) || (bn && (bn === bnName || bn.includes(bnName) || bnName.includes(bn)))) {
      return divLabel;
    }
  }
  return null;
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

export function extractWardNumber(str: string | null | undefined): string {
  if (!str) return '';
  const normalized = String(str).replace(/[০-৯]/g, (c) => BN_TO_EN_DIGITS[c] ?? c);
  const match = normalized.match(/\d+/);
  return match ? String(parseInt(match[0], 10)) : normalized.trim().toLowerCase();
}

export function extractAccountWards(acc: AccountScopeInput | null | undefined): string[] | 'ALL' {
  if (!acc) return 'ALL';
  if (Array.isArray(acc.assignedWards) && acc.assignedWards.length > 0) {
    return acc.assignedWards.map((w) => String(w).trim()).filter(Boolean);
  }
  if (acc.assignedWard && acc.assignedWard !== 'ALL') {
    const parsed = String(acc.assignedWard)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    return parsed.length > 0 ? parsed : 'ALL';
  }
  return 'ALL';
}

export function getEffectiveAccountScope(
  account: AccountScopeInput | null | undefined,
  parentAdmin?: AccountScopeInput | null,
): EffectiveScope {
  if (!account || account.role === 'superadmin') {
    return {
      division: 'ALL',
      district: 'ALL',
      upazila: 'ALL',
      areaType: 'ALL',
      union: 'ALL',
      wards: 'ALL',
    };
  }

  if (account.role === 'user') {
    const base = parentAdmin ?? account;
    const adminWards = extractAccountWards(base);
    const userWards = extractAccountWards(account);

    let effectiveWards: string[] | 'ALL' = adminWards;
    if (userWards !== 'ALL') {
      if (adminWards === 'ALL') {
        effectiveWards = userWards;
      } else {
        const adminNums = new Set(adminWards.map((w) => extractWardNumber(w)));
        const intersected = userWards.filter((w) => adminNums.has(extractWardNumber(w)));
        effectiveWards = intersected.length > 0 ? intersected : adminWards;
      }
    }

    return {
      division: base.assignedDivision || 'ALL',
      district: base.assignedDistrict || 'ALL',
      upazila: base.assignedUpazila || 'ALL',
      areaType: base.assignedAreaType || 'ALL',
      union: base.assignedUnion || 'ALL',
      wards: effectiveWards,
    };
  }

  return {
    division: account.assignedDivision || 'ALL',
    district: account.assignedDistrict || 'ALL',
    upazila: account.assignedUpazila || 'ALL',
    areaType: account.assignedAreaType || 'ALL',
    union: account.assignedUnion || 'ALL',
    wards: extractAccountWards(account),
  };
}

export function voterMatchesText(voterVal: string | null | undefined, scopeVal: string | null | undefined): boolean {
  if (!scopeVal || scopeVal === 'ALL') return true;
  if (!voterVal) return false;
  const vLow = String(voterVal).trim().toLowerCase();
  const sLow = String(scopeVal).trim().toLowerCase();
  if (vLow === sLow || vLow.includes(sLow) || sLow.includes(vLow)) return true;
  const vBn = vLow.split('(')[0].trim();
  const sBn = sLow.split('(')[0].trim();
  return Boolean(vBn && sBn && (vBn === sBn || vBn.includes(sBn) || sBn.includes(vBn)));
}

export function isVoterInScope(voter: VoterScopeInput, scope: EffectiveScope): boolean {
  if (scope.division && scope.division !== 'ALL' && scope.district === 'ALL') {
    const voterDiv = resolveDivisionForDistrict(voter.district);
    if (!voterDiv || !voterMatchesText(voterDiv, scope.division)) return false;
  }
  if (scope.district !== 'ALL' && !voterMatchesText(voter.district, scope.district)) return false;
  if (scope.upazila !== 'ALL' && !voterMatchesText(voter.upazila, scope.upazila)) return false;
  if (scope.union !== 'ALL' && !voterMatchesText(voter.union, scope.union)) return false;
  if (scope.wards !== 'ALL' && Array.isArray(scope.wards) && scope.wards.length > 0) {
    const voterWardNum = extractWardNumber(voter.ward);
    const allowedNums = new Set(scope.wards.map((w) => extractWardNumber(w)));
    if (!allowedNums.has(voterWardNum)) return false;
  }
  return true;
}

export function clampWardsToParent(
  requestedWards: string[] | 'ALL',
  parentWards: string[] | 'ALL',
): string[] | 'ALL' {
  if (parentWards === 'ALL') return requestedWards;
  if (requestedWards === 'ALL') return [...parentWards];
  const parentNums = new Set(parentWards.map((w) => extractWardNumber(w)));
  const clamped = requestedWards.filter((w) => parentNums.has(extractWardNumber(w)));
  return clamped.length > 0 ? clamped : [...parentWards];
}

export function isSafeImageDataUrl(val: string | null | undefined): boolean {
  if (!val) return true;
  if (typeof val !== 'string') return false;
  if (val.length > 3_500_000) return false;
  return /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=\s]+$/i.test(val);
}
