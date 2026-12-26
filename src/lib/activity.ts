export const MAX_STORED_SERIALS = 200;
export const MAX_SERIALS_PER_REQUEST = 50;
export const MAX_SERIAL_LENGTH = 24;

export interface ActivityScopeSource {
  assignedDivision?: string | null;
  assignedDistrict?: string | null;
  assignedUpazila?: string | null;
  assignedAreaType?: string | null;
  assignedUnion?: string | null;
  assignedWards?: string[] | 'ALL' | null;
  assignedWard?: string | null;
}

const SAFE_SERIAL_RE = /^[A-Za-z0-9০-৯\-_/\.# ]{1,24}$/;

export function sanitizeSerialList(raw: unknown, maxItems = MAX_SERIALS_PER_REQUEST): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];

  for (const item of raw) {
    if (typeof item !== 'string' && typeof item !== 'number') continue;
    const cleaned = String(item).trim().replace(/\s+/g, ' ');
    if (!cleaned || cleaned.length > MAX_SERIAL_LENGTH) continue;
    if (!SAFE_SERIAL_RE.test(cleaned)) continue;
    if (seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
    if (out.length >= maxItems) break;
  }

  return out;
}

export function mergeSearchedSerials(
  existing: unknown,
  incoming: unknown,
  maxStored = MAX_STORED_SERIALS,
): string[] {
  const newItems = sanitizeSerialList(incoming, maxStored);
  const oldItems = sanitizeSerialList(existing, maxStored);
  const seen = new Set<string>();
  const merged: string[] = [];

  for (const s of newItems) {
    if (seen.has(s)) continue;
    seen.add(s);
    merged.push(s);
    if (merged.length >= maxStored) return merged;
  }

  for (const s of oldItems) {
    if (seen.has(s)) continue;
    seen.add(s);
    merged.push(s);
    if (merged.length >= maxStored) return merged;
  }

  return merged;
}

function shortGeo(val: string | null | undefined): string {
  if (!val || val === 'ALL') return '';
  return String(val).split('(')[0]!.trim();
}

export function formatActivityScopeSummary(acc: ActivityScopeSource | null | undefined): string {
  if (!acc) return 'সকল এলাকা';
  const parts: string[] = [];
  const div = shortGeo(acc.assignedDivision);
  const dist = shortGeo(acc.assignedDistrict);
  const upz = shortGeo(acc.assignedUpazila);
  const uni = shortGeo(acc.assignedUnion);

  if (dist) parts.push(dist);
  else if (div) parts.push(`${div} বিভাগ`);
  if (upz) parts.push(upz);
  if (uni) parts.push(uni);

  if (Array.isArray(acc.assignedWards) && acc.assignedWards.length > 0) {
    const cleanWards = acc.assignedWards.map((w) => String(w).trim()).filter(Boolean);
    if (cleanWards.length === 1) {
      parts.push(cleanWards[0]!);
    } else if (cleanWards.length > 1) {
      parts.push(`${cleanWards.length}টি ওয়ার্ড`);
    }
  } else if (acc.assignedWard && acc.assignedWard !== 'ALL') {
    const parsed = String(acc.assignedWard)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsed.length === 1) parts.push(parsed[0]!);
    else if (parsed.length > 1) parts.push(`${parsed.length}টি ওয়ার্ড`);
  }

  return parts.length > 0 ? parts.join(' • ') : 'সকল এলাকা';
}
