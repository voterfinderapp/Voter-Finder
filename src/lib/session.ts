import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export interface SessionPayload {
  uid: string;
  role: string;
  exp: number;
  jti: string;
}

const EPHEMERAL_SECRET = randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const revokedTokens = new Map<string, number>();

function pruneRevokedTokens(): void {
  const now = Date.now();
  for (const [jti, exp] of revokedTokens.entries()) {
    if (exp <= now) {
      revokedTokens.delete(jti);
    }
  }
}

function getSigningSecret(): string {
  const envSecret = process.env['SESSION_SECRET']?.trim();
  return envSecret && envSecret.length >= 16 ? envSecret : EPHEMERAL_SECRET;
}

function toBase64Url(input: string): string {
  return Buffer.from(input, 'utf8').toString('base64url');
}

function fromBase64Url(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function computeSignature(bodyB64: string): Buffer {
  return createHmac('sha256', getSigningSecret()).update(bodyB64).digest();
}

export function signSessionToken(uid: string, role: string, ttlMs = TOKEN_TTL_MS): string {
  const payload: SessionPayload = {
    uid,
    role,
    exp: Date.now() + ttlMs,
    jti: randomBytes(12).toString('hex'),
  };
  const bodyB64 = toBase64Url(JSON.stringify(payload));
  const sigB64 = computeSignature(bodyB64).toString('base64url');
  return `${bodyB64}.${sigB64}`;
}

export function verifySessionToken(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [bodyB64, sigB64] = parts;
  if (!bodyB64 || !sigB64) return null;

  const expectedSig = computeSignature(bodyB64);
  let actualSig: Buffer;
  try {
    actualSig = Buffer.from(sigB64, 'base64url');
  } catch {
    return null;
  }
  if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
    return null;
  }

  try {
    const decoded = JSON.parse(fromBase64Url(bodyB64)) as Partial<SessionPayload>;
    if (
      typeof decoded.uid !== 'string' ||
      !decoded.uid ||
      typeof decoded.role !== 'string' ||
      typeof decoded.exp !== 'number' ||
      decoded.exp <= Date.now()
    ) {
      return null;
    }
    const jti = typeof decoded.jti === 'string' && decoded.jti ? decoded.jti : `${decoded.uid}:${decoded.exp}`;
    pruneRevokedTokens();
    if (revokedTokens.has(jti)) {
      return null;
    }
    return { uid: decoded.uid, role: decoded.role, exp: decoded.exp, jti };
  } catch {
    return null;
  }
}

export function revokeSessionToken(token: string): SessionPayload | null {
  const payload = verifySessionToken(token);
  if (!payload) return null;
  pruneRevokedTokens();
  revokedTokens.set(payload.jti, payload.exp);
  return payload;
}
