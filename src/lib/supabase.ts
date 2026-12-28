import { createClient, type SupabaseClient } from '@supabase/supabase-js';

export class SupabaseNotConfiguredError extends Error {
  readonly statusCode = 503;

  constructor(
    message = 'Supabase এখনো কানেক্ট করা হয়নি। AI Studio Settings → Secrets-এ SUPABASE_URL এবং SUPABASE_SERVICE_ROLE_KEY যোগ করুন।',
  ) {
    super(message);
    this.name = 'SupabaseNotConfiguredError';
  }
}

let cachedClient: SupabaseClient | null = null;
let cachedKey = '';

export function normalizeSupabaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  return trimmed
    .replace(/\/rest\/v1\/?$/i, '')
    .replace(/\/+$/, '');
}

function isValidSupabaseUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) {
      return true;
    }
    if (parsed.protocol !== 'https:') return false;
    // Block obviously wrong hosts (such as Google / Cloud Run app URLs pasted into SUPABASE_URL)
    const host = parsed.hostname.toLowerCase();
    if (
      host.endsWith('.run.app') ||
      host === 'google.com' ||
      host.endsWith('.google.com') ||
      host.endsWith('.googleapis.com')
    ) {
      return false;
    }
    return host.endsWith('.supabase.co') || host.endsWith('.supabase.in') || host.includes('supabase');
  } catch {
    return false;
  }
}

export function isPublishableKey(key: string): boolean {
  return /^sb_publishable_/i.test(key.trim());
}

export function isSupabaseConfigured(): boolean {
  const url = normalizeSupabaseUrl(process.env['SUPABASE_URL'] || '');
  const key = (process.env['SUPABASE_SERVICE_ROLE_KEY'] || '').trim();
  return Boolean(url && key && isValidSupabaseUrl(url) && !isPublishableKey(key));
}

export function getSupabaseClient(): SupabaseClient {
  const url = normalizeSupabaseUrl(process.env['SUPABASE_URL'] || '');
  const key = (process.env['SUPABASE_SERVICE_ROLE_KEY'] || '').trim();

  if (!url || !key) {
    throw new SupabaseNotConfiguredError();
  }
  if (!isValidSupabaseUrl(url)) {
    throw new SupabaseNotConfiguredError(
      'SUPABASE_URL সঠিক নয়! AI Studio Settings → Secrets-এ SUPABASE_URL হিসেবে আপনার Supabase Project URL দিন (যেমন: https://dzqylppujlytuisvanzz.supabase.co)।',
    );
  }
  if (isPublishableKey(key)) {
    throw new SupabaseNotConfiguredError(
      'সার্ভারের জন্য publishable key নয়—Supabase Project Settings → API থেকে secret / service_role key টি SUPABASE_SERVICE_ROLE_KEY হিসেবে সেট করুন।',
    );
  }

  const cacheFingerprint = `${url}|${key.slice(0, 12)}|${key.length}`;
  if (!cachedClient || cachedKey !== cacheFingerprint) {
    cachedClient = createClient(url, key, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
    });
    cachedKey = cacheFingerprint;
  }

  return cachedClient;
}

/**
 * Returns a fresh non-persistent Supabase client for Auth OTP flows
 * so verifyOtp / signUp never mutate the singleton service_role DB client.
 */
export function createSupabaseAuthClient(): SupabaseClient {
  const url = normalizeSupabaseUrl(process.env['SUPABASE_URL'] || '');
  const anonKey = (process.env['SUPABASE_ANON_KEY'] || '').trim();
  const serviceKey = (process.env['SUPABASE_SERVICE_ROLE_KEY'] || '').trim();
  const key = anonKey || serviceKey;

  if (!url || !key) {
    throw new SupabaseNotConfiguredError();
  }
  if (!isValidSupabaseUrl(url)) {
    throw new SupabaseNotConfiguredError(
      'SUPABASE_URL সঠিক নয়! AI Studio Settings → Secrets-এ সঠিক Supabase Project URL দিন।',
    );
  }

  return createClient(url, key, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
}

