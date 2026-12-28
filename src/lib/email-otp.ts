import { randomBytes } from 'node:crypto';
import { createSupabaseAuthClient, getSupabaseClient, SupabaseNotConfiguredError } from './supabase.ts';
import { toEnglishDigits } from './auth-validation.ts';

export type EmailOtpType = 'signup' | 'email' | 'recovery';

function generateTempAuthPassword(): string {
  // Never reused for login; only satisfies Supabase Auth signUp requirement
  return `Vf!${randomBytes(18).toString('base64url')}9aA`;
}

function mapSupabaseAuthError(err: unknown, fallback: string): string {
  const raw =
    typeof err === 'object' && err !== null && 'message' in err
      ? String((err as { message?: unknown }).message ?? '')
      : String(err ?? '');
  const low = raw.toLowerCase();

  if (low.includes('rate limit') || low.includes('too many') || low.includes('security purposes')) {
    return 'অল্প সময়ের মধ্যে অনেকবার চেষ্টা হয়েছে। ৬০ সেকেন্ড পর আবার চেষ্টা করুন।';
  }
  if (low.includes('smtp') || low.includes('error sending') || low.includes('unexpected_failure')) {
    return 'ইমেইল পাঠানো যায়নি! Supabase → Authentication → SMTP Settings (App Password) যাচাই করুন।';
  }
  if (low.includes('invalid') && (low.includes('token') || low.includes('otp'))) {
    return 'ভুল OTP কোড! ইমেইলে আসা সঠিক কোডটি দিন।';
  }
  if (low.includes('expired')) {
    return 'OTP কোডের মেয়াদ শেষ হয়ে গেছে! নতুন কোড পাঠান।';
  }
  return fallback;
}

export async function sendAdminSignupOtp(emailInput: string): Promise<{ otpType: EmailOtpType }> {
  const email = emailInput.trim().toLowerCase();
  const authClient = createSupabaseAuthClient();

  try {
    const { data, error } = await authClient.auth.signUp({
      email,
      password: generateTempAuthPassword(),
      options: {
        data: { app_role: 'admin_pending_verification' },
      },
    });

    if (error) {
      const msg = (error.message || '').toLowerCase();
      if (msg.includes('already registered') || msg.includes('already exists')) {
        // Unconfirmed retry uses Confirm signup template; confirmed user falls back to email OTP
        const resendRes = await authClient.auth.resend({ type: 'signup', email });
        if (!resendRes.error) {
          return { otpType: 'signup' };
        }
        const otpFallback = await authClient.auth.signInWithOtp({
          email,
          options: { shouldCreateUser: false },
        });
        if (otpFallback.error) {
          throw otpFallback.error;
        }
        return { otpType: 'email' };
      }
      throw error;
    }

    // When email enumeration protection is on, Supabase returns empty identities for existing users
    const identities = data.user?.identities;
    if (data.user && Array.isArray(identities) && identities.length === 0) {
      const resendRes = await authClient.auth.resend({ type: 'signup', email });
      if (!resendRes.error) {
        return { otpType: 'signup' };
      }
      const otpFallback = await authClient.auth.signInWithOtp({
        email,
        options: { shouldCreateUser: false },
      });
      if (otpFallback.error) {
        throw otpFallback.error;
      }
      return { otpType: 'email' };
    }

    // If Supabase has "Confirm email" disabled, session comes back immediately without OTP
    if (data.session && !data.user?.email_confirmed_at) {
      // Defensive: proceed cleanly with email OTP so verification is still enforced
      const otpFallback = await authClient.auth.signInWithOtp({
        email,
        options: { shouldCreateUser: false },
      });
      if (otpFallback.error) {
        throw otpFallback.error;
      }
      return { otpType: 'email' };
    }

    return { otpType: 'signup' };
  } catch (err) {
    if (err instanceof SupabaseNotConfiguredError) throw err;
    console.error('sendAdminSignupOtp failed:', err instanceof Error ? err.message : err);
    throw new Error(mapSupabaseAuthError(err, 'ইমেইলে OTP পাঠানো যায়নি। আবার চেষ্টা করুন।'), {
      cause: err,
    });
  }
}

export async function resendAdminSignupOtp(
  emailInput: string,
  otpType: EmailOtpType,
): Promise<{ otpType: EmailOtpType }> {
  const email = emailInput.trim().toLowerCase();
  const authClient = createSupabaseAuthClient();

  try {
    if (otpType === 'signup') {
      const { error } = await authClient.auth.resend({ type: 'signup', email });
      if (!error) return { otpType: 'signup' };
    }
    const fallback = await authClient.auth.signInWithOtp({
      email,
      options: { shouldCreateUser: false },
    });
    if (fallback.error) throw fallback.error;
    return { otpType: 'email' };
  } catch (err) {
    if (err instanceof SupabaseNotConfiguredError) throw err;
    console.error('resendAdminSignupOtp failed:', err instanceof Error ? err.message : err);
    throw new Error(mapSupabaseAuthError(err, 'পুনরায় OTP পাঠানো যায়নি। কিছুক্ষণ পর চেষ্টা করুন।'), {
      cause: err,
    });
  }
}

export async function sendAdminForgotOtp(emailInput: string): Promise<{ otpType: EmailOtpType }> {
  const email = emailInput.trim().toLowerCase();
  const adminClient = getSupabaseClient();
  const authClient = createSupabaseAuthClient();

  try {
    // Ensure legacy/seeded admin emails exist in auth.users so resetPasswordForEmail sends OTP
    const { error: createErr } = await adminClient.auth.admin.createUser({
      email,
      email_confirm: true,
      password: generateTempAuthPassword(),
      user_metadata: { app_role: 'admin' },
    });
    if (createErr) {
      const msg = (createErr.message || '').toLowerCase();
      const status = (createErr as { status?: number }).status;
      const isAlreadyExists =
        status === 422 || msg.includes('already been registered') || msg.includes('already exists');
      if (!isAlreadyExists) {
        console.warn('admin.createUser non-fatal warning:', createErr.message);
      }
    }

    const { error: resetErr } = await authClient.auth.resetPasswordForEmail(email);
    if (resetErr) {
      throw resetErr;
    }
    return { otpType: 'recovery' };
  } catch (err) {
    if (err instanceof SupabaseNotConfiguredError) throw err;
    console.error('sendAdminForgotOtp failed:', err instanceof Error ? err.message : err);
    throw new Error(mapSupabaseAuthError(err, 'পাসওয়ার্ড রিসেট OTP পাঠানো যায়নি। আবার চেষ্টা করুন।'), {
      cause: err,
    });
  }
}

export async function verifySupabaseEmailOtp(
  emailInput: string,
  otpInput: string,
  otpType: EmailOtpType,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const email = emailInput.trim().toLowerCase();
  const token = toEnglishDigits(otpInput).trim();
  const authClient = createSupabaseAuthClient();

  try {
    const { data, error } = await authClient.auth.verifyOtp({
      email,
      token,
      type: otpType,
    });
    if (error || !data?.user) {
      return {
        ok: false,
        error: mapSupabaseAuthError(error, 'ভুল বা মেয়াদোত্তীর্ণ OTP কোড!'),
      };
    }

    // Never keep a recovery/signup session hanging around on the server
    await authClient.auth.signOut().catch(() => {});
    return { ok: true };
  } catch (err) {
    if (err instanceof SupabaseNotConfiguredError) throw err;
    return {
      ok: false,
      error: mapSupabaseAuthError(err, 'OTP যাচাই করা যায়নি। আবার চেষ্টা করুন।'),
    };
  }
}
