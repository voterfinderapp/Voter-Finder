const SESSION_TOKEN_KEY = 'vf_session_token';

function readStoredSessionToken(): string {
  try {
    return window.sessionStorage.getItem(SESSION_TOKEN_KEY) || '';
  } catch {
    return '';
  }
}

let inMemorySessionToken = readStoredSessionToken();

function setSessionToken(token: string): void {
  inMemorySessionToken = token || '';
  try {
    if (inMemorySessionToken) {
      window.sessionStorage.setItem(SESSION_TOKEN_KEY, inMemorySessionToken);
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
    // Ignore storage quota/privacy errors
  }
}

async function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemorySessionToken) {
    headers.set('Authorization', `Bearer ${inMemorySessionToken}`);
  }
  return fetch(input, { ...init, headers });
}

async function readJson<T>(res: Response): Promise<T> {
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `অনুরোধ ব্যর্থ হয়েছে (${res.status})`);
  }
  return data;
}

export interface VoterFindCloudApi {
  getSetupStatus: () => Promise<{ configured: boolean; needsOwnerSetup: boolean; schemaError?: boolean }>;
  setupOwner: (payload: { uid: string; name: string; password: string }) => Promise<{ account: Record<string, unknown> }>;
  login: (uid: string, password: string) => Promise<{ account: Record<string, unknown> }>;
  register: (payload: Record<string, unknown>) => Promise<{ account: Record<string, unknown> }>;
  requestAdminSignupOtp: (payload: Record<string, unknown>) => Promise<{
    challengeId: string;
    email: string;
    expiresIn: number;
    cooldownSeconds: number;
  }>;
  verifyAdminSignupOtp: (payload: {
    challengeId: string;
    email: string;
    otp: string;
  }) => Promise<{ account: Record<string, unknown> }>;
  requestAdminForgotOtp: (payload: Record<string, unknown>) => Promise<{
    challengeId: string;
    email: string;
    expiresIn: number;
    cooldownSeconds: number;
  }>;
  verifyAdminForgotOtp: (payload: {
    challengeId: string;
    email: string;
    otp: string;
  }) => Promise<{ ok: boolean }>;
  resendAdminOtp: (payload: {
    challengeId: string;
    email: string;
    purpose: 'signup' | 'forgot';
  }) => Promise<{ ok: boolean; cooldownSeconds: number }>;
  signOut: () => Promise<void>;
  signOutBeacon: () => void;
  getMe: () => Promise<{ account: Record<string, unknown> | null }>;
  updateMyUid: (newUid: string) => Promise<{ account: Record<string, unknown> }>;
  getVoterCount: () => Promise<number>;
  queryVoters: (params?: {
    mode?: 'search' | 'data';
    page?: number;
    pageSize?: number;
    division?: string;
    district?: string;
    upazila?: string;
    union?: string;
    ward?: string;
    q?: string;
    name?: string;
    guardian?: string;
    dob?: string;
    gender?: '' | 'male' | 'female';
    sort?: '' | 'created_asc' | 'serial_asc' | 'serial_desc';
  }) => Promise<{
    voters: Array<Record<string, unknown>>;
    total: number;
    page: number;
    pageSize: number;
    totalPages: number;
    genderColumnMissing?: boolean;
    appliedDefaults?: {
      mode: string;
      gender: string;
      sort: string;
      ward: string;
    };
  }>;
  listVoters: () => Promise<Array<Record<string, unknown>>>;
  saveVoter: (voter: Record<string, unknown>) => Promise<Record<string, unknown>>;
  deleteVoter: (id: string) => Promise<void>;
  listAccounts: () => Promise<Array<Record<string, unknown>>>;
  saveAccount: (payload: Record<string, unknown>) => Promise<Record<string, unknown>>;
  toggleAccountStatus: (uid: string) => Promise<Record<string, unknown> | null>;
  deleteAccount: (uid: string) => Promise<void>;
  getSlipConfig: (adminUid?: string) => Promise<Record<string, unknown>>;
  getSlipConfigMeta: (adminUid?: string) => Promise<{
    config: Record<string, unknown>;
    isCustom: boolean;
    targetAdminUid: string;
  }>;
  saveSlipConfig: (cfg: Record<string, unknown>, adminUid?: string) => Promise<Record<string, unknown>>;
  logSearchSerials: (serials: string[]) => Promise<void>;
  listActivities: () => Promise<Array<Record<string, unknown>>>;
  deleteActivity: (uid: string) => Promise<void>;
  clearAllActivities: () => Promise<void>;
  hasSession: () => boolean;
}

const cloudApi: VoterFindCloudApi = {
  async getSetupStatus() {
    const res = await fetch('/api/auth/setup-status');
    return readJson(res);
  },
  async setupOwner(payload) {
    const res = await fetch('/api/auth/setup-owner', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await readJson<{ token: string; account: Record<string, unknown> }>(res);
    setSessionToken(data.token || '');
    return { account: data.account };
  },
  async login(uid, password) {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ uid, password }),
    });
    const data = await readJson<{ token: string; account: Record<string, unknown> }>(res);
    setSessionToken(data.token || '');
    return { account: data.account };
  },
  async register(payload) {
    const res = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return readJson(res);
  },
  async requestAdminSignupOtp(payload) {
    const res = await fetch('/api/auth/admin/signup/request-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return readJson(res);
  },
  async verifyAdminSignupOtp(payload) {
    const res = await fetch('/api/auth/admin/signup/verify-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return readJson(res);
  },
  async requestAdminForgotOtp(payload) {
    const res = await fetch('/api/auth/admin/forgot/request-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return readJson(res);
  },
  async verifyAdminForgotOtp(payload) {
    const res = await fetch('/api/auth/admin/forgot/verify-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return readJson(res);
  },
  async resendAdminOtp(payload) {
    const res = await fetch('/api/auth/admin/otp/resend', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return readJson(res);
  },
  async signOut() {
    const token = inMemorySessionToken;
    setSessionToken('');
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    await fetch('/api/auth/logout', { method: 'POST', headers }).catch(() => {});
  },
  signOutBeacon() {
    const token = inMemorySessionToken;
    setSessionToken('');
    if (!token) return;
    try {
      void fetch('/api/auth/logout', {
        method: 'POST',
        keepalive: true,
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => {});
    } catch {
      // Ignore unload network errors
    }
  },
  async getMe() {
    const res = await apiFetch('/api/me');
    if (res.status === 401) {
      setSessionToken('');
      return { account: null };
    }
    const data = await readJson<{ account: Record<string, unknown> | null }>(res);
    if (!data || !data.account) {
      setSessionToken('');
    }
    return data;
  },
  async updateMyUid(newUid) {
    const res = await apiFetch('/api/me/uid', {
      method: 'PATCH',
      body: JSON.stringify({ newUid }),
    });
    const data = await readJson<{ token?: string; account: Record<string, unknown> }>(res);
    if (data.token) {
      setSessionToken(data.token);
    }
    return { account: data.account };
  },
  async getVoterCount() {
    const res = await apiFetch('/api/voters/count', { cache: 'no-store' });
    const data = await readJson<{ total: number }>(res);
    return Number(data.total || 0);
  },
  async queryVoters(params = {}) {
    const sp = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') {
        sp.set(k, String(v).trim());
      }
    });
    const url = sp.toString() ? `/api/voters?${sp.toString()}` : '/api/voters';
    const res = await apiFetch(url, { cache: 'no-store' });
    const data = await readJson<{
      voters: Array<Record<string, unknown>>;
      total: number;
      page: number;
      pageSize: number;
      totalPages: number;
      genderColumnMissing?: boolean;
      appliedDefaults?: {
        mode: string;
        gender: string;
        sort: string;
        ward: string;
      };
    }>(res);
    return {
      voters: data.voters || [],
      total: Number(data.total ?? (data.voters || []).length),
      page: Number(data.page || 1),
      pageSize: Number(data.pageSize || 50),
      totalPages: Number(data.totalPages || 1),
      genderColumnMissing: Boolean(data.genderColumnMissing),
      appliedDefaults: data.appliedDefaults,
    };
  },
  async listVoters() {
    const res = await cloudApi.queryVoters({ mode: 'data', page: 1, pageSize: 50 });
    return res.voters || [];
  },
  async saveVoter(voter) {
    const res = await apiFetch('/api/voters', {
      method: 'POST',
      body: JSON.stringify(voter),
    });
    const data = await readJson<{ voter: Record<string, unknown> }>(res);
    return data.voter;
  },
  async deleteVoter(id) {
    const res = await apiFetch(`/api/voters/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    await readJson(res);
  },
  async listAccounts() {
    const res = await apiFetch('/api/accounts');
    const data = await readJson<{ accounts: Array<Record<string, unknown>> }>(res);
    return data.accounts || [];
  },
  async saveAccount(payload) {
    const res = await apiFetch('/api/accounts', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    const data = await readJson<{ account: Record<string, unknown> }>(res);
    return data.account;
  },
  async toggleAccountStatus(uid) {
    const res = await apiFetch(`/api/accounts/${encodeURIComponent(uid)}/status`, {
      method: 'PATCH',
    });
    const data = await readJson<{ account: Record<string, unknown> | null }>(res);
    return data.account;
  },
  async deleteAccount(uid) {
    const res = await apiFetch(`/api/accounts/${encodeURIComponent(uid)}`, {
      method: 'DELETE',
    });
    await readJson(res);
  },
  async getSlipConfig(adminUid) {
    const meta = await cloudApi.getSlipConfigMeta(adminUid);
    return meta.config;
  },
  async getSlipConfigMeta(adminUid) {
    const url = adminUid
      ? `/api/slip-config?adminUid=${encodeURIComponent(adminUid)}`
      : '/api/slip-config';
    const res = await apiFetch(url, { cache: 'no-store' });
    return readJson<{ config: Record<string, unknown>; isCustom: boolean; targetAdminUid: string }>(res);
  },
  async saveSlipConfig(cfg, adminUid) {
    const body = adminUid ? { ...cfg, adminUid } : cfg;
    const res = await apiFetch('/api/slip-config', {
      method: 'PUT',
      body: JSON.stringify(body),
    });
    const data = await readJson<{ config: Record<string, unknown> }>(res);
    return data.config;
  },
  async logSearchSerials(serials) {
    if (!inMemorySessionToken || !Array.isArray(serials) || serials.length === 0) return;
    await apiFetch('/api/activities/search', {
      method: 'POST',
      body: JSON.stringify({ serials }),
    }).catch(() => {});
  },
  async listActivities() {
    const res = await apiFetch('/api/activities');
    const data = await readJson<{ activities: Array<Record<string, unknown>> }>(res);
    return data.activities || [];
  },
  async deleteActivity(uid) {
    const res = await apiFetch(`/api/activities/${encodeURIComponent(uid)}`, {
      method: 'DELETE',
    });
    await readJson(res);
  },
  async clearAllActivities() {
    const res = await apiFetch('/api/activities', {
      method: 'DELETE',
    });
    await readJson(res);
  },
  hasSession() {
    return Boolean(inMemorySessionToken);
  },
};

declare global {
  interface Window {
    vfCloud: VoterFindCloudApi;
  }
}

window.vfCloud = cloudApi;
window.dispatchEvent(new CustomEvent('vf-cloud-ready'));
