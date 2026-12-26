let inMemorySessionToken = '';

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
  signOut: () => Promise<void>;
  signOutBeacon: () => void;
  getMe: () => Promise<{ account: Record<string, unknown> | null }>;
  updateMyUid: (newUid: string) => Promise<{ account: Record<string, unknown> }>;
  listVoters: () => Promise<Array<Record<string, unknown>>>;
  saveVoter: (voter: Record<string, unknown>) => Promise<Record<string, unknown>>;
  deleteVoter: (id: string) => Promise<void>;
  listAccounts: () => Promise<Array<Record<string, unknown>>>;
  saveAccount: (payload: Record<string, unknown>) => Promise<Record<string, unknown>>;
  toggleAccountStatus: (uid: string) => Promise<Record<string, unknown> | null>;
  deleteAccount: (uid: string) => Promise<void>;
  getSlipConfig: () => Promise<Record<string, unknown>>;
  saveSlipConfig: (cfg: Record<string, unknown>) => Promise<Record<string, unknown>>;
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
    inMemorySessionToken = data.token || '';
    return { account: data.account };
  },
  async login(uid, password) {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ uid, password }),
    });
    const data = await readJson<{ token: string; account: Record<string, unknown> }>(res);
    inMemorySessionToken = data.token || '';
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
  async signOut() {
    const token = inMemorySessionToken;
    inMemorySessionToken = '';
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    await fetch('/api/auth/logout', { method: 'POST', headers }).catch(() => {});
  },
  signOutBeacon() {
    const token = inMemorySessionToken;
    inMemorySessionToken = '';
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
    return readJson(res);
  },
  async updateMyUid(newUid) {
    const res = await apiFetch('/api/me/uid', {
      method: 'PATCH',
      body: JSON.stringify({ newUid }),
    });
    const data = await readJson<{ token?: string; account: Record<string, unknown> }>(res);
    if (data.token) {
      inMemorySessionToken = data.token;
    }
    return { account: data.account };
  },
  async listVoters() {
    const res = await apiFetch('/api/voters');
    const data = await readJson<{ voters: Array<Record<string, unknown>> }>(res);
    return data.voters || [];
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
  async getSlipConfig() {
    const res = await apiFetch('/api/slip-config');
    const data = await readJson<{ config: Record<string, unknown> }>(res);
    return data.config;
  },
  async saveSlipConfig(cfg) {
    const res = await apiFetch('/api/slip-config', {
      method: 'PUT',
      body: JSON.stringify(cfg),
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
