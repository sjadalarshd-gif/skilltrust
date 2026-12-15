export interface AuthUser {
  mode: 'github' | 'local';
  login: string;
  name: string;
  email?: string;
  avatarUrl?: string;
  token?: string;
  signedInAt: string;
}

export const AUTH_STORAGE_KEY = 'skilltrust_auth_v3';
export const WATCHLIST_KEY = 'skilltrust_watchlist_v3';

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface AuthStoragePair {
  local: StorageLike | null;
  session: StorageLike | null;
}

function defaultStorages(): AuthStoragePair {
  if (typeof window === 'undefined') return { local: null, session: null };
  return { local: window.localStorage, session: window.sessionStorage };
}

/**
 * Security Policy (v3.1.0):
 *  - GitHub Personal Access Tokens are NEVER persisted to localStorage.
 *  - Any legacy v3.0.0 token found in localStorage is immediately purged on load.
 *  - By default, GitHub tokens remain strictly in-memory (RAM) and clear on reload;
 *    only if the user explicitly opts in is a tab-scoped sessionStorage entry written.
 */
export function loadStoredAuth(storages: AuthStoragePair = defaultStorages()): AuthUser | null {
  try {
    // 1. Scrub any legacy token previously saved in localStorage (v3.0.0 migration)
    const rawLocal = storages.local?.getItem(AUTH_STORAGE_KEY);
    if (rawLocal) {
      const parsedLocal = JSON.parse(rawLocal) as Partial<AuthUser>;
      if (parsedLocal?.token || parsedLocal?.mode === 'github') {
        storages.local?.removeItem(AUTH_STORAGE_KEY);
      } else if (parsedLocal?.mode === 'local' && parsedLocal.login && parsedLocal.name) {
        return {
          mode: 'local',
          login: String(parsedLocal.login),
          name: String(parsedLocal.name),
          email: parsedLocal.email ? String(parsedLocal.email) : undefined,
          signedInAt: String(parsedLocal.signedInAt || new Date().toISOString()),
        };
      }
    }

    // 2. Check tab-scoped sessionStorage (if user opted in for current tab only)
    const rawSession = storages.session?.getItem(AUTH_STORAGE_KEY);
    if (rawSession) {
      return JSON.parse(rawSession) as AuthUser;
    }
    return null;
  } catch {
    storages.local?.removeItem(AUTH_STORAGE_KEY);
    storages.session?.removeItem(AUTH_STORAGE_KEY);
    return null;
  }
}

export function saveStoredAuth(
  user: AuthUser | null,
  persistTabSession = false,
  storages: AuthStoragePair = defaultStorages()
): void {
  // Always wipe previous entries first so sign-out or mode switch leaves zero residue
  storages.session?.removeItem(AUTH_STORAGE_KEY);
  storages.local?.removeItem(AUTH_STORAGE_KEY);
  if (!user) return;

  // HARD SECURITY BOUNDARY: GitHub PAT / token MUST NEVER touch localStorage
  if (user.mode === 'github' || Boolean(user.token)) {
    if (persistTabSession) {
      storages.session?.setItem(AUTH_STORAGE_KEY, JSON.stringify(user));
    }
    // Otherwise: pure in-memory RAM only (nothing written to any browser storage)
    return;
  }

  // Zero-token local profile: explicitly strip any token field before persisting
  const safeLocal: AuthUser = {
    mode: 'local',
    login: user.login,
    name: user.name,
    email: user.email,
    signedInAt: user.signedInAt,
  };
  storages.local?.setItem(AUTH_STORAGE_KEY, JSON.stringify(safeLocal));
}

export function clearStoredAuth(storages: AuthStoragePair = defaultStorages()): void {
  storages.session?.removeItem(AUTH_STORAGE_KEY);
  storages.local?.removeItem(AUTH_STORAGE_KEY);
}

export function loadWatchlist(storages: AuthStoragePair = defaultStorages()): string[] {
  try {
    const raw = storages.local?.getItem(WATCHLIST_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export function saveWatchlist(ids: string[], storages: AuthStoragePair = defaultStorages()): void {
  storages.local?.setItem(WATCHLIST_KEY, JSON.stringify([...new Set(ids)].slice(0, 200)));
}
