import { useEffect, useState } from 'react';
import { Check, Github, KeyRound, LogOut, ShieldCheck, Terminal, User, X } from 'lucide-react';
import type { Lang } from '../types';

export interface AuthUser {
  mode: 'github' | 'local';
  login: string;
  name: string;
  email?: string;
  avatarUrl?: string;
  token?: string;
  signedInAt: string;
}

const AUTH_STORAGE_KEY = 'skilltrust_auth_v3';
const WATCHLIST_KEY = 'skilltrust_watchlist_v3';

export function loadStoredAuth(): AuthUser | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = sessionStorage.getItem(AUTH_STORAGE_KEY) || localStorage.getItem(AUTH_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as AuthUser) : null;
  } catch {
    return null;
  }
}

export function saveStoredAuth(user: AuthUser | null, remember = true) {
  if (typeof window === 'undefined') return;
  sessionStorage.removeItem(AUTH_STORAGE_KEY);
  localStorage.removeItem(AUTH_STORAGE_KEY);
  if (!user) return;
  const target = remember ? localStorage : sessionStorage;
  target.setItem(AUTH_STORAGE_KEY, JSON.stringify(user));
}

export function loadWatchlist(): string[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = localStorage.getItem(WATCHLIST_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export function saveWatchlist(ids: string[]) {
  if (typeof window === 'undefined') return;
  localStorage.setItem(WATCHLIST_KEY, JSON.stringify([...new Set(ids)].slice(0, 200)));
}

interface Props {
  lang: Lang;
  user: AuthUser | null;
  onAuthChange: (user: AuthUser | null, remember: boolean) => void;
  onClose: () => void;
}

export function AuthModal({ lang, user, onAuthChange, onClose }: Props) {
  const isAr = lang === 'ar';
  const [tab, setTab] = useState<'github' | 'local'>('github');
  const [token, setToken] = useState('');
  const [remember, setRemember] = useState(true);
  const [name, setName] = useState(user?.name || '');
  const [email, setEmail] = useState(user?.email || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const handleGithubLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError(isAr ? 'يرجى إدخال GitHub Personal Access Token.' : 'Please enter a GitHub Personal Access Token.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('https://api.github.com/user', {
        headers: {
          Authorization: `Bearer ${trimmed}`,
          Accept: 'application/vnd.github+json',
        },
      });
      if (!res.ok) {
        throw new Error(isAr ? `فشل التحقق من التوكن (HTTP ${res.status})` : `Token verification failed (HTTP ${res.status})`);
      }
      const data = (await res.json()) as {
        login: string;
        name?: string;
        email?: string;
        avatar_url?: string;
      };
      onAuthChange(
        {
          mode: 'github',
          login: data.login,
          name: data.name || data.login,
          email: data.email || undefined,
          avatarUrl: data.avatar_url || undefined,
          token: trimmed,
          signedInAt: new Date().toISOString(),
        },
        remember
      );
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification error');
    } finally {
      setLoading(false);
    }
  };

  const handleLocalLogin = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) {
      setError(isAr ? 'أدخل اسمك أو اسم مشروعك للمتابعة.' : 'Please enter your name or project.');
      return;
    }
    onAuthChange(
      {
        mode: 'local',
        login: cleanName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-') || 'dev',
        name: cleanName,
        email: email.trim() || undefined,
        signedInAt: new Date().toISOString(),
      },
      true
    );
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-2xl border border-white/[0.08] bg-[#0b0f17] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-white/[0.06] px-6 py-4">
          <div>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              {isAr ? 'تسجيل دخول اختياري 100% — محلي وآمن' : '100% Optional · Local & Private'}
            </span>
            <h2 className="mt-2 text-lg font-bold text-white">
              {user
                ? isAr
                  ? `الحساب الحالي: ${user.name}`
                  : `Signed in as ${user.name}`
                : isAr
                  ? 'تسجيل الدخول إلى SkillTrust'
                  : 'Sign In to SkillTrust'}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-white/[0.05] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          {user ? (
            <div className="space-y-4">
              <div className="flex items-center gap-3.5 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-4">
                {user.avatarUrl ? (
                  <img src={user.avatarUrl} alt={user.login} className="h-11 w-11 rounded-full border border-emerald-500/40" />
                ) : (
                  <div className="flex h-11 w-11 items-center justify-center rounded-full bg-emerald-500/20 text-emerald-300">
                    <User className="h-5 w-5" />
                  </div>
                )}
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-bold text-white">{user.name}</div>
                  <div className="truncate font-mono text-xs text-slate-400" dir="ltr">
                    @{user.login} · {user.mode === 'github' ? 'GitHub Verified (5,000 req/hr)' : 'Local Profile'}
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-white/[0.06] bg-slate-950/70 p-3.5 text-xs text-slate-400 space-y-1.5">
                <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                  <Terminal className="h-3.5 w-3.5 text-emerald-400" />
                  <span>{isAr ? 'تسجيل الدخول من الطرفية (CLI):' : 'Sign in from Terminal (CLI):'}</span>
                </div>
                <code dir="ltr" className="block font-mono text-[11px] text-emerald-300">
                  skilltrust login --from-gh
                </code>
              </div>

              <button
                type="button"
                onClick={() => {
                  onAuthChange(null, true);
                  onClose();
                }}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 py-2.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/20"
              >
                <LogOut className="h-4 w-4" />
                <span>{isAr ? 'تسجيل الخروج ومسح الجلسة المحلية' : 'Sign Out & Clear Local Session'}</span>
              </button>
            </div>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-slate-950/90 p-1 border border-white/[0.06]">
                <button
                  type="button"
                  onClick={() => {
                    setTab('github');
                    setError(null);
                  }}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition ${
                    tab === 'github' ? 'bg-emerald-500/15 text-emerald-300' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Github className="h-3.5 w-3.5" />
                  <span>{isAr ? 'حساب GitHub' : 'GitHub Token'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTab('local');
                    setError(null);
                  }}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition ${
                    tab === 'local' ? 'bg-emerald-500/15 text-emerald-300' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <User className="h-3.5 w-3.5" />
                  <span>{isAr ? 'ملف محلي سريع' : 'Quick Local Profile'}</span>
                </button>
              </div>

              {tab === 'github' ? (
                <form onSubmit={handleGithubLogin} className="space-y-4">
                  <p className="text-xs leading-relaxed text-slate-400">
                    {isAr
                      ? 'اربط توكن قراءة فقط من GitHub لرفع حد وكيل الفحص الخلفي إلى 5,000 طلب/ساعة وحفظ أدواتك المفضّلة. يُحفظ التوكن محلياً في متصفحك فقط ولا يُرسل لأي طرف ثالث.'
                      : 'Connect a read-only GitHub token to raise the Guardian Agent limit to 5,000 req/hr and save your watchlist. Stored strictly in your browser.'}
                  </p>
                  <label className="block">
                    <span className="text-xs font-medium text-slate-300">GitHub Personal Access Token (Read-Only)</span>
                    <div className="relative mt-1.5">
                      <KeyRound className="pointer-events-none absolute top-1/2 start-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
                      <input
                        type="password"
                        dir="ltr"
                        value={token}
                        onChange={(e) => setToken(e.target.value)}
                        placeholder="ghp_... or github_pat_..."
                        className="w-full rounded-xl border border-white/[0.08] bg-slate-950 py-2.5 ps-9 pe-3 font-mono text-xs text-white outline-none focus:border-emerald-500/60"
                      />
                    </div>
                  </label>
                  <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={remember}
                      onChange={(e) => setRemember(e.target.checked)}
                      className="rounded border-slate-700 bg-slate-900 accent-emerald-500"
                    />
                    <span>{isAr ? 'حفظ الجلسة في هذا المتصفح' : 'Remember session on this browser'}</span>
                  </label>
                  {error && <p className="text-xs text-rose-400">{error}</p>}
                  <button
                    type="submit"
                    disabled={loading}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-60"
                  >
                    <Check className="h-4 w-4" />
                    <span>{loading ? (isAr ? 'جارٍ التحقق...' : 'Verifying…') : isAr ? 'تحقق وتسجيل الدخول' : 'Verify & Sign In'}</span>
                  </button>
                </form>
              ) : (
                <form onSubmit={handleLocalLogin} className="space-y-3.5">
                  <p className="text-xs leading-relaxed text-slate-400">
                    {isAr
                      ? 'أنشئ ملف مطوّر محلي بدون أي توكن لحفظ قائمة الأدوات المفضلة وتعبئة نماذج الطلب والتوثيق تلقائياً.'
                      : 'Create a zero-token local developer profile to save your Watchlist and pre-fill order & submission forms.'}
                  </p>
                  <label className="block">
                    <span className="text-xs font-medium text-slate-300">{isAr ? 'الاسم' : 'Display Name'}</span>
                    <input
                      type="text"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder={isAr ? 'مثال: سجاد علي' : 'e.g. Alex Rivera'}
                      className="mt-1 w-full rounded-xl border border-white/[0.08] bg-slate-950 px-3 py-2.5 text-xs text-white outline-none focus:border-emerald-500/60"
                    />
                  </label>
                  <label className="block">
                    <span className="text-xs font-medium text-slate-300">
                      {isAr ? 'البريد الإلكتروني (اختياري)' : 'Email (optional)'}
                    </span>
                    <input
                      type="email"
                      dir="ltr"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="dev@company.com"
                      className="mt-1 w-full rounded-xl border border-white/[0.08] bg-slate-950 px-3 py-2.5 font-mono text-xs text-white outline-none focus:border-emerald-500/60"
                    />
                  </label>
                  {error && <p className="text-xs text-rose-400">{error}</p>}
                  <button
                    type="submit"
                    className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
                  >
                    <Check className="h-4 w-4" />
                    <span>{isAr ? 'حفظ الملف المحلي' : 'Save Local Profile'}</span>
                  </button>
                </form>
              )}

              {/* CLI Login Hint */}
              <div className="rounded-xl border border-white/[0.06] bg-slate-950/70 p-3.5 space-y-1.5">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300">
                  <Terminal className="h-3.5 w-3.5 text-cyan-400" />
                  <span>{isAr ? 'أو سجّل الدخول من الطرفية (CLI):' : 'Or sign in from your Terminal (CLI):'}</span>
                </div>
                <code dir="ltr" className="block font-mono text-[11px] text-cyan-300">
                  skilltrust login --from-gh &nbsp;|&nbsp; skilltrust whoami
                </code>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
