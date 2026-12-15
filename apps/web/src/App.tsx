import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUp,
  Bookmark,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileSearch,
  Globe,
  LogIn,
  Mail,
  PlusCircle,
  Radar,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  User,
  X,
} from 'lucide-react';
import { shardKeyForId, type ArtifactKind, type TrustGrade, type VerificationLevel } from '@skilltrust/scanner';
import type {
  CategoriesIndex,
  CategoryManifestEntry,
  CategoryShard,
  Lang,
  RegistryDetail,
  RegistryIndex,
  RegistryItem,
} from './types';
import { getCopy } from './i18n';
import { SkillCard } from './components/SkillCard';
import { SkillDetailModal } from './components/SkillDetailModal';
import { LiveScanner } from './components/LiveScanner';
import { AgentsDocs } from './components/AgentsDocs';
import { PricingView } from './components/PricingView';
import { AdvisoriesRadarView } from './components/AdvisoriesRadarView';
import { CONTACT_EMAIL, EmailCheckoutModal, type PaidPlanId } from './components/EmailCheckoutModal';
import { SubmitArtifactModal } from './components/SubmitArtifactModal';
import {
  AuthModal,
  loadStoredAuth,
  loadWatchlist,
  saveStoredAuth,
  saveWatchlist,
  type AuthUser,
} from './components/AuthModal';
import { GuardianDock, type GuardianCloudStatus } from './components/GuardianDock';
import type { LiveAgentAuditEntry } from './components/LineAuditViewer';
import type { AuditWorkerRequest, AuditWorkerResponse } from './workers/auditAgent.worker';

type Tab = 'registry' | 'advisories' | 'scanner' | 'agents' | 'pricing';
const PAGE_SIZE = 36;

export default function App() {
  const [lang, setLang] = useState<Lang>(() => {
    if (typeof window === 'undefined') return 'en';
    const params = new URLSearchParams(window.location.search);
    if (params.get('lang') === 'ar') return 'ar';
    if (params.get('lang') === 'en') return 'en';
    return navigator.language?.startsWith('ar') ? 'ar' : 'en';
  });

  const [tab, setTab] = useState<Tab>(() => {
    if (typeof window === 'undefined') return 'registry';
    const p = new URLSearchParams(window.location.search).get('tab');
    if (p === 'advisories' || p === 'radar') return 'advisories';
    if (p === 'scanner' || p === 'agents' || p === 'pricing') return p;
    return 'registry';
  });
  const [advisoriesSection, setAdvisoriesSection] = useState<'advisories' | 'radar'>(() => {
    if (typeof window === 'undefined') return 'advisories';
    return new URLSearchParams(window.location.search).get('tab') === 'radar' ? 'radar' : 'advisories';
  });
  const [registry, setRegistry] = useState<RegistryIndex | null>(null);
  const [categoryManifest, setCategoryManifest] = useState<CategoryManifestEntry[]>([]);
  const [categoryShards, setCategoryShards] = useState<Record<string, RegistryItem[]>>({});
  const [categoryLoading, setCategoryLoading] = useState(false);
  const [cloudStatus, setCloudStatus] = useState<GuardianCloudStatus | null>(null);
  const [fullCatalogState, setFullCatalogState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle');
  const fullCatalogStartedRef = useRef(false);
  const [loadError, setLoadError] = useState(false);
  const [selected, setSelected] = useState<RegistryItem | null>(null);
  const [checkoutState, setCheckoutState] = useState<{ plan: PaidPlanId; repoUrl?: string } | null>(null);
  const [submitOpen, setSubmitOpen] = useState(false);
  const [authOpen, setAuthOpen] = useState(false);
  const [authUser, setAuthUser] = useState<AuthUser | null>(() => loadStoredAuth());
  const [watchlist, setWatchlist] = useState<string[]>(() => loadWatchlist());
  const [savedOnly, setSavedOnly] = useState(false);
  const [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);
  const [showBackTop, setShowBackTop] = useState(false);

  // Dedicated Background Guardian Agent Web Worker state
  const workerRef = useRef<Worker | null>(null);
  const [autoScanEnabled, setAutoScanEnabled] = useState(false);
  const [liveAudits, setLiveAudits] = useState<Record<string, LiveAgentAuditEntry>>({});
  const queuedIdsRef = useRef<Set<string>>(new Set());

  // Filters & Pagination
  const [query, setQuery] = useState(() => {
    if (typeof window === 'undefined') return '';
    return new URLSearchParams(window.location.search).get('q') || '';
  });
  const [kindFilter, setKindFilter] = useState<'all' | ArtifactKind>('all');
  const [tierFilter, setTierFilter] = useState<'all' | VerificationLevel>('all');
  const [gradeFilter, setGradeFilter] = useState<'all' | TrustGrade | 'quarantined'>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [verifiedOnly, setVerifiedOnly] = useState(false);
  const [menaOnly, setMenaOnly] = useState(false);
  const [sortBy, setSortBy] = useState<'trust' | 'stars'>('trust');
  const [page, setPage] = useState(1);

  const t = getCopy(lang);
  const isAr = lang === 'ar';

  // Initialize Background Web Worker Guardian Agent
  useEffect(() => {
    if (typeof Worker === 'undefined') return;
    try {
      const worker = new Worker(new URL('./workers/auditAgent.worker.ts', import.meta.url), { type: 'module' });
      worker.onmessage = (event: MessageEvent<AuditWorkerResponse>) => {
        const res = event.data;
        setLiveAudits((prev) => ({
          ...prev,
          [res.id]: {
            id: res.id,
            status: res.ok ? 'done' : 'error',
            sourceOrigin: res.sourceOrigin,
            filesAudited: res.filesAudited,
            audit: res.audit,
            error: res.error,
            auditedAt: new Date().toISOString(),
          },
        }));
      };
      workerRef.current = worker;
      return () => {
        worker.terminate();
        workerRef.current = null;
      };
    } catch {
      return undefined;
    }
  }, []);

  const triggerLineAudit = useCallback(
    (item: RegistryItem, detail?: RegistryDetail | null) => {
      if (!workerRef.current) return;
      queuedIdsRef.current.add(item.id);
      setLiveAudits((prev) => ({
        ...prev,
        [item.id]: { ...prev[item.id], id: item.id, status: 'scanning' },
      }));
      const msg: AuditWorkerRequest = {
        reqId: `${item.id}-${Date.now()}`,
        id: item.id,
        kind: item.kind,
        owner: item.owner,
        repo: item.repo,
        repoUrl: item.repoUrl,
        rawUrl: detail?.rawUrl,
        fallbackContent: detail?.contentFull || detail?.contentPreview || null,
        expectedSha256: detail?.trust.sha256,
        githubToken: authUser?.token || null,
      };
      workerRef.current.postMessage(msg);
    },
    [authUser?.token]
  );

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = isAr ? 'rtl' : 'ltr';
    if (selected) {
      document.title = `${selected.title} (${selected.trust.grade}) — SkillTrust`;
    } else {
      document.title = isAr
        ? 'SkillTrust v3.1 — المنصة العالمية الموثوقة لأمان مهارات وخوادم الذكاء الاصطناعي'
        : 'SkillTrust v3.1 — 24/7 Guardian Security Registry for AI Skills, MCP & Plugins';
    }
  }, [lang, isAr, selected]);

  const loadFullCatalog = useCallback(() => {
    if (fullCatalogStartedRef.current) return;
    fullCatalogStartedRef.current = true;
    setFullCatalogState('loading');
    fetch(`${import.meta.env.BASE_URL}api/v1/index.json`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((data: RegistryIndex) => {
        setRegistry(data);
        setFullCatalogState('ready');
        setLoadError(false);
        const skillParam = new URLSearchParams(window.location.search).get('skill');
        if (skillParam) {
          const found = data.items.find((i) => i.id === skillParam);
          if (found) setSelected(found);
        }
      })
      .catch(() => {
        fullCatalogStartedRef.current = false;
        setFullCatalogState('error');
        setRegistry((prev) => {
          if (!prev) setLoadError(true);
          return prev;
        });
      });
  }, []);

  useEffect(() => {
    let active = true;
    // Fetch 24/7 Cloud Guardian telemetry & lightweight 16-category manifest in parallel
    fetch(`${import.meta.env.BASE_URL}api/v1/guardian-status.json`)
      .then((r) => (r.ok ? r.json() : null))
      .then((st) => {
        if (active && st) setCloudStatus(st as GuardianCloudStatus);
      })
      .catch(() => {});

    fetch(`${import.meta.env.BASE_URL}api/v1/categories/index.json`)
      .then((r) => (r.ok ? r.json() : null))
      .then((catIdx: CategoriesIndex | null) => {
        if (active && catIdx && Array.isArray(catIdx.categories)) {
          setCategoryManifest(catIdx.categories);
        }
      })
      .catch(() => {});

    // Stage 1: Ultra-fast ~39KB bootstrap for instant mobile first paint
    const params = new URLSearchParams(window.location.search);
    const hasDeepQuery = Boolean(params.get('skill') || params.get('q'));

    fetch(`${import.meta.env.BASE_URL}api/v1/bootstrap.json`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((boot: RegistryIndex) => {
        if (!active) return;
        setRegistry((prev) => prev ?? boot);
        setLoadError(false);
        const skillParam = params.get('skill');
        if (skillParam) {
          const found = boot.items.find((i) => i.id === skillParam);
          if (found) setSelected(found);
          else loadFullCatalog();
        }
      })
      .catch(() => {
        if (active) loadFullCatalog();
      });

    // Defer heavy full index.json hydration until idle or user search/pagination
    let idleTimer: number | undefined;
    if (hasDeepQuery) {
      loadFullCatalog();
    } else {
      idleTimer = window.setTimeout(() => {
        if (active) loadFullCatalog();
      }, 2500);
    }

    return () => {
      active = false;
      if (idleTimer) window.clearTimeout(idleTimer);
    };
  }, [loadFullCatalog]);

  // Trigger full catalog immediately if user starts searching or paginating beyond bootstrap
  useEffect(() => {
    if (fullCatalogState === 'idle' && (query.trim().length > 0 || page > 1 || savedOnly || menaOnly || gradeFilter !== 'all')) {
      loadFullCatalog();
    }
  }, [fullCatalogState, query, page, savedOnly, menaOnly, gradeFilter, loadFullCatalog]);

  // Fast on-demand category shard fetch (<200KB) when selecting a canonical category before full catalog finishes
  useEffect(() => {
    if (categoryFilter === 'all' || fullCatalogState === 'ready' || categoryShards[categoryFilter]) return;
    const entry = categoryManifest.find((c) => c.name === categoryFilter);
    if (!entry) return;
    let active = true;
    setCategoryLoading(true);
    fetch(`${import.meta.env.BASE_URL}api/v1/categories/${encodeURIComponent(entry.slug)}.json`)
      .then((r) => (r.ok ? r.json() : null))
      .then((shard: CategoryShard | null) => {
        if (active && shard && Array.isArray(shard.items)) {
          setCategoryShards((prev) => ({ ...prev, [categoryFilter]: shard.items }));
        }
      })
      .catch(() => {})
      .finally(() => {
        if (active) setCategoryLoading(false);
      });
    return () => {
      active = false;
    };
  }, [categoryFilter, fullCatalogState, categoryShards, categoryManifest]);

  useEffect(() => {
    const onScroll = () => setShowBackTop(window.scrollY > 650);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const handleAuthChange = (user: AuthUser | null, remember: boolean) => {
    setAuthUser(user);
    saveStoredAuth(user, remember);
  };

  const toggleBookmark = (id: string) => {
    setWatchlist((prev) => {
      const next = prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id];
      saveWatchlist(next);
      return next;
    });
  };

  const categories = useMemo(() => {
    if (categoryManifest.length > 0) {
      return categoryManifest.map((c) => c.name);
    }
    if (!registry) return [];
    const counts = new Map<string, number>();
    for (const item of registry.items) {
      counts.set(item.category, (counts.get(item.category) || 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .map(([cat]) => cat);
  }, [registry, categoryManifest]);

  const filtered = useMemo(() => {
    if (!registry) return [];
    const baseItems =
      fullCatalogState !== 'ready' && categoryFilter !== 'all' && categoryShards[categoryFilter]
        ? categoryShards[categoryFilter]
        : registry.items;
    const q = query.trim().toLowerCase();
    const savedSet = savedOnly ? new Set(watchlist) : null;
    const list = baseItems.filter((item) => {
      if (savedSet && !savedSet.has(item.id)) return false;
      if (kindFilter !== 'all' && item.kind !== kindFilter) return false;
      if (tierFilter !== 'all' && (item.verificationLevel || 'metadata-only') !== tierFilter) return false;
      if (verifiedOnly && !item.trust.verified) return false;
      if (menaOnly && item.region !== 'mena') return false;
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      if (gradeFilter === 'quarantined' && !item.trust.quarantined) return false;
      if (gradeFilter !== 'all' && gradeFilter !== 'quarantined' && item.trust.grade !== gradeFilter) return false;
      if (!q) return true;
      return (
        item.id.includes(q) ||
        item.title.toLowerCase().includes(q) ||
        (item.titleAr ? item.titleAr.toLowerCase().includes(q) : false) ||
        item.description.toLowerCase().includes(q) ||
        item.owner.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.tags.some((tg) => tg.includes(q))
      );
    });

    if (sortBy === 'stars') {
      return [...list].sort((a, b) => b.githubStars - a.githubStars || b.trust.score - a.trust.score);
    }
    return list;
  }, [
    registry,
    fullCatalogState,
    categoryShards,
    query,
    savedOnly,
    watchlist,
    kindFilter,
    tierFilter,
    gradeFilter,
    categoryFilter,
    verifiedOnly,
    menaOnly,
    sortBy,
  ]);

  useEffect(() => {
    setPage(1);
  }, [query, savedOnly, kindFilter, tierFilter, gradeFilter, categoryFilter, verifiedOnly, menaOnly, sortBy]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const pagedItems = useMemo(
    () => filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE),
    [filtered, page]
  );

  // When user toggles Background Auto-Scan ON, silently queue first 6 visible tools in Web Worker
  useEffect(() => {
    if (!autoScanEnabled || tab !== 'registry' || pagedItems.length === 0) return;
    const toScan = pagedItems.filter((it) => !queuedIdsRef.current.has(it.id)).slice(0, 6);
    if (toScan.length === 0) return;
    const timer = setTimeout(() => {
      for (const it of toScan) triggerLineAudit(it);
    }, 300);
    return () => clearTimeout(timer);
  }, [autoScanEnabled, tab, pagedItems, triggerLineAudit]);

  const resetFilters = () => {
    setQuery('');
    setSavedOnly(false);
    setKindFilter('all');
    setTierFilter('all');
    setGradeFilter('all');
    setCategoryFilter('all');
    setVerifiedOnly(false);
    setMenaOnly(false);
    setSortBy('trust');
    setPage(1);
  };

  const activeFilterCount =
    (kindFilter !== 'all' ? 1 : 0) +
    (tierFilter !== 'all' ? 1 : 0) +
    (gradeFilter !== 'all' ? 1 : 0) +
    (categoryFilter !== 'all' ? 1 : 0) +
    (verifiedOnly ? 1 : 0) +
    (menaOnly ? 1 : 0) +
    (savedOnly ? 1 : 0) +
    (query.trim() ? 1 : 0);

  const jumpToResults = () => {
    document.getElementById('registry-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const inspectArtifactById = useCallback(
    (artifactId: string) => {
      const found = registry?.items.find((i) => i.id === artifactId);
      if (found) {
        setSelected(found);
        return;
      }
      loadFullCatalog();
      const shard = shardKeyForId(artifactId);
      fetch(`${import.meta.env.BASE_URL}api/v1/shards/${encodeURIComponent(shard)}.json`)
        .then((r) => (r.ok ? (r.json() as Promise<Record<string, RegistryDetail>>) : null))
        .then((map) => {
          const detail = map?.[artifactId];
          if (detail) {
            setSelected({ ...detail, shard });
          }
        })
        .catch(() => {});
    },
    [registry, loadFullCatalog]
  );

  const mobileTabLabels: Record<Tab, string> = isAr
    ? { registry: 'الفهرس', advisories: 'الرادار', scanner: 'الفاحص', agents: 'الوكلاء', pricing: 'الباقات' }
    : { registry: 'Registry', advisories: 'Radar', scanner: 'Scanner', agents: 'Agents', pricing: 'Plans' };

  return (
    <div className="min-h-screen flex flex-col">
      {/* Clean Minimal Navbar with 2.5D Glass Backdrop */}
      <header className="sticky top-0 z-40 border-b border-white/[0.07] bg-[#06080e]/85 backdrop-blur-xl shadow-[0_8px_32px_-16px_rgba(0,0,0,0.85)]">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <button
            type="button"
            onClick={() => setTab('registry')}
            className="flex items-center gap-2.5 text-start"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/12 text-emerald-400 shadow-[inset_0_1px_0_rgba(110,231,183,0.25)]">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <span className="text-base font-extrabold tracking-tight text-white">SkillTrust</span>
                <span className="rounded-md bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                  v3.1
                </span>
              </div>
              <p className="hidden text-[11px] text-slate-400 sm:block">{t.brandSub}</p>
            </div>
          </button>

          <nav
            aria-label={isAr ? 'التنقل الرئيسي' : 'Primary navigation'}
            className="hidden items-center gap-1 rounded-xl border border-white/[0.07] bg-white/[0.025] p-1 md:flex"
          >
            {(['registry', 'advisories', 'scanner', 'agents', 'pricing'] as Tab[]).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => {
                  if (key === 'advisories') setAdvisoriesSection('advisories');
                  setTab(key);
                }}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                  tab === key
                    ? key === 'advisories'
                      ? 'bg-rose-500/18 text-rose-200 ring-1 ring-rose-500/40'
                      : 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                {key === 'advisories' && (
                  <span className="h-1.5 w-1.5 rounded-full bg-rose-400" aria-hidden="true" />
                )}
                <span>{t.nav[key]}</span>
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-1.5 sm:gap-2">
            {/* Optional Login / Profile Pill */}
            <button
              type="button"
              onClick={() => setAuthOpen(true)}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-2.5 py-1.5 text-xs font-semibold transition ${
                authUser
                  ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-200'
                  : 'border-white/[0.08] bg-white/[0.03] text-slate-200 hover:border-emerald-500/40 hover:text-emerald-300'
              }`}
            >
              {authUser?.avatarUrl ? (
                <img src={authUser.avatarUrl} alt={authUser.login} className="h-4 w-4 rounded-full" />
              ) : authUser ? (
                <User className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <LogIn className="h-3.5 w-3.5 text-emerald-400" />
              )}
              <span className="max-w-[90px] truncate">
                {authUser ? authUser.login : isAr ? 'دخول اختياري' : 'Sign In'}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setSubmitOpen(true)}
              aria-label={isAr ? 'أضف أداة' : 'Submit tool'}
              className="inline-flex items-center gap-1 rounded-xl border border-white/[0.08] bg-white/[0.03] px-2.5 py-1.5 text-xs font-semibold text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300"
            >
              <PlusCircle className="h-3.5 w-3.5 text-emerald-400" />
              <span className="hidden lg:inline">{isAr ? 'أضف أداة' : 'Submit'}</span>
            </button>

            <button
              type="button"
              onClick={() => setLang(lang === 'en' ? 'ar' : 'en')}
              className="inline-flex items-center gap-1 rounded-xl border border-white/[0.08] bg-white/[0.03] px-2.5 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40"
            >
              <Globe className="h-3.5 w-3.5 text-emerald-400" />
              <span>{lang === 'en' ? 'عربي' : 'EN'}</span>
            </button>
          </div>
        </div>

        {/* Crisp 5-column mobile nav — zero clipped labels */}
        <div className="grid grid-cols-5 gap-1 border-t border-white/[0.05] px-2.5 py-1.5 md:hidden">
          {(['registry', 'advisories', 'scanner', 'agents', 'pricing'] as Tab[]).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => {
                if (key === 'advisories') setAdvisoriesSection('advisories');
                setTab(key);
              }}
              className={`rounded-lg py-1.5 text-center text-[11px] font-semibold transition ${
                tab === key
                  ? key === 'advisories'
                    ? 'bg-rose-500/18 text-rose-200'
                    : 'bg-emerald-500/15 text-emerald-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {mobileTabLabels[key]}
            </button>
          ))}
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 sm:py-8">
        {tab === 'registry' && (
          <div className="space-y-6">
            {/* Cinematic 2.5D Glassmorphic Spotlight Hero */}
            <section className="glass-25d relative overflow-hidden rounded-3xl px-5 py-7 sm:px-10 sm:py-9">
              <div aria-hidden="true" className="spatial-grid-mask pointer-events-none absolute inset-0" />
              <div
                aria-hidden="true"
                className="ambient-float-glow pointer-events-none absolute -top-24 start-1/4 h-56 w-56 rounded-full bg-emerald-500/12 blur-3xl"
              />
              <div
                aria-hidden="true"
                className="ambient-float-glow pointer-events-none absolute -bottom-24 end-1/4 h-56 w-56 rounded-full bg-cyan-500/10 blur-3xl"
              />

              <div className="relative z-10 mx-auto max-w-3xl text-center">
                {/* 24/7 Guardian Agent Live Badge */}
                <div className="inline-flex flex-wrap items-center justify-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/[0.09] px-3.5 py-1 text-[11px] font-medium text-emerald-200">
                  <span className="relative flex h-2 w-2 items-center justify-center">
                    <span className="radar-pulse-ring absolute inline-flex h-full w-full rounded-full bg-emerald-400" />
                    <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
                  </span>
                  <span>
                    {isAr
                      ? 'الوكيل الحارس يعمل 24/7 · فحص مصدري سطر بسطر · نشرات STSA ورادار Rug-Pull'
                      : '24/7 Guardian Agent Online · Line-by-Line Source Auditing · STSA Advisories & Drift Radar'}
                  </span>
                </div>

                <h1 className="mt-4 text-2xl font-extrabold tracking-tight text-white sm:text-4xl sm:leading-[1.15]">
                  {t.hero.title}
                </h1>
                <p className="mx-auto mt-3 max-w-2xl text-xs leading-relaxed text-slate-300 sm:text-sm">
                  {isAr
                    ? 'اكتشف وافحص أكثر من 28,000 مهارة وخادم MCP وإضافة عبر فحص حتمي بـ 5 محركات (AST + Taint + فك التمويه)، ونشرات STSA/OSV 1.6، ورادار الانقلاب الأمني.'
                    : 'Discover and verify 28,000+ AI skills, MCP servers & plugins with 5-engine deterministic source auditing (AST + Taint + Obfuscation), STSA/OSV 1.6 advisories, and live Rug-Pull Drift Radar.'}
                </p>

                {/* Integrated Spotlight Search Bar */}
                <div className="mx-auto mt-6 flex max-w-2xl items-center gap-2">
                  <div className="relative flex-1">
                    <Search className="pointer-events-none absolute top-1/2 start-4 h-4 w-4 -translate-y-1/2 text-slate-500" />
                    <input
                      type="text"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder={t.filters.searchPlaceholder}
                      className="w-full rounded-2xl border border-white/[0.1] bg-[#06080d]/90 py-3.5 ps-11 pe-10 text-xs text-white placeholder:text-slate-500 shadow-inner outline-none transition focus:border-emerald-500/60 sm:text-sm"
                    />
                    {query && (
                      <button
                        type="button"
                        onClick={() => setQuery('')}
                        aria-label="Clear search"
                        className="absolute top-1/2 end-3 -translate-y-1/2 rounded-lg p-1 text-slate-400 hover:text-white"
                      >
                        <X className="h-4 w-4" />
                      </button>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => setTab('scanner')}
                    className="hidden shrink-0 items-center gap-1.5 rounded-2xl bg-emerald-500 px-5 py-3.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 sm:inline-flex"
                  >
                    <Sparkles className="h-4 w-4" />
                    <span>{isAr ? 'افحص كوداً أو رابطاً' : 'Scan Code / URL'}</span>
                  </button>
                </div>
              </div>

              {/* Clean 4-Metric Interactive Strip + Visual Verification Bar */}
              {registry && (
                <div className="mt-7 space-y-3 border-t border-white/[0.06] pt-6">
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    {[
                      {
                        label: t.stats.indexed,
                        value: registry.stats.total.toLocaleString(),
                        accent: 'text-white',
                        onClick: () => {
                          resetFilters();
                          jumpToResults();
                        },
                      },
                      {
                        label: isAr ? 'مفحوص مصدرياً (Source)' : 'Source Scanned',
                        value: (registry.stats.verificationBreakdown?.sourceScanned ?? 0).toLocaleString(),
                        accent: 'text-emerald-400',
                        onClick: () => {
                          setTierFilter('source-scanned');
                          jumpToResults();
                        },
                      },
                      {
                        label: t.stats.mcps,
                        value: registry.stats.mcps.toLocaleString(),
                        accent: 'text-cyan-400',
                        onClick: () => {
                          setKindFilter('mcp');
                          jumpToResults();
                        },
                      },
                      {
                        label: isAr ? 'مهارات + إضافات' : 'Skills & Plugins',
                        value: (registry.stats.skills + registry.stats.plugins).toLocaleString(),
                        accent: 'text-indigo-300',
                        onClick: () => {
                          setKindFilter('skill');
                          jumpToResults();
                        },
                      },
                    ].map((s) => (
                      <button
                        key={s.label}
                        type="button"
                        onClick={s.onClick}
                        className="rounded-2xl border border-white/[0.06] bg-white/[0.02] px-4 py-3 text-center transition hover:border-emerald-500/35 hover:bg-white/[0.04]"
                      >
                        <div dir="ltr" className={`font-mono text-xl font-extrabold sm:text-2xl ${s.accent}`}>
                          {s.value}
                        </div>
                        <div className="mt-0.5 text-[11px] font-medium text-slate-400">{s.label}</div>
                      </button>
                    ))}
                  </div>

                  {registry.stats.verificationBreakdown && (() => {
                    const vb = registry.stats.verificationBreakdown;
                    const tot = Math.max(1, registry.stats.total);
                    const pSrc = (vb.sourceScanned / tot) * 100;
                    const pMan = (vb.manifestScanned / tot) * 100;
                    const pMeta = (vb.metadataOnly / tot) * 100;
                    return (
                      <div className="flex flex-col gap-2 rounded-2xl border border-white/[0.06] bg-black/30 px-4 py-3 text-[11px]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                            <button
                              type="button"
                              onClick={() => setTierFilter(tierFilter === 'source-scanned' ? 'all' : 'source-scanned')}
                              className="inline-flex items-center gap-1.5 font-mono text-emerald-300 hover:underline"
                            >
                              <span className="h-2 w-2 rounded-full bg-emerald-400" />
                              {isAr ? 'مصدر مفحوص' : 'Source'}: {vb.sourceScanned.toLocaleString()} ({pSrc.toFixed(1)}%)
                            </button>
                            <button
                              type="button"
                              onClick={() => setTierFilter(tierFilter === 'manifest-scanned' ? 'all' : 'manifest-scanned')}
                              className="inline-flex items-center gap-1.5 font-mono text-cyan-300 hover:underline"
                            >
                              <span className="h-2 w-2 rounded-full bg-cyan-400" />
                              {isAr ? 'مانيفست' : 'Manifest'}: {vb.manifestScanned.toLocaleString()} ({pMan.toFixed(1)}%)
                            </button>
                            <button
                              type="button"
                              onClick={() => setTierFilter(tierFilter === 'metadata-only' ? 'all' : 'metadata-only')}
                              className="inline-flex items-center gap-1.5 font-mono text-slate-400 hover:underline"
                            >
                              <span className="h-2 w-2 rounded-full bg-slate-600" />
                              {isAr ? 'وصف فقط (U)' : 'Metadata (U)'}: {vb.metadataOnly.toLocaleString()}
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setAdvisoriesSection('advisories');
                                setTab('advisories');
                              }}
                              className="inline-flex items-center gap-1 font-mono text-rose-300 hover:underline"
                            >
                              <ShieldAlert className="h-3 w-3 text-rose-400" />
                              <span>
                                {isAr ? 'محجوب / نشرات STSA' : 'Quarantined / STSA'}: {registry.stats.quarantined}
                              </span>
                            </button>
                          </div>
                          <div className="flex flex-wrap items-center gap-3">
                            <button
                              type="button"
                              onClick={() => {
                                setAdvisoriesSection('radar');
                                setTab('advisories');
                              }}
                              className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-cyan-300 hover:underline"
                            >
                              <Radar className="h-3 w-3 text-cyan-400" />
                              <span>{isAr ? 'رادار الانقلاب الأمني ↗' : 'Rug-Pull Radar ↗'}</span>
                            </button>
                            <a
                              href={`${import.meta.env.BASE_URL}api/v1/transparency.json`}
                              target="_blank"
                              rel="noopener noreferrer"
                              dir="ltr"
                              className="font-mono text-[11px] text-emerald-400 hover:underline"
                            >
                              /transparency.json ↗
                            </a>
                          </div>
                        </div>
                        <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-slate-800/90">
                          <div className="bg-emerald-400 transition-all duration-500" style={{ width: `${Math.max(2, pSrc)}%` }} />
                          <div className="bg-cyan-400/75 transition-all duration-500" style={{ width: `${pMan}%` }} />
                          <div className="bg-slate-600/60 transition-all duration-500" style={{ width: `${pMeta}%` }} />
                        </div>
                      </div>
                    );
                  })()}
                </div>
              )}
            </section>

            {/* Sleek Single-Bar Filter Controls */}
            <section
              id="registry-results"
              className="glass-25d scroll-mt-24 space-y-3 rounded-2xl p-3.5 sm:p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(['all', 'skill', 'mcp', 'plugin'] as const).map((k) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setKindFilter(k)}
                      className={`rounded-xl px-3 py-1.5 text-xs font-semibold transition ${
                        kindFilter === k
                          ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/35'
                          : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                      }`}
                    >
                      {t.filters[k]}
                    </button>
                  ))}

                  <button
                    type="button"
                    onClick={() => setTierFilter(tierFilter === 'source-scanned' ? 'all' : 'source-scanned')}
                    className={`inline-flex items-center gap-1 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                      tierFilter === 'source-scanned'
                        ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-300'
                        : 'border-white/[0.07] bg-white/[0.02] text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <FileSearch className="h-3.5 w-3.5" />
                    <span>{isAr ? 'مصدر مفحوص' : 'Source Scanned'}</span>
                  </button>

                  {watchlist.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setSavedOnly((v) => !v)}
                      className={`inline-flex items-center gap-1 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                        savedOnly
                          ? 'border-amber-500/45 bg-amber-500/15 text-amber-300'
                          : 'border-white/[0.07] bg-white/[0.02] text-slate-400 hover:text-amber-300'
                      }`}
                    >
                      <Bookmark className="h-3.5 w-3.5" />
                      <span>
                        {isAr ? 'المفضلة' : 'Saved'} ({watchlist.length})
                      </span>
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setMobileFiltersOpen((v) => !v)}
                    className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                      mobileFiltersOpen || activeFilterCount > 0
                        ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-300'
                        : 'border-white/[0.08] bg-white/[0.02] text-slate-300'
                    }`}
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5" />
                    <span>{isAr ? 'خيارات إضافية' : 'More Filters'}</span>
                    {activeFilterCount > 0 && (
                      <span className="rounded-full bg-emerald-400 px-1.5 font-mono text-[10px] font-bold text-slate-950">
                        {activeFilterCount}
                      </span>
                    )}
                  </button>

                  {activeFilterCount > 0 && (
                    <button
                      type="button"
                      onClick={resetFilters}
                      className="inline-flex items-center gap-1 rounded-xl border border-white/[0.08] px-2.5 py-1.5 text-[11px] font-semibold text-slate-400 hover:border-rose-500/40 hover:text-rose-300"
                    >
                      <RotateCcw className="h-3 w-3" />
                      <span>{t.filters.reset}</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Collapsible Secondary Filters (Clean by default!) */}
              {mobileFiltersOpen && (
                <div className="flex flex-wrap items-center gap-2 border-t border-white/[0.06] pt-3">
                  <button
                    type="button"
                    onClick={() => setVerifiedOnly(!verifiedOnly)}
                    className={`rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                      verifiedOnly
                        ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-300'
                        : 'border-white/[0.07] bg-slate-950 text-slate-400'
                    }`}
                  >
                    ✓ {t.filters.verifiedOnly}
                  </button>
                  <button
                    type="button"
                    onClick={() => setMenaOnly(!menaOnly)}
                    className={`rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                      menaOnly
                        ? 'border-cyan-500/45 bg-cyan-500/15 text-cyan-300'
                        : 'border-white/[0.07] bg-slate-950 text-slate-400'
                    }`}
                  >
                    {t.filters.menaOnly}
                  </button>

                  <select
                    value={tierFilter}
                    onChange={(e) => setTierFilter(e.target.value as 'all' | VerificationLevel)}
                    className="rounded-xl border border-white/[0.07] bg-slate-950 px-3 py-1.5 text-xs text-slate-200 outline-none"
                  >
                    <option value="all">{isAr ? 'كل مستويات الفحص' : 'All Audit Tiers'}</option>
                    <option value="source-scanned">{isAr ? 'مصدر مفحوص' : 'Source Scanned'}</option>
                    <option value="manifest-scanned">{isAr ? 'مانيفست مفحوص' : 'Manifest Scanned'}</option>
                    <option value="metadata-only">{isAr ? 'بيانات وصفية (U)' : 'Metadata Only (U)'}</option>
                  </select>

                  <select
                    value={gradeFilter}
                    onChange={(e) => setGradeFilter(e.target.value as 'all' | TrustGrade | 'quarantined')}
                    className="rounded-xl border border-white/[0.07] bg-slate-950 px-3 py-1.5 text-xs text-slate-200 outline-none"
                  >
                    <option value="all">{t.filters.allGrades}</option>
                    <option value="A">Grade A (90–100)</option>
                    <option value="B">Grade B (78–89)</option>
                    <option value="C">Grade C (62–77)</option>
                    <option value="D">Grade D (45–61)</option>
                    <option value="U">Grade U (Unaudited)</option>
                    <option value="quarantined">Quarantined (F)</option>
                  </select>

                  <select
                    value={categoryFilter}
                    onChange={(e) => setCategoryFilter(e.target.value)}
                    className="rounded-xl border border-white/[0.07] bg-slate-950 px-3 py-1.5 text-xs text-slate-200 outline-none"
                  >
                    <option value="all">{t.filters.allCategories}</option>
                    {categories.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>

                  <select
                    value={sortBy}
                    onChange={(e) => setSortBy(e.target.value as 'trust' | 'stars')}
                    className="rounded-xl border border-white/[0.07] bg-slate-950 px-3 py-1.5 text-xs text-slate-200 outline-none"
                  >
                    <option value="trust">{t.filters.sortTrust}</option>
                    <option value="stars">{t.filters.sortStars}</option>
                  </select>
                </div>
              )}

              {/* Subtle Results Count + Background Hydration Status */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.05] pt-2.5 text-[11px] text-slate-400">
                <span className="font-mono">
                  {t.filters.resultsCount(filtered.length)} · {t.filters.pageOf(page, totalPages)}
                </span>
                <div className="flex items-center gap-2">
                  {registry && (fullCatalogState === 'loading' || categoryLoading) && (
                    <span className="inline-flex items-center gap-1.5 text-emerald-300">
                      <span className="h-1.5 w-1.5 animate-ping rounded-full bg-emerald-400" />
                      {categoryLoading
                        ? isAr
                          ? `تحميل فئة ${categoryFilter}...`
                          : `Loading ${categoryFilter} shard…`
                        : isAr
                          ? `تحميل باقي الـ ${registry.stats.total.toLocaleString()} في الخلفية...`
                          : `Hydrating full ${registry.stats.total.toLocaleString()} catalog…`}
                    </span>
                  )}
                  {registry && fullCatalogState === 'error' && (
                    <button
                      type="button"
                      onClick={loadFullCatalog}
                      className="text-amber-300 underline hover:text-amber-200"
                    >
                      {isAr ? 'إعادة تحميل كامل الفهرس' : 'Retry full catalog'}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setAutoScanEnabled((v) => !v)}
                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10px] font-semibold transition ${
                      autoScanEnabled
                        ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                        : 'border-white/[0.08] bg-white/[0.02] text-slate-400 hover:text-emerald-300'
                    }`}
                  >
                    <Cpu className="h-3 w-3" />
                    <span>
                      {autoScanEnabled
                        ? isAr
                          ? 'فحص السطور التلقائي: يعمل'
                          : 'Auto Line-Audit: ON'
                        : isAr
                          ? 'تشغيل الوكيل على الصفحة'
                          : 'Run Agent on Page'}
                    </span>
                  </button>
                </div>
              </div>
            </section>

            {/* Clean 3-Zone Card Grid */}
            {!registry && loadError ? (
              <div className="rounded-2xl border border-rose-500/30 bg-rose-950/15 p-10 text-center">
                <p className="text-sm font-bold text-rose-200">
                  {isAr ? 'تعذّر تحميل بيانات الفهرس بسبب بطء الاتصال' : 'Could not load registry data'}
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setLoadError(false);
                    loadFullCatalog();
                  }}
                  className="mt-4 rounded-xl bg-emerald-500 px-5 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-400"
                >
                  {isAr ? 'إعادة المحاولة' : 'Retry'}
                </button>
              </div>
            ) : !registry ? (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
                {[1, 2, 3, 4, 5, 6].map((n) => (
                  <div key={n} className="h-44 animate-pulse rounded-2xl border border-white/[0.05] bg-[#0c111a]" />
                ))}
              </div>
            ) : pagedItems.length === 0 ? (
              <div className="rounded-2xl border border-white/[0.06] bg-[#0c111a] p-12 text-center">
                <p className="text-base font-bold text-slate-200">{t.filters.emptyTitle}</p>
                <p className="mt-1 text-xs text-slate-400">{t.filters.emptySub}</p>
                <button
                  type="button"
                  onClick={resetFilters}
                  className="mt-4 rounded-xl border border-emerald-500/40 bg-emerald-500/12 px-4 py-2 text-xs font-semibold text-emerald-300"
                >
                  {t.filters.reset}
                </button>
              </div>
            ) : (
              <>
                <section className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
                  {pagedItems.map((item) => (
                    <SkillCard
                      key={item.id}
                      item={item}
                      lang={lang}
                      bookmarked={watchlist.includes(item.id)}
                      liveAudit={liveAudits[item.id]}
                      onToggleBookmark={toggleBookmark}
                      onInspect={setSelected}
                    />
                  ))}
                </section>

                {totalPages > 1 && (
                  <nav className="flex items-center justify-center gap-3 pt-2">
                    <button
                      type="button"
                      disabled={page <= 1}
                      onClick={() => {
                        setPage((p) => Math.max(1, p - 1));
                        jumpToResults();
                      }}
                      className="inline-flex items-center gap-1 rounded-xl border border-white/[0.08] bg-[#0c111a] px-4 py-2 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 disabled:opacity-40"
                    >
                      <ChevronLeft className="h-4 w-4 rtl:rotate-180" />
                      {t.filters.prev}
                    </button>
                    <span className="font-mono text-xs text-slate-400">{t.filters.pageOf(page, totalPages)}</span>
                    <button
                      type="button"
                      disabled={page >= totalPages}
                      onClick={() => {
                        setPage((p) => Math.min(totalPages, p + 1));
                        jumpToResults();
                      }}
                      className="inline-flex items-center gap-1 rounded-xl border border-white/[0.08] bg-[#0c111a] px-4 py-2 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 disabled:opacity-40"
                    >
                      {t.filters.next}
                      <ChevronRight className="h-4 w-4 rtl:rotate-180" />
                    </button>
                  </nav>
                )}
              </>
            )}
          </div>
        )}

        {tab === 'advisories' && (
          <AdvisoriesRadarView
            lang={lang}
            initialSection={advisoriesSection}
            onInspectArtifact={inspectArtifactById}
          />
        )}
        {tab === 'scanner' && <LiveScanner lang={lang} />}
        {tab === 'agents' && <AgentsDocs lang={lang} />}
        {tab === 'pricing' && (
          <PricingView
            lang={lang}
            stats={registry?.stats}
            onGoScanner={() => setTab('scanner')}
            onSelectPlan={(plan) => setCheckoutState({ plan })}
          />
        )}
      </main>

      <footer className="mt-16 border-t border-white/[0.06] bg-[#05070b] py-7 pb-20 sm:pb-8">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-4 px-4 text-xs text-slate-400 sm:px-6">
          <div className="flex w-full flex-col items-center justify-between gap-2 sm:flex-row">
            <span>{t.footer.note}</span>
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-400">
              <Terminal className="h-3 w-3 text-emerald-400" />
              npx @skilltrust/cli gate · skilltrust audit --flagged-only
            </span>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-x-4 gap-y-2 border-t border-white/[0.05] pt-4 font-mono text-[11px]" dir="ltr">
            <a href={`${import.meta.env.BASE_URL}api/v1/advisories/osv.json`} target="_blank" rel="noopener noreferrer" className="text-rose-300 hover:underline">
              /advisories/osv.json
            </a>
            <a href={`${import.meta.env.BASE_URL}api/v1/drift-radar.json`} target="_blank" rel="noopener noreferrer" className="text-cyan-300 hover:underline">
              /drift-radar.json
            </a>
            <a href={`${import.meta.env.BASE_URL}api/v1/guardian-status.json`} target="_blank" rel="noopener noreferrer" className="text-emerald-400 hover:underline">
              /guardian-status.json
            </a>
            <a href={`${import.meta.env.BASE_URL}api/v1/transparency.json`} target="_blank" rel="noopener noreferrer" className="hover:text-emerald-300">
              /transparency.json
            </a>
            <a href={`${import.meta.env.BASE_URL}llms.txt`} target="_blank" rel="noopener noreferrer" className="hover:text-emerald-300">
              /llms.txt
            </a>
            <a href={`${import.meta.env.BASE_URL}api/v1/openapi.json`} target="_blank" rel="noopener noreferrer" className="hover:text-cyan-300">
              /openapi.json
            </a>
            <a href={`${import.meta.env.BASE_URL}sitemap.xml`} target="_blank" rel="noopener noreferrer" className="hover:text-cyan-300">
              /sitemap.xml
            </a>
            <a href={`mailto:${CONTACT_EMAIL}`} className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300">
              <Mail className="h-3 w-3" />
              {CONTACT_EMAIL}
            </a>
          </div>
        </div>
      </footer>

      {/* Floating 24/7 Guardian Agent Activity Dock */}
      <GuardianDock
        lang={lang}
        cloudStatus={cloudStatus}
        autoScanEnabled={autoScanEnabled}
        onToggleAutoScan={() => setAutoScanEnabled((v) => !v)}
        audits={liveAudits}
        onOpenAudit={(id) => {
          const found = registry?.items.find((i) => i.id === id);
          if (found) setSelected(found);
        }}
      />

      {selected && (
        <SkillDetailModal
          item={selected}
          lang={lang}
          liveAudit={liveAudits[selected.id]}
          onTriggerLineAudit={triggerLineAudit}
          onClose={() => setSelected(null)}
          onRequestVerified={(repoUrl) => setCheckoutState({ plan: 'publisher', repoUrl })}
        />
      )}

      {authOpen && (
        <AuthModal
          lang={lang}
          user={authUser}
          onAuthChange={handleAuthChange}
          onClose={() => setAuthOpen(false)}
        />
      )}

      {checkoutState && (
        <EmailCheckoutModal
          plan={checkoutState.plan}
          lang={lang}
          initialRepoUrl={checkoutState.repoUrl}
          onClose={() => setCheckoutState(null)}
        />
      )}

      {submitOpen && (
        <SubmitArtifactModal
          lang={lang}
          onClose={() => setSubmitOpen(false)}
          onRequestVerified={(repoUrl) => setCheckoutState({ plan: 'publisher', repoUrl })}
        />
      )}

      {showBackTop && (
        <button
          type="button"
          onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
          aria-label={isAr ? 'العودة للأعلى' : 'Back to top'}
          className="fixed bottom-4 end-4 z-30 flex h-10 w-10 items-center justify-center rounded-full border border-emerald-500/40 bg-[#0b0f17]/95 text-emerald-300 shadow-lg backdrop-blur-xl transition hover:bg-emerald-500 hover:text-slate-950"
        >
          <ArrowUp className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
