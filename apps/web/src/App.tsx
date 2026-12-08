import { useEffect, useMemo, useState } from 'react';
import {
  ArrowUp,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  FileSearch,
  Globe,
  Mail,
  PlusCircle,
  RotateCcw,
  Search,
  Share2,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import type { ArtifactKind, TrustGrade, VerificationLevel } from '@skilltrust/scanner';
import type { Lang, RegistryIndex, RegistryItem } from './types';
import { appBaseUrl } from './types';
import { getCopy } from './i18n';
import { SkillCard } from './components/SkillCard';
import { SkillDetailModal } from './components/SkillDetailModal';
import { LiveScanner } from './components/LiveScanner';
import { AgentsDocs } from './components/AgentsDocs';
import { PricingView } from './components/PricingView';
import { CONTACT_EMAIL, EmailCheckoutModal, type PaidPlanId } from './components/EmailCheckoutModal';
import { SubmitArtifactModal } from './components/SubmitArtifactModal';

type Tab = 'registry' | 'scanner' | 'agents' | 'pricing';
const PAGE_SIZE = 36;

export default function App() {
  const [lang, setLang] = useState<Lang>(() => {
    if (typeof window === 'undefined') return 'en';
    const params = new URLSearchParams(window.location.search);
    if (params.get('lang') === 'ar') return 'ar';
    if (params.get('lang') === 'en') return 'en';
    return navigator.language?.startsWith('ar') ? 'ar' : 'en';
  });

  const [tab, setTab] = useState<Tab>('registry');
  const [registry, setRegistry] = useState<RegistryIndex | null>(null);
  const [fullCatalogState, setFullCatalogState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [loadError, setLoadError] = useState(false);
  const [selected, setSelected] = useState<RegistryItem | null>(null);
  const [checkoutState, setCheckoutState] = useState<{ plan: PaidPlanId; repoUrl?: string } | null>(null);
  const [submitOpen, setSubmitOpen] = useState(false);
  const [siteShared, setSiteShared] = useState(false);
  const [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);
  const [showBackTop, setShowBackTop] = useState(false);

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
  const [heroCopied, setHeroCopied] = useState(false);

  const t = getCopy(lang);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
    if (selected) {
      document.title = `${selected.title} (${selected.trust.grade} · ${selected.trust.score}/100) — SkillTrust`;
    } else {
      document.title =
        lang === 'ar'
          ? 'SkillTrust — أوسع وأوثق فهرس عالمي لمهارات وخوادم MCP وإضافات الذكاء الاصطناعي'
          : 'SkillTrust — The Broadest & Most Trusted Global AI Skills, MCP & Plugins Security Registry';
    }
  }, [lang, selected]);

  const loadFullCatalog = () => {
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
        setFullCatalogState('error');
        setRegistry((prev) => {
          if (!prev) setLoadError(true);
          return prev;
        });
      });
  };

  useEffect(() => {
    let active = true;
    // Stage 1: Instant lightweight bootstrap (~35 KB gzipped -> <300ms on mobile!)
    fetch(`${import.meta.env.BASE_URL}api/v1/bootstrap.json`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((boot: RegistryIndex) => {
        if (!active) return;
        setRegistry((prev) => prev ?? boot);
        setLoadError(false);
        const skillParam = new URLSearchParams(window.location.search).get('skill');
        if (skillParam) {
          const found = boot.items.find((i) => i.id === skillParam);
          if (found) setSelected(found);
        }
      })
      .catch(() => {
        // Fallback directly to full catalog if bootstrap unavailable
      })
      .finally(() => {
        // Stage 2: Hydrate complete 26,000+ catalog silently in background
        if (active) loadFullCatalog();
      });
    return () => {
      active = false;
    };
  }, []);

  const categories = useMemo(() => {
    if (!registry) return [];
    const counts = new Map<string, number>();
    for (const item of registry.items) {
      counts.set(item.category, (counts.get(item.category) || 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .map(([cat]) => cat);
  }, [registry]);

  const filtered = useMemo(() => {
    if (!registry) return [];
    const q = query.trim().toLowerCase();
    const list = registry.items.filter((item) => {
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
  }, [registry, query, kindFilter, tierFilter, gradeFilter, categoryFilter, verifiedOnly, menaOnly, sortBy]);

  useEffect(() => {
    setPage(1);
  }, [query, kindFilter, tierFilter, gradeFilter, categoryFilter, verifiedOnly, menaOnly, sortBy]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const pagedItems = useMemo(
    () => filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE),
    [filtered, page]
  );

  const resetFilters = () => {
    setQuery('');
    setKindFilter('all');
    setTierFilter('all');
    setGradeFilter('all');
    setCategoryFilter('all');
    setVerifiedOnly(false);
    setMenaOnly(false);
    setSortBy('trust');
    setPage(1);
  };

  useEffect(() => {
    const onScroll = () => setShowBackTop(window.scrollY > 700);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const activeFilterCount =
    (kindFilter !== 'all' ? 1 : 0) +
    (tierFilter !== 'all' ? 1 : 0) +
    (gradeFilter !== 'all' ? 1 : 0) +
    (categoryFilter !== 'all' ? 1 : 0) +
    (verifiedOnly ? 1 : 0) +
    (menaOnly ? 1 : 0) +
    (query.trim() ? 1 : 0);

  const jumpToResults = () => {
    document.getElementById('registry-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const mobileTabLabels: Record<Tab, string> =
    lang === 'ar'
      ? { registry: 'الفهرس', scanner: 'الفاحص', agents: 'الوكلاء', pricing: 'الباقات' }
      : { registry: 'Registry', scanner: 'Scanner', agents: 'Agents', pricing: 'Plans' };

  const heroCmd = 'npx skilltrust search postgres --min-score 80 --json';
  const copyHeroCmd = () => {
    navigator.clipboard?.writeText(heroCmd).catch(() => {});
    setHeroCopied(true);
    setTimeout(() => setHeroCopied(false), 1600);
  };

  const shareSite = () => {
    const shareUrl = `${appBaseUrl()}/`;
    const shareTitle = 'SkillTrust — Global AI Agent Skills, MCP & Plugins Security Registry';
    const shareText =
      lang === 'ar'
        ? `اكتشف أكثر من ${registry ? registry.stats.total.toLocaleString() : '26,000'} مهارة وخادم MCP وإضافة ذكاء اصطناعي مفحوصة أمنياً على SkillTrust:`
        : `Explore ${registry ? registry.stats.total.toLocaleString() : '26,000+'} security-audited AI agent skills, MCP servers & plugins on SkillTrust:`;
    if (typeof navigator !== 'undefined' && typeof navigator.share === 'function') {
      navigator.share({ title: shareTitle, text: shareText, url: shareUrl }).catch(() => {});
    } else {
      navigator.clipboard?.writeText(`${shareText} ${shareUrl}`).catch(() => {});
    }
    setSiteShared(true);
    setTimeout(() => setSiteShared(false), 1800);
  };

  return (
    <div className="min-h-screen flex flex-col">
      {/* Sticky Top Navbar */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#07090e]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <button
            type="button"
            onClick={() => setTab('registry')}
            className="flex items-center gap-2.5 text-start"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-400 shadow-[0_0_20px_-4px_rgba(16,185,129,0.5)]">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <span className="text-base font-extrabold tracking-tight text-white">SkillTrust</span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                  v2.1
                </span>
              </div>
              <p className="hidden text-[11px] text-slate-400 sm:block">{t.brandSub}</p>
            </div>
          </button>

          <nav className="hidden items-center gap-1 rounded-xl border border-slate-800/90 bg-slate-950/70 p-1 md:flex">
            {(['registry', 'scanner', 'agents', 'pricing'] as Tab[]).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                  tab === key
                    ? 'bg-emerald-500/15 text-emerald-300 shadow-inner'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {t.nav[key]}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-1.5 sm:gap-2">
            <button
              type="button"
              onClick={() => setSubmitOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/12 px-2.5 py-1.5 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20"
            >
              <PlusCircle className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{lang === 'ar' ? 'أضف أداة' : 'Submit'}</span>
            </button>
            <a
              href={`${import.meta.env.BASE_URL}llms.txt`}
              target="_blank"
              rel="noopener noreferrer"
              dir="ltr"
              className="hidden rounded-lg border border-slate-800 bg-slate-900/80 px-2.5 py-1.5 font-mono text-[11px] text-slate-400 transition hover:border-cyan-500/40 hover:text-cyan-300 sm:inline-flex"
            >
              /llms.txt
            </a>
            <button
              type="button"
              onClick={() => setLang(lang === 'en' ? 'ar' : 'en')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/50 hover:text-emerald-300 sm:px-3"
            >
              <Globe className="h-3.5 w-3.5 text-emerald-400" />
              <span>{lang === 'en' ? 'العربية' : 'EN'}</span>
            </button>
          </div>
        </div>

        {/* Crisp 4-column mobile nav — zero clipped labels on 360px+ screens */}
        <div className="grid grid-cols-4 gap-1 border-t border-slate-800/60 px-3 py-1.5 md:hidden">
          {(['registry', 'scanner', 'agents', 'pricing'] as Tab[]).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded-lg py-2 text-center text-[11px] font-semibold transition ${
                tab === key
                  ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/35'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {mobileTabLabels[key]}
            </button>
          ))}
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6">
        {tab === 'registry' && (
          <div className="space-y-8">
            {/* Hero */}
            <section className="relative overflow-hidden rounded-3xl border border-slate-800/90 bg-gradient-to-b from-[#0e1522]/90 to-[#090d16]/90 p-6 sm:p-10">
              <div className="mx-auto max-w-3xl text-center">
                <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1 text-xs font-medium text-emerald-300">
                  <Shield className="h-3.5 w-3.5" />
                  <span>{t.hero.eyebrow}</span>
                </div>

                <h1 className="mt-4 text-3xl font-extrabold tracking-tight text-white sm:text-5xl sm:leading-[1.12]">
                  {t.hero.title}
                </h1>
                <p className="mt-4 text-sm leading-relaxed text-slate-300 sm:text-base">{t.hero.subtitle}</p>

                <div className="mx-auto mt-6 flex max-w-xl items-center justify-between gap-2 rounded-xl border border-slate-700/80 bg-slate-950/90 px-4 py-2.5 shadow-inner">
                  <div className="flex min-w-0 items-center gap-2" dir="ltr">
                    <Terminal className="h-4 w-4 shrink-0 text-emerald-400" />
                    <code className="truncate font-mono text-xs text-slate-200">{heroCmd}</code>
                  </div>
                  <button
                    type="button"
                    onClick={copyHeroCmd}
                    className="shrink-0 rounded-lg bg-slate-800 px-2.5 py-1 text-xs font-medium text-emerald-300 transition hover:bg-slate-700"
                  >
                    {heroCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  </button>
                </div>

                <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
                  <button
                    type="button"
                    onClick={() => setTab('scanner')}
                    className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
                  >
                    <Sparkles className="h-4 w-4" />
                    {t.hero.ctaScan}
                  </button>
                  <button
                    type="button"
                    onClick={() => setSubmitOpen(true)}
                    className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/12 px-5 py-2.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/20"
                  >
                    <PlusCircle className="h-4 w-4" />
                    {lang === 'ar' ? 'أضف مهارتك أو خادمك مجاناً' : 'Submit Skill / MCP Free'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setTab('agents')}
                    className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-5 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-300"
                  >
                    <Terminal className="h-4 w-4" />
                    {t.hero.ctaAgents}
                  </button>
                  <button
                    type="button"
                    onClick={shareSite}
                    className="inline-flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-950 px-4 py-2.5 text-xs font-semibold text-slate-300 transition hover:border-slate-600 hover:text-white"
                  >
                    {siteShared ? <Check className="h-4 w-4 text-emerald-400" /> : <Share2 className="h-4 w-4" />}
                    <span>{siteShared ? (lang === 'ar' ? 'تم النسخ' : 'Shared') : lang === 'ar' ? 'مشاركة' : 'Share'}</span>
                  </button>
                </div>
              </div>

              {registry && (
                <>
                  {/* Interactive Stat Cards — tap any card to filter immediately */}
                  <div className="mt-6 grid grid-cols-2 gap-2.5 border-t border-slate-800/80 pt-5 sm:mt-8 sm:grid-cols-3 sm:gap-3 sm:pt-6 lg:grid-cols-5">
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
                        label: t.stats.mcps,
                        value: registry.stats.mcps.toLocaleString(),
                        accent: 'text-cyan-400',
                        onClick: () => {
                          setKindFilter('mcp');
                          jumpToResults();
                        },
                      },
                      {
                        label: t.stats.skills,
                        value: registry.stats.skills.toLocaleString(),
                        accent: 'text-emerald-400',
                        onClick: () => {
                          setKindFilter('skill');
                          jumpToResults();
                        },
                      },
                      {
                        label: t.stats.plugins,
                        value: registry.stats.plugins.toLocaleString(),
                        accent: 'text-indigo-400',
                        onClick: () => {
                          setKindFilter('plugin');
                          jumpToResults();
                        },
                      },
                      {
                        label: lang === 'ar' ? 'مصدر مفحوص فعلياً' : 'Source Scanned',
                        value: (registry.stats.verificationBreakdown?.sourceScanned ?? 0).toLocaleString(),
                        accent: 'text-amber-300',
                        onClick: () => {
                          setTierFilter('source-scanned');
                          jumpToResults();
                        },
                      },
                    ].map((s) => (
                      <button
                        key={s.label}
                        type="button"
                        onClick={s.onClick}
                        className="rounded-xl border border-slate-800/70 bg-slate-950/60 px-3 py-3 text-center transition hover:border-emerald-500/40 hover:bg-slate-900/70"
                      >
                        <div dir="ltr" className={`font-mono text-xl font-extrabold sm:text-2xl ${s.accent}`}>
                          {s.value}
                        </div>
                        <div className="mt-0.5 text-[11px] font-medium text-slate-400">{s.label}</div>
                      </button>
                    ))}
                  </div>

                  {/* Honest Verification Transparency Strip + Visual Coverage Bar */}
                  {registry.stats.verificationBreakdown && (() => {
                    const vb = registry.stats.verificationBreakdown;
                    const tot = Math.max(1, registry.stats.total);
                    const pSrc = (vb.sourceScanned / tot) * 100;
                    const pMan = (vb.manifestScanned / tot) * 100;
                    const pMeta = (vb.metadataOnly / tot) * 100;
                    return (
                      <div className="mt-4 space-y-2.5 rounded-xl border border-slate-800/80 bg-slate-950/80 px-4 py-3 text-[11px]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                            <span className="font-semibold text-slate-300">
                              {lang === 'ar' ? 'شفافية مستويات الفحص:' : 'Verification Coverage:'}
                            </span>
                            <button
                              type="button"
                              onClick={() => {
                                setTierFilter(tierFilter === 'source-scanned' ? 'all' : 'source-scanned');
                                jumpToResults();
                              }}
                              className="inline-flex items-center gap-1.5 font-mono text-emerald-300 hover:underline"
                            >
                              <span className="h-2 w-2 rounded-full bg-emerald-400" />
                              {lang === 'ar' ? 'مصدر مفحوص' : 'Source Scanned'}: {vb.sourceScanned.toLocaleString()} ({pSrc.toFixed(1)}%)
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setTierFilter(tierFilter === 'manifest-scanned' ? 'all' : 'manifest-scanned');
                                jumpToResults();
                              }}
                              className="inline-flex items-center gap-1.5 font-mono text-cyan-300 hover:underline"
                            >
                              <span className="h-2 w-2 rounded-full bg-cyan-400" />
                              {lang === 'ar' ? 'مانيفست مفحوص' : 'Manifest'}: {vb.manifestScanned.toLocaleString()} ({pMan.toFixed(1)}%)
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setTierFilter(tierFilter === 'metadata-only' ? 'all' : 'metadata-only');
                                jumpToResults();
                              }}
                              className="inline-flex items-center gap-1.5 font-mono text-slate-400 hover:underline"
                            >
                              <span className="h-2 w-2 rounded-full bg-slate-600" />
                              {lang === 'ar' ? 'بيانات وصفية (U)' : 'Metadata Only (U)'}: {vb.metadataOnly.toLocaleString()}
                            </button>
                            <span className="font-mono text-rose-300">
                              {lang === 'ar' ? 'محجوب أمنياً' : 'Quarantined'}: {registry.stats.quarantined}
                            </span>
                          </div>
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
                        <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-slate-800/90">
                          <div className="bg-emerald-400 transition-all duration-500" style={{ width: `${Math.max(1.5, pSrc)}%` }} />
                          <div className="bg-cyan-400/80 transition-all duration-500" style={{ width: `${pMan}%` }} />
                          <div className="bg-slate-600/70 transition-all duration-500" style={{ width: `${pMeta}%` }} />
                        </div>
                      </div>
                    );
                  })()}
                </>
              )}
            </section>

            {/* Filter & Search Toolbar (Mobile-first collapsible advanced filters) */}
            <section id="registry-results" className="scroll-mt-24 space-y-3 rounded-2xl border border-slate-800/90 bg-[#0d111a]/90 p-3.5 sm:p-4">
              <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center">
                <div className="flex items-center gap-2 flex-1">
                  <div className="relative flex-1">
                    <Search className="pointer-events-none absolute top-1/2 start-3.5 h-4 w-4 -translate-y-1/2 text-slate-500" />
                    <input
                      type="text"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder={t.filters.searchPlaceholder}
                      className="w-full rounded-xl border border-slate-800 bg-slate-950 py-2.5 ps-10 pe-9 text-xs text-slate-100 placeholder:text-slate-500 outline-none focus:border-emerald-500/60"
                    />
                    {query && (
                      <button
                        type="button"
                        onClick={() => setQuery('')}
                        aria-label="Clear search"
                        className="absolute top-1/2 end-2.5 -translate-y-1/2 rounded-md p-1 text-slate-400 hover:text-white"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>

                  {/* Mobile Filters Toggle */}
                  <button
                    type="button"
                    onClick={() => setMobileFiltersOpen((v) => !v)}
                    className={`inline-flex shrink-0 items-center gap-1.5 rounded-xl border px-3 py-2.5 text-xs font-semibold transition lg:hidden ${
                      mobileFiltersOpen || activeFilterCount > 0
                        ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                        : 'border-slate-800 bg-slate-950 text-slate-300'
                    }`}
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5" />
                    <span>{lang === 'ar' ? 'فلاتر' : 'Filters'}</span>
                    {activeFilterCount > 0 && (
                      <span className="rounded-full bg-emerald-400 px-1.5 py-0.2 font-mono text-[10px] font-bold text-slate-950">
                        {activeFilterCount}
                      </span>
                    )}
                  </button>
                </div>

                <div className={`${mobileFiltersOpen ? 'flex' : 'hidden'} flex-wrap items-center gap-2 lg:flex`}>
                  <button
                    type="button"
                    onClick={() => setTierFilter(tierFilter === 'source-scanned' ? 'all' : 'source-scanned')}
                    className={`inline-flex items-center gap-1 rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                      tierFilter === 'source-scanned'
                        ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                        : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <FileSearch className="h-3.5 w-3.5" />
                    <span>{lang === 'ar' ? 'مصدر مفحوص' : 'Source Scanned'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setVerifiedOnly(!verifiedOnly)}
                    className={`rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                      verifiedOnly
                        ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                        : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    ✓ {t.filters.verifiedOnly}
                  </button>
                  <button
                    type="button"
                    onClick={() => setMenaOnly(!menaOnly)}
                    className={`rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                      menaOnly
                        ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-300'
                        : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {t.filters.menaOnly}
                  </button>

                  <select
                    value={tierFilter}
                    onChange={(e) => setTierFilter(e.target.value as 'all' | VerificationLevel)}
                    className="rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-200 outline-none"
                  >
                    <option value="all">{lang === 'ar' ? 'كل مستويات الفحص' : 'All Audit Tiers'}</option>
                    <option value="source-scanned">{lang === 'ar' ? 'مصدر مفحوص فقط' : 'Source Scanned'}</option>
                    <option value="manifest-scanned">{lang === 'ar' ? 'مانيفست مفحوص' : 'Manifest Scanned'}</option>
                    <option value="metadata-only">{lang === 'ar' ? 'بيانات وصفية فقط (U)' : 'Metadata Only (U)'}</option>
                  </select>

                  <select
                    value={gradeFilter}
                    onChange={(e) => setGradeFilter(e.target.value as 'all' | TrustGrade | 'quarantined')}
                    className="rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-200 outline-none"
                  >
                    <option value="all">{t.filters.allGrades}</option>
                    <option value="A">Grade A (90–100)</option>
                    <option value="B">Grade B (78–89)</option>
                    <option value="C">Grade C (62–77)</option>
                    <option value="D">Grade D (45–61)</option>
                    <option value="U">Grade U (Unaudited Metadata)</option>
                    <option value="quarantined">Quarantined (F)</option>
                  </select>

                  <select
                    value={categoryFilter}
                    onChange={(e) => setCategoryFilter(e.target.value)}
                    className="rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-200 outline-none"
                  >
                    <option value="all">{t.filters.allCategories}</option>
                    {categories.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>

                  <div className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-300">
                    <SlidersHorizontal className="h-3.5 w-3.5 text-slate-500" />
                    <select
                      value={sortBy}
                      onChange={(e) => setSortBy(e.target.value as 'trust' | 'stars')}
                      className="bg-transparent text-xs font-medium text-slate-200 outline-none"
                    >
                      <option value="trust" className="bg-slate-900">
                        {t.filters.sortTrust}
                      </option>
                      <option value="stars" className="bg-slate-900">
                        {t.filters.sortStars}
                      </option>
                    </select>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/70 pt-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(['all', 'skill', 'mcp', 'plugin'] as const).map((k) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setKindFilter(k)}
                      className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition sm:px-3 ${
                        kindFilter === k
                          ? 'bg-slate-800 text-white'
                          : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                      }`}
                    >
                      {t.filters[k]}
                    </button>
                  ))}
                  {activeFilterCount > 0 && (
                    <button
                      type="button"
                      onClick={resetFilters}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 px-2.5 py-1.5 text-[11px] font-semibold text-slate-300 hover:border-rose-500/40 hover:text-rose-300"
                    >
                      <RotateCcw className="h-3 w-3" />
                      <span>{t.filters.reset}</span>
                    </button>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-slate-400">
                    {t.filters.resultsCount(filtered.length)} · {t.filters.pageOf(page, totalPages)}
                  </span>
                  {registry && fullCatalogState === 'loading' && (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[10px] font-medium text-emerald-300">
                      <span className="h-1.5 w-1.5 animate-ping rounded-full bg-emerald-400" />
                      {lang === 'ar'
                        ? `جارٍ تحميل كامل الفهرس (${registry.stats.total.toLocaleString()})...`
                        : `Syncing full ${registry.stats.total.toLocaleString()} catalog…`}
                    </span>
                  )}
                  {registry && fullCatalogState === 'error' && (
                    <button
                      type="button"
                      onClick={loadFullCatalog}
                      className="rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-[10px] font-semibold text-amber-300 hover:bg-amber-500/20"
                    >
                      {lang === 'ar' ? 'إعادة تحميل كامل الفهرس' : 'Retry full catalog'}
                    </button>
                  )}
                </div>
              </div>
            </section>

            {/* Paginated Registry Grid */}
            {!registry && loadError ? (
              <div className="rounded-2xl border border-rose-500/35 bg-rose-950/15 p-10 text-center">
                <p className="text-base font-bold text-rose-200">
                  {lang === 'ar' ? 'تعذّر تحميل بيانات الفهرس بسبب بطء الاتصال' : 'Could not load registry data'}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  {lang === 'ar'
                    ? 'تحقق من اتصال الإنترنت ثم اضغط إعادة المحاولة.'
                    : 'Please check your connection and try again.'}
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setLoadError(false);
                    loadFullCatalog();
                  }}
                  className="mt-4 rounded-xl bg-emerald-500 px-5 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-400"
                >
                  {lang === 'ar' ? 'إعادة المحاولة' : 'Retry'}
                </button>
              </div>
            ) : !registry ? (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
                {[1, 2, 3, 4, 5, 6].map((n) => (
                  <div key={n} className="h-52 animate-pulse rounded-2xl border border-slate-800 bg-[#0d111a]" />
                ))}
              </div>
            ) : pagedItems.length === 0 ? (
              <div className="rounded-2xl border border-slate-800 bg-[#0d111a] p-12 text-center">
                <p className="text-base font-bold text-slate-200">{t.filters.emptyTitle}</p>
                <p className="mt-1 text-xs text-slate-400">{t.filters.emptySub}</p>
                <button
                  type="button"
                  onClick={resetFilters}
                  className="mt-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
                >
                  {t.filters.reset}
                </button>
              </div>
            ) : (
              <>
                <section className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
                  {pagedItems.map((item) => (
                    <SkillCard key={item.id} item={item} lang={lang} onInspect={setSelected} />
                  ))}
                </section>

                {totalPages > 1 && (
                  <nav className="flex items-center justify-center gap-3 pt-2">
                    <button
                      type="button"
                      disabled={page <= 1}
                      onClick={() => {
                        setPage((p) => Math.max(1, p - 1));
                        window.scrollTo({ top: 320, behavior: 'smooth' });
                      }}
                      className="inline-flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 disabled:cursor-not-allowed disabled:opacity-40"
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
                        window.scrollTo({ top: 320, behavior: 'smooth' });
                      }}
                      className="inline-flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 disabled:cursor-not-allowed disabled:opacity-40"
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

      <footer className="mt-16 border-t border-slate-800/80 bg-[#05070b] py-7">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-4 px-4 text-xs text-slate-500 sm:px-6">
          <div className="flex w-full flex-col items-center justify-between gap-2 sm:flex-row">
            <span>{t.footer.note}</span>
            <span className="font-mono text-[11px] text-slate-500">{t.footer.builtWith}</span>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-x-4 gap-y-2 border-t border-slate-800/60 pt-4 font-mono text-[11px]" dir="ltr">
            <a href={`${import.meta.env.BASE_URL}llms.txt`} target="_blank" rel="noopener noreferrer" className="hover:text-emerald-300">
              /llms.txt
            </a>
            <a href={`${import.meta.env.BASE_URL}llms-full.txt`} target="_blank" rel="noopener noreferrer" className="hover:text-emerald-300">
              /llms-full.txt
            </a>
            <a href={`${import.meta.env.BASE_URL}api/v1/transparency.json`} target="_blank" rel="noopener noreferrer" className="hover:text-emerald-300">
              /transparency.json
            </a>
            <a href={`${import.meta.env.BASE_URL}api/v1/openapi.json`} target="_blank" rel="noopener noreferrer" className="hover:text-cyan-300">
              /openapi.json
            </a>
            <a href={`${import.meta.env.BASE_URL}sitemap.xml`} target="_blank" rel="noopener noreferrer" className="hover:text-cyan-300">
              /sitemap.xml
            </a>
            <a href={`${import.meta.env.BASE_URL}feed.xml`} target="_blank" rel="noopener noreferrer" className="hover:text-amber-300">
              /feed.xml
            </a>
            <a href={`mailto:${CONTACT_EMAIL}`} className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300">
              <Mail className="h-3 w-3" />
              {CONTACT_EMAIL}
            </a>
          </div>
        </div>
      </footer>

      {selected && (
        <SkillDetailModal
          item={selected}
          lang={lang}
          onClose={() => setSelected(null)}
          onRequestVerified={(repoUrl) => setCheckoutState({ plan: 'publisher', repoUrl })}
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
          aria-label={lang === 'ar' ? 'العودة للأعلى' : 'Back to top'}
          className="fixed bottom-5 end-5 z-30 flex h-11 w-11 items-center justify-center rounded-full border border-emerald-500/45 bg-slate-950/90 text-emerald-300 shadow-lg backdrop-blur-md transition hover:bg-emerald-500 hover:text-slate-950"
        >
          <ArrowUp className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
