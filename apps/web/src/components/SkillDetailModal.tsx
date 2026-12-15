import { useEffect, useMemo, useState } from 'react';
import {
  Award,
  Check,
  Code2,
  Copy,
  Cpu,
  ExternalLink,
  Fingerprint,
  Flag,
  Lock,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
} from 'lucide-react';
import { renderTrustBadgeSvg } from '@skilltrust/scanner';
import type { Lang, RegistryDetail, RegistryItem } from '../types';
import { appBaseUrl, safeHttpsUrl } from '../types';
import { getCopy } from '../i18n';
import { FindingsList, PillarBars, ScoreRing, VerificationTierBadge, VerifiedBadge } from './TrustVisuals';
import { CONTACT_EMAIL } from './EmailCheckoutModal';
import { LineAuditViewer, type LiveAgentAuditEntry } from './LineAuditViewer';

const shardCache = new Map<string, Record<string, RegistryDetail>>();

async function fetchDetailFromShard(item: RegistryItem): Promise<RegistryDetail | null> {
  const cached = shardCache.get(item.shard);
  if (cached && cached[item.id]) return cached[item.id];
  try {
    const res = await fetch(`${import.meta.env.BASE_URL}api/v1/shards/${encodeURIComponent(item.shard)}.json`);
    if (!res.ok) return null;
    const map = (await res.json()) as Record<string, RegistryDetail>;
    shardCache.set(item.shard, map);
    return map[item.id] ?? null;
  } catch {
    return null;
  }
}

type ModalTab = 'overview' | 'lines' | 'install';

interface Props {
  item: RegistryItem;
  lang: Lang;
  liveAudit?: LiveAgentAuditEntry;
  onTriggerLineAudit: (item: RegistryItem, detail?: RegistryDetail | null) => void;
  onClose: () => void;
  onRequestVerified?: (repoUrl: string) => void;
}

export function SkillDetailModal({
  item,
  lang,
  liveAudit,
  onTriggerLineAudit,
  onClose,
  onRequestVerified,
}: Props) {
  const [detail, setDetail] = useState<RegistryDetail | null>(null);
  const [modalTab, setModalTab] = useState<ModalTab>('overview');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const t = getCopy(lang).detail;
  const isAr = lang === 'ar';

  useEffect(() => {
    let active = true;
    fetchDetailFromShard(item).then((data) => {
      if (!active) return;
      if (data) setDetail(data);
      // Automatically queue the background Guardian Agent line-by-line audit on open!
      if (!liveAudit) {
        onTriggerLineAudit(item, data);
      }
    });

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      active = false;
      window.removeEventListener('keydown', onKey);
    };
  }, [item, onClose]);

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const liveReport = liveAudit?.status === 'done' ? liveAudit.audit?.report : undefined;
  const effectiveScore = liveReport ? liveReport.score : item.trust.score;
  const effectiveGrade = liveReport ? liveReport.grade : item.trust.grade;
  const effectiveStars = liveReport ? liveReport.stars : item.trust.stars;
  const effectiveRep = liveReport ? liveReport.reputationScore : item.trust.reputationScore;
  const quarantined = liveReport ? liveReport.quarantined : item.trust.quarantined;
  const effectiveTier = liveReport ? 'source-scanned' : item.verificationLevel;
  const effectiveFindings = liveReport ? liveReport.findings : detail?.findings;
  const effectivePillars = liveReport ? liveReport.pillars : detail?.trust.pillars;
  const effectiveCaps = liveReport ? liveReport.capabilities : detail?.capabilities;

  const safeRepo = safeHttpsUrl(item.repoUrl);
  const origin = appBaseUrl();
  const fullSha = liveAudit?.audit?.sha256 || detail?.trust.sha256 || item.trust.sha256;

  const badgeDataUri = useMemo(() => {
    const svg = renderTrustBadgeSvg(effectiveScore, effectiveGrade, effectiveStars, quarantined);
    return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
  }, [effectiveScore, effectiveGrade, effectiveStars, quarantined]);

  const encodedId = encodeURIComponent(item.id);
  const badgeColor = quarantined
    ? 'dc2626'
    : effectiveGrade === 'A'
      ? '10b981'
      : effectiveGrade === 'B'
        ? '22c55e'
        : effectiveGrade === 'C'
          ? 'f59e0b'
          : effectiveGrade === 'U'
            ? '475569'
            : 'f97316';
  const liveBadgeShardUrl = `${origin}/api/v1/badge-shards/${encodeURIComponent(item.shard)}.json`;
  const dynamicBadgeUrl = `https://img.shields.io/badge/dynamic/json?url=${encodeURIComponent(
    liveBadgeShardUrl
  )}&query=${encodeURIComponent(`$["${item.id}"]`)}&label=SkillTrust&color=${badgeColor}`;
  const badgeMarkdown = item.featured
    ? `[![SkillTrust Security](${origin}/api/v1/badges/${encodedId}.svg)](${origin}/?skill=${encodedId})`
    : `[![SkillTrust Security](${dynamicBadgeUrl})](${origin}/?skill=${encodedId})`;

  const curlEndpoint = `curl -sS ${origin}/api/v1/shards/${encodeURIComponent(item.shard)}.json | jq '.["${item.id}"].trust'`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-2.5 backdrop-blur-md sm:p-6"
      onClick={onClose}
    >
      <div
        className="relative flex max-h-[92vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-white/[0.08] bg-[#0a0e17] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Clean Header */}
        <div className="flex items-start justify-between gap-4 border-b border-white/[0.06] bg-slate-950/60 px-5 py-4 sm:px-6">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-md bg-white/[0.06] px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-cyan-300">
                {item.kind === 'skill' ? 'SKILL.md' : item.kind.toUpperCase()}
              </span>
              <VerificationTierBadge level={effectiveTier} lang={lang} />
              {quarantined ? (
                <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/20 px-2 py-0.5 text-[10px] font-bold text-rose-200">
                  <Lock className="h-3 w-3" />
                  QUARANTINED
                </span>
              ) : (
                <VerifiedBadge verified={item.trust.verified} flagged={false} lang={lang} />
              )}
            </div>
            <h2 className="mt-2 truncate text-lg font-bold text-white sm:text-xl">
              {isAr && item.titleAr ? item.titleAr : item.title}
            </h2>
            <p className="mt-0.5 line-clamp-2 text-xs text-slate-400">{item.description}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-2 text-slate-400 transition hover:bg-white/[0.06] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Clean 3-Tab Switcher */}
        <div className="grid grid-cols-3 gap-1 border-b border-white/[0.06] bg-slate-950/40 px-4 py-2 sm:px-6">
          {(
            [
              { key: 'overview', icon: ShieldCheck, label: isAr ? 'الملخص والقدرات' : 'Overview & Audit' },
              {
                key: 'lines',
                icon: Code2,
                label:
                  liveAudit?.status === 'done' && liveAudit.audit
                    ? isAr
                      ? `السطور (${liveAudit.audit.totalLines})`
                      : `Line Audit (${liveAudit.audit.totalLines})`
                    : isAr
                      ? 'فحص السطور (الوكيل)'
                      : 'Line-by-Line Agent',
              },
              { key: 'install', icon: Terminal, label: isAr ? 'التثبيت والمشاركة' : 'Install & Share' },
            ] as const
          ).map((tb) => {
            const Icon = tb.icon;
            return (
              <button
                key={tb.key}
                type="button"
                onClick={() => setModalTab(tb.key)}
                className={`inline-flex items-center justify-center gap-1.5 rounded-xl py-2 text-xs font-semibold transition ${
                  modalTab === tb.key
                    ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/35'
                    : 'text-slate-400 hover:bg-white/[0.03] hover:text-slate-200'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span className="truncate">{tb.label}</span>
              </button>
            );
          })}
        </div>

        {/* Tab Body */}
        <div className="overflow-y-auto p-5 sm:p-6 space-y-5">
          {quarantined && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-rose-200">
              <div className="flex items-center gap-2 text-xs font-bold">
                <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
                <span>{t.quarantineBannerTitle}</span>
              </div>
              <p className="mt-1 text-xs leading-relaxed opacity-90">{t.quarantineBannerBody}</p>
            </div>
          )}

          {modalTab === 'overview' && (
            <>
              <div className="grid grid-cols-1 gap-5 md:grid-cols-12">
                <div className="flex flex-col gap-3 md:col-span-4">
                  <ScoreRing
                    score={effectiveScore}
                    grade={effectiveGrade}
                    stars={effectiveStars}
                    reputationScore={effectiveRep}
                    lang={lang}
                  />
                  {safeRepo && (
                    <a
                      href={safeRepo}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/[0.08] bg-slate-900/80 px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      {t.openGithub}
                    </a>
                  )}
                  <button
                    type="button"
                    onClick={() => setModalTab('lines')}
                    className="inline-flex items-center justify-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20"
                  >
                    <Code2 className="h-3.5 w-3.5" />
                    <span>{isAr ? 'فتح الفحص سطر بسطر' : 'Open Line-by-Line Code'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => copyText('badge-quick', badgeMarkdown)}
                    className="inline-flex items-center justify-center gap-2 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-2 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/20"
                  >
                    {copiedKey === 'badge-quick' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Award className="h-3.5 w-3.5" />}
                    <span>
                      {copiedKey === 'badge-quick'
                        ? isAr
                          ? 'تم نسخ شارة الثقة (Markdown)'
                          : 'Copied Trust Badge!'
                        : isAr
                          ? 'نسخ شارة الثقة (Markdown)'
                          : 'Copy Trust Badge (MD)'}
                    </span>
                  </button>
                </div>

                <div className="md:col-span-8">
                  <h3 className="mb-3 text-xs font-bold uppercase tracking-wider text-slate-400">{t.pillarsTitle}</h3>
                  {effectivePillars ? (
                    <PillarBars pillars={effectivePillars} lang={lang} />
                  ) : (
                    <div className="space-y-2.5">
                      {[1, 2, 3, 4].map((n) => (
                        <div key={n} className="h-14 animate-pulse rounded-xl bg-slate-900/70" />
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {effectiveCaps && (
                <div className="rounded-xl border border-white/[0.07] bg-slate-950/60 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-xs font-bold text-slate-200">
                      <Cpu className="h-4 w-4 text-cyan-400" />
                      {isAr ? 'ماذا تفعل هذه الأداة فعلياً؟' : 'What Does This Tool Actually Do?'}
                    </span>
                    {detail?.filesScanned && detail.filesScanned.length > 0 && (
                      <span dir="ltr" className="font-mono text-[10px] text-emerald-300">
                        Files: {detail.filesScanned.join(', ')}
                      </span>
                    )}
                  </div>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-5 text-xs">
                    {[
                      { k: isAr ? 'الطرفية (Shell)' : 'Shell Exec', v: effectiveCaps.shellExec },
                      { k: isAr ? 'قراءة ملفات' : 'FS Read', v: effectiveCaps.filesystemRead },
                      { k: isAr ? 'كتابة ملفات' : 'FS Write', v: effectiveCaps.filesystemWrite },
                      { k: isAr ? 'اتصال شبكة' : 'Network', v: effectiveCaps.networkAccess },
                      { k: isAr ? 'أسرار/بيئة' : 'Secrets/Env', v: effectiveCaps.secretAccess },
                    ].map((cap) => (
                      <div
                        key={cap.k}
                        className={`rounded-lg border px-2.5 py-2 text-center ${
                          cap.v
                            ? 'border-amber-500/35 bg-amber-500/10 text-amber-200'
                            : 'border-white/[0.06] bg-slate-900/50 text-slate-400'
                        }`}
                      >
                        <div className="text-[10px]">{cap.k}</div>
                        <div className="mt-0.5 font-mono text-[11px] font-bold">
                          {cap.v ? (isAr ? 'نعم' : 'YES') : isAr ? 'لا' : 'No'}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <h3 className="mb-3 text-xs font-bold uppercase tracking-wider text-slate-400">{t.findingsTitle}</h3>
                {effectiveFindings ? (
                  <FindingsList findings={effectiveFindings} lang={lang} />
                ) : (
                  <div className="h-14 animate-pulse rounded-xl bg-slate-900/70" />
                )}
              </div>
            </>
          )}

          {modalTab === 'lines' && (
            <LineAuditViewer
              lang={lang}
              entry={liveAudit}
              onRunAudit={() => onTriggerLineAudit(item, detail)}
            />
          )}

          {modalTab === 'install' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-xl border border-white/[0.07] bg-slate-950/70 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                      <Fingerprint className="h-4 w-4 text-indigo-400" />
                      {t.shaTitle}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText('sha', fullSha)}
                      className="text-emerald-400 hover:text-emerald-300"
                    >
                      {copiedKey === 'sha' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  <code dir="ltr" className="mt-2 block break-all font-mono text-[11px] text-indigo-300">
                    {fullSha}
                  </code>
                </div>

                <div className="rounded-xl border border-white/[0.07] bg-slate-950/70 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                      <Terminal className="h-4 w-4 text-emerald-400" />
                      {t.terminalTitle}
                    </span>
                    {item.installCmd && !quarantined && (
                      <button
                        type="button"
                        onClick={() => copyText('cli', item.installCmd!)}
                        className="text-emerald-400 hover:text-emerald-300"
                      >
                        {copiedKey === 'cli' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    )}
                  </div>
                  {quarantined || !item.installCmd ? (
                    <p className="mt-2 text-xs text-amber-300">
                      {quarantined
                        ? isAr
                          ? 'التثبيت محجوب أمنياً بسبب مخاطر حرجة.'
                          : 'Install blocked — payload quarantined.'
                        : isAr
                          ? 'فحص المصدر مطلوب عبر `skilltrust audit` قبل التثبيت.'
                          : 'Run `skilltrust audit <url>` before installing.'}
                    </p>
                  ) : (
                    <code dir="ltr" className="mt-2 block overflow-x-auto font-mono text-xs text-emerald-300">
                      $ {item.installCmd}
                    </code>
                  )}
                  <code dir="ltr" className="mt-1.5 block overflow-x-auto font-mono text-[10px] text-slate-500">
                    $ {curlEndpoint}
                  </code>
                </div>
              </div>

              <div className="rounded-xl border border-white/[0.07] bg-slate-950/60 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="inline-flex items-center gap-1.5 text-xs font-bold text-slate-200">
                      <Award className="h-4 w-4 text-amber-400" />
                      {t.badgeTitle}
                    </div>
                    <p className="mt-0.5 text-[11px] text-slate-400">{t.badgeHint}</p>
                  </div>
                  <img src={badgeDataUri} alt="SkillTrust Security Badge" className="h-6" />
                </div>
                <div className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-black/40 px-3 py-2">
                  <code dir="ltr" className="truncate font-mono text-[11px] text-slate-300">
                    {badgeMarkdown}
                  </code>
                  <button
                    type="button"
                    onClick={() => copyText('badge', badgeMarkdown)}
                    className="shrink-0 rounded-md bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-emerald-300 hover:bg-slate-700"
                  >
                    {copiedKey === 'badge' ? '✓' : 'Copy'}
                  </button>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] pt-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => copyText('share', `${origin}/?skill=${encodedId}`)}
                      className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-slate-900 px-2.5 py-1.5 text-[11px] font-medium text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300"
                    >
                      <Share2 className="h-3 w-3" />
                      <span>{copiedKey === 'share' ? (isAr ? 'تم النسخ' : 'Copied') : isAr ? 'نسخ الرابط' : 'Copy Link'}</span>
                    </button>
                    <a
                      href={`https://t.me/share/url?url=${encodeURIComponent(`${origin}/?skill=${encodedId}`)}&text=${encodeURIComponent(
                        `SkillTrust Audit: ${item.title} — Grade ${effectiveGrade} (${effectiveScore}/100)`
                      )}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="rounded-lg border border-white/[0.08] bg-slate-900 px-2.5 py-1.5 text-[11px] font-medium text-slate-300 hover:text-cyan-300"
                    >
                      Telegram
                    </a>
                    <a
                      href={`mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent(
                        `[SkillTrust Security Report] ${item.id}`
                      )}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20"
                    >
                      <Flag className="h-3 w-3" />
                      <span>{isAr ? 'إبلاغ أمني' : 'Report'}</span>
                    </a>
                  </div>

                  {onRequestVerified && !item.trust.verified && !quarantined && (
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onRequestVerified(item.repoUrl);
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/12 px-3 py-1.5 text-[11px] font-semibold text-emerald-300 hover:bg-emerald-500/20"
                    >
                      <Sparkles className="h-3 w-3" />
                      <span>{isAr ? 'توثيق هذه الأداة ($29/ش)' : 'Verify Tool ($29/mo)'}</span>
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
