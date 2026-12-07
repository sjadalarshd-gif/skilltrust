import { useEffect, useMemo, useState } from 'react';
import { X, Copy, Check, ExternalLink, ShieldAlert, Fingerprint, Terminal, Award, Lock, Share2, Sparkles } from 'lucide-react';
import { renderTrustBadgeSvg } from '@skilltrust/scanner';
import type { Lang, RegistryDetail, RegistryItem } from '../types';
import { appBaseUrl, safeHttpsUrl } from '../types';
import { getCopy } from '../i18n';
import { FindingsList, PillarBars, ScoreRing, VerifiedBadge } from './TrustVisuals';

// In-memory cache of loaded shard JSON files so opening multiple artifacts is instant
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

interface Props {
  item: RegistryItem;
  lang: Lang;
  onClose: () => void;
  onRequestVerified?: (repoUrl: string) => void;
}

export function SkillDetailModal({ item, lang, onClose, onRequestVerified }: Props) {
  const [detail, setDetail] = useState<RegistryDetail | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const t = getCopy(lang).detail;

  useEffect(() => {
    let active = true;
    fetchDetailFromShard(item).then((data) => {
      if (active && data) setDetail(data);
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

  const quarantined = item.trust.quarantined;
  const safeRepo = safeHttpsUrl(item.repoUrl);
  const origin = appBaseUrl();
  const fullSha = detail?.trust.sha256 || item.trust.sha256;
  const badgeDataUri = useMemo(() => {
    const svg = renderTrustBadgeSvg(item.trust.score, item.trust.grade, item.trust.stars, quarantined);
    return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
  }, [item.trust.score, item.trust.grade, item.trust.stars, quarantined]);

  const encodedId = encodeURIComponent(item.id);
  const badgeMarkdown = item.featured
    ? `[![SkillTrust Security](${origin}/api/v1/badges/${encodedId}.svg)](${origin}/?skill=${encodedId})`
    : `[![SkillTrust Security](https://img.shields.io/badge/SkillTrust-${item.trust.grade}%20·%20${item.trust.score}%2F100-${
        quarantined ? 'dc2626' : item.trust.grade === 'A' ? '10b981' : 'f59e0b'
      })](${origin}/?skill=${encodedId})`;

  const curlEndpoint = `curl -sS ${origin}/api/v1/shards/${encodeURIComponent(item.shard)}.json | jq '.["${item.id}"].trust'`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm sm:p-6"
      onClick={onClose}
    >
      <div
        className="relative flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-700/80 bg-[#0b0f18] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 bg-slate-950/60 px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] uppercase text-cyan-300">
                {item.kind === 'skill' ? 'SKILL.md' : item.kind.toUpperCase()}
              </span>
              <span className="font-mono text-xs text-slate-400" dir="ltr">
                {item.id}
              </span>
              {quarantined ? (
                <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
                  <Lock className="h-3 w-3" />
                  QUARANTINED
                </span>
              ) : (
                <VerifiedBadge verified={item.trust.verified} flagged={false} lang={lang} />
              )}
            </div>
            <h2 className="mt-1.5 text-xl font-bold text-white">
              {lang === 'ar' && item.titleAr ? item.titleAr : item.title}
            </h2>
            <p className="mt-1 text-xs text-slate-400">{item.description}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg border border-slate-800 p-2 text-slate-400 transition hover:border-slate-600 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="overflow-y-auto p-6 space-y-6">
          {quarantined && (
            <div className="rounded-xl border border-rose-500/45 bg-rose-500/12 p-4 text-rose-200">
              <div className="flex items-center gap-2 text-sm font-bold">
                <ShieldAlert className="h-5 w-5 shrink-0 text-rose-400" />
                <span>{t.quarantineBannerTitle}</span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-rose-200/90">{t.quarantineBannerBody}</p>
            </div>
          )}

          {/* Top Grid: Score Ring + 4-Pillar Breakdown */}
          <div className="grid grid-cols-1 gap-5 md:grid-cols-12">
            <div className="flex flex-col gap-3 md:col-span-4">
              <ScoreRing score={item.trust.score} grade={item.trust.grade} stars={item.trust.stars} />

              {safeRepo && (
                <a
                  href={safeRepo}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/50 hover:text-emerald-300"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  {t.openGithub}
                </a>
              )}

              {detail && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    {t.compatible}
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {detail.compatibleAgents.map((a) => (
                      <span
                        key={a}
                        dir="ltr"
                        className="rounded-md border border-slate-800 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-300"
                      >
                        {a}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="md:col-span-8">
              <h3 className="mb-3 text-sm font-bold text-slate-200">{t.pillarsTitle}</h3>
              {detail ? (
                <PillarBars pillars={detail.trust.pillars} lang={lang} />
              ) : (
                <div className="space-y-3">
                  {[1, 2, 3, 4].map((n) => (
                    <div key={n} className="h-16 animate-pulse rounded-xl bg-slate-900" />
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Security Findings */}
          <div>
            <h3 className="mb-3 text-sm font-bold text-slate-200">{t.findingsTitle}</h3>
            {detail ? (
              <FindingsList findings={detail.findings} lang={lang} />
            ) : (
              <div className="h-16 animate-pulse rounded-xl bg-slate-900" />
            )}
          </div>

          {/* SHA-256 Digest + CLI Install */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <Fingerprint className="h-4 w-4 text-indigo-400" />
                  {t.shaTitle}
                </span>
                <button
                  type="button"
                  onClick={() => copyText('sha', fullSha)}
                  className="text-xs text-emerald-400 hover:text-emerald-300"
                >
                  {copiedKey === 'sha' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                </button>
              </div>
              <code dir="ltr" className="mt-2 block break-all font-mono text-[11px] text-indigo-300">
                {fullSha}
              </code>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <Terminal className="h-4 w-4 text-emerald-400" />
                  {t.terminalTitle}
                </span>
                {item.installCmd && !quarantined && (
                  <button
                    type="button"
                    onClick={() => copyText('cli', item.installCmd!)}
                    className="text-xs text-emerald-400 hover:text-emerald-300"
                  >
                    {copiedKey === 'cli' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  </button>
                )}
              </div>
              {quarantined || !item.installCmd ? (
                <p className="mt-2 text-xs text-rose-300">
                  Install blocked — payload quarantined by security policy.
                </p>
              ) : (
                <code dir="ltr" className="mt-2 block overflow-x-auto font-mono text-xs text-emerald-300">
                  $ {item.installCmd}
                </code>
              )}
              <code dir="ltr" className="mt-1.5 block overflow-x-auto font-mono text-[11px] text-slate-500">
                $ {curlEndpoint}
              </code>
            </div>
          </div>

          {/* GitHub README Trust Badge & Viral Share */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-3">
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
            <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2">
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
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => copyText('share', `${origin}/?skill=${encodedId}`)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300"
                >
                  <Share2 className="h-3 w-3" />
                  <span>
                    {copiedKey === 'share'
                      ? lang === 'ar'
                        ? 'تم نسخ رابط التقرير'
                        : 'Link Copied'
                      : lang === 'ar'
                        ? 'نسخ رابط التقرير'
                        : 'Copy Report Link'}
                  </span>
                </button>
                <a
                  href={`https://x.com/intent/tweet?text=${encodeURIComponent(
                    `${item.title} scored Grade ${item.trust.grade} (${item.trust.score}/100) on SkillTrust Security Registry:`
                  )}&url=${encodeURIComponent(`${origin}/?skill=${encodedId}`)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-400 hover:border-slate-600 hover:text-white"
                >
                  X / Twitter
                </a>
                <a
                  href={`https://t.me/share/url?url=${encodeURIComponent(`${origin}/?skill=${encodedId}`)}&text=${encodeURIComponent(
                    `SkillTrust Audit: ${item.title} — Grade ${item.trust.grade} (${item.trust.score}/100)`
                  )}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-400 hover:border-cyan-500/40 hover:text-cyan-300"
                >
                  Telegram
                </a>
              </div>
              {onRequestVerified && !item.trust.verified && !quarantined && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onRequestVerified(item.repoUrl);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/12 px-2.5 py-1 text-[11px] font-semibold text-emerald-300 hover:bg-emerald-500/20"
                >
                  <Sparkles className="h-3 w-3" />
                  <span>{lang === 'ar' ? 'توثيق هذه الأداة ($29/ش)' : 'Verify This Tool ($29/mo)'}</span>
                </button>
              )}
            </div>
          </div>

          {/* Audited Source Preview (Strictly Redacted when Quarantined!) */}
          {detail && !detail.contentRedacted && detail.contentPreview && (
            <div>
              <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-400">
                {t.sourcePreview}
              </h3>
              <pre
                dir="ltr"
                className="max-h-60 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-300"
              >
                {detail.contentPreview}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
