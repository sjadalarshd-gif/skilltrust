import { useState } from 'react';
import {
  ArrowUpRight,
  Bookmark,
  Check,
  Copy,
  Cpu,
  FileCode2,
  Lock,
  Plug,
  Sparkles,
} from 'lucide-react';
import type { Lang, RegistryItem } from '../types';
import type { LiveAgentAuditEntry } from './LineAuditViewer';
import { GRADE_STYLES } from './TrustVisuals';

interface Props {
  item: RegistryItem;
  lang: Lang;
  bookmarked?: boolean;
  liveAudit?: LiveAgentAuditEntry;
  onToggleBookmark?: (id: string) => void;
  onInspect: (item: RegistryItem) => void;
}

export function SkillCard({ item, lang, bookmarked, liveAudit, onToggleBookmark, onInspect }: Props) {
  const [copied, setCopied] = useState(false);
  const isAr = lang === 'ar';

  const liveReport = liveAudit?.status === 'done' ? liveAudit.audit?.report : undefined;
  const grade = liveReport ? liveReport.grade : item.trust.grade;
  const score = liveReport ? liveReport.score : item.trust.score;
  const quarantined = liveReport ? liveReport.quarantined : item.trust.quarantined;
  const isUnaudited = !liveReport && (item.verificationLevel === 'metadata-only' || grade === 'U');
  const style = GRADE_STYLES[grade] || GRADE_STYLES.U;

  const KindIcon = item.kind === 'mcp' ? Cpu : item.kind === 'plugin' ? Plug : FileCode2;
  const tierDot =
    liveReport || item.verificationLevel === 'source-scanned'
      ? { color: 'bg-emerald-400', label: isAr ? 'مصدر مفحوص' : 'Source Scanned' }
      : item.verificationLevel === 'manifest-scanned'
        ? { color: 'bg-cyan-400', label: isAr ? 'مانيفست' : 'Manifest' }
        : { color: 'bg-slate-500', label: isAr ? 'وصف فقط' : 'Metadata' };

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!item.installCmd || quarantined || isUnaudited) return;
    navigator.clipboard?.writeText(item.installCmd).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <article
      onClick={() => onInspect(item)}
      className={`group relative flex cursor-pointer flex-col justify-between rounded-2xl border p-5 transition-all duration-200 hover:-translate-y-0.5 ${
        quarantined
          ? 'border-rose-500/35 bg-rose-950/15 hover:border-rose-400/60'
          : 'border-white/[0.06] bg-[#0c111a]/90 hover:border-emerald-500/35 hover:bg-[#101624] hover:shadow-[0_12px_36px_-18px_rgba(16,185,129,0.35)]'
      }`}
    >
      {/* ZONE 1: Calm Header — Title + Publisher on start, single crisp Grade Chip + Bookmark on end */}
      <div>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h3 className="truncate text-[15px] font-bold tracking-tight text-slate-100 transition-colors group-hover:text-emerald-300">
              {isAr && item.titleAr ? item.titleAr : item.title}
            </h3>
            <p dir="ltr" className="mt-0.5 truncate font-mono text-[11px] text-slate-500 text-start">
              {item.owner}/{item.repo}
            </p>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            {onToggleBookmark && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onToggleBookmark(item.id);
                }}
                aria-label={isAr ? 'حفظ في المفضلة' : 'Bookmark'}
                className={`rounded-lg p-1.5 transition ${
                  bookmarked
                    ? 'bg-amber-500/15 text-amber-300'
                    : 'text-slate-600 hover:bg-white/[0.05] hover:text-slate-300'
                }`}
              >
                <Bookmark className={`h-3.5 w-3.5 ${bookmarked ? 'fill-amber-300' : ''}`} />
              </button>
            )}
            <span
              dir="ltr"
              className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 font-mono text-[11px] font-bold ${style.bg} ${style.text} ${style.border}`}
            >
              {quarantined ? (
                <>
                  <Lock className="h-3 w-3" />
                  <span>F</span>
                </>
              ) : grade === 'U' ? (
                <span>U</span>
              ) : (
                <>
                  <span>{grade}</span>
                  <span className="opacity-50">·</span>
                  <span>{score}</span>
                </>
              )}
            </span>
          </div>
        </div>

        {/* ZONE 2: Comfortable Description + Single Clean Metadata Row */}
        <p className="mt-3 line-clamp-2 text-[12.5px] leading-relaxed text-slate-400">{item.description}</p>

        <div className="mt-3.5 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1 font-mono uppercase text-slate-300">
            <KindIcon className="h-3.5 w-3.5 text-cyan-400" />
            {item.kind === 'skill' ? 'SKILL' : item.kind}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className={`h-1.5 w-1.5 rounded-full ${tierDot.color}`} />
            <span>{tierDot.label}</span>
          </span>
          <span className="truncate text-slate-500">{item.category}</span>
          {liveAudit?.status === 'scanning' && (
            <span className="inline-flex items-center gap-1 text-emerald-300">
              <Sparkles className="h-3 w-3 animate-pulse" />
              {isAr ? 'الوكيل يفحص...' : 'Auditing…'}
            </span>
          )}
          {liveAudit?.status === 'done' && liveAudit.audit && (
            <span dir="ltr" className="rounded bg-emerald-500/12 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
              {liveAudit.audit.totalLines}L ✓
            </span>
          )}
        </div>
      </div>

      {/* ZONE 3: Clean Footer — Separate Reputation micro-label + Primary Inspect Action */}
      <div className="mt-4 flex items-center justify-between gap-2 border-t border-white/[0.06] pt-3">
        <div className="flex items-center gap-2">
          {typeof item.trust.reputationScore === 'number' && (
            <span
              dir="ltr"
              className="font-mono text-[11px] text-slate-500"
              title={isAr ? 'سمعة المصدر (منفصلة عن الأمان)' : 'Independent Source Reputation'}
            >
              Rep {item.trust.reputationScore}
            </span>
          )}
          {item.installCmd && !quarantined && !isUnaudited && (
            <button
              type="button"
              onClick={handleCopy}
              title={isAr ? 'نسخ أمر التثبيت' : 'Copy CLI install'}
              className="inline-flex items-center gap-1 rounded-md border border-white/[0.07] bg-slate-950/70 px-2 py-1 font-mono text-[10px] text-slate-400 transition hover:border-emerald-500/40 hover:text-emerald-300"
            >
              {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
              <span>{copied ? (isAr ? 'نُسخ' : 'Copied') : 'CLI'}</span>
            </button>
          )}
        </div>

        <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-400 transition group-hover:text-emerald-300">
          <span>{isAr ? 'فحص السطور والتقرير' : 'Line Audit & Report'}</span>
          <ArrowUpRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 rtl:rotate-[-90deg]" />
        </span>
      </div>
    </article>
  );
}
