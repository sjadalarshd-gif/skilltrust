import { CheckCircle2, AlertTriangle, ShieldAlert, ShieldCheck, Star, Info, FileSearch, FileJson, HelpCircle } from 'lucide-react';
import type { PillarBreakdown, SecurityFinding, Severity, TrustGrade, VerificationLevel } from '@skilltrust/scanner';
import type { Lang } from '../types';
import { getCopy } from '../i18n';

export const GRADE_STYLES: Record<
  TrustGrade,
  { bg: string; text: string; border: string; stroke: string; glow: string }
> = {
  A: {
    bg: 'bg-emerald-500/12',
    text: 'text-emerald-300',
    border: 'border-emerald-500/35',
    stroke: '#10b981',
    glow: 'shadow-[0_0_24px_-6px_rgba(16,185,129,0.45)]',
  },
  B: {
    bg: 'bg-green-500/12',
    text: 'text-green-300',
    border: 'border-green-500/35',
    stroke: '#22c55e',
    glow: 'shadow-[0_0_24px_-6px_rgba(34,197,94,0.4)]',
  },
  C: {
    bg: 'bg-amber-500/12',
    text: 'text-amber-300',
    border: 'border-amber-500/35',
    stroke: '#f59e0b',
    glow: 'shadow-[0_0_24px_-6px_rgba(245,158,11,0.4)]',
  },
  D: {
    bg: 'bg-orange-500/12',
    text: 'text-orange-300',
    border: 'border-orange-500/35',
    stroke: '#f97316',
    glow: 'shadow-[0_0_24px_-6px_rgba(249,115,22,0.4)]',
  },
  F: {
    bg: 'bg-rose-500/15',
    text: 'text-rose-300',
    border: 'border-rose-500/40',
    stroke: '#ef4444',
    glow: 'shadow-[0_0_24px_-6px_rgba(239,68,68,0.45)]',
  },
  U: {
    bg: 'bg-slate-800/70',
    text: 'text-slate-300',
    border: 'border-slate-700',
    stroke: '#64748b',
    glow: '',
  },
};

export function VerificationTierBadge({
  level,
  lang,
}: {
  level?: VerificationLevel;
  lang: Lang;
}) {
  const isAr = lang === 'ar';
  const lvl = level || 'metadata-only';
  if (lvl === 'source-scanned' || lvl === 'runtime-tested' || lvl === 'independently-audited') {
    const label =
      lvl === 'independently-audited'
        ? isAr
          ? 'تدقيق مستقل'
          : 'Independently Audited'
        : lvl === 'runtime-tested'
          ? isAr
            ? 'مختبر تشغيلـياً'
            : 'Runtime Tested'
          : isAr
            ? 'مصدر مفحوص'
            : 'Source Scanned';
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/35 bg-emerald-500/12 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
        <FileSearch className="h-3 w-3" />
        {label}
      </span>
    );
  }
  if (lvl === 'manifest-scanned') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
        <FileJson className="h-3 w-3" />
        {isAr ? 'مانيفست مفحوص' : 'Manifest Scanned'}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] font-semibold text-slate-400">
      <HelpCircle className="h-3 w-3" />
      {isAr ? 'بيانات وصفية فقط' : 'Metadata Only'}
    </span>
  );
}

export function GradePill({ grade, score, lang }: { grade: TrustGrade; score: number; lang?: Lang }) {
  const s = GRADE_STYLES[grade] || GRADE_STYLES.U;
  if (grade === 'U') {
    return (
      <span
        dir="ltr"
        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-semibold ${s.bg} ${s.text} ${s.border}`}
      >
        <span className="text-sm font-bold">U</span>
        <span className="opacity-60">·</span>
        <span>{lang === 'ar' ? 'غير مفحوص' : 'Unaudited'}</span>
      </span>
    );
  }
  return (
    <span
      dir="ltr"
      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-semibold ${s.bg} ${s.text} ${s.border}`}
    >
      <span className="text-sm font-bold">{grade}</span>
      <span className="opacity-60">·</span>
      <span>{score}/100</span>
    </span>
  );
}

export function TrustStars({ stars }: { stars: number }) {
  if (!stars || stars <= 0) return null;
  const full = Math.floor(stars);
  const half = stars - full >= 0.5;
  return (
    <span dir="ltr" className="inline-flex items-center gap-1 text-amber-400" title={`${stars.toFixed(1)} / 5.0`}>
      <span className="inline-flex items-center gap-0.5">
        {[1, 2, 3, 4, 5].map((i) => (
          <Star
            key={i}
            className={`h-3.5 w-3.5 ${
              i <= full
                ? 'fill-amber-400 text-amber-400'
                : i === full + 1 && half
                  ? 'fill-amber-400/50 text-amber-400'
                  : 'text-slate-700'
            }`}
          />
        ))}
      </span>
      <span className="font-mono text-xs font-medium text-slate-300">{stars.toFixed(1)}</span>
    </span>
  );
}

export function ScoreRing({
  score,
  grade,
  stars,
  reputationScore,
  lang,
}: {
  score: number;
  grade: TrustGrade;
  stars: number;
  reputationScore?: number;
  lang?: Lang;
}) {
  const s = GRADE_STYLES[grade] || GRADE_STYLES.U;
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const pct = grade === 'U' ? 0 : score;
  const offset = circumference - (pct / 100) * circumference;
  const isAr = lang === 'ar';

  return (
    <div className={`relative flex flex-col items-center justify-center rounded-2xl border bg-slate-950/70 p-4 ${s.border} ${s.glow}`}>
      <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
        {isAr ? 'التقييم الأمني المستقل' : 'Pure Security Score'}
      </div>
      <div className="relative h-28 w-28">
        <svg className="h-full w-full -rotate-90" viewBox="0 0 100 100">
          <circle cx="50" cy="50" r={radius} fill="none" stroke="rgba(148,163,184,0.14)" strokeWidth="7" />
          <circle
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke={s.stroke}
            strokeWidth="7"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-500"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center" dir="ltr">
          <span className={`font-mono text-2xl font-extrabold ${s.text}`}>{grade}</span>
          <span className="font-mono text-[11px] text-slate-400">
            {grade === 'U' ? 'UNAUDITED' : `${score}/100`}
          </span>
        </div>
      </div>
      <div className="mt-2">
        <TrustStars stars={stars} />
      </div>
      {typeof reputationScore === 'number' && (
        <div className="mt-3 w-full rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-center">
          <div className="text-[10px] text-slate-400">
            {isAr ? 'سمعة المصدر (منفصلة عن الأمان)' : 'Source Reputation (Separate)'}
          </div>
          <div dir="ltr" className="font-mono text-xs font-bold text-cyan-300">
            {reputationScore} / 100
          </div>
        </div>
      )}
    </div>
  );
}

export function PillarBars({ pillars, lang }: { pillars: PillarBreakdown; lang: Lang }) {
  const t = getCopy(lang).detail;
  const isAr = lang === 'ar';
  const technicalRows = [
    { key: 'security', label: t.security, data: pillars.security, color: 'bg-emerald-400' },
    { key: 'integrity', label: t.integrity, data: pillars.integrity, color: 'bg-indigo-400' },
    { key: 'permissions', label: t.permissions, data: pillars.permissions, color: 'bg-amber-400' },
  ];

  const repPct = Math.round((pillars.provenance.score / pillars.provenance.max) * 100);

  return (
    <div className="space-y-3">
      {technicalRows.map((r) => {
        const pct = Math.round((r.data.score / r.data.max) * 100);
        return (
          <div key={r.key} className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-3">
            <div className="mb-1.5 flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-200">{r.label}</span>
              <span dir="ltr" className="font-mono font-semibold text-slate-300">
                {r.data.score} / {r.data.max}
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full transition-all duration-500 ${
                  pct < 50 ? 'bg-rose-500' : pct < 75 ? 'bg-amber-400' : r.color
                }`}
                style={{ width: `${pct}%` }}
              />
            </div>
            <ul className="mt-2 space-y-1 text-[11px] text-slate-400">
              {r.data.notes.map((n, idx) => (
                <li key={idx} className="flex items-start gap-1.5">
                  <span className="mt-1 h-1 w-1 shrink-0 rounded-full bg-slate-500" />
                  <span>{n}</span>
                </li>
              ))}
            </ul>
          </div>
        );
      })}

      {/* Separate Source Reputation Box (explicitly NOT added to Security Score) */}
      <div className="rounded-xl border border-cyan-500/25 bg-cyan-950/15 p-3">
        <div className="mb-1.5 flex items-center justify-between gap-2 text-xs">
          <span className="font-semibold text-cyan-200">
            {t.provenance}{' '}
            <span className="text-[10px] font-normal text-cyan-400/80">
              ({isAr ? 'مؤشر مستقل — لا يرفع درجة الأمان' : 'Independent — Not added to Security Score'})
            </span>
          </span>
          <span dir="ltr" className="font-mono font-semibold text-cyan-300">
            {pillars.provenance.score} / {pillars.provenance.max}
          </span>
        </div>
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
          <div className="h-full rounded-full bg-cyan-400 transition-all duration-500" style={{ width: `${repPct}%` }} />
        </div>
        <ul className="mt-2 space-y-1 text-[11px] text-slate-400">
          {pillars.provenance.notes.map((n, idx) => (
            <li key={idx} className="flex items-start gap-1.5">
              <span className="mt-1 h-1 w-1 shrink-0 rounded-full bg-cyan-500" />
              <span>{n}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

const SEV_STYLE: Record<Severity, string> = {
  critical: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
  high: 'border-orange-500/40 bg-orange-500/10 text-orange-200',
  medium: 'border-amber-500/35 bg-amber-500/10 text-amber-200',
  low: 'border-sky-500/30 bg-sky-500/10 text-sky-200',
  info: 'border-slate-700 bg-slate-800/50 text-slate-300',
};

export function FindingsList({ findings, lang }: { findings: SecurityFinding[]; lang: Lang }) {
  const t = getCopy(lang).detail;

  if (findings.length === 0) {
    return (
      <div className="flex items-center gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
        <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
        <span>{t.noFindings}</span>
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {findings.map((f, idx) => (
        <div key={`${f.id}-${idx}`} className={`rounded-xl border p-3.5 ${SEV_STYLE[f.severity]}`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {f.severity === 'critical' || f.severity === 'high' ? (
                <ShieldAlert className="h-4 w-4 shrink-0" />
              ) : f.severity === 'medium' ? (
                <AlertTriangle className="h-4 w-4 shrink-0" />
              ) : (
                <Info className="h-4 w-4 shrink-0" />
              )}
              <span dir="ltr" className="rounded bg-black/30 px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase">
                {f.severity} · {f.id}
              </span>
              <span className="text-sm font-semibold">{lang === 'ar' ? f.titleAr : f.title}</span>
            </div>
            {f.line && (
              <span dir="ltr" className="font-mono text-[11px] opacity-75">
                Line {f.line}
              </span>
            )}
          </div>
          <p className="mt-1.5 text-xs leading-relaxed opacity-90">{lang === 'ar' ? f.messageAr : f.message}</p>
          {f.snippet && (
            <pre
              dir="ltr"
              className="mt-2 overflow-x-auto rounded-lg bg-black/40 px-2.5 py-1.5 font-mono text-[11px] text-slate-200"
            >
              {f.snippet}
            </pre>
          )}
        </div>
      ))}
    </div>
  );
}

export function VerifiedBadge({ verified, flagged, lang }: { verified: boolean; flagged: boolean; lang: Lang }) {
  const t = getCopy(lang).card;
  if (flagged) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[11px] font-medium text-rose-300">
        <ShieldAlert className="h-3 w-3" />
        {t.flagged}
      </span>
    );
  }
  if (!verified) return null;
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/12 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
      <CheckCircle2 className="h-3 w-3" />
      {t.verified}
    </span>
  );
}
