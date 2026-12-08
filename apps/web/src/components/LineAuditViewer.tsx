import { useState } from 'react';
import { AlertTriangle, CheckCircle2, Cpu, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { LineAuditReport } from '@skilltrust/scanner';
import type { Lang } from '../types';

export interface LiveAgentAuditEntry {
  id: string;
  status: 'queued' | 'scanning' | 'done' | 'error';
  sourceOrigin?: 'live-upstream' | 'inline-source' | 'unavailable';
  filesAudited?: string[];
  audit?: LineAuditReport;
  error?: string;
  auditedAt?: string;
}

interface Props {
  lang: Lang;
  entry?: LiveAgentAuditEntry;
  onRunAudit: () => void;
}

export function LineAuditViewer({ lang, entry, onRunAudit }: Props) {
  const isAr = lang === 'ar';
  const [flaggedOnly, setFlaggedOnly] = useState(false);

  if (!entry || entry.status === 'queued' || entry.status === 'scanning') {
    return (
      <div className="rounded-2xl border border-emerald-500/25 bg-emerald-500/[0.05] p-8 text-center space-y-3">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-emerald-500/15 text-emerald-400">
          <Cpu className="h-6 w-6 animate-pulse" />
        </div>
        <h3 className="text-sm font-bold text-white">
          {isAr ? 'وكيل الفحص الخلفي يحلّل الكود سطر بسطر الآن...' : 'Guardian Agent is auditing source line-by-line…'}
        </h3>
        <p className="mx-auto max-w-md text-xs text-slate-400">
          {isAr
            ? 'يقوم الوكيل بجلب الملف المصدري الأصلي وتشغيل محركات AST وتدفق البيانات وفك التشفير في مسار خلفي مستقل دون إبطاء المتصفح.'
            : 'Fetching upstream source files and running Static, AST, Taint Dataflow & Obfuscation analyzers inside a background Web Worker.'}
        </p>
      </div>
    );
  }

  if (entry.status === 'error' || !entry.audit) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-950/60 p-6 text-center space-y-3">
        <p className="text-sm font-semibold text-slate-200">
          {isAr ? 'تعذّر سحب الكود المصدري المباشر لهذه الأداة' : 'Could not fetch upstream source code'}
        </p>
        <p className="text-xs text-slate-400">{entry.error}</p>
        <button
          type="button"
          onClick={onRunAudit}
          className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/12 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          <span>{isAr ? 'إعادة محاولة الفحص المصدري' : 'Retry Live Source Audit'}</span>
        </button>
      </div>
    );
  }

  const audit = entry.audit;
  const visibleLines = flaggedOnly ? audit.lines.filter((l) => l.risk !== 'safe') : audit.lines.slice(0, 350);

  return (
    <div className="space-y-4">
      {/* Agent Summary Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.07] bg-slate-950/80 p-3.5">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-300">
            <ShieldCheck className="h-4 w-4" />
            {isAr ? `تم فحص ${audit.totalLines} سطراً` : `Audited ${audit.totalLines} lines`}
          </span>
          <span className="font-mono text-[11px] text-slate-400">
            {audit.criticalLines > 0 && <span className="text-rose-400 me-2">{audit.criticalLines} critical</span>}
            {audit.warnLines > 0 && <span className="text-amber-300 me-2">{audit.warnLines} warn</span>}
            <span className="text-sky-300">{audit.infoLines} info</span>
          </span>
          {entry.filesAudited && entry.filesAudited.length > 0 && (
            <span dir="ltr" className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300">
              {entry.filesAudited.join(', ')}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setFlaggedOnly((v) => !v)}
            className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
              flaggedOnly
                ? 'border-amber-500/50 bg-amber-500/15 text-amber-200'
                : 'border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700'
            }`}
          >
            {flaggedOnly
              ? isAr
                ? 'عرض كل الأسطر'
                : 'Show All Lines'
              : isAr
                ? 'الأسطر ذات الملاحظات فقط'
                : 'Flagged & Info Only'}
          </button>
          <button
            type="button"
            onClick={onRunAudit}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-emerald-300 hover:border-emerald-500/40"
          >
            <RefreshCw className="h-3 w-3" />
            <span>{isAr ? 'إعادة الفحص' : 'Re-scan'}</span>
          </button>
        </div>
      </div>

      {/* Live SHA-256 Drift / Rug-Pull Verification Banner */}
      {audit.driftDetected ? (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/45 bg-rose-500/12 p-3.5 text-xs text-rose-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <div className="font-bold">
              {isAr ? 'تنبيه تغيّر المصدر (SHA-256 Drift Detected!)' : 'Live Source Drift Detected (SHA-256 Mismatch!)'}
            </div>
            <p className="mt-0.5 text-[11px] opacity-90">
              {isAr
                ? 'المصدر الحي الحالي يختلف عن البصمة المثبّتة في الفهرس — راجع الأسطر بعناية قبل أي استخدام.'
                : 'The live upstream source differs from the pinned registry SHA-256 digest. Inspect all flagged lines before use.'}
            </p>
          </div>
        </div>
      ) : (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] px-3.5 py-2 text-[11px] text-emerald-200">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>
            {isAr
              ? `فحص حي مكتمل عبر الوكيل الخلفي — SHA-256: ${audit.sha256.slice(0, 16)}…`
              : `Live background audit verified — SHA-256: ${audit.sha256.slice(0, 16)}…`}
          </span>
        </div>
      )}

      {/* Line-by-Line Annotated Code Surface */}
      <div
        dir="ltr"
        className="max-h-[420px] overflow-auto rounded-xl border border-white/[0.07] bg-[#06090f] font-mono text-[11px] leading-relaxed"
      >
        {visibleLines.length === 0 ? (
          <div className="p-6 text-center text-xs text-emerald-300">
            {isAr ? 'نظيف تماماً — لا توجد أي أسطر مشبوهة أو تنبيهات.' : 'Completely clean — zero flagged or notable lines.'}
          </div>
        ) : (
          visibleLines.map((line) => {
            const rowBg =
              line.risk === 'critical'
                ? 'bg-rose-500/15 border-s-2 border-rose-500'
                : line.risk === 'warn'
                  ? 'bg-amber-500/12 border-s-2 border-amber-400'
                  : line.risk === 'info'
                    ? 'bg-sky-500/[0.07] border-s-2 border-sky-400/70'
                    : 'border-s-2 border-transparent hover:bg-white/[0.02]';

            return (
              <div key={line.lineNumber} className={rowBg}>
                <div className="flex items-start px-3 py-0.5">
                  <span className="w-10 shrink-0 select-none pe-3 text-end text-slate-600">{line.lineNumber}</span>
                  <span
                    className={`min-w-0 flex-1 whitespace-pre-wrap break-all ${
                      line.kind === 'comment' ? 'text-slate-500 italic' : 'text-slate-200'
                    }`}
                  >
                    {line.text || ' '}
                  </span>
                </div>

                {line.findings.map((f, idx) => (
                  <div
                    key={`${f.id}-${idx}`}
                    dir={isAr ? 'rtl' : 'ltr'}
                    className="mx-3 mb-1.5 mt-0.5 flex items-start gap-2 rounded-lg border border-rose-500/30 bg-black/50 px-3 py-1.5 font-sans text-[11px] text-rose-200"
                  >
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                    <div>
                      <span className="font-mono text-[10px] font-bold uppercase text-rose-300">
                        [{f.severity} · {f.id}]
                      </span>{' '}
                      <span className="font-semibold">{isAr ? f.titleAr : f.title}:</span>{' '}
                      <span className="opacity-90">{isAr ? f.messageAr : f.message}</span>
                    </div>
                  </div>
                ))}

                {line.findings.length === 0 && line.note && (
                  <div
                    dir={isAr ? 'rtl' : 'ltr'}
                    className="mx-3 mb-1 mt-0.5 rounded-md bg-sky-500/10 px-2.5 py-1 font-sans text-[10px] text-sky-200"
                  >
                    ℹ {isAr ? line.noteAr : line.note}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
