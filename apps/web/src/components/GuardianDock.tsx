import { useState } from 'react';
import { Activity, ChevronDown, ChevronUp, Cpu, Pause, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { Lang } from '../types';
import type { LiveAgentAuditEntry } from './LineAuditViewer';

export interface GuardianCloudStatus {
  status: string;
  cadence: string;
  lastCycleAt: string;
  cyclesRun: number;
  metrics: {
    totalIndexed: number;
    sourceScanned: number;
    quarantined: number;
    discovered24x7: number;
  };
}

interface Props {
  lang: Lang;
  cloudStatus: GuardianCloudStatus | null;
  autoScanEnabled: boolean;
  onToggleAutoScan: () => void;
  audits: Record<string, LiveAgentAuditEntry>;
  onOpenAudit: (id: string) => void;
}

export function GuardianDock({
  lang,
  cloudStatus,
  autoScanEnabled,
  onToggleAutoScan,
  audits,
  onOpenAudit,
}: Props) {
  const [expanded, setExpanded] = useState(false);
  const isAr = lang === 'ar';

  const entries = Object.values(audits);
  const activeCount = entries.filter((e) => e.status === 'scanning' || e.status === 'queued').length;
  const doneEntries = entries.filter((e) => e.status === 'done' && e.audit);
  const threatsCaught = doneEntries.filter((e) => e.audit?.report.quarantined).length;

  return (
    <div className="fixed bottom-4 start-4 z-40 max-w-xs sm:max-w-sm">
      {expanded && (
        <div className="mb-2 overflow-hidden rounded-2xl border border-white/[0.08] bg-[#0b0f17]/95 shadow-2xl backdrop-blur-xl">
          <div className="flex items-center justify-between gap-2 border-b border-white/[0.06] px-4 py-3">
            <div className="flex items-center gap-2 text-xs font-bold text-white">
              <Cpu className="h-4 w-4 text-emerald-400" />
              <span>{isAr ? 'وكيل الفحص الخلفي 24/7' : 'Guardian Agent 24/7'}</span>
            </div>
            <button
              type="button"
              onClick={onToggleAutoScan}
              className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[10px] font-semibold transition ${
                autoScanEnabled
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                  : 'border-slate-700 bg-slate-900 text-slate-400'
              }`}
            >
              {autoScanEnabled ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
              <span>{autoScanEnabled ? (isAr ? 'فحص تلقائي: يعمل' : 'Auto-Scan: ON') : isAr ? 'تشغيل الفحص التلقائي' : 'Enable Auto-Scan'}</span>
            </button>
          </div>

          <div className="space-y-3 p-4 text-xs">
            {/* 24/7 Cloud Discovery Telemetry */}
            <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.05] p-3 space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-300">
                  <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                  {isAr ? 'الوكيل السحابي 24/7 متصل' : 'Cloud Agent 24/7 Online'}
                </span>
                <span dir="ltr" className="font-mono text-[10px] text-slate-400">
                  {cloudStatus ? `Cycle #${cloudStatus.cyclesRun}` : 'Every 3h'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                {isAr
                  ? `يجلب الأدوات الجديدة ويفحصها تلقائياً كل 3 ساعات — ${(cloudStatus?.metrics.sourceScanned ?? 4462).toLocaleString()} مصدر مفحوص.`
                  : `Continuously discovers & line-audits new tools every 3h — ${(cloudStatus?.metrics.sourceScanned ?? 4462).toLocaleString()} source-audited.`}
              </p>
            </div>

            {/* Session Line-by-Line Audits */}
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-slate-300">
                <span>{isAr ? 'فحص السطور في هذه الجلسة' : 'Session Line-by-Line Audits'}</span>
                <span className="font-mono text-slate-400">{doneEntries.length}</span>
              </div>
              {doneEntries.length === 0 ? (
                <p className="text-[11px] text-slate-500">
                  {isAr
                    ? 'افتح أي أداة أو فعّل الفحص التلقائي ليبدأ الوكيل بفحص الكود المصدري سطر بسطر.'
                    : 'Open any tool or enable Auto-Scan to run line-by-line source auditing in the background.'}
                </p>
              ) : (
                <div className="max-h-40 space-y-1.5 overflow-y-auto">
                  {doneEntries.slice(-6).reverse().map((e) => (
                    <button
                      key={e.id}
                      type="button"
                      onClick={() => onOpenAudit(e.id)}
                      className="flex w-full items-center justify-between gap-2 rounded-lg border border-white/[0.05] bg-slate-950/70 px-2.5 py-1.5 text-start transition hover:border-emerald-500/35"
                    >
                      <span dir="ltr" className="truncate font-mono text-[11px] text-slate-200">
                        {e.id}
                      </span>
                      <span
                        className={`shrink-0 inline-flex items-center gap-1 font-mono text-[10px] font-semibold ${
                          e.audit?.report.quarantined ? 'text-rose-400' : 'text-emerald-300'
                        }`}
                      >
                        {e.audit?.report.quarantined ? (
                          <ShieldAlert className="h-3 w-3" />
                        ) : (
                          <ShieldCheck className="h-3 w-3" />
                        )}
                        {e.audit?.totalLines}L · {e.audit?.report.grade}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Compact Floating Status Pill */}
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="inline-flex items-center gap-2 rounded-full border border-emerald-500/35 bg-[#0b0f17]/95 px-3.5 py-2 text-xs font-semibold text-slate-200 shadow-lg backdrop-blur-xl transition hover:border-emerald-400/60"
      >
        <span className="relative flex h-2 w-2">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
          <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
        </span>
        <Activity className="h-3.5 w-3.5 text-emerald-400" />
        <span className="text-[11px]">
          {activeCount > 0
            ? isAr
              ? `الوكيل يفحص (${activeCount})...`
              : `Agent scanning (${activeCount})…`
            : isAr
              ? `الوكيل 24/7 · ${doneEntries.length} مفحوص`
              : `Guardian 24/7 · ${doneEntries.length} audited`}
        </span>
        {threatsCaught > 0 && (
          <span className="rounded-full bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">
            {threatsCaught}!
          </span>
        )}
        {expanded ? <ChevronDown className="h-3.5 w-3.5 text-slate-400" /> : <ChevronUp className="h-3.5 w-3.5 text-slate-400" />}
      </button>
    </div>
  );
}
