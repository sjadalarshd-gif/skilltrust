import { Check, ShieldCheck, Sparkles, Building2, Scale } from 'lucide-react';
import type { Lang } from '../types';
import { getCopy } from '../i18n';

export function PricingView({
  lang,
  onGoScanner,
  onGoAgents,
}: {
  lang: Lang;
  onGoScanner: () => void;
  onGoAgents: () => void;
}) {
  const t = getCopy(lang).pricing;

  return (
    <section className="space-y-8">
      <div className="text-center">
        <h2 className="text-3xl font-extrabold tracking-tight text-white">{t.title}</h2>
        <p className="mx-auto mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">{t.subtitle}</p>
      </div>

      {/* Transparent Quarantine & Open Indexing Policy */}
      <div className="rounded-2xl border border-cyan-500/25 bg-gradient-to-br from-cyan-500/10 via-[#0d121d] to-emerald-500/5 p-6">
        <div className="flex items-center gap-2 text-sm font-bold text-cyan-200">
          <Scale className="h-4 w-4 text-cyan-400" />
          <span>{t.policyTitle}</span>
        </div>
        <ul className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
          {t.policyPoints.map((point, idx) => (
            <li
              key={idx}
              className="rounded-xl border border-slate-800/90 bg-slate-950/60 p-4 text-xs leading-relaxed text-slate-300"
            >
              {point}
            </li>
          ))}
        </ul>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Free Tier */}
        <div className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0d111a] p-6">
          <div>
            <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-slate-800 text-slate-300">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <h3 className="mt-4 text-lg font-bold text-white">{t.freeName}</h3>
            <div className="mt-2 flex items-baseline gap-1" dir="ltr">
              <span className="text-3xl font-extrabold text-white">{t.freePrice}</span>
              <span className="text-xs text-slate-400">{t.freePeriod}</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">{t.freeDesc}</p>
            <ul className="mt-5 space-y-2.5 text-xs text-slate-300">
              {t.freeItems.map((it) => (
                <li key={it} className="flex items-start gap-2">
                  <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>{it}</span>
                </li>
              ))}
            </ul>
          </div>
          <button
            type="button"
            onClick={onGoScanner}
            className="mt-6 w-full rounded-xl border border-slate-700 bg-slate-900 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/50 hover:text-emerald-300"
          >
            {t.ctaFree}
          </button>
        </div>

        {/* Verified Publisher */}
        <div className="relative flex flex-col justify-between rounded-2xl border border-emerald-500/50 bg-gradient-to-b from-emerald-500/12 via-[#0d141d] to-[#0d111a] p-6 shadow-[0_0_40px_-15px_rgba(16,185,129,0.45)]">
          <div>
            <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/20 text-emerald-300">
              <Sparkles className="h-5 w-5" />
            </div>
            <h3 className="mt-4 text-lg font-bold text-white">{t.pubName}</h3>
            <div className="mt-2 flex items-baseline gap-1" dir="ltr">
              <span className="text-3xl font-extrabold text-emerald-300">{t.pubPrice}</span>
              <span className="text-xs text-slate-400">{t.pubPeriod}</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">{t.pubDesc}</p>
            <ul className="mt-5 space-y-2.5 text-xs text-slate-200">
              {t.pubItems.map((it) => (
                <li key={it} className="flex items-start gap-2">
                  <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>{it}</span>
                </li>
              ))}
            </ul>
          </div>
          <button
            type="button"
            onClick={onGoAgents}
            className="mt-6 w-full rounded-xl bg-emerald-500 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
          >
            {t.ctaAgents}
          </button>
        </div>

        {/* Team Security Gate */}
        <div className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0d111a] p-6">
          <div>
            <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-300">
              <Building2 className="h-5 w-5" />
            </div>
            <h3 className="mt-4 text-lg font-bold text-white">{t.teamName}</h3>
            <div className="mt-2 flex items-baseline gap-1" dir="ltr">
              <span className="text-3xl font-extrabold text-white">{t.teamPrice}</span>
              <span className="text-xs text-slate-400">{t.teamPeriod}</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">{t.teamDesc}</p>
            <ul className="mt-5 space-y-2.5 text-xs text-slate-300">
              {t.teamItems.map((it) => (
                <li key={it} className="flex items-start gap-2">
                  <Check className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                  <span>{it}</span>
                </li>
              ))}
            </ul>
          </div>
          <button
            type="button"
            onClick={onGoAgents}
            className="mt-6 w-full rounded-xl border border-cyan-500/40 bg-cyan-500/10 py-2.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
          >
            {t.ctaAgents}
          </button>
        </div>
      </div>
    </section>
  );
}
