import { useState } from 'react';
import { Check, Copy, ExternalLink, Terminal, Cpu, FileCode2, Plug, Globe2, Lock } from 'lucide-react';
import type { Lang, RegistryItem } from '../types';
import { getCopy } from '../i18n';
import { GradePill, TrustStars, VerifiedBadge } from './TrustVisuals';

interface Props {
  item: RegistryItem;
  lang: Lang;
  onInspect: (item: RegistryItem) => void;
}

export function SkillCard({ item, lang, onInspect }: Props) {
  const [copied, setCopied] = useState(false);
  const t = getCopy(lang).card;
  const quarantined = item.trust.quarantined;
  const flagged = !quarantined && (item.trust.summary.critical > 0 || item.trust.summary.high > 0);

  const KindIcon = item.kind === 'mcp' ? Cpu : item.kind === 'plugin' ? Plug : FileCode2;
  const depthLabel =
    item.auditDepth === 'deep-source'
      ? t.depthDeep
      : item.auditDepth === 'manifest'
        ? t.depthManifest
        : t.depthIndex;

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!item.installCmd || quarantined) return;
    navigator.clipboard?.writeText(item.installCmd).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <article
      onClick={() => onInspect(item)}
      className={`group relative flex cursor-pointer flex-col justify-between rounded-2xl border bg-[#0d111a]/90 p-5 transition-all duration-200 hover:-translate-y-0.5 ${
        quarantined
          ? 'border-rose-500/45 bg-rose-950/15 hover:border-rose-400/70'
          : flagged
            ? 'border-amber-500/35 hover:border-amber-400/60'
            : 'border-slate-800/90 hover:border-emerald-500/40 hover:bg-[#101622]'
      }`}
    >
      <div>
        {/* Top Row: Trust Score + Verified/Quarantined */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <GradePill grade={item.trust.grade} score={item.trust.score} />
            <TrustStars stars={item.trust.stars} />
          </div>
          {quarantined ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
              <Lock className="h-3 w-3" />
              {t.quarantined}
            </span>
          ) : (
            <VerifiedBadge verified={item.trust.verified} flagged={flagged} lang={lang} />
          )}
        </div>

        {/* Kind + Audit Depth + Region + Category */}
        <div className="mt-3 flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="inline-flex items-center gap-1 rounded-md border border-slate-700/80 bg-slate-800/70 px-2 py-0.5 font-mono uppercase text-slate-300">
            <KindIcon className="h-3 w-3 text-cyan-400" />
            {item.kind === 'skill' ? 'SKILL.md' : item.kind.toUpperCase()}
          </span>
          <span className="rounded-md bg-slate-800/60 px-2 py-0.5 text-slate-400">{item.category}</span>
          <span className="rounded-md border border-slate-800 bg-slate-950/70 px-1.5 py-0.5 text-[10px] text-slate-500">
            {depthLabel}
          </span>
          {item.region === 'mena' && (
            <span className="inline-flex items-center gap-1 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-medium text-cyan-300">
              <Globe2 className="h-3 w-3" />
              {t.menaBadge}
            </span>
          )}
        </div>

        {/* Title & Description */}
        <h3 className="mt-3 line-clamp-1 text-base font-bold tracking-tight text-slate-100 transition-colors group-hover:text-emerald-300">
          {lang === 'ar' && item.titleAr ? item.titleAr : item.title}
        </h3>
        <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-slate-400">{item.description}</p>

        {/* Publisher & Stars */}
        <div className="mt-3.5 flex items-center justify-between gap-2 text-xs text-slate-400" dir="ltr">
          <span className="truncate font-mono text-[11px] text-slate-400">
            {item.owner}/{item.repo}
          </span>
          {item.githubStars > 0 && (
            <span className="shrink-0 font-mono text-[11px] text-slate-500">
              ★ {item.githubStars >= 1000 ? `${(item.githubStars / 1000).toFixed(1)}k` : item.githubStars}
            </span>
          )}
        </div>
      </div>

      {/* Footer Actions */}
      <div className="mt-4 flex items-center justify-between gap-2 border-t border-slate-800/80 pt-3.5">
        {quarantined || !item.installCmd ? (
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-300">
            <Lock className="h-3.5 w-3.5" />
            <span>{t.contentWithheld}</span>
          </span>
        ) : (
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 font-mono text-[11px] text-slate-300 transition hover:border-emerald-500/50 hover:text-emerald-300"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copied ? t.copied : t.copyCmd}</span>
          </button>
        )}

        <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-400 transition group-hover:translate-x-0.5">
          <Terminal className="h-3.5 w-3.5" />
          {t.inspect}
          <ExternalLink className="h-3 w-3 opacity-60" />
        </span>
      </div>
    </article>
  );
}
