import { useEffect, useState } from 'react';
import { ExternalLink, Mail, PlusCircle, ShieldCheck, X } from 'lucide-react';
import type { Lang } from '../types';
import { CONTACT_EMAIL } from './EmailCheckoutModal';

interface Props {
  lang: Lang;
  onClose: () => void;
  onRequestVerified: (repoUrl: string) => void;
}

export function SubmitArtifactModal({ lang, onClose, onRequestVerified }: Props) {
  const [kind, setKind] = useState<'skill' | 'mcp' | 'plugin'>('skill');
  const [title, setTitle] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [desc, setDesc] = useState('');
  const isAr = lang === 'ar';

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const kindLabel = kind === 'skill' ? 'SKILL.md' : kind === 'mcp' ? 'MCP Server' : 'AI Agent Plugin';
  const issueTitle = `[Submit] ${title.trim() || kindLabel}`;
  const issueBody = [
    `### Artifact Type`,
    kindLabel,
    ``,
    `### Public Repository URL`,
    repoUrl.trim() || 'https://github.com/owner/repo',
    ``,
    `### Description`,
    desc.trim() || 'Describe what this skill/MCP/plugin does.',
  ].join('\n');

  const githubIssueUrl = `https://github.com/sjadalarshd-gif/skilltrust/issues/new?template=submit-skill.yml&title=${encodeURIComponent(
    issueTitle
  )}&body=${encodeURIComponent(issueBody)}`;

  const mailtoUrl = `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent(issueTitle)}&body=${encodeURIComponent(
    issueBody
  )}`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm sm:p-6"
      onClick={onClose}
    >
      <div
        className="relative flex max-h-[90vh] w-full max-w-xl flex-col overflow-hidden rounded-2xl border border-cyan-500/35 bg-[#0b0f18] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 bg-slate-950/70 px-6 py-4">
          <div>
            <div className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/12 px-2.5 py-0.5 text-[11px] font-semibold text-cyan-300">
              <PlusCircle className="h-3.5 w-3.5" />
              <span>{isAr ? 'إدراج مجاني مفتوح' : 'Free Open Indexing'}</span>
            </div>
            <h2 className="mt-2 text-lg font-bold text-white">
              {isAr ? 'أضف مهارتك أو خادم MCP أو إضافتك للفهرس' : 'Submit Your Skill, MCP Server, or Plugin'}
            </h2>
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

        <div className="overflow-y-auto p-6 space-y-4">
          <div className="grid grid-cols-3 gap-2">
            {(['skill', 'mcp', 'plugin'] as const).map((k) => (
              <button
                key={k}
                type="button"
                onClick={() => setKind(k)}
                className={`rounded-xl border py-2 text-xs font-semibold transition ${
                  kind === k
                    ? 'border-emerald-500/55 bg-emerald-500/15 text-emerald-300'
                    : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                }`}
              >
                {k === 'skill' ? 'SKILL.md' : k === 'mcp' ? 'MCP Server' : 'Plugin'}
              </button>
            ))}
          </div>

          <label className="block">
            <span className="text-xs font-medium text-slate-300">{isAr ? 'اسم الأداة أو المهارة' : 'Artifact Name'}</span>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={isAr ? 'مثال: PostgreSQL Safe Inspector MCP' : 'e.g. PostgreSQL Safe Inspector MCP'}
              className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-cyan-500/60"
            />
          </label>

          <label className="block">
            <span className="text-xs font-medium text-slate-300">
              {isAr ? 'رابط المستودع العام (HTTPS)' : 'Public Repository URL (HTTPS)'}
            </span>
            <input
              type="url"
              dir="ltr"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/owner/repo"
              className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-cyan-500/60"
            />
          </label>

          <label className="block">
            <span className="text-xs font-medium text-slate-300">{isAr ? 'وصف مختصر' : 'Short Description'}</span>
            <textarea
              rows={3}
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
              placeholder={
                isAr
                  ? 'اشرح وظيفة المهارة أو الخادم والصلاحيات التي يحتاجها...'
                  : 'Briefly describe what it does and what permissions it needs...'
              }
              className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-cyan-500/60"
            />
          </label>

          <div className="grid grid-cols-1 gap-2.5 pt-2 sm:grid-cols-2">
            <a
              href={githubIssueUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
            >
              <ExternalLink className="h-4 w-4" />
              <span>{isAr ? 'إرسال عبر GitHub مجاناً' : 'Submit Free via GitHub'}</span>
            </a>

            <a
              href={mailtoUrl}
              className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-300"
            >
              <Mail className="h-4 w-4" />
              <span>{isAr ? 'إرسال عبر البريد الإلكتروني' : 'Submit via Email'}</span>
            </a>
          </div>

          <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/8 p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs text-emerald-200">
              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
              <span>
                {isAr
                  ? 'تريد علامة التوثيق الرسمية وفحصاً عميقاً فورياً؟'
                  : 'Want the Verified Publisher badge & priority deep audit?'}
              </span>
            </div>
            <button
              type="button"
              onClick={() => {
                onClose();
                onRequestVerified(repoUrl);
              }}
              className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25"
            >
              {isAr ? 'طلب التوثيق ($29/شهرياً)' : 'Get Verified ($29/mo)'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
