import { Check, ShieldCheck, Sparkles, Building2, Scale, Mail, CreditCard, Trophy } from 'lucide-react';
import type { Lang, RegistryStats } from '../types';
import { getCopy } from '../i18n';
import { CONTACT_EMAIL, type PaidPlanId } from './EmailCheckoutModal';

export function PricingView({
  lang,
  stats,
  onGoScanner,
  onSelectPlan,
}: {
  lang: Lang;
  stats?: RegistryStats | null;
  onGoScanner: () => void;
  onSelectPlan: (plan: PaidPlanId) => void;
}) {
  const t = getCopy(lang).pricing;
  const isAr = lang === 'ar';
  const totalLabel = stats ? stats.total.toLocaleString() : '26,000+';
  const sourcesLabel = stats?.activeSources ? `${stats.activeSources}` : '20+';

  const comparisons = isAr
    ? [
        {
          metric: 'حجم الفهرس والتغطية',
          skilltrust: `${totalLabel} أداة موحّدة (MCP + SKILL.md + Plugins) من ${sourcesLabel} منظومة عالمية`,
          others: 'قوائم متفرقة بمئات العناصر دون توحيد',
        },
        {
          metric: 'التدقيق الأمني ونجمة الثقة',
          skilltrust: 'فحص حتمي بـ 4 محاور + بصمة SHA-256 + حجر أمني تلقائي بدون LLM',
          others: 'روابط خام بدون فحص أمان أو حماية من الحقن',
        },
        {
          metric: 'اكتشاف الوكلاء والـ API',
          skilltrust: 'llms.txt + llms-full.txt + OpenAPI 3.1 + Agent Card + CLI + MCP',
          others: 'صفحات ويب فقط بدون منافذ للوكلاء',
        },
        {
          metric: 'الدعم العربي و MENA',
          skilltrust: 'واجهة RTL عربية كاملة + أدوات عربية وإقليمية (ZATCA / سلة / زد)',
          others: 'إنجليزية فقط دون دعم عربي',
        },
      ]
    : [
        {
          metric: 'Ecosystem Breadth',
          skilltrust: `${totalLabel} unified artifacts (MCP + SKILL.md + Plugins) across ${sourcesLabel} ecosystems`,
          others: 'Fragmented lists of a few hundred raw links',
        },
        {
          metric: 'Security & Trust Rigor',
          skilltrust: 'Zero-LLM 4-pillar audit + SHA-256 pinning + active Quarantine',
          others: 'Unverified links with zero prompt-injection or RCE scanning',
        },
        {
          metric: 'Agent & Search Discovery',
          skilltrust: 'llms.txt + llms-full.txt + OpenAPI 3.1 + A2A Agent Card + CLI + MCP',
          others: 'Web-only HTML directories with no machine endpoints',
        },
        {
          metric: 'Global & Bilingual UX',
          skilltrust: 'Native English (LTR) + Arabic/MENA (RTL) with daily automated sync',
          others: 'English-only static lists updated manually',
        },
      ];

  return (
    <section className="space-y-8">
      <div className="text-center">
        <h2 className="text-3xl font-extrabold tracking-tight text-white">{t.title}</h2>
        <p className="mx-auto mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">{t.subtitle}</p>
      </div>

      {/* Why SkillTrust Leads Comparisons */}
      <div className="overflow-hidden rounded-2xl border border-emerald-500/30 bg-gradient-to-br from-emerald-500/10 via-[#0d121d] to-cyan-500/8 p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-bold text-emerald-200">
            <Trophy className="h-4 w-4 text-emerald-400" />
            <span>
              {isAr
                ? 'لماذا يُعد SkillTrust الأوسع والأشد ثقة عند المقارنة؟'
                : 'Why SkillTrust Leads Global Coverage & Trust Comparisons'}
            </span>
          </div>
          <span className="rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
            {totalLabel} · {sourcesLabel} {isAr ? 'منظومات' : 'Ecosystems'}
          </span>
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-start text-xs">
            <thead>
              <tr className="border-b border-slate-800/90 text-slate-400">
                <th className="py-2.5 pe-4 text-start font-semibold">{isAr ? 'معيار المقارنة' : 'Criterion'}</th>
                <th className="py-2.5 px-4 text-start font-bold text-emerald-300">SkillTrust</th>
                <th className="py-2.5 ps-4 text-start font-semibold text-slate-500">
                  {isAr ? 'الأدلة التقليدية' : 'Typical Directories'}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {comparisons.map((row) => (
                <tr key={row.metric}>
                  <td className="py-3 pe-4 font-semibold text-slate-200">{row.metric}</td>
                  <td className="py-3 px-4 text-emerald-200">{row.skilltrust}</td>
                  <td className="py-3 ps-4 text-slate-500">{row.others}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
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

      {/* Plans Grid */}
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
            <div className="flex items-center justify-between gap-2">
              <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/20 text-emerald-300">
                <Sparkles className="h-5 w-5" />
              </div>
              <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-emerald-300">
                {isAr ? 'الأكثر طلباً' : 'Most Popular'}
              </span>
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
            onClick={() => onSelectPlan('publisher')}
            className="mt-6 inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
          >
            <Mail className="h-4 w-4" />
            <span>{t.ctaPub}</span>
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
            onClick={() => onSelectPlan('team')}
            className="mt-6 inline-flex w-full items-center justify-center gap-2 rounded-xl border border-cyan-500/45 bg-cyan-500/12 py-2.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
          >
            <Mail className="h-4 w-4" />
            <span>{t.ctaTeam}</span>
          </button>
        </div>
      </div>

      {/* Direct Personal E-Payment Activation Banner */}
      <div className="rounded-2xl border border-slate-800 bg-[#0d111a] p-5">
        <div className="flex flex-col items-start justify-between gap-4 sm:flex-row sm:items-center">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
              <CreditCard className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white">
                {isAr ? 'الدفع الإلكتروني والتفعيل المباشر عبر البريد الشخصي' : 'Direct Personal E-Payment & Activation'}
              </h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                {isAr
                  ? `اختر باقتك واضغط على زر التفعيل، أو راسلني مباشرة عبر البريد الإلكتروني (${CONTACT_EMAIL}) لتحديد وسيلة الدفع الإلكتروني الأنسب لك وتفعيل الميزات فوراً.`
                  : `Select a plan above or email ${CONTACT_EMAIL} directly. We coordinate your preferred electronic payment method personally and activate all features right away.`}
              </p>
            </div>
          </div>
          <a
            href={`mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent('[SkillTrust] Direct E-Payment & Plan Inquiry')}`}
            dir="ltr"
            className="inline-flex shrink-0 items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/12 px-4 py-2.5 font-mono text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20"
          >
            <Mail className="h-3.5 w-3.5" />
            <span>{CONTACT_EMAIL}</span>
          </a>
        </div>
      </div>
    </section>
  );
}
