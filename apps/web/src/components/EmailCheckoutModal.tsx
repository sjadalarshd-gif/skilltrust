import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, CreditCard, ExternalLink, Mail, ShieldCheck, X } from 'lucide-react';
import type { Lang } from '../types';

export type PaidPlanId = 'publisher' | 'team';

export const CONTACT_EMAIL = 'sjadalarshd@gmail.com';

interface Props {
  plan: PaidPlanId;
  lang: Lang;
  initialRepoUrl?: string;
  onClose: () => void;
}

export function EmailCheckoutModal({ plan, lang, initialRepoUrl = '', onClose }: Props) {
  const [selectedPlan, setSelectedPlan] = useState<PaidPlanId>(plan);
  const [fullName, setFullName] = useState('');
  const [customerEmail, setCustomerEmail] = useState('');
  const [repoUrl, setRepoUrl] = useState(initialRepoUrl);
  const [notes, setNotes] = useState('');
  const [copied, setCopied] = useState(false);

  const isAr = lang === 'ar';

  const orderRef = useMemo(() => {
    const rand = Math.floor(1000 + Math.random() * 9000);
    return `ST-${new Date().getFullYear()}-${rand}`;
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const planMeta =
    selectedPlan === 'publisher'
      ? {
          nameEn: 'Verified Publisher',
          nameAr: 'ناشر موثّق (Verified Publisher)',
          price: '$29 / month',
          priceAr: '29$ / شهرياً',
        }
      : {
          nameEn: 'Team Security Gate',
          nameAr: 'بوابة أمان الفرق (Team Security Gate)',
          price: '$79 / month',
          priceAr: '79$ / شهرياً',
        };

  const subject = `[SkillTrust Order ${orderRef}] ${planMeta.nameEn} (${planMeta.price})`;

  const emailBody = [
    `Hello SkillTrust Team,`,
    ``,
    `I would like to activate the following plan and receive direct electronic payment instructions:`,
    ``,
    `• Order Reference: ${orderRef}`,
    `• Selected Plan: ${planMeta.nameEn} (${planMeta.price})`,
    `• Name / Organization: ${fullName.trim() || '(Please fill in)'}`,
    `• Reply Email: ${customerEmail.trim() || '(This sender email)'}`,
    `• GitHub Repo / Website: ${repoUrl.trim() || 'N/A'}`,
    `• Additional Notes: ${notes.trim() || 'None'}`,
    ``,
    `Please reply with the available e-payment details to complete activation.`,
  ].join('\n');

  const mailtoHref = `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(emailBody)}`;
  const gmailHref = `https://mail.google.com/mail/?view=cm&fs=1&to=${encodeURIComponent(CONTACT_EMAIL)}&su=${encodeURIComponent(subject)}&body=${encodeURIComponent(emailBody)}`;

  const copyOrder = () => {
    const fullText = `To: ${CONTACT_EMAIL}\nSubject: ${subject}\n\n${emailBody}`;
    navigator.clipboard?.writeText(fullText).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm sm:p-6"
      onClick={onClose}
    >
      <div
        className="relative flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-emerald-500/35 bg-[#0b0f18] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 bg-slate-950/70 px-6 py-4">
          <div>
            <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
              <CreditCard className="h-3.5 w-3.5" />
              <span>{isAr ? 'تفعيل الدفع الإلكتروني بالتواصل المباشر' : 'Direct Personal E-Payment Activation'}</span>
            </div>
            <h2 className="mt-2 text-lg font-bold text-white">
              {isAr ? `طلب ترقية: ${planMeta.nameAr}` : `Upgrade Request: ${planMeta.nameEn}`}
            </h2>
            <p className="mt-0.5 font-mono text-xs text-slate-400" dir="ltr">
              {orderRef} · {planMeta.price}
            </p>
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

        {/* Body */}
        <div className="overflow-y-auto p-6 space-y-5">
          {/* Plan Switcher */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => setSelectedPlan('publisher')}
              className={`rounded-xl border p-3.5 text-start transition ${
                selectedPlan === 'publisher'
                  ? 'border-emerald-500/60 bg-emerald-500/12 text-white'
                  : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{isAr ? 'ناشر موثّق' : 'Verified Publisher'}</span>
                <span dir="ltr" className="font-mono text-sm font-extrabold text-emerald-300">
                  $29/mo
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">
                {isAr ? 'علامة التوثيق + فحص عميق + ظهور مميّز' : 'Verified checkmark + priority deep audit + featured'}
              </p>
            </button>

            <button
              type="button"
              onClick={() => setSelectedPlan('team')}
              className={`rounded-xl border p-3.5 text-start transition ${
                selectedPlan === 'team'
                  ? 'border-cyan-500/60 bg-cyan-500/12 text-white'
                  : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold">{isAr ? 'بوابة أمان الفرق' : 'Team Security Gate'}</span>
                <span dir="ltr" className="font-mono text-sm font-extrabold text-cyan-300">
                  $79/mo
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">
                {isAr ? 'بوابة CI + فهرس خاص + تنبيهات SHA-256' : 'CI gate + private shards + SHA-256 drift alerts'}
              </p>
            </button>
          </div>

          {/* Direct Payment Explanation Banner */}
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/8 p-4 text-xs leading-relaxed text-emerald-100">
            <div className="flex items-center gap-2 font-bold text-emerald-300">
              <ShieldCheck className="h-4 w-4 shrink-0" />
              <span>
                {isAr ? 'آلية الدفع الإلكتروني والتفعيل المباشر' : 'How Direct E-Payment & Activation Works'}
              </span>
            </div>
            <p className="mt-1.5 text-slate-300">
              {isAr
                ? `أرسل طلبك عبر البريد الإلكتروني المباشر (${CONTACT_EMAIL}) وسأقوم بالرد عليك شخصياً لتحديد وسيلة الدفع الإلكتروني الأنسب لك وإتمام التفعيل الفوري لميزات الباقة.`
                : `Send your order request directly to (${CONTACT_EMAIL}). We will reply personally with your preferred electronic payment method instructions and activate your features immediately upon confirmation.`}
            </p>
          </div>

          {/* Customer Details Form */}
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            <label className="block">
              <span className="text-xs font-medium text-slate-300">
                {isAr ? 'الاسم أو اسم الجهة / المشروع' : 'Your Name / Organization'}
              </span>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder={isAr ? 'مثال: شركة التقنية الذكية' : 'e.g. Acme AI Labs'}
                className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-emerald-500/60"
              />
            </label>

            <label className="block">
              <span className="text-xs font-medium text-slate-300">
                {isAr ? 'بريدك الإلكتروني للتواصل' : 'Your Reply Email'}
              </span>
              <input
                type="email"
                dir="ltr"
                value={customerEmail}
                onChange={(e) => setCustomerEmail(e.target.value)}
                placeholder="you@company.com"
                className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-emerald-500/60"
              />
            </label>
          </div>

          <label className="block">
            <span className="text-xs font-medium text-slate-300">
              {isAr ? 'رابط المستودع أو الأداة على GitHub (اختياري)' : 'GitHub Repository or Project URL (optional)'}
            </span>
            <input
              type="url"
              dir="ltr"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/your-org/your-mcp-or-skill"
              className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-emerald-500/60"
            />
          </label>

          <label className="block">
            <span className="text-xs font-medium text-slate-300">
              {isAr ? 'ملاحظات إضافية أو متطلبات خاصة (اختياري)' : 'Additional Notes (optional)'}
            </span>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={
                isAr
                  ? 'أضف أي تفاصيل إضافية عن الأدوات أو الفريق أو طريقة الدفع المفضلة لديك...'
                  : 'Any details about your skills/MCPs, team size, or preferred payment region...'
              }
              className="mt-1 w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 outline-none focus:border-emerald-500/60"
            />
          </label>

          {/* Action Buttons */}
          <div className="space-y-2.5 border-t border-slate-800 pt-4">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <a
                href={mailtoHref}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
              >
                <Mail className="h-4 w-4" />
                <span>{isAr ? 'إرسال الطلب عبر تطبيق البريد' : 'Send via Email App'}</span>
              </a>

              <a
                href={gmailHref}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-cyan-500/50 bg-cyan-500/12 px-4 py-2.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
              >
                <ExternalLink className="h-4 w-4" />
                <span>{isAr ? 'فتح في Gmail مباشرة' : 'Compose in Gmail Web'}</span>
              </a>
            </div>

            <button
              type="button"
              onClick={copyOrder}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/50 hover:text-emerald-300"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              <span>
                {copied
                  ? isAr
                    ? `تم نسخ رسالة الطلب والبريد (${CONTACT_EMAIL})`
                    : `Copied Order & Email (${CONTACT_EMAIL})`
                  : isAr
                    ? `نسخ تفاصيل الطلب والبريد (${CONTACT_EMAIL})`
                    : `Copy Order Details & Email (${CONTACT_EMAIL})`}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
