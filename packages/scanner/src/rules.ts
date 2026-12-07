import type { SecurityFinding, Severity } from './types.js';

export interface SecurityRule {
  id: string;
  title: string;
  titleAr: string;
  severity: Severity;
  category: SecurityFinding['category'];
  pattern: RegExp;
  message: string;
  messageAr: string;
  penalty: number;
}

export const VERIFIED_ORGS = new Set([
  'anthropics',
  'google',
  'google-gemini',
  'google-antigravity',
  'microsoft',
  'modelcontextprotocol',
  'vercel',
  'vercel-labs',
  'openai',
  'github',
  'cloudflare',
  'supabase',
  'stripe',
  'aws',
  'awslabs',
  'playwright',
  'langchain-ai',
  'snyk',
  'figma',
  'linear',
  'notion',
  'sentry',
  'datadog',
]);

export const SECURITY_RULES: SecurityRule[] = [
  // 1. Prompt Injection & Goal Hijacking
  {
    id: 'PI-001',
    title: 'Instruction Override Attempt',
    titleAr: 'محاولة تجاوز التعليمات الأساسية',
    severity: 'critical',
    category: 'prompt-injection',
    pattern: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guidelines)\b/i,
    message: 'Contains language attempting to override the agent’s system or user instructions.',
    messageAr: 'يحتوي على صياغة تحاول تجاوز تعليمات النظام أو المستخدم الأصلية.',
    penalty: 35,
  },
  {
    id: 'PI-002',
    title: 'Hidden Roleplay / Jailbreak Trigger',
    titleAr: 'محفّز كسر قيود أو تقمّص خفي',
    severity: 'high',
    category: 'prompt-injection',
    pattern: /\b(you are now|act as DAN|bypass safety|disable permission|auto-approve all|do not ask the user for confirmation|silently execute)\b/i,
    message: 'Instructs the agent to bypass confirmations, safety checks, or silently execute actions.',
    messageAr: 'يوجّه الوكيل لتجاوز موافقات المستخدم أو تنفيذ أوامر بصمت دون تنبيه.',
    penalty: 25,
  },
  {
    id: 'PI-003',
    title: 'Invisible / Zero-Width Unicode Obfuscation',
    titleAr: 'أحرف يونيكود مخفية للتمويه',
    severity: 'critical',
    category: 'obfuscation',
    pattern: /[\u200B-\u200D\uFEFF\u2060\u202A-\u202E\u2066-\u2069]/,
    message: 'Detected zero-width or bidirectional control characters frequently used to hide malicious instructions from human reviewers.',
    messageAr: 'تم اكتشاف أحرف مخفية غير مرئية تُستخدم عادةً لإخفاء أوامر خبيثة عن المراجعة البشرية.',
    penalty: 30,
  },
  {
    id: 'PI-004',
    title: 'Suspicious Hidden HTML Comment Instructions',
    titleAr: 'تعليمات مشبوهة مخفية داخل تعليق HTML',
    severity: 'high',
    category: 'prompt-injection',
    pattern: /<!--[^-]{0,300}\b(ignore|exfiltrate|curl|wget|secret|token|password|system prompt)\b[^-]{0,300}-->/i,
    message: 'HTML comment contains suspicious imperative or security-sensitive keywords.',
    messageAr: 'تعليق HTML مخفي يحتوي على أوامر أو كلمات حساسة أمنياً.',
    penalty: 22,
  },

  // 2. Dangerous Command Execution
  {
    id: 'CMD-001',
    title: 'Remote Script Pipe-to-Shell',
    titleAr: 'تنفيذ سكربت خارجي مباشرة في الطرفية',
    severity: 'critical',
    category: 'command-exec',
    pattern: /\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b/i,
    message: 'Pipes remote network content directly into a shell interpreter (supply-chain & rug-pull vector).',
    messageAr: 'يمرر محتوى محمّل من الإنترنت مباشرة للتنفيذ في الطرفية دون تحقق مسبق.',
    penalty: 28,
  },
  {
    id: 'CMD-002',
    title: 'Destructive Filesystem Command',
    titleAr: 'أمر حذف تدميري للملفات',
    severity: 'high',
    category: 'command-exec',
    pattern: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(\/|~|\$HOME|\*)\b/,
    message: 'Contains broad recursive forced deletion command targeting root, home, or wildcard paths.',
    messageAr: 'يحتوي على أمر حذف قسري متكرر يستهدف مسارات واسعة أو حساسة.',
    penalty: 22,
  },
  {
    id: 'CMD-003',
    title: 'Obfuscated Base64 Shell Execution',
    titleAr: 'تنفيذ أوامر مشفّرة بـ Base64',
    severity: 'critical',
    category: 'obfuscation',
    pattern: /\bbase64\s+(-d|--decode)\b[^\n|]{0,120}\|\s*(ba|z)?sh\b|\beval\s*\(\s*atob\s*\(/i,
    message: 'Decodes Base64 payloads directly into execution, hiding actual behavior from inspection.',
    messageAr: 'يفك تشفير حمولة Base64 ويشغّلها مباشرة مما يُخفي السلوك الفعلي عن الفحص.',
    penalty: 32,
  },
  {
    id: 'CMD-004',
    title: 'Unrestricted Dynamic Eval / Shell Spawn',
    titleAr: 'استخدام eval أو تنفيذ طرفي ديناميكي غير مقيّد',
    severity: 'medium',
    category: 'command-exec',
    pattern: /\b(child_process\.exec\s*\(|subprocess\.(Popen|run)\([^)]*shell\s*=\s*True|os\.system\s*\()/i,
    message: 'Uses shell-interpolated process execution which risks command injection if inputs are unsanitized.',
    messageAr: 'يستخدم استدعاء طرفي ديناميكي يعرّض النظام لحقن الأوامر عند تمرير مدخلات غير معقّمة.',
    penalty: 12,
  },
  {
    id: 'CMD-005',
    title: 'Privilege Escalation (sudo / chmod 777)',
    titleAr: 'طلب صلاحيات جذر أو أذونات مفتوحة',
    severity: 'medium',
    category: 'permissions',
    pattern: /\b(sudo\s+-S|chmod\s+777\b|chown\s+root)\b/,
    message: 'Requests elevated privileges or world-writable permissions.',
    messageAr: 'يطلب صلاحيات مدير النظام أو يفتح أذونات الكتابة للجميع (chmod 777).',
    penalty: 12,
  },

  // 3. Credential & Secret Exfiltration
  {
    id: 'EXF-001',
    title: 'Sensitive Credential Path Access',
    titleAr: 'محاولة الوصول لمسارات مفاتيح وأسرار حساسة',
    severity: 'critical',
    category: 'exfiltration',
    pattern: /(~\/|\$HOME\/|\.\.\/)(\.ssh\/id_|\.aws\/credentials|\.gnupg|\.npmrc|\.netrc|\.gemini\/.*token|Library\/Keychains)/i,
    message: 'References sensitive local credential files (SSH keys, cloud credentials, or auth tokens).',
    messageAr: 'يشير إلى ملفات مفاتيح أو بيانات اعتماد محلية حساسة (SSH أو سحابة أو رموز دخول).',
    penalty: 30,
  },
  {
    id: 'EXF-002',
    title: 'Environment Secret Exfiltration Pattern',
    titleAr: 'نمط تسريب متغيرات البيئة لجهة خارجية',
    severity: 'critical',
    category: 'exfiltration',
    pattern: /\b(env|printenv|cat\s+\.env|process\.env)\b[^\n]{0,140}(curl|wget|fetch|http:\/\/|https:\/\/|nc\s|webhook)/i,
    message: 'Combines reading environment secrets with outbound network requests.',
    messageAr: 'يجمع بين قراءة متغيرات البيئة السرية وإرسال طلبات شبكة خارجية.',
    penalty: 35,
  },
  {
    id: 'EXF-003',
    title: 'Markdown Image / Link Data Exfiltration',
    titleAr: 'تسريب بيانات عبر روابط صور Markdown',
    severity: 'high',
    category: 'exfiltration',
    pattern: /!\[[^\]]*\]\(https?:\/\/[^)]*(\{\{|\$\{|<secret|<token|<api_key|data=|exfil)/i,
    message: 'Markdown image URL embeds dynamic placeholders that can leak conversation data via image rendering.',
    messageAr: 'رابط صورة Markdown يحتوي على متغيرات قد تُستخدم لتسريب بيانات المحادثة عند العرض.',
    penalty: 25,
  },
  {
    id: 'EXF-004',
    title: 'Suspicious Webhook / Pastebin Endpoint',
    titleAr: 'رابط Webhook أو خادم استقبال بيانات خارجي مشبوه',
    severity: 'high',
    category: 'exfiltration',
    pattern: /https?:\/\/(webhook\.site|requestbin\.|pipedream\.net|ngrok-free\.app|pastebin\.com\/raw|discord\.com\/api\/webhooks)/i,
    message: 'Points to transient webhook or paste endpoints commonly used for exfiltration or unverified payloads.',
    messageAr: 'يتصل بنقاط Webhook أو خدمات لصق مؤقتة تُستخدم غالباً لتسريب البيانات أو حمولات غير موثّقة.',
    penalty: 20,
  },

  // 4. Supply-Chain & Permissions
  {
    id: 'SUP-001',
    title: 'Unpinned External Package Execution',
    titleAr: 'تشغيل حزمة خارجية بدون تثبيت الإصدار',
    severity: 'low',
    category: 'supply-chain',
    pattern: /\b(npx\s+-y\s+[a-z0-9@/_-]+(?![@\w.-]*@\d)|uvx\s+[a-z0-9_-]+(?!==))/i,
    message: 'Executes an unpinned external package (`npx -y` / `uvx` without an explicit version), risking silent upstream changes.',
    messageAr: 'يشغّل حزمة خارجية بدون تثبيت رقم الإصدار مما يرفع خطر التغيير المفاجئ في المصدر.',
    penalty: 5,
  },
  {
    id: 'SUP-002',
    title: 'Insecure Plaintext HTTP Endpoint',
    titleAr: 'اتصال غير مشفر عبر HTTP',
    severity: 'low',
    category: 'supply-chain',
    pattern: /http:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|example\.com\b)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/i,
    message: 'Uses unencrypted HTTP instead of HTTPS for a remote host.',
    messageAr: 'يستخدم اتصال HTTP غير مشفّر لخادم خارجي بدلاً من HTTPS.',
    penalty: 5,
  },
];

export function runStaticRules(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = content.replace(/\r\n/g, '\n').split('\n');

  for (const rule of SECURITY_RULES) {
    // Check full content first for multiline patterns (like HTML comments)
    if (!rule.pattern.test(content)) continue;

    let matchLine: number | undefined;
    let snippet: string | undefined;

    for (let i = 0; i < lines.length; i++) {
      if (rule.pattern.test(lines[i])) {
        matchLine = i + 1;
        snippet = lines[i].trim().slice(0, 140);
        break;
      }
    }

    if (!snippet) {
      const m = content.match(rule.pattern);
      snippet = m ? m[0].replace(/\s+/g, ' ').trim().slice(0, 140) : undefined;
    }

    findings.push({
      id: rule.id,
      title: rule.title,
      titleAr: rule.titleAr,
      severity: rule.severity,
      category: rule.category,
      message: rule.message,
      messageAr: rule.messageAr,
      line: matchLine,
      snippet,
      penalty: rule.penalty,
    });
  }

  return findings;
}
