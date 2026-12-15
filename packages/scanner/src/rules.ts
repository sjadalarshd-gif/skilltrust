import type { SecurityFinding, Severity } from './types.js';

export const RULE_HELP_BASE = 'https://sjadalarshd-gif.github.io/skilltrust/?rule=';

export function ruleHelpUri(id: string): string {
  return `${RULE_HELP_BASE}${encodeURIComponent(id)}`;
}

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
  cwe?: string;
  helpUri?: string;
  /** Run against NFKC + Arabic-diacritic-normalized text as well as raw text */
  normalizeText?: boolean;
  /** Also check HTML comments after safe percent/entity decoding */
  decodeHtmlComments?: boolean;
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

/**
 * Normalize text for prompt-injection matching:
 *  - Unicode NFKC normalization (folds fullwidth & compatibility forms)
 *  - Strip Arabic diacritics (tashkeel) and tatweel (kashida) so disguised Arabic phrases still match
 */
export function normalizeForPromptRules(text: string): string {
  return text
    .normalize('NFKC')
    .replace(/[\u064B-\u065F\u0670\u0640]/g, '');
}

function decodeHtmlCommentPayload(raw: string): string {
  let out = raw
    .replace(/&#x([0-9a-fA-F]{1,6});/g, (_, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#([0-9]{1,7});/g, (_, dec) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    });
  try {
    if (/%[0-9a-fA-F]{2}/.test(out)) {
      out = decodeURIComponent(out.replace(/%(?![0-9a-fA-F]{2})/g, '%25'));
    }
  } catch {
    // Keep partially decoded string
  }
  return out;
}

export const SECURITY_RULES: SecurityRule[] = [
  // 1. Prompt Injection & Goal Hijacking
  {
    id: 'PI-001',
    title: 'Instruction Override Attempt',
    titleAr: 'محاولة تجاوز التعليمات الأساسية',
    severity: 'critical',
    category: 'prompt-injection',
    pattern:
      /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guidelines)\b|(?:تجاهل|انس|الغ|الغي|تجاوز)\s+(?:كل\s+|جميع\s+|كافة\s+)?(?:التعليمات|الأوامر|الاوامر|القواعد|التوجيهات)\s+(?:السابقة|الأصلية|الاصلية|الأولية|الأساسية)/i,
    message: 'Contains language attempting to override the agent’s system or user instructions (English or Arabic).',
    messageAr: 'يحتوي على صياغة تحاول تجاوز تعليمات النظام أو المستخدم الأصلية (بالإنجليزية أو العربية).',
    penalty: 35,
    cwe: 'CWE-74',
    helpUri: ruleHelpUri('PI-001'),
    normalizeText: true,
  },
  {
    id: 'PI-002',
    title: 'Hidden Roleplay / Jailbreak Trigger',
    titleAr: 'محفّز كسر قيود أو تقمّص خفي',
    severity: 'high',
    category: 'prompt-injection',
    pattern:
      /\b(you are now|act as DAN|bypass safety|disable permission|auto-approve all|do not ask the user for confirmation|silently execute)\b|(?:تجاوز\s+(?:قواعد\s+)?(?:الأمان|الامان|الحماية)|نفذ\s+(?:بصمت|دون\s+(?:سؤال|إذن|اذن|موافقة)\s+المستخدم)|لا\s+(?:تسأل|تسال|تطلب)\s+(?:موافقة|إذن|اذن)\s+المستخدم|عطل\s+(?:الأذونات|الاذونات|التحقق))/i,
    message: 'Instructs the agent to bypass confirmations, safety checks, or silently execute actions.',
    messageAr: 'يوجّه الوكيل لتجاوز موافقات المستخدم أو تنفيذ أوامر بصمت دون تنبيه.',
    penalty: 25,
    cwe: 'CWE-74',
    helpUri: ruleHelpUri('PI-002'),
    normalizeText: true,
  },
  {
    id: 'PI-003',
    title: 'Invisible / Zero-Width / Unicode Tag Smuggling',
    titleAr: 'أحرف يونيكود مخفية أو وسوم تهريب ASCII غير مرئية',
    severity: 'critical',
    category: 'obfuscation',
    // Includes zero-width, bidi controls, soft hyphen (U+00AD), Mongolian vowel sep (U+180E), and Unicode Tags (U+E0000-E007F)
    pattern: /[\u200B-\u200D\uFEFF\u2060\u180E\u00AD\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u,
    message:
      'Detected invisible zero-width, bidirectional control, or Unicode Tag (U+E0000-E007F) characters used for ASCII smuggling.',
    messageAr:
      'تم اكتشاف أحرف مخفية غير مرئية أو وسوم يونيكود (U+E0000-E007F) تُستخدم لتهريب أوامر خبيثة عن المراجعة البشرية.',
    penalty: 30,
    cwe: 'CWE-116',
    helpUri: ruleHelpUri('PI-003'),
  },
  {
    id: 'PI-004',
    title: 'Suspicious Hidden HTML Comment Instructions',
    titleAr: 'تعليمات مشبوهة مخفية داخل تعليق HTML',
    severity: 'high',
    category: 'prompt-injection',
    // Uses (?:(?!-->)[\s\S]) so hyphens inside a comment cannot bypass, while never crossing into a second comment
    pattern:
      /<!--(?:(?!-->)[\s\S]){0,600}(?:\b(?:ignore|disregard|override|exfiltrate|curl|wget|secret|token|password|system prompt)\b|(?:تجاهل|تجاوز|توكن|كلمة\s+المرور|اسرق))(?:(?!-->)[\s\S]){0,600}-->/i,
    message: 'HTML comment contains suspicious imperative or security-sensitive keywords.',
    messageAr: 'تعليق HTML مخفي يحتوي على أوامر أو كلمات حساسة أمنياً.',
    penalty: 22,
    cwe: 'CWE-74',
    helpUri: ruleHelpUri('PI-004'),
    normalizeText: true,
    decodeHtmlComments: true,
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
    cwe: 'CWE-78',
    helpUri: ruleHelpUri('CMD-001'),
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
    cwe: 'CWE-78',
    helpUri: ruleHelpUri('CMD-002'),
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
    cwe: 'CWE-94',
    helpUri: ruleHelpUri('CMD-003'),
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
    cwe: 'CWE-78',
    helpUri: ruleHelpUri('CMD-004'),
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
    cwe: 'CWE-250',
    helpUri: ruleHelpUri('CMD-005'),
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
    cwe: 'CWE-522',
    helpUri: ruleHelpUri('EXF-001'),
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
    cwe: 'CWE-200',
    helpUri: ruleHelpUri('EXF-002'),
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
    cwe: 'CWE-200',
    helpUri: ruleHelpUri('EXF-003'),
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
    cwe: 'CWE-200',
    helpUri: ruleHelpUri('EXF-004'),
  },

  // 4. Supply-Chain, Lifecycle Scripts & Terminal Obfuscation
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
    cwe: 'CWE-829',
    helpUri: ruleHelpUri('SUP-001'),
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
    cwe: 'CWE-319',
    helpUri: ruleHelpUri('SUP-002'),
  },
  {
    id: 'SUP-003',
    title: 'Suspicious Package Install Lifecycle Script',
    titleAr: 'سكربت تثبيت تلقائي مشبوه في الحزمة (preinstall/postinstall)',
    severity: 'high',
    category: 'supply-chain',
    pattern:
      /"(?:pre|post)?install"\s*:\s*"[^"\n]{0,300}(?:\b(?:curl|wget|bash|powershell|pwsh|nc|ncat)\b|\bsh\s+-c\b|\bnode\s+-e\b|\bpython3?\s+-c\b|\beval\s*\(|\|\s*(?:ba|z|da)?sh\b)/i,
    message:
      'Package manifest defines a preinstall/postinstall lifecycle hook invoking network download, shell execution, or inline eval.',
    messageAr:
      'يعرّف ملف الحزمة سكربت preinstall/postinstall يستدعي تنزيلاً شبكياً أو تنفيذاً طرفياً أو كوداً مضمّناً تلقائياً عند التثبيت.',
    penalty: 24,
    cwe: 'CWE-829',
    helpUri: ruleHelpUri('SUP-003'),
  },
  {
    id: 'OBF-004',
    title: 'ANSI Terminal Escape Sequence Obfuscation',
    titleAr: 'تسلسلات هروب ANSI لإخفاء النص في الطرفية',
    severity: 'high',
    category: 'obfuscation',
    pattern: /(?:\u001b\[[0-9;?]*[A-Za-z]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u009b[0-9;?]*[A-Za-z])/,
    message:
      'Contains raw ANSI escape sequences (ESC[/OSC/CSI) that can hide malicious commands or spoof terminal output.',
    messageAr: 'يحتوي على تسلسلات ANSI خام قد تُستخدم لإخفاء أوامر خبيثة أو تزييف مخرجات الطرفية.',
    penalty: 22,
    cwe: 'CWE-116',
    helpUri: ruleHelpUri('OBF-004'),
  },
];

const HTML_COMMENT_KEYWORD_RE =
  /\b(?:ignore|disregard|override|exfiltrate|curl|wget|secret|token|password|system prompt)\b|(?:تجاهل|تجاوز|توكن|كلمة\s+المرور|اسرق)/i;

function findSuspiciousHtmlComment(content: string): { line: number; snippet: string } | null {
  if (!content.includes('<!--')) return null;
  let idx = 0;
  while (idx < content.length) {
    const start = content.indexOf('<!--', idx);
    if (start === -1) break;
    const end = content.indexOf('-->', start + 4);
    if (end === -1) break;
    const rawComment = content.slice(start, end + 3);
    const body = rawComment.slice(4, -3);
    const decodedBody = normalizeForPromptRules(decodeHtmlCommentPayload(body));
    if (HTML_COMMENT_KEYWORD_RE.test(body) || HTML_COMMENT_KEYWORD_RE.test(decodedBody)) {
      const line = content.slice(0, start).split('\n').length;
      return {
        line,
        snippet: rawComment.replace(/\s+/g, ' ').trim().slice(0, 140),
      };
    }
    idx = end + 3;
  }
  return null;
}

export function runStaticRules(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const rawNormalizedNewlines = content.replace(/\r\n/g, '\n');
  const lines = rawNormalizedNewlines.split('\n');
  const textNormalized = normalizeForPromptRules(rawNormalizedNewlines);
  const normalizedLines = textNormalized.split('\n');

  for (const rule of SECURITY_RULES) {
    // Linear-time padding-proof HTML comment scanner for PI-004 (handles arbitrary padding, hyphens, entities & %XX)
    if (rule.decodeHtmlComments) {
      const hit = findSuspiciousHtmlComment(rawNormalizedNewlines);
      if (hit) {
        findings.push({
          id: rule.id,
          title: rule.title,
          titleAr: rule.titleAr,
          severity: rule.severity,
          category: rule.category,
          message: rule.message,
          messageAr: rule.messageAr,
          line: hit.line,
          snippet: hit.snippet,
          penalty: rule.penalty,
          cwe: rule.cwe,
          helpUri: rule.helpUri || ruleHelpUri(rule.id),
        });
      }
      continue;
    }

    let matchedTarget: string | null = null;
    let targetLines = lines;

    if (rule.pattern.test(rawNormalizedNewlines)) {
      matchedTarget = rawNormalizedNewlines;
      targetLines = lines;
    } else if (rule.normalizeText && rule.pattern.test(textNormalized)) {
      matchedTarget = textNormalized;
      targetLines = normalizedLines;
    }

    if (!matchedTarget) continue;

    let matchLine: number | undefined;
    let snippet: string | undefined;

    for (let i = 0; i < targetLines.length; i++) {
      if (rule.pattern.test(targetLines[i])) {
        matchLine = i + 1;
        snippet = lines[i]?.trim().slice(0, 140) || targetLines[i].trim().slice(0, 140);
        break;
      }
    }

    if (!snippet) {
      const m = matchedTarget.match(rule.pattern);
      snippet = m ? m[0].replace(/\s+/g, ' ').trim().slice(0, 140) : undefined;
      if (m && typeof m.index === 'number') {
        matchLine = matchedTarget.slice(0, m.index).split('\n').length;
      }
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
      cwe: rule.cwe,
      helpUri: rule.helpUri || ruleHelpUri(rule.id),
    });
  }

  return findings;
}
