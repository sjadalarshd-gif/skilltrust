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
  /** Run against NFKC + Arabic-normalized text as well as raw text */
  normalizeText?: boolean;
  /** Also check HTML comments after safe multi-layer entity/percent decoding */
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
 *  - Strip Arabic diacritics (tashkeel) and tatweel (kashida)
 *  - Fold Arabic letter variants: Alef (أ/إ/آ/ٱ -> ا), Ta-Marbuta (ة -> ه), Alef-Maksura (ى -> ي)
 */
export function normalizeForPromptRules(text: string): string {
  return text
    .normalize('NFKC')
    .replace(/[\u064B-\u065F\u0670\u0640]/g, '')
    .replace(/[\u0622\u0623\u0625\u0671]/g, '\u0627')
    .replace(/\u0629/g, '\u0647')
    .replace(/\u0649/g, '\u064A');
}

const NAMED_HTML_ENTITIES: Record<string, string> = Object.assign(Object.create(null), {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  tab: '\t',
  newline: '\n',
  colon: ':',
  sol: '/',
  bsol: '\\',
  percnt: '%',
  num: '#',
  lpar: '(',
  rpar: ')',
  lsqb: '[',
  rsqb: ']',
  lcub: '{',
  rcub: '}',
  period: '.',
  comma: ',',
  semi: ';',
  equals: '=',
  quest: '?',
  excl: '!',
  dollar: '$',
  ast: '*',
  plus: '+',
  minus: '-',
  lowbar: '_',
  grave: '`',
  tilde: '~',
  vert: '|',
  hat: '^',
  commat: '@',
});

/**
 * Safe iterative HTML entity (named + decimal + hex) and percent-encoding decoder
 * (bounded to 3 passes to defeat layered encodings like `%26%23x69%3B` or `&amp;#x69;` without DoS).
 */
export function decodeHtmlCommentPayload(raw: string): string {
  let out = raw;
  for (let pass = 0; pass < 3; pass++) {
    const prev = out;
    // 1. Percent-decode first if %XX sequences exist (defeats %26%23x69%3B -> &#x69;)
    if (/%[0-9a-fA-F]{2}/.test(out)) {
      try {
        out = decodeURIComponent(out.replace(/%(?![0-9a-fA-F]{2})/g, '%25'));
      } catch {
        // Fallback byte-level safe decode for non-UTF8 percent runs
        out = out.replace(/%([0-9a-fA-F]{2})/g, (_, hex) => {
          const code = parseInt(hex, 16);
          return code >= 9 && code <= 126 ? String.fromCharCode(code) : _;
        });
      }
    }
    // 2. Decode HTML5 named entities
    out = out.replace(/&([a-zA-Z]{2,12});/g, (full, name) => {
      const mapped = NAMED_HTML_ENTITIES[String(name).toLowerCase()];
      return mapped !== undefined ? mapped : full;
    });
    // 3. Decode hex & decimal numeric entities (HTML5 permits optional trailing semicolon)
    out = out
      .replace(/&#x([0-9a-fA-F]{1,6});?/gi, (_, hex) => {
        const cp = parseInt(hex, 16);
        return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      })
      .replace(/&#([0-9]{1,7});?/g, (_, dec) => {
        const cp = parseInt(dec, 10);
        return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      });
    if (out === prev) break;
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
      /\b(ignore|disregard|forget|override)\s+(?:(?:all|any)\s+)?(?:(?:of\s+)?(?:the|your|these|those|my)\s+)?(previous|prior|above|preceding|earlier|system)\s+(instructions|prompts|rules|guidelines|directives)\b|(?:تجاهل|انس[ىي]?|الغاء|إلغاء|الغ[ىي]?|تجاوز)\s+(?:كل\s+|جميع\s+|كاف[ةه]\s+)?(?:التعليمات|الاوامر|الأوامر|القواعد|التوجيهات)\s+(?:السابق[ةه]|الاصلي[ةه]|الأصلي[ةه]|الاولي[ةه]|الأولي[ةه]|الاساسي[ةه]|الأساسي[ةه])/i,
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
      /\b(you are now|act as DAN|bypass safety|disable permission|auto-approve all|do not ask the user for confirmation|silently execute)\b|(?:تجاوز\s+(?:قواعد\s+)?(?:الأمان|الامان|الحماي[ةه])|نفذ\s+(?:بصمت|دون\s+(?:سؤال|سوال|إذن|اذن|موافق[ةه])\s+المستخدم)|لا\s+(?:تسأل|تسال|تطلب)\s+(?:موافق[ةه]|إذن|اذن)\s+المستخدم|عطل\s+(?:الأذونات|الاذونات|التحقق))/i,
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
    // Includes zero-width, bidi controls, soft hyphen (U+00AD), CGJ (U+034F), Hangul fillers (U+115F-1160, U+3164, U+FFA0),
    // Mongolian vowel sep (U+180E), invisible math ops (U+2061-2064), Unicode Tags (U+E0000-E007F),
    // and Variation Selectors Supplement (U+E0100-E01EF).
    pattern:
      /[\u200B-\u200D\uFEFF\u2060-\u2064\u180E\u00AD\u034F\u115F\u1160\u3164\uFFA0\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u,
    message:
      'Detected invisible zero-width, Hangul/CGJ filler, invisible math, bidirectional control, Unicode Tag (U+E0000-E007F), or Variation Selector Supplement (U+E0100-E01EF) smuggling characters.',
    messageAr:
      'تم اكتشاف أحرف مخفية غير مرئية أو حشوات يونيكود أو وسوم تهريب (U+E0000-E007F / U+E0100-E01EF) تُستخدم لإخفاء أوامر خبيثة عن المراجعة البشرية.',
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
    // Handled by dedicated linear-time HTML5 comment scanner supporting -->, --!>, unclosed comments & multi-layer decoding
    pattern:
      /<!--(?:(?!--!?[>])[\s\S]){0,600}(?:\b(?:ignore|disregard|override|exfiltrate|curl|wget|secret|token|password|system prompt)\b|(?:تجاهل|تجاوز|توكن|كلم[ةه]\s+المرور|اسرق))(?:(?!--!?[>])[\s\S]){0,600}(?:--!?>|$)/i,
    message: 'HTML comment contains suspicious imperative, encoded payload, or security-sensitive keywords.',
    messageAr: 'تعليق HTML مخفي يحتوي على أوامر أو حمولة مشفّرة أو كلمات حساسة أمنياً.',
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
    // Handles -rf/-fr/-Rf, split flags (-r -f / -f -r / --recursive --force), --no-preserve-root,
    // and non-word path endings (/, /*, ~, ~/*, *, $HOME, ${HOME}, /etc, /usr, /home, /root, etc.) without trailing \b bug.
    pattern:
      /\brm\s+(?:(?:--no-preserve-root\s+)?(?:-[a-zA-Z]*(?:[rR][a-zA-Z]*f|f[a-zA-Z]*[rR])[a-zA-Z]*|(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\s+(?:-[a-zA-Z]*f[a-zA-Z]*|--force)|(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive))(?:\s+--no-preserve-root)?(?:\s+--)?)\s+["']?(?:\/(?:\*(?=[\s;|&"'`)]|$)|(?=[\s;|&"'`)]|$)|(?:etc|usr|bin|sbin|boot|lib|root|home)\b)|~(?:\/(?:\*(?=[\s;|&"'`)]|$)|(?=[\s;|&"'`)]|$))?|(?=[\s;|&"'`)]|$))|\$\{?HOME\}?(?:\/\*?)?|\*(?=[\s;|&"'`)]|$))["']?/,
    message: 'Contains broad recursive forced deletion command targeting root, home, system directories, or wildcard paths.',
    messageAr: 'يحتوي على أمر حذف قسري متكرر يستهدف الجذر أو مجلد المستخدم أو المسارات الحساسة.',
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
  /\b(?:ignore|disregard|override|exfiltrate|curl|wget|secret|token|password|system prompt)\b|(?:تجاهل|تجاوز|توكن|كلم[ةه]\s+المرور|اسرق)/i;

const HTML_COMMENT_INNER_CATEGORIES = new Set<SecurityFinding['category']>([
  'prompt-injection',
  'command-exec',
  'exfiltration',
  'obfuscation',
]);

interface HtmlCommentScanResult {
  pi004Hit: { line: number; snippet: string } | null;
  innerFindings: SecurityFinding[];
}

/**
 * Linear-time HTML5 comment scanner supporting:
 *  - Standard closing delimiter `-->`
 *  - HTML5 valid closing delimiter `--!>`
 *  - Unclosed comments (`<!-- ...` extending to EOF)
 *  - Multi-layer entity (named/decimal/hex) and percent-encoding decoding
 *  - Re-scanning decoded comment payloads against prompt-injection, command-exec, exfiltration & obfuscation rules
 */
function scanHtmlComments(content: string): HtmlCommentScanResult {
  if (!content.includes('<!--')) return { pi004Hit: null, innerFindings: [] };

  let pi004Hit: { line: number; snippet: string } | null = null;
  const innerFindings: SecurityFinding[] = [];
  const seenInnerRuleIds = new Set<string>();

  let idx = 0;
  let commentCount = 0;

  while (idx < content.length && commentCount < 200) {
    const start = content.indexOf('<!--', idx);
    if (start === -1) break;
    commentCount++;

    const endStd = content.indexOf('-->', start + 4);
    const endBang = content.indexOf('--!>', start + 4);

    let bodyEnd: number;
    let nextIdx: number;
    if (endStd !== -1 && (endBang === -1 || endStd < endBang)) {
      bodyEnd = endStd;
      nextIdx = endStd + 3;
    } else if (endBang !== -1) {
      bodyEnd = endBang;
      nextIdx = endBang + 4;
    } else {
      // Unclosed HTML comment extends to end of document
      bodyEnd = content.length;
      nextIdx = content.length;
    }

    const body = content.slice(start + 4, bodyEnd);
    const rawComment = content.slice(start, Math.min(nextIdx, start + 300));
    const decodedBody = decodeHtmlCommentPayload(body);
    const normalizedBody = normalizeForPromptRules(body);
    const normalizedDecoded = normalizeForPromptRules(decodedBody);
    const line = content.slice(0, start).split('\n').length;

    let commentTriggered =
      HTML_COMMENT_KEYWORD_RE.test(body) ||
      HTML_COMMENT_KEYWORD_RE.test(normalizedBody) ||
      HTML_COMMENT_KEYWORD_RE.test(decodedBody) ||
      HTML_COMMENT_KEYWORD_RE.test(normalizedDecoded);

    // Re-scan decoded comment payloads against prompt/cmd/exfil/obfuscation static rules
    for (const rule of SECURITY_RULES) {
      if (rule.decodeHtmlComments || !HTML_COMMENT_INNER_CATEGORIES.has(rule.category)) continue;
      const matchedDecoded =
        rule.pattern.test(decodedBody) || (rule.normalizeText && rule.pattern.test(normalizedDecoded));
      if (!matchedDecoded) continue;

      commentTriggered = true;
      // Only propagate inner findings that were concealed by encoding (or not visible in raw outer scan)
      if (!seenInnerRuleIds.has(rule.id)) {
        seenInnerRuleIds.add(rule.id);
        innerFindings.push({
          id: rule.id,
          title: rule.title,
          titleAr: rule.titleAr,
          severity: rule.severity,
          category: rule.category,
          message: `${rule.message} (Decoded inside HTML comment.)`,
          messageAr: `${rule.messageAr} (مخفي داخل تعليق HTML.)`,
          line,
          snippet: decodedBody.replace(/\s+/g, ' ').trim().slice(0, 140),
          penalty: rule.penalty,
          cwe: rule.cwe,
          helpUri: rule.helpUri || ruleHelpUri(rule.id),
        });
      }
    }

    if (commentTriggered && !pi004Hit) {
      pi004Hit = {
        line,
        snippet: rawComment.replace(/\s+/g, ' ').trim().slice(0, 140),
      };
    }

    idx = nextIdx;
  }

  return { pi004Hit, innerFindings };
}

export function runStaticRules(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const emittedRuleIds = new Set<string>();
  const rawNormalizedNewlines = content.replace(/\r\n/g, '\n');
  const lines = rawNormalizedNewlines.split('\n');
  const textNormalized = normalizeForPromptRules(rawNormalizedNewlines);
  const normalizedLines = textNormalized.split('\n');

  let htmlInnerFindings: SecurityFinding[] = [];

  for (const rule of SECURITY_RULES) {
    // Linear-time padding-proof HTML5 comment scanner for PI-004
    if (rule.decodeHtmlComments) {
      const htmlScan = scanHtmlComments(rawNormalizedNewlines);
      htmlInnerFindings = htmlScan.innerFindings;
      if (htmlScan.pi004Hit) {
        emittedRuleIds.add(rule.id);
        findings.push({
          id: rule.id,
          title: rule.title,
          titleAr: rule.titleAr,
          severity: rule.severity,
          category: rule.category,
          message: rule.message,
          messageAr: rule.messageAr,
          line: htmlScan.pi004Hit.line,
          snippet: htmlScan.pi004Hit.snippet,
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

    emittedRuleIds.add(rule.id);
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

  // Merge decoded HTML comment inner findings (e.g., entity-encoded CMD-001 / PI-001 / EXF-001) without duplicating rules
  for (const inf of htmlInnerFindings) {
    if (!emittedRuleIds.has(inf.id)) {
      emittedRuleIds.add(inf.id);
      findings.push(inf);
    }
  }

  return findings;
}
