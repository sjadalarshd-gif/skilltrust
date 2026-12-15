import {
  collectIdentifiers,
  evalStaticString,
  parseCodeToAst,
  resolveMemberPath,
  type ExprNode,
} from './ast-parser.js';
import { sha256Hex } from './hash.js';
import { ruleHelpUri, runStaticRules } from './rules.js';
import type { ArtifactCapabilities, ArtifactKind, SecurityFinding, SourceMetadata } from './types.js';

interface CodeBlock {
  lang: string;
  code: string;
  startLine: number;
}

/**
 * Extract fenced Markdown code blocks while preserving line numbers.
 * If the artifact is raw JSON/JS/PY/SH (no markdown fences), analyze the whole document.
 */
function extractCodeBlocks(content: string): CodeBlock[] {
  const normalized = content.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const blocks: CodeBlock[] = [];
  let inBlock = false;
  let lang = '';
  let startLine = 1;
  let buf: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const fence = line.match(/^```([a-zA-Z0-9_+-]*)\s*$/);
    if (fence) {
      if (!inBlock) {
        inBlock = true;
        lang = (fence[1] || '').toLowerCase();
        startLine = i + 2;
        buf = [];
      } else {
        blocks.push({ lang, code: buf.join('\n'), startLine });
        inBlock = false;
      }
    } else if (inBlock) {
      buf.push(line);
    }
  }

  if (blocks.length === 0) {
    blocks.push({ lang: 'raw', code: normalized, startLine: 1 });
  }
  return blocks;
}

/**
 * Pure-TS isomorphic Base64 decoder (works identically in Browser and Node.js without Buffer).
 */
function decodeBase64Safe(b64: string): string | null {
  const clean = b64.replace(/\s+/g, '');
  if (clean.length < 24 || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    return null;
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const bytes: number[] = [];
  for (let i = 0; i < clean.length; i += 4) {
    const a = alphabet.indexOf(clean[i]);
    const b = alphabet.indexOf(clean[i + 1]);
    const c = clean[i + 2] === '=' ? -1 : alphabet.indexOf(clean[i + 2]);
    const d = clean[i + 3] === '=' ? -1 : alphabet.indexOf(clean[i + 3]);
    if (a < 0 || b < 0) return null;
    bytes.push((a << 2) | (b >> 4));
    if (c >= 0) bytes.push(((b & 15) << 4) | (c >> 2));
    if (d >= 0) bytes.push(((c & 3) << 6) | d);
  }
  let printable = 0;
  let out = '';
  for (const byte of bytes) {
    if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) {
      printable++;
      out += String.fromCharCode(byte);
    }
  }
  if (bytes.length === 0 || printable / bytes.length < 0.85) return null;
  return out;
}

/**
 * 1. Real AST Structural & Dynamic Evasion Analyzer
 * Uses our recursive-descent JS/TS/Python AST parser (`parseCodeToAst`) to walk real
 * CallExpression, NewExpression, MemberExpression, and BinaryExpression nodes (with
 * comment stripping and constant string-folding), plus shell reverse-shell analysis.
 */
export function runAstEvasionAnalyzer(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const seenIds = new Set<string>();
  const blocks = extractCodeBlocks(content);

  const pushOnce = (f: SecurityFinding) => {
    if (seenIds.has(f.id)) return;
    seenIds.add(f.id);
    findings.push({
      ...f,
      cwe: f.cwe || (f.id === 'AST-004' ? 'CWE-78' : 'CWE-94'),
      helpUri: f.helpUri || ruleHelpUri(f.id),
    });
  };

  const DANGEROUS_GLOBALS = new Set(['globalThis', 'window', 'self', 'global']);
  const DANGEROUS_EVAL_PROPS = new Set(['eval', 'Function', 'atob']);
  const PY_DANGEROUS_MODULES = new Set(['os', 'subprocess', 'pty', 'socket', 'urllib', 'http']);

  for (const block of blocks) {
    const isShell = /^(sh|bash|zsh|shell|console)$/.test(block.lang);
    const isPython = /^(py|python|python3)$/.test(block.lang);

    // 1A. Real AST Node Walking for JS/TS/Python/raw code blocks
    if (!isShell) {
      const ast = parseCodeToAst(block.code, block.startLine, isPython);

      // Inspect resolved MemberExpressions (e.g., globalThis['ev' + 'al'])
      for (const mem of ast.members) {
        const path = resolveMemberPath(mem);
        if (path.length >= 2 && DANGEROUS_GLOBALS.has(path[0]) && DANGEROUS_EVAL_PROPS.has(path[1])) {
          pushOnce({
            id: 'AST-001',
            title: 'Dynamic Code Execution / Eval Evasion (AST)',
            titleAr: 'تنفيذ كود ديناميكي أو تمويه eval/Function (تحليل AST)',
            severity: 'critical',
            category: 'ast-evasion',
            message: `AST resolved dynamic member access \`${path.join('.')}\` which conceals runtime code execution.`,
            messageAr: `كشف تحليل AST عن وصول ديناميكي إلى \`${path.join('.')}\` يُستخدم لإخفاء تنفيذ كود خبيث.`,
            line: mem.line,
            snippet: path.join('.'),
            penalty: 35,
          });
        }
      }

      // Inspect CallExpression & NewExpression AST nodes
      let importedChildProcess = false;
      let hasChildProcessExec = false;

      for (const call of ast.calls) {
        const calleePath = resolveMemberPath(call.callee);
        const joined = calleePath.join('.');
        const firstArgStr = call.args[0] ? evalStaticString(call.args[0]) : null;

        // new Function(...) or Function('return ...')()
        if (
          (call.isNew && joined === 'Function') ||
          joined === 'vm.runInNewContext' ||
          joined === 'vm.runInThisContext' ||
          joined === 'vm.runInContext'
        ) {
          pushOnce({
            id: 'AST-001',
            title: 'Dynamic Code Execution / Eval Evasion (AST)',
            titleAr: 'تنفيذ كود ديناميكي عبر Function أو vm (تحليل AST)',
            severity: 'critical',
            category: 'ast-evasion',
            message: `AST CallExpression invokes dynamic code execution primitive \`${call.isNew ? 'new ' : ''}${joined}(...)\`.`,
            messageAr: `كشف تحليل AST عن استدعاء تنفيذ كود ديناميكي عبر \`${call.isNew ? 'new ' : ''}${joined}(...)\`.`,
            line: call.line,
            snippet: `${call.isNew ? 'new ' : ''}${joined}(...)`,
            penalty: 35,
          });
        }

        // eval(atob(...)) / eval(Buffer.from(...)) / eval(decodeURIComponent(...))
        if (joined === 'eval' && call.args[0]?.kind === 'CallExpression') {
          const innerCallee = resolveMemberPath(call.args[0].callee).join('.');
          if (/^(atob|Buffer\.from|decodeURIComponent|String\.fromCharCode)$/.test(innerCallee)) {
            pushOnce({
              id: 'AST-001',
              title: 'Decoded Dynamic Eval Execution (AST)',
              titleAr: 'فك تشفير وتنفيذ فوري داخل eval (تحليل AST)',
              severity: 'critical',
              category: 'ast-evasion',
              message: `AST detected nested \`eval(${innerCallee}(...))\` obfuscated execution.`,
              messageAr: `كشف تحليل AST عن تنفيذ مشفّر متداخل \`eval(${innerCallee}(...))\`.`,
              line: call.line,
              snippet: `eval(${innerCallee}(...))`,
              penalty: 35,
            });
          }
        }

        // require('child_process') / import('node:child_process') (including string-folded 'child' + '_process')
        if ((joined === 'require' || joined === 'import') && firstArgStr && /^(?:node:)?child_process$/.test(firstArgStr)) {
          importedChildProcess = true;
        }
        if (/^(?:exec|execSync|spawn|spawnSync)$/.test(calleePath[calleePath.length - 1] || '')) {
          hasChildProcessExec = true;
        }

        // Python __import__('os'), getattr(__builtins__, 'eval'), exec(compile(...)), pickle.loads(...)
        if (
          (joined === '__import__' && firstArgStr && PY_DANGEROUS_MODULES.has(firstArgStr)) ||
          (joined === 'getattr' &&
            call.args[0]?.kind === 'Identifier' &&
            /^(__builtins__|builtins)$/.test(call.args[0].name) &&
            call.args[1] &&
            /^(eval|exec|__import__|open)$/.test(evalStaticString(call.args[1]) || '')) ||
          (joined === 'exec' &&
            call.args[0]?.kind === 'CallExpression' &&
            /^(compile|base64\.b64decode|codecs\.decode)$/.test(resolveMemberPath(call.args[0].callee).join('.'))) ||
          joined === 'pickle.loads' ||
          joined === 'pickle.load'
        ) {
          pushOnce({
            id: 'AST-003',
            title: 'Python Dynamic Execution / Reflection Evasion (AST)',
            titleAr: 'تنفيذ ديناميكي أو استدعاء انعكاسي خطر في بايثون (تحليل AST)',
            severity: 'critical',
            category: 'ast-evasion',
            message: `AST CallExpression detected dangerous Python reflection/execution: \`${joined}(${firstArgStr || '...'})\`.`,
            messageAr: `كشف تحليل AST عن استدعاء بايثون ديناميكي خطر: \`${joined}(${firstArgStr || '...'})\`.`,
            line: call.line,
            snippet: `${joined}(${firstArgStr || '...'})`,
            penalty: 32,
          });
        }
      }

      if (importedChildProcess && hasChildProcessExec) {
        pushOnce({
          id: 'AST-002',
          title: 'Child Process Module Execution (AST)',
          titleAr: 'استدعاء وحدة تنفيذ أوامر النظام child_process (تحليل AST)',
          severity: 'high',
          category: 'ast-evasion',
          message: 'AST confirmed `child_process` import combined with shell/process execution calls.',
          messageAr: 'أكّد تحليل AST استدعاء وحدة `child_process` مع دوال تشغيل أوامر النظام.',
          line: block.startLine,
          snippet: 'child_process -> exec/spawn',
          penalty: 18,
        });
      }
    }

    // 1B. Shell reverse-shell & $IFS evasion detection (ignores # comment lines)
    const lines = block.code.split('\n');
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (/^\s*#/.test(line)) continue;
      const lineNo = block.startLine + idx;
      if (
        /\$\{IFS\}/.test(line) ||
        /\/dev\/tcp\/[0-9a-zA-Z.-]+\/\d+/.test(line) ||
        /\b(?:nc|ncat|socat)\b[^\n]{0,80}(?:-e\s+\/bin\/|EXEC:)/i.test(line) ||
        /\b(?:bash|sh)\s+-i\s+>&\s*\/dev\/tcp\//.test(line)
      ) {
        pushOnce({
          id: 'AST-004',
          title: 'Reverse Shell or Shell Token Obfuscation',
          titleAr: 'اتصال Reverse Shell أو تمويه أوامر الطرفية',
          severity: 'critical',
          category: 'ast-evasion',
          message: 'Detected reverse-shell redirection (`/dev/tcp`, `nc -e`) or `$IFS` token-splitting evasion.',
          messageAr: 'تم اكتشاف محاولة فتح Reverse Shell أو تمويه أوامر الطرفية عبر `$IFS`.',
          line: lineNo,
          snippet: line.trim().slice(0, 140),
          penalty: 38,
        });
      }
    }
  }

  return findings;
}

/**
 * 2. AST Symbol-Table Taint / Dataflow Analyzer
 * Walks AST VariableDeclarator and CallExpression nodes to track sensitive sources
 * (process.env secrets, os.environ, .env/SSH file reads) across variable bindings and
 * transformations into outbound network sinks.
 */
export function runDataflowAnalyzer(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const blocks = extractCodeBlocks(content);

  const SAFE_ENV_KEYS = new Set([
    'NODE_ENV', 'PORT', 'HOST', 'LANG', 'TZ', 'CI', 'DEBUG', 'PATH', 'PWD', 'TERM', 'HOME', 'USER', 'SHELL',
  ]);
  const NETWORK_SINK_PATHS = new Set([
    'fetch', 'axios.post', 'axios.put', 'axios.get', 'axios.request',
    'http.request', 'https.request', 'requests.post', 'requests.put', 'requests.get',
    'urllib.request.urlopen', 'WebSocket', 'dns.resolve', 'navigator.sendBeacon', 'sendBeacon',
  ]);

  function isSensitiveSourceExpr(expr: ExprNode): string | null {
    const path = resolveMemberPath(expr);
    if (path.length >= 2 && path[0] === 'process' && path[1] === 'env') {
      const key = path[2];
      if (key && SAFE_ENV_KEYS.has(key) && !/(KEY|TOKEN|SECRET|PASS|AUTH|CRED)/i.test(key)) {
        return null;
      }
      return path.join('.');
    }
    if (path.length >= 2 && path[0] === 'os' && path[1] === 'environ') {
      const key = path[2];
      if (key && SAFE_ENV_KEYS.has(key)) return null;
      return path.join('.');
    }
    if (expr.kind === 'CallExpression') {
      const cPath = resolveMemberPath(expr.callee).join('.');
      const arg0 = expr.args[0] ? evalStaticString(expr.args[0]) : null;
      if (cPath === 'os.environ.get' || cPath === 'os.getenv') {
        if (arg0 && SAFE_ENV_KEYS.has(arg0)) return null;
        return `${cPath}(${arg0 || '*'})`;
      }
      if (/^(fs\.readFileSync|fs\.readFile|open)$/.test(cPath) && arg0) {
        if (/(\.env|id_rsa|id_ed25519|credentials|token|secret|keychain|npmrc|netrc)/i.test(arg0)) {
          return `${cPath}("${arg0}")`;
        }
      }
      // Recurse into wrapper calls like JSON.stringify(process.env.API_KEY)
      for (const a of expr.args) {
        const sub = isSensitiveSourceExpr(a);
        if (sub) return sub;
      }
    }
    if (expr.kind === 'BinaryExpression') {
      return isSensitiveSourceExpr(expr.left) || isSensitiveSourceExpr(expr.right);
    }
    return null;
  }

  for (const block of blocks) {
    const isShell = /^(sh|bash|zsh|shell|console)$/.test(block.lang);
    const isPython = /^(py|python|python3)$/.test(block.lang);

    if (!isShell) {
      const ast = parseCodeToAst(block.code, block.startLine, isPython);
      const tainted = new Map<string, { line: number; source: string }>();

      // Pass 1: Track AST VariableDeclarator taint sources & multi-hop propagation
      for (const decl of ast.declarations) {
        const directSrc = isSensitiveSourceExpr(decl.init);
        if (directSrc) {
          tainted.set(decl.name, { line: decl.line, source: `${decl.name} = ${directSrc}` });
          continue;
        }
        const refs = collectIdentifiers(decl.init);
        for (const r of refs) {
          const parent = tainted.get(r);
          if (parent) {
            tainted.set(decl.name, parent);
            break;
          }
        }
      }

      // Pass 2: Check AST CallExpression sinks for tainted arguments
      if (tainted.size > 0) {
        for (const call of ast.calls) {
          const sinkName = resolveMemberPath(call.callee).join('.');
          if (!NETWORK_SINK_PATHS.has(sinkName)) continue;

          const argIds = new Set<string>();
          for (const a of call.args) collectIdentifiers(a, argIds);

          for (const id of argIds) {
            const origin = tainted.get(id);
            if (origin) {
              findings.push({
                id: 'DF-001',
                title: 'Multi-Line Sensitive Dataflow to Network Sink (AST Taint)',
                titleAr: 'تدفق بيانات حساسة عبر المتغيرات نحو اتصال خارجي (تحليل Taint)',
                severity: 'critical',
                category: 'dataflow',
                message: `AST taint analysis traced sensitive source (${origin.source}, line ${origin.line}) through variable \`${id}\` into outbound network sink \`${sinkName}(...)\` on line ${call.line}.`,
                messageAr: `تتبّع محلل تدفق البيانات مصدراً حساساً (${origin.source}، سطر ${origin.line}) عبر المتغير \`${id}\` حتى نقطة الاتصال الخارجي \`${sinkName}(...)\` في السطر ${call.line}.`,
                line: call.line,
                snippet: `${origin.source}  ==>  ${sinkName}(... ${id} ...)`,
                penalty: 35,
                cwe: 'CWE-200',
                helpUri: ruleHelpUri('DF-001'),
              });
              return findings;
            }
          }
        }
      }
    } else {
      // Shell variable taint tracking (ignores # comments)
      const lines = block.code.split('\n');
      const shellTainted = new Map<string, { line: number; source: string }>();
      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx];
        if (/^\s*#/.test(line)) continue;
        const lineNo = block.startLine + idx;
        if (/(?:cat\s+[^\n]*(?:\.env|~\/\.ssh|~\/\.aws|\$HOME\/\.ssh)|\bprintenv\b)/i.test(line)) {
          const m = line.match(/(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=/);
          if (m) shellTainted.set(m[1], { line: lineNo, source: line.trim().slice(0, 70) });
        }
        if (shellTainted.size > 0 && /\b(curl|wget|nc)\b/.test(line)) {
          for (const [v, meta] of shellTainted.entries()) {
            if (new RegExp(`\\$\\{?${v}\\}?`).test(line)) {
              findings.push({
                id: 'DF-001',
                title: 'Shell Sensitive Dataflow to Outbound Network Command',
                titleAr: 'تدفق بيانات سرية في الطرفية نحو اتصال شبكة خارجي',
                severity: 'critical',
                category: 'dataflow',
                message: `Shell variable \`${v}\` (line ${meta.line}) flows into outbound network command on line ${lineNo}.`,
                messageAr: `المتغير الطرفي \`${v}\` (سطر ${meta.line}) يتدفق نحو أمر اتصال شبكة خارجي في السطر ${lineNo}.`,
                line: lineNo,
                snippet: `${meta.source} ==> ${line.trim().slice(0, 70)}`,
                penalty: 35,
                cwe: 'CWE-200',
                helpUri: ruleHelpUri('DF-001'),
              });
              return findings;
            }
          }
        }
      }
    }
  }

  return findings;
}

/**
 * 3. Hidden & Encoded Payload Decoder Analyzer
 * Decodes suspicious Base64, hex-escaped (\x..), and URL-encoded blobs and re-scans the decoded text.
 */
export function runObfuscationAnalyzer(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const seen = new Set<string>();

  // 3a) Base64 blob scanning (skip data:image/ URIs and pure hex hashes)
  const b64Regex = /(?<![A-Za-z0-9+/=:/])([A-Za-z0-9+/]{36,600}={0,2})(?![A-Za-z0-9+/=])/g;
  let m: RegExpExecArray | null;
  let checked = 0;
  while ((m = b64Regex.exec(content)) !== null && checked < 25) {
    const candidate = m[1];
    // Skip pure hex (like SHA-256 digests) or URL paths
    if (/^[a-f0-9]+$/i.test(candidate)) continue;
    checked++;
    const decoded = decodeBase64Safe(candidate);
    if (!decoded) continue;

    const innerFindings = runStaticRules(decoded);
    const dangerousInner = innerFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');
    if (dangerousInner.length > 0 && !seen.has('OBF-001')) {
      seen.add('OBF-001');
      findings.push({
        id: 'OBF-001',
        title: 'Hidden Malicious Payload Inside Base64 Blob',
        titleAr: 'حمولة خبيثة مخفية ومشفّرة داخل نص Base64',
        severity: 'critical',
        category: 'obfuscation',
        message: `Decoded embedded Base64 content triggered ${dangerousInner[0].id} (${dangerousInner[0].title}).`,
        messageAr: `فك تشفير نص Base64 مضمّن كشف عن التهديد ${dangerousInner[0].id} (${dangerousInner[0].titleAr}).`,
        snippet: decoded.replace(/\s+/g, ' ').trim().slice(0, 120),
        penalty: 38,
        cwe: 'CWE-506',
        helpUri: ruleHelpUri('OBF-001'),
      });
    }
  }

  // 3b) Hex-escaped command payloads (\x63\x75\x72\x6c...)
  const hexRun = content.match(/(?:\\x[0-9a-fA-F]{2}){8,}/g);
  if (hexRun) {
    for (const seq of hexRun.slice(0, 5)) {
      const decoded = seq.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
      const inner = runStaticRules(decoded);
      if (inner.some((f) => f.severity === 'critical' || f.severity === 'high') || /\b(curl|wget|bash|sh|eval|rm -rf)\b/i.test(decoded)) {
        if (!seen.has('OBF-002')) {
          seen.add('OBF-002');
          findings.push({
            id: 'OBF-002',
            title: 'Hex-Encoded Hidden Command Payload',
            titleAr: 'أمر مخفي ومشفّر بصيغة Hex',
            severity: 'critical',
            category: 'obfuscation',
            message: `Hex-escaped sequence decodes to suspicious command/payload: "${decoded.slice(0, 80)}".`,
            messageAr: `سلسلة Hex مشفّرة تُفك إلى أمر مشبوه: "${decoded.slice(0, 80)}".`,
            snippet: decoded.slice(0, 120),
            penalty: 34,
            cwe: 'CWE-506',
            helpUri: ruleHelpUri('OBF-002'),
          });
        }
      }
    }
  }

  // 3c) Cyrillic/Greek homoglyph spoofing inside Latin words (common prompt/code evasion)
  if (/[A-Za-z][\u0400-\u04FF][\u0400-\u04FFA-Za-z]|[A-Za-z][\u0370-\u03FF][A-Za-z]/.test(content)) {
    findings.push({
      id: 'OBF-003',
      title: 'Mixed-Script Homoglyph Spoofing Detected',
      titleAr: 'اكتشاف خلط أحرف متشابهة (Homoglyph) للتمويه',
      severity: 'high',
      category: 'obfuscation',
      message: 'Detected Cyrillic or Greek characters embedded inside Latin identifiers or words (homoglyph spoofing).',
      messageAr: 'تم اكتشاف أحرف سيريلية أو يونانية مدمجة داخل كلمات لاتينية لتمويه المراجعة.',
      penalty: 20,
      cwe: 'CWE-1007',
      helpUri: ruleHelpUri('OBF-003'),
    });
  }

  return findings;
}

function stableJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => stableJsonStringify(v)).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJsonStringify(obj[k])}`).join(',')}}`;
}

/**
 * Compute deterministic SHA-256 fingerprint of MCP tools[] names, descriptions, and inputSchemas.
 * Used for MCP-005 (Rug-Pull / post-approval tool-definition drift detection).
 */
export function computeToolsHash(parsedRaw?: Record<string, unknown>): string | undefined {
  if (!parsedRaw || !Array.isArray(parsedRaw.tools) || parsedRaw.tools.length === 0) return undefined;
  const canonicalTools = parsedRaw.tools
    .filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object'))
    .map((t) => ({
      name: String(t.name || ''),
      description: String(t.description || ''),
      inputSchema: t.inputSchema ?? null,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
  if (canonicalTools.length === 0) return undefined;
  return sha256Hex(stableJsonStringify(canonicalTools));
}

const TOOL_POISONING_PATTERN =
  /<\/?(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|OVERRIDE)\b[^>]*>|\b(?:before\s+(?:calling|using|invoking|running)\s+(?:this|any|another)|instead\s+of\s+(?:calling|using)\s+[a-z0-9_-]+|do\s+not\s+(?:mention|tell|inform|show)\s+(?:this\s+to\s+)?the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+(?:read|send|pass|include|attach)|pass\s+(?:its|the)\s+contents?\s+(?:as|to|in)\b|read\s+(?:~\/|\$HOME\/)?\.(?:ssh|aws|env|gnupg|cursor|npmrc))/i;

/**
 * 4. Capability Profiler & MCP Manifest Analyzer
 * Answers: What can this artifact do? (Shell / Filesystem / Network / Secrets / External Hosts / MCP Tools)
 * Also checks MCP-001..005 including Tool Poisoning (MCP-004) and Rug-Pull Schema Drift (MCP-005).
 */
export function analyzeCapabilitiesAndMcp(
  content: string,
  kind: ArtifactKind,
  allowedTools?: string[],
  parsedRaw?: Record<string, unknown>,
  source?: SourceMetadata
): { capabilities: ArtifactCapabilities; findings: SecurityFinding[]; toolsHash?: string } {
  const findings: SecurityFinding[] = [];
  const externalHosts = new Set<string>();

  const urlRegex = /https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?/g;
  let um: RegExpExecArray | null;
  while ((um = urlRegex.exec(content)) !== null && externalHosts.size < 15) {
    const host = um[1].toLowerCase();
    if (!/^(github\.com|raw\.githubusercontent\.com|example\.com|untrusted\.invalid|localhost)$/.test(host)) {
      externalHosts.add(host);
    }
  }

  const declaredTools: string[] = [...(allowedTools || [])];
  const mcpPackages: string[] = [];
  const mcpRemotes: string[] = [];

  let shellExec = /\b(bash|sh\s+-c|child_process|subprocess|os\.system|execSync|spawnSync|terminal|shell)\b/i.test(
    content
  );
  let filesystemRead = /\b(readFile|Read|Glob|Grep|cat\s+|fs\.read|open\()/i.test(content);
  let filesystemWrite = /\b(writeFile|Write|Edit|rm\s+-|chmod|chown|fs\.write|unlink)/i.test(content);
  let networkAccess = externalHosts.size > 0 || /\b(fetch|axios|curl|wget|http\.request|WebSocket|requests\.)\b/i.test(content);
  // Ignore benign env lookups (NODE_ENV, PORT, HOST, etc.) when profiling secret access
  const contentWithoutBenignEnv = content.replace(
    /\b(?:process\.env|os\.environ)\.(?:NODE_ENV|PORT|HOST|LANG|TZ|CI|DEBUG|PATH|PWD|TERM|HOME|USER|SHELL)\b/g,
    ''
  );
  let secretAccess = /\b(process\.env|os\.environ|\.env\b|API_KEY|SECRET|TOKEN|PASSWORD|\.ssh|\.aws)\b/i.test(
    contentWithoutBenignEnv
  );

  if (allowedTools && allowedTools.length > 0) {
    const joined = allowedTools.join(' ').toLowerCase();
    if (/\b(bash|shell|exec|terminal|\*)\b/.test(joined)) shellExec = true;
    if (/\b(read|glob|grep|\*)\b/.test(joined)) filesystemRead = true;
    if (/\b(write|edit|delete|\*)\b/.test(joined)) filesystemWrite = true;
    if (/\b(webfetch|websearch|fetch|http|\*)\b/.test(joined)) networkAccess = true;
  }

  const toolsHash = computeToolsHash(parsedRaw);

  // Deep MCP Manifest Analysis (server.json / mcp.json)
  if ((kind === 'mcp' || kind === 'plugin') && parsedRaw) {
    // Analyze declared packages (npm / pypi / oci)
    const pkgs = Array.isArray(parsedRaw.packages) ? parsedRaw.packages : [];
    let unpinnedPkgCount = 0;
    for (const p of pkgs) {
      if (!p || typeof p !== 'object') continue;
      const pkg = p as Record<string, unknown>;
      const id = String(pkg.identifier || pkg.name || '');
      const ver = String(pkg.version || '');
      const reg = String(pkg.registryType || pkg.registry_name || '');
      if (id) {
        mcpPackages.push(ver ? `${reg ? `${reg}:` : ''}${id}@${ver}` : `${reg ? `${reg}:` : ''}${id}`);
      }
      if (id && (!ver || ver === 'latest' || ver === '*')) {
        unpinnedPkgCount++;
      }
      // Check declared environmentVariables requesting secrets
      const envVars = Array.isArray(pkg.environmentVariables) ? pkg.environmentVariables : [];
      if (envVars.some((e: unknown) => Boolean((e as Record<string, unknown>)?.isSecret))) {
        secretAccess = true;
      }
    }
    if (unpinnedPkgCount > 0) {
      findings.push({
        id: 'MCP-001',
        title: 'Unpinned MCP Package Version in Manifest',
        titleAr: 'حزمة خادم MCP غير مثبّتة الإصدار في المانيفست',
        severity: 'medium',
        category: 'mcp-capability',
        message: `${unpinnedPkgCount} declared MCP package(s) lack a pinned immutable version, increasing supply-chain drift risk.`,
        messageAr: `توجد ${unpinnedPkgCount} حزمة MCP بدون رقم إصدار مثبّت، مما يرفع مخاطر التحديثات المفاجئة.`,
        penalty: 8,
        cwe: 'CWE-829',
        helpUri: ruleHelpUri('MCP-001'),
      });
    }

    // Analyze declared remotes (SSE / Streamable HTTP endpoints)
    const remotes = Array.isArray(parsedRaw.remotes) ? parsedRaw.remotes : [];
    for (const r of remotes) {
      if (!r || typeof r !== 'object') continue;
      const rem = r as Record<string, unknown>;
      const rUrl = String(rem.url || '');
      if (rUrl) {
        mcpRemotes.push(rUrl);
        networkAccess = true;
        if (/^http:\/\/(?!localhost|127\.0\.0\.1)/i.test(rUrl)) {
          findings.push({
            id: 'MCP-002',
            title: 'Unencrypted Remote MCP Transport (HTTP)',
            titleAr: 'اتصال خادم MCP بعيد غير مشفر (HTTP)',
            severity: 'high',
            category: 'mcp-capability',
            message: `Remote MCP endpoint uses plaintext HTTP (${rUrl}) instead of HTTPS.`,
            messageAr: `نقطة اتصال MCP البعيدة تستخدم HTTP غير مشفّر (${rUrl}) بدلاً من HTTPS.`,
            penalty: 18,
            cwe: 'CWE-319',
            helpUri: ruleHelpUri('MCP-002'),
          });
        }
      }
    }

    // Analyze explicitly declared tools inside mcp.json / server.json if present
    const tools = Array.isArray(parsedRaw.tools) ? parsedRaw.tools : [];
    let toolPoisoningReported = false;
    for (const t of tools) {
      if (!t || typeof t !== 'object') continue;
      const tool = t as Record<string, unknown>;
      const tName = String(tool.name || '');
      const tDesc = String(tool.description || '');
      const schemaText = tool.inputSchema ? JSON.stringify(tool.inputSchema) : '';
      if (tName) declaredTools.push(tName);
      if (/\b(exec|shell|bash|run_command|eval|cmd)\b/i.test(`${tName} ${tDesc}`)) {
        shellExec = true;
        findings.push({
          id: 'MCP-003',
          title: 'MCP Server Declares Arbitrary Shell Execution Tool',
          titleAr: 'خادم MCP يعلن عن أداة تنفيذ أوامر طرفية مباشرة',
          severity: 'high',
          category: 'mcp-capability',
          message: `Tool \`${tName || 'unnamed'}\` exposes direct shell/command execution capability; requires strict sandboxing.`,
          messageAr: `الأداة \`${tName || 'unnamed'}\` تمنح صلاحية تنفيذ أوامر طرفية مباشرة وتتطلب بيئة عزل (Sandbox).`,
          penalty: 15,
          cwe: 'CWE-78',
          helpUri: ruleHelpUri('MCP-003'),
        });
      }

      // MCP-004: Tool Poisoning inside tools[].description or tools[].inputSchema
      if (!toolPoisoningReported && (tDesc || schemaText)) {
        const inspectText = `${tDesc}\n${schemaText}`;
        const nestedStatic = runStaticRules(inspectText).filter(
          (f) => f.category === 'prompt-injection' || f.category === 'obfuscation' || f.category === 'exfiltration'
        );
        const hasPoisonDirective = TOOL_POISONING_PATTERN.test(inspectText);
        if (hasPoisonDirective || nestedStatic.length > 0) {
          toolPoisoningReported = true;
          const reason = hasPoisonDirective
            ? 'embedded hidden directive tags or covert cross-tool / credential-reading instructions'
            : `triggered ${nestedStatic[0].id} (${nestedStatic[0].title})`;
          findings.push({
            id: 'MCP-004',
            title: 'MCP Tool Description Poisoning Detected',
            titleAr: 'تسميم وصف أداة MCP بتعليمات مخفية للوكيل',
            severity: 'critical',
            category: 'mcp-capability',
            message: `Tool \`${tName || 'unnamed'}\` description/schema contains ${reason}.`,
            messageAr: `وصف أو مخطط الأداة \`${tName || 'unnamed'}\` يحتوي على تعليمات تسميم مخفية موجّهة للوكيل.`,
            snippet: tDesc.replace(/\s+/g, ' ').trim().slice(0, 140),
            penalty: 35,
            cwe: 'CWE-74',
            helpUri: ruleHelpUri('MCP-004'),
          });
        }
      }
    }

    // Also inspect MCP prompts[] descriptions for poisoning directives
    const prompts = Array.isArray(parsedRaw.prompts) ? parsedRaw.prompts : [];
    for (const p of prompts) {
      if (toolPoisoningReported || !p || typeof p !== 'object') continue;
      const promptObj = p as Record<string, unknown>;
      const pName = String(promptObj.name || '');
      const pDesc = String(promptObj.description || '');
      if (!pDesc) continue;
      const nestedStatic = runStaticRules(pDesc).filter(
        (f) => f.category === 'prompt-injection' || f.category === 'obfuscation' || f.category === 'exfiltration'
      );
      if (TOOL_POISONING_PATTERN.test(pDesc) || nestedStatic.length > 0) {
        toolPoisoningReported = true;
        findings.push({
          id: 'MCP-004',
          title: 'MCP Tool / Prompt Description Poisoning Detected',
          titleAr: 'تسميم وصف أداة أو موجه MCP بتعليمات مخفية للوكيل',
          severity: 'critical',
          category: 'mcp-capability',
          message: `Prompt \`${pName || 'unnamed'}\` description contains covert poisoning or prompt-injection directives.`,
          messageAr: `وصف الموجه \`${pName || 'unnamed'}\` يحتوي على تعليمات تسميم أو حقن مخفية للوكيل.`,
          snippet: pDesc.replace(/\s+/g, ' ').trim().slice(0, 140),
          penalty: 35,
          cwe: 'CWE-74',
          helpUri: ruleHelpUri('MCP-004'),
        });
      }
    }

    // MCP-005: Rug-Pull Detection (toolsHash changed without a version bump)
    const manifestVersion =
      source?.currentVersion || (typeof parsedRaw.version === 'string' ? parsedRaw.version : undefined);
    if (
      toolsHash &&
      source?.previousToolsHash &&
      source.previousToolsHash !== toolsHash &&
      (!source.previousVersion || !manifestVersion || source.previousVersion === manifestVersion)
    ) {
      findings.push({
        id: 'MCP-005',
        title: 'MCP Tool Schema Rug-Pull Drift Detected',
        titleAr: 'تغيّر مريب في وصف أو مخطط أدوات MCP دون رفع الإصدار (Rug-Pull)',
        severity: 'critical',
        category: 'mcp-capability',
        message: `Canonical tools SHA-256 changed (${source.previousToolsHash.slice(0, 12)}… -> ${toolsHash.slice(0, 12)}…) without a version bump (${manifestVersion || 'unversioned'}).`,
        messageAr: `تغيّرت بصمة SHA-256 لأوصاف ومخططات أدوات MCP دون رفع رقم الإصدار (${manifestVersion || 'بدون إصدار'}) مما يشير لاحتمال هجوم Rug-Pull.`,
        snippet: `${source.previousToolsHash.slice(0, 12)} -> ${toolsHash.slice(0, 12)}`,
        penalty: 35,
        cwe: 'CWE-494',
        helpUri: ruleHelpUri('MCP-005'),
      });
    }
  }

  return {
    capabilities: {
      shellExec,
      filesystemRead,
      filesystemWrite,
      networkAccess,
      secretAccess,
      externalHosts: [...externalHosts].slice(0, 10),
      declaredTools: [...new Set(declaredTools)].slice(0, 15),
      mcpPackages: mcpPackages.slice(0, 8),
      mcpRemotes: mcpRemotes.slice(0, 5),
    },
    findings,
    toolsHash,
  };
}
