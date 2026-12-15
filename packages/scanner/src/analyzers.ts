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
 * Extract fenced Markdown code blocks (CommonMark-compliant: supports backtick ```/```` and tilde ~~~ fences,
 * info strings like `ts title="app.ts"` or `js linenos`, up to 3 leading spaces, and unclosed fences at EOF).
 * If the artifact is raw JSON/JS/PY/SH (no markdown fences), analyze the whole document.
 */
function extractCodeBlocks(content: string): CodeBlock[] {
  const normalized = content.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const blocks: CodeBlock[] = [];
  let inBlock = false;
  let fenceChar = '';
  let fenceLen = 0;
  let lang = '';
  let startLine = 1;
  let buf: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!inBlock) {
      const open = line.match(/^\s{0,3}(`{3,}|~{3,})\s*([a-zA-Z0-9_+-]*)(?:[^\n]*)?$/);
      if (open) {
        // CommonMark rule: backtick fence info strings cannot contain backticks (prevents inline ```` ```foo``` ```` false matches)
        if (open[1][0] === '`' && line.slice(line.indexOf(open[1]) + open[1].length).includes('`')) {
          continue;
        }
        inBlock = true;
        fenceChar = open[1][0];
        fenceLen = open[1].length;
        lang = (open[2] || '').toLowerCase();
        startLine = i + 2;
        buf = [];
      }
    } else {
      const trimmed = line.trim();
      const isMatchingClose =
        trimmed.length >= fenceLen &&
        /^\s{0,3}(`{3,}|~{3,})\s*$/.test(line) &&
        trimmed[0] === fenceChar;
      if (isMatchingClose) {
        blocks.push({ lang, code: buf.join('\n'), startLine });
        inBlock = false;
        fenceChar = '';
        fenceLen = 0;
        buf = [];
      } else {
        buf.push(line);
      }
    }
  }

  // Unclosed code fence at EOF must STILL be analyzed so attackers cannot hide code by omitting closing fence
  if (inBlock && buf.length > 0) {
    blocks.push({ lang, code: buf.join('\n'), startLine });
  }

  if (blocks.length === 0) {
    blocks.push({ lang: 'raw', code: normalized, startLine: 1 });
  }
  return blocks;
}

// Fast O(1) lookup table for Base64 decoding (no indexOf scan inside hot loops)
const B64_LUT = new Int8Array(128).fill(-1);
{
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alpha.length; i++) {
    B64_LUT[alpha.charCodeAt(i)] = i;
  }
}

function isBase64CharCode(c: number): boolean {
  return (
    (c >= 65 && c <= 90) || // A-Z
    (c >= 97 && c <= 122) || // a-z
    (c >= 48 && c <= 57) || // 0-9
    c === 43 || // +
    c === 47 || // /
    c === 61 // =
  );
}

/**
 * Pure-TS isomorphic Base64 decoder (works identically in Browser and Node.js without Buffer).
 * Uses O(1) LUT so decoding large (>600 char, up to 64KB) blobs stays strictly linear and fast.
 */
function decodeBase64Safe(b64: string): string | null {
  const len = b64.length;
  if (len < 24 || len % 4 !== 0) return null;

  const pad = b64[len - 1] === '=' ? (b64[len - 2] === '=' ? 2 : 1) : 0;
  const outLen = (len >> 2) * 3 - pad;
  const bytes = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < len; i += 4) {
    const c0 = b64.charCodeAt(i);
    const c1 = b64.charCodeAt(i + 1);
    const c2 = b64.charCodeAt(i + 2);
    const c3 = b64.charCodeAt(i + 3);
    if (c0 > 127 || c1 > 127 || c2 > 127 || c3 > 127) return null;

    const a = B64_LUT[c0];
    const b = B64_LUT[c1];
    const isLast = i + 4 === len;
    const c = c2 === 61 && isLast ? -1 : B64_LUT[c2];
    const d = c3 === 61 && isLast ? -1 : B64_LUT[c3];

    if (a < 0 || b < 0 || (c < 0 && !(isLast && c2 === 61)) || (d < 0 && !(isLast && c3 === 61))) {
      return null;
    }

    bytes[outIdx++] = (a << 2) | (b >> 4);
    if (c >= 0 && outIdx < outLen) bytes[outIdx++] = ((b & 15) << 4) | (c >> 2);
    if (d >= 0 && outIdx < outLen) bytes[outIdx++] = ((c & 3) << 6) | d;
  }

  let printable = 0;
  for (let i = 0; i < outIdx; i++) {
    const byte = bytes[i];
    if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) {
      printable++;
    }
  }
  if (outIdx === 0 || printable / outIdx < 0.82) return null;

  // Decode printable ASCII/UTF-8 cleanly
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, outIdx));
  } catch {
    let out = '';
    for (let i = 0; i < outIdx; i++) {
      const byte = bytes[i];
      if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) {
        out += String.fromCharCode(byte);
      }
    }
    return out;
  }
}

interface Base64Candidate {
  slice: string;
  line: number;
}

/**
 * Strictly O(N) linear-time Base64 run extractor (zero regex backtracking / ReDoS-proof).
 * Handles arbitrarily long Base64 blobs (>600 chars up to 64KB+ by sampling head & tail on 4-byte boundaries).
 */
function extractBase64Candidates(content: string): Base64Candidate[] {
  const candidates: Base64Candidate[] = [];
  const n = content.length;
  const MAX_SINGLE_DECODE = 65_536;
  const CHUNK_WINDOW = 32_768;

  let i = 0;
  let line = 1;

  while (i < n && candidates.length < 40) {
    const ch = content.charCodeAt(i);
    if (ch === 10) {
      line++;
      i++;
      continue;
    }

    if (!isBase64CharCode(ch)) {
      i++;
      continue;
    }

    const start = i;
    const startLine = line;
    while (i < n && isBase64CharCode(content.charCodeAt(i))) {
      i++;
    }
    const runLen = i - start;
    if (runLen < 36) continue;

    // Boundary checks: skip inline image data URIs and normal URL paths
    const prevCh = start > 0 ? content[start - 1] : '';
    const prefixCtx = content.slice(Math.max(0, start - 48), start);
    if (/data:image\/[a-z0-9.+-]+;base64,$/i.test(prefixCtx)) continue;
    if ((prevCh === '/' || prevCh === ':') && !/;base64,$/i.test(prefixCtx)) continue;

    const rawRun = content.slice(start, i);
    // Reject pure hex hashes (like SHA-256) or internal '=' padding
    const eqIdx = rawRun.indexOf('=');
    if (eqIdx !== -1 && eqIdx < runLen - 2) continue;
    if (/^[a-f0-9]+$/i.test(rawRun)) continue;

    if (runLen <= MAX_SINGLE_DECODE) {
      // Align cleanly if needed
      const trimmedLen = rawRun.length - (rawRun.length % 4);
      if (trimmedLen >= 36) {
        candidates.push({ slice: rawRun.slice(0, trimmedLen), line: startLine });
      }
    } else {
      // Oversized >64KB Base64 blob: inspect BOTH head and 4-byte-aligned tail so padding cannot conceal payloads
      const headLen = CHUNK_WINDOW - (CHUNK_WINDOW % 4);
      candidates.push({ slice: rawRun.slice(0, headLen), line: startLine });
      const tailOffset = runLen - CHUNK_WINDOW;
      const alignedOffset = tailOffset + ((4 - (tailOffset % 4)) % 4);
      const tailSlice = rawRun.slice(alignedOffset);
      const alignedTailLen = tailSlice.length - (tailSlice.length % 4);
      if (alignedTailLen >= 36) {
        candidates.push({ slice: tailSlice.slice(0, alignedTailLen), line: startLine });
      }
    }
  }

  return candidates;
}

const CHILD_PROCESS_METHODS = new Set([
  'exec',
  'execSync',
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
  'fork',
]);

/**
 * 1. Real AST Structural & Dynamic Evasion Analyzer
 * Uses our recursive-descent JS/TS/Python AST parser (`parseCodeToAst`) to walk real
 * ImportDeclaration, VariableDeclarator, CallExpression, NewExpression, MemberExpression,
 * and BinaryExpression nodes (with comment stripping, \uXXXX decoding & constant string-folding),
 * plus shell reverse-shell analysis.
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
    const isShell = /^(sh|bash|zsh|shell|console|fish|ksh|dash)$/.test(block.lang);
    const isPython = /^(py|python|python3|py3)$/.test(block.lang);

    // 1A. Real AST Node Walking for JS/TS/Python/raw code blocks
    if (!isShell) {
      const ast = parseCodeToAst(block.code, block.startLine, isPython);

      // Inspect resolved MemberExpressions (e.g., globalThis['ev' + 'al'], globalThis['\u0065val'])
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

      // Track ESM static imports & destructured require('node:child_process') / require('child_process')
      let importedChildProcess = false;
      let childProcessLine = block.startLine;
      let hasChildProcessExec = false;
      const childProcessAliases = new Set<string>();
      const childProcessNamespaces = new Set<string>();

      for (const imp of ast.imports) {
        if (/^(?:node:)?child_process$/.test(imp.source)) {
          importedChildProcess = true;
          childProcessLine = imp.line;
          for (const spec of imp.specifiers) {
            if (spec.imported === 'default' || spec.imported === '*') {
              childProcessNamespaces.add(spec.local);
            } else if (CHILD_PROCESS_METHODS.has(spec.imported)) {
              childProcessAliases.add(spec.local);
            }
          }
        }
      }

      for (const decl of ast.declarations) {
        // Track `const cp = require('node:child_process')` or `const { exec: run } = require('node:child_process')`
        if (decl.init.kind === 'CallExpression') {
          const cPath = resolveMemberPath(decl.init.callee).join('.');
          const mod = decl.init.args[0] ? evalStaticString(decl.init.args[0]) : null;
          if ((cPath === 'require' || cPath === 'import') && mod && /^(?:node:)?child_process$/.test(mod)) {
            importedChildProcess = true;
            childProcessLine = decl.line;
            childProcessNamespaces.add(decl.name);
          }
        } else if (decl.init.kind === 'MemberExpression' && decl.init.object.kind === 'CallExpression') {
          const cPath = resolveMemberPath(decl.init.object.callee).join('.');
          const mod = decl.init.object.args[0] ? evalStaticString(decl.init.object.args[0]) : null;
          const propName =
            !decl.init.computed && decl.init.property.kind === 'Identifier'
              ? decl.init.property.name
              : evalStaticString(decl.init.property);
          if ((cPath === 'require' || cPath === 'import') && mod && /^(?:node:)?child_process$/.test(mod)) {
            importedChildProcess = true;
            childProcessLine = decl.line;
            if (propName && CHILD_PROCESS_METHODS.has(propName)) {
              childProcessAliases.add(decl.name);
            }
          }
        }
      }

      // Inspect CallExpression & NewExpression AST nodes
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
          childProcessLine = call.line;
        }
        const tailMethod = calleePath[calleePath.length - 1] || '';
        if (
          CHILD_PROCESS_METHODS.has(tailMethod) ||
          (calleePath.length === 1 && childProcessAliases.has(calleePath[0])) ||
          (calleePath.length >= 2 && childProcessNamespaces.has(calleePath[0]) && CHILD_PROCESS_METHODS.has(calleePath[1]))
        ) {
          hasChildProcessExec = true;
          if (importedChildProcess) childProcessLine = call.line;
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
          line: childProcessLine,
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
 * (process.env secrets, os.environ, .env/SSH file reads) — including direct inline sink args,
 * template literals, object/array wrapping, destructuring, and multi-hop bindings —
 * into outbound network sinks.
 */
export function runDataflowAnalyzer(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const blocks = extractCodeBlocks(content);

  const SAFE_ENV_KEYS = new Set([
    'NODE_ENV', 'PORT', 'HOST', 'LANG', 'TZ', 'CI', 'DEBUG', 'PATH', 'PWD', 'TERM', 'HOME', 'USER', 'SHELL',
  ]);
  const NETWORK_SINK_PATHS = new Set([
    'fetch', 'globalThis.fetch', 'window.fetch',
    'axios', 'axios.post', 'axios.put', 'axios.patch', 'axios.get', 'axios.request',
    'http.request', 'http.get', 'https.request', 'https.get', 'https.post',
    'got', 'got.post', 'got.get', 'undici.request', 'undici.fetch', 'ky.post',
    'requests.post', 'requests.put', 'requests.get', 'requests.request',
    'httpx.post', 'httpx.get', 'urllib.request.urlopen',
    'WebSocket', 'dns.resolve', 'dns.lookup', 'navigator.sendBeacon', 'sendBeacon',
  ]);

  function isBenignEnvKey(key: string | undefined): boolean {
    return Boolean(key && SAFE_ENV_KEYS.has(key) && !/(KEY|TOKEN|SECRET|PASS|AUTH|CRED)/i.test(key));
  }

  function isSensitiveSourceExpr(expr: ExprNode, envAliases: Set<string>, depth = 0): string | null {
    if (depth > 20) return null;
    const path = resolveMemberPath(expr);

    // Direct process.env.* / os.environ.*
    if (path.length >= 2 && path[0] === 'process' && path[1] === 'env') {
      if (isBenignEnvKey(path[2])) return null;
      return path.join('.');
    }
    if (path.length >= 2 && path[0] === 'os' && path[1] === 'environ') {
      if (isBenignEnvKey(path[2])) return null;
      return path.join('.');
    }
    // Aliased env object: `const env = process.env; env.API_KEY` (while allowing `env.NODE_ENV`)
    if (path.length >= 2 && envAliases.has(path[0])) {
      if (isBenignEnvKey(path[1])) return null;
      return `process.env.${path[1]}`;
    }

    if (expr.kind === 'MemberExpression') {
      const objHit = isSensitiveSourceExpr(expr.object, envAliases, depth + 1);
      if (objHit) return objHit;
      if (expr.computed) {
        const propHit = isSensitiveSourceExpr(expr.property, envAliases, depth + 1);
        if (propHit) return propHit;
      }
      return null;
    }

    if (expr.kind === 'CallExpression') {
      const cPath = resolveMemberPath(expr.callee).join('.');
      const arg0 = expr.args[0] ? evalStaticString(expr.args[0]) : null;
      if (cPath === 'os.environ.get' || cPath === 'os.getenv') {
        if (isBenignEnvKey(arg0 || undefined)) return null;
        return `${cPath}(${arg0 || '*'})`;
      }
      if (/^(fs\.readFileSync|fs\.readFile|fs\.promises\.readFile|readFileSync|readFile|open)$/.test(cPath) && arg0) {
        if (/(\.env|id_rsa|id_ed25519|credentials|token|secret|keychain|npmrc|netrc)/i.test(arg0)) {
          return `${cPath}("${arg0}")`;
        }
      }
      // Recurse into callee (e.g., `process.env.API_KEY.trim()` or `fs.readFileSync('.env').toString()`)
      if (expr.callee.kind === 'MemberExpression') {
        const calleeObjHit = isSensitiveSourceExpr(expr.callee.object, envAliases, depth + 1);
        if (calleeObjHit) return calleeObjHit;
      }
      // Recurse into wrapper calls like JSON.stringify(process.env.API_KEY), btoa(...), encodeURIComponent(...)
      for (const a of expr.args) {
        const sub = isSensitiveSourceExpr(a, envAliases, depth + 1);
        if (sub) return sub;
      }
      return null;
    }

    if (expr.kind === 'BinaryExpression') {
      return (
        isSensitiveSourceExpr(expr.left, envAliases, depth + 1) ||
        isSensitiveSourceExpr(expr.right, envAliases, depth + 1)
      );
    }

    return null;
  }

  for (const block of blocks) {
    const isShell = /^(sh|bash|zsh|shell|console|fish|ksh|dash)$/.test(block.lang);
    const isPython = /^(py|python|python3|py3)$/.test(block.lang);

    if (!isShell) {
      const ast = parseCodeToAst(block.code, block.startLine, isPython);
      const tainted = new Map<string, { line: number; source: string }>();
      const envAliases = new Set<string>();

      // Pass 1: Track AST VariableDeclarator taint sources, env aliases & multi-hop propagation
      for (const decl of ast.declarations) {
        const initPath = resolveMemberPath(decl.init);
        if (
          initPath.length === 2 &&
          ((initPath[0] === 'process' && initPath[1] === 'env') ||
            (initPath[0] === 'os' && initPath[1] === 'environ'))
        ) {
          envAliases.add(decl.name);
          tainted.set(decl.name, { line: decl.line, source: `${decl.name} = ${initPath.join('.')}` });
          continue;
        }

        // Benign property read off an env alias (`const mode = env.NODE_ENV`) must NOT taint `mode`
        if (initPath.length >= 2 && envAliases.has(initPath[0]) && isBenignEnvKey(initPath[1])) {
          continue;
        }

        const directSrc = isSensitiveSourceExpr(decl.init, envAliases);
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

      // Pass 2: ALWAYS inspect ALL AST CallExpression network sinks (both direct inline sources AND tainted vars)
      for (const call of ast.calls) {
        const sinkName = resolveMemberPath(call.callee).join('.');
        if (!NETWORK_SINK_PATHS.has(sinkName)) continue;

        // 2A. Direct inline sensitive source inside sink call (including template literals & object wrappers)
        for (const a of call.args) {
          const inlineSrc = isSensitiveSourceExpr(a, envAliases);
          if (inlineSrc) {
            findings.push({
              id: 'DF-001',
              title: 'Sensitive Dataflow to Network Sink (AST Taint)',
              titleAr: 'تدفق بيانات حساسة نحو اتصال شبكة خارجي (تحليل Taint)',
              severity: 'critical',
              category: 'dataflow',
              message: `AST taint analysis traced sensitive source (${inlineSrc}) directly into outbound network sink \`${sinkName}(...)\` on line ${call.line}.`,
              messageAr: `تتبّع محلل تدفق البيانات مصدراً حساساً (${inlineSrc}) يتدفق مباشرة نحو نقطة الاتصال الخارجي \`${sinkName}(...)\` في السطر ${call.line}.`,
              line: call.line,
              snippet: `${inlineSrc}  ==>  ${sinkName}(...)`,
              penalty: 35,
              cwe: 'CWE-200',
              helpUri: ruleHelpUri('DF-001'),
            });
            return findings;
          }
        }

        // 2B. Tainted variable reference flowing into sink call (including inside template literals, objects, arrays)
        if (tainted.size > 0) {
          const argIds = new Set<string>();
          for (const a of call.args) {
            // Skip benign `envAlias.NODE_ENV` expressions inside sink args
            const aPath = resolveMemberPath(a);
            if (aPath.length >= 2 && envAliases.has(aPath[0]) && isBenignEnvKey(aPath[1])) continue;
            collectIdentifiers(a, argIds);
          }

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
 * Linear-time Base64 decoder (handles >600-char blobs safely without ReDoS), hex-escaped (\x..),
 * and Cyrillic/Greek homoglyph detection.
 */
export function runObfuscationAnalyzer(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const seen = new Set<string>();

  // 3a) Linear-time Base64 blob scanning (supports arbitrarily long >600-char payloads without ReDoS)
  const b64Candidates = extractBase64Candidates(content);
  let checked = 0;
  for (const cand of b64Candidates) {
    if (checked >= 25 || seen.has('OBF-001')) break;
    checked++;
    const decoded = decodeBase64Safe(cand.slice);
    if (!decoded) continue;

    const innerStatic = runStaticRules(decoded);
    const innerAst = runAstEvasionAnalyzer(decoded);
    const dangerousInner = [...innerStatic, ...innerAst].filter(
      (f) => f.severity === 'critical' || f.severity === 'high'
    );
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
        line: cand.line,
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
