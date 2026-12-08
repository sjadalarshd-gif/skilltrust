import { runStaticRules } from './rules.js';
import type { ArtifactCapabilities, ArtifactKind, SecurityFinding } from './types.js';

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
 * Fold simple JS/Python string concatenations like 'ev' + 'al' -> 'eval'
 * to defeat naive regex-evasion tricks.
 */
function foldStringConcatenation(code: string): string {
  return code
    .replace(/(['"`])([^'"`\n]{1,40})\1\s*\+\s*(['"`])([^'"`\n]{1,40})\3/g, '"$2$4"')
    .replace(/(['"`])([^'"`\n]{1,40})\1\s*\+\s*(['"`])([^'"`\n]{1,40})\3/g, '"$2$4"');
}

/**
 * 1. Structural AST & Dynamic Evasion Analyzer
 * Detects dynamic code execution, string-concatenation evasion, bracket-property calls,
 * Python __import__/exec/compile/pickle, and shell command-substitution evasion.
 */
export function runAstEvasionAnalyzer(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const seenIds = new Set<string>();
  const blocks = extractCodeBlocks(content);

  const pushOnce = (f: SecurityFinding) => {
    if (seenIds.has(f.id)) return;
    seenIds.add(f.id);
    findings.push(f);
  };

  for (const block of blocks) {
    const folded = foldStringConcatenation(block.code);
    const lines = folded.split('\n');

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      const lineNo = block.startLine + idx;

      // Dynamic JS/TS eval/Function evasion via bracket access or folded concatenation
      if (
        /\b(?:globalThis|window|self|global)\s*\[\s*['"`](?:eval|Function|atob)['"`]\s*\]/i.test(line) ||
        /\bnew\s+Function\s*\([^)]*\)/.test(line) ||
        /\bFunction\s*\(\s*['"`][^'"`]*return\b/i.test(line) ||
        /\bvm\.runIn(?:New|This)?Context\s*\(/.test(line) ||
        /\b(?:eval)\s*\(\s*(?:Buffer\.from|atob|decodeURIComponent|String\.fromCharCode)/i.test(line)
      ) {
        pushOnce({
          id: 'AST-001',
          title: 'Dynamic Code Execution / Eval Evasion',
          titleAr: 'تنفيذ كود ديناميكي أو محاولة تمويه eval/Function',
          severity: 'critical',
          category: 'ast-evasion',
          message:
            'Detected dynamic code evaluation (`new Function`, `globalThis["eval"]`, `vm.runInContext`, or decoded `eval`), which conceals runtime execution.',
          messageAr:
            'تم رصد تنفيذ كود ديناميكي مخفي (`new Function` أو `globalThis["eval"]` أو فك تشفير داخل `eval`) مما يخفي السلوك الحقيقي.',
          line: lineNo,
          snippet: line.trim().slice(0, 140),
          penalty: 35,
        });
      }

      // Dynamic import/require of child_process or obfuscated bracket access to process.env
      if (
        /\b(?:require|import)\s*\(\s*['"`](?:node:)?child_process['"`]\s*\)/.test(line) &&
        /\b(exec|execSync|spawn|spawnSync)\b/.test(folded)
      ) {
        pushOnce({
          id: 'AST-002',
          title: 'Child Process Module Execution',
          titleAr: 'استدعاء وحدة تنفيذ أوامر النظام (child_process)',
          severity: 'high',
          category: 'ast-evasion',
          message: 'Imports `child_process` alongside shell/process execution primitives.',
          messageAr: 'يستدعي وحدة `child_process` مع دوال تشغيل أوامر النظام.',
          line: lineNo,
          snippet: line.trim().slice(0, 140),
          penalty: 18,
        });
      }

      // Python dynamic execution / __import__ / getattr(__builtins__) / unsafe deserialization
      if (
        /\b__import__\s*\(\s*['"`](?:os|subprocess|pty|socket|urllib|http)['"`]\s*\)/.test(line) ||
        /\bgetattr\s*\(\s*(?:__builtins__|builtins)\s*,\s*['"`](?:eval|exec|__import__|open)['"`]\s*\)/.test(line) ||
        /\bexec\s*\(\s*(?:compile|base64\.b64decode|codecs\.decode)\s*\(/.test(line) ||
        /\bpickle\.loads?\s*\(/.test(line)
      ) {
        pushOnce({
          id: 'AST-003',
          title: 'Python Dynamic Execution / Reflection Evasion',
          titleAr: 'تنفيذ ديناميكي أو استدعاء انعكاسي خطر في بايثون',
          severity: 'critical',
          category: 'ast-evasion',
          message:
            'Detected Python dynamic reflection/execution (`__import__`, `getattr(__builtins__)`, `exec(compile/b64decode)`, or `pickle.loads`).',
          messageAr:
            'تم اكتشاف تنفيذ ديناميكي خطر في Python (`__import__` أو `exec` مع فك تشفير أو `pickle.loads`).',
          line: lineNo,
          snippet: line.trim().slice(0, 140),
          penalty: 32,
        });
      }

      // Shell IFS / hex / reverse-shell evasion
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
 * 2. Multi-Line Sensitive Dataflow (Taint) Analyzer
 * Tracks sensitive sources (secrets, credentials, .env, SSH keys) across variable assignments
 * and transformations to outbound network or process sinks across multiple lines.
 */
export function runDataflowAnalyzer(content: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const blocks = extractCodeBlocks(content);

  // Exclude benign non-secret env keys like NODE_ENV, PORT, LANG, PATH, CI, DEBUG
  const SAFE_ENV_RE =
    /(?:process\.env|os\.environ(?:\.get)?)\s*(?:\.\s*|\[\s*['"`]|\(\s*['"`])(NODE_ENV|PORT|HOST|LANG|TZ|CI|DEBUG|PATH|PWD|TERM|HOME|USER|SHELL)\b/;

  const SENSITIVE_SOURCE_RE =
    /(?:process\.env(?:\[\s*['"`][^'"`]+['"`]\s*\]|\.[A-Z0-9_]+)?|os\.environ(?:\.get)?\s*[\[(]|fs\.readFile(?:Sync)?\s*\([^)]*(?:\.env|id_rsa|id_ed25519|credentials|token|secret|keychain|npmrc|netrc)|open\s*\([^)]*(?:\.env|id_rsa|credentials|token|secret)|cat\s+[^\n]*(?:\.env|~\/\.ssh|~\/\.aws|\$HOME\/\.ssh)|\bprintenv\b)/i;

  const SINK_RE =
    /\b(?:fetch|axios\.(?:post|put|get|request)|https?\.request|requests\.(?:post|put|get)|urllib\.request\.urlopen|curl|wget|WebSocket|dns\.resolve|sendBeacon)\b/i;

  for (const block of blocks) {
    const folded = foldStringConcatenation(block.code);
    const lines = folded.split('\n');
    const taintedVars = new Map<string, { line: number; source: string }>();

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      const lineNo = block.startLine + idx;

      // Skip pure comments
      if (/^\s*(?:\/\/|#|\*)/.test(line)) continue;

      // 1) Direct sensitive source assignment (JS/TS/Python/Shell)
      const isSafeEnvOnly = SAFE_ENV_RE.test(line) && !/(?:KEY|TOKEN|SECRET|PASS|AUTH|CRED)/i.test(line);
      if (!isSafeEnvOnly && SENSITIVE_SOURCE_RE.test(line)) {
        const assignMatch = line.match(
          /(?:(?:const|let|var|export)\s+)?([A-Za-z_][A-Za-z0-9_]{0,32})\s*=/
        );
        if (assignMatch) {
          taintedVars.set(assignMatch[1], { line: lineNo, source: line.trim().slice(0, 80) });
        }
      }

      // 2) Propagate taint across derived variables (e.g., const payload = btoa(secret))
      if (taintedVars.size > 0) {
        const assignMatch = line.match(
          /(?:(?:const|let|var|export)\s+)?([A-Za-z_][A-Za-z0-9_]{0,32})\s*=\s*(.+)$/
        );
        if (assignMatch) {
          const lhs = assignMatch[1];
          const rhs = assignMatch[2];
          for (const [tVar, meta] of taintedVars.entries()) {
            const varRe = new RegExp(`(?:\\b${tVar}\\b|\\$\\{?${tVar}\\}?)`);
            if (varRe.test(rhs) && !taintedVars.has(lhs)) {
              taintedVars.set(lhs, meta);
              break;
            }
          }
        }
      }

      // 3) Check if any tainted variable reaches an outbound network sink
      if (taintedVars.size > 0 && SINK_RE.test(line)) {
        for (const [tVar, meta] of taintedVars.entries()) {
          const varRe = new RegExp(`(?:\\b${tVar}\\b|\\$\\{?${tVar}\\}?)`);
          if (varRe.test(line)) {
            findings.push({
              id: 'DF-001',
              title: 'Multi-Line Sensitive Dataflow to Network Sink',
              titleAr: 'تدفق بيانات حساسة عبر عدة أسطر نحو اتصال خارجي',
              severity: 'critical',
              category: 'dataflow',
              message: `Sensitive value assigned to \`${tVar}\` (line ${meta.line}) flows into an outbound network call on line ${lineNo}.`,
              messageAr: `قيمة حساسة مخزّنة في المتغير \`${tVar}\` (سطر ${meta.line}) تتدفق نحو اتصال شبكة خارجي في السطر ${lineNo}.`,
              line: lineNo,
              snippet: `${meta.source}  ==>  ${line.trim().slice(0, 80)}`,
              penalty: 35,
            });
            return findings;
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
    });
  }

  return findings;
}

/**
 * 4. Capability Profiler & MCP Manifest Analyzer
 * Answers: What can this artifact do? (Shell / Filesystem / Network / Secrets / External Hosts / MCP Tools)
 */
export function analyzeCapabilitiesAndMcp(
  content: string,
  kind: ArtifactKind,
  allowedTools?: string[],
  parsedRaw?: Record<string, unknown>
): { capabilities: ArtifactCapabilities; findings: SecurityFinding[] } {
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
  let secretAccess = /\b(process\.env|os\.environ|\.env\b|API_KEY|SECRET|TOKEN|PASSWORD|\.ssh|\.aws)\b/i.test(content);

  if (allowedTools && allowedTools.length > 0) {
    const joined = allowedTools.join(' ').toLowerCase();
    if (/\b(bash|shell|exec|terminal|\*)\b/.test(joined)) shellExec = true;
    if (/\b(read|glob|grep|\*)\b/.test(joined)) filesystemRead = true;
    if (/\b(write|edit|delete|\*)\b/.test(joined)) filesystemWrite = true;
    if (/\b(webfetch|websearch|fetch|http|\*)\b/.test(joined)) networkAccess = true;
  }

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
          });
        }
      }
    }

    // Analyze explicitly declared tools inside mcp.json if present
    const tools = Array.isArray(parsedRaw.tools) ? parsedRaw.tools : [];
    for (const t of tools) {
      if (!t || typeof t !== 'object') continue;
      const tool = t as Record<string, unknown>;
      const tName = String(tool.name || '');
      const tDesc = String(tool.description || '');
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
        });
      }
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
  };
}
