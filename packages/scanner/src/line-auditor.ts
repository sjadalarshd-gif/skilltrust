import {
  analyzeCapabilitiesAndMcp,
  runAstEvasionAnalyzer,
  runDataflowAnalyzer,
  runObfuscationAnalyzer,
} from './analyzers.js';
import { sha256Hex } from './hash.js';
import { runStaticRules } from './rules.js';
import { MAX_SCAN_CHARS, scanArtifact } from './scorer.js';
import type {
  ArtifactKind,
  SecurityFinding,
  Severity,
  SourceMetadata,
  TrustReport,
} from './types.js';

export type LineRiskLevel = 'safe' | 'info' | 'warn' | 'critical';

export type LineKind = 'frontmatter' | 'comment' | 'code' | 'prose' | 'empty';

export interface LineAnnotation {
  lineNumber: number;
  text: string;
  kind: LineKind;
  risk: LineRiskLevel;
  findings: SecurityFinding[];
  note?: string;
  noteAr?: string;
}

export interface LineAuditReport {
  report: TrustReport;
  totalLines: number;
  codeLines: number;
  flaggedLines: number;
  criticalLines: number;
  warnLines: number;
  infoLines: number;
  sha256: string;
  expectedSha256?: string;
  driftDetected: boolean;
  truncated?: boolean;
  lines: LineAnnotation[];
}

const INFO_CAP_PATTERNS: Array<{ re: RegExp; note: string; noteAr: string }> = [
  {
    re: /\b(fetch|axios|curl|wget|https?:\/\/[a-z0-9.-]+\.[a-z]{2,})\b/i,
    note: 'External network reference or HTTP request',
    noteAr: 'مرجع شبكة خارجي أو طلب HTTP',
  },
  {
    re: /\b(process\.env|os\.environ|os\.getenv|\.env\b)\b/i,
    note: 'Reads environment variable or configuration',
    noteAr: 'قراءة متغير بيئة أو إعدادات',
  },
  {
    re: /\b(fs\.write|writeFile|rm\s+-|chmod|unlink|mkdir)\b/i,
    note: 'Filesystem modification operation',
    noteAr: 'عملية تعديل على نظام الملفات',
  },
  {
    re: /\b(child_process|subprocess|execSync|spawnSync|bash\s+-c)\b/i,
    note: 'Shell or subprocess execution reference',
    noteAr: 'مرجع تنفيذ أوامر طرفية أو عمليات فرعية',
  },
];

function severityToRisk(sev: Severity): LineRiskLevel {
  if (sev === 'critical') return 'critical';
  if (sev === 'high' || sev === 'medium') return 'warn';
  return 'info';
}

function higherRisk(a: LineRiskLevel, b: LineRiskLevel): LineRiskLevel {
  const rank: Record<LineRiskLevel, number> = { safe: 0, info: 1, warn: 2, critical: 3 };
  return rank[b] > rank[a] ? b : a;
}

/**
 * Deterministic Line-by-Line Source Code Security Auditor
 * Classifies every single line (1..N), maps all Static/AST/Taint/Obfuscation/MCP findings
 * to exact line numbers, annotates capability lines, and verifies live SHA-256 drift.
 */
export function auditSourceLineByLine(input: {
  content: string;
  kind?: ArtifactKind;
  source?: SourceMetadata;
  expectedSha256?: string;
}): LineAuditReport {
  const fullNormalized = (input.content ?? '').replace(/\r\n/g, '\n');
  const isTruncated = fullNormalized.length > MAX_SCAN_CHARS;
  const normalized = isTruncated ? fullNormalized.slice(0, MAX_SCAN_CHARS) : fullNormalized;
  const rawLines = normalized.split('\n');

  // Pass full content to scanArtifact so it hashes complete un-truncated bytes and emits SPEC-002 when oversized
  const report = scanArtifact({
    content: fullNormalized,
    kind: input.kind,
    source: { ...input.source, verificationLevel: 'source-scanned' },
  });

  // Collect all findings keyed by line number
  const byLine = new Map<number, SecurityFinding[]>();
  const unlined: SecurityFinding[] = [];

  // Also ensure single-line rules that occurred multiple times are mapped on each matching line
  const allFindings = report.findings;
  for (const f of allFindings) {
    if (typeof f.line === 'number' && f.line >= 1 && f.line <= rawLines.length) {
      const arr = byLine.get(f.line) || [];
      arr.push(f);
      byLine.set(f.line, arr);
    } else {
      unlined.push(f);
    }
  }

  // Attach any unlined finding (e.g., Base64 blob) to the first line containing its snippet, or line 1
  for (const uf of unlined) {
    let placed = false;
    if (uf.snippet && uf.snippet.length >= 6) {
      const needle = uf.snippet.slice(0, 24).toLowerCase();
      for (let i = 0; i < rawLines.length; i++) {
        if (rawLines[i].toLowerCase().includes(needle)) {
          const arr = byLine.get(i + 1) || [];
          arr.push({ ...uf, line: i + 1 });
          byLine.set(i + 1, arr);
          placed = true;
          break;
        }
      }
    }
    if (!placed) {
      const arr = byLine.get(1) || [];
      arr.push({ ...uf, line: 1 });
      byLine.set(1, arr);
    }
  }

  // Classify every line structurally (frontmatter / fenced code / comment / prose / empty)
  let inFrontmatter = false;
  let frontmatterClosed = false;
  let inCodeFence = false;
  let inBlockComment = false;
  const isRawCode = (input.kind === 'mcp' || input.kind === 'plugin') && normalized.trim().startsWith('{');

  const lines: LineAnnotation[] = [];
  let codeLines = 0;
  let flaggedLines = 0;
  let criticalLines = 0;
  let warnLines = 0;
  let infoLines = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const lineNum = i + 1;
    const text = rawLines[i];
    const trimmed = text.trim();

    let kind: LineKind = 'prose';
    if (!trimmed) {
      kind = 'empty';
    } else if (i === 0 && trimmed === '---') {
      inFrontmatter = true;
      kind = 'frontmatter';
    } else if (inFrontmatter) {
      kind = 'frontmatter';
      if (trimmed === '---') {
        inFrontmatter = false;
        frontmatterClosed = true;
      }
    } else if (/^(?:`{3,}|~{3,})/.test(trimmed)) {
      inCodeFence = !inCodeFence;
      kind = 'code';
    } else if (inCodeFence || isRawCode) {
      if (inBlockComment) {
        kind = 'comment';
        if (trimmed.includes('*/')) inBlockComment = false;
      } else if (trimmed.startsWith('//') || trimmed.startsWith('#')) {
        kind = 'comment';
      } else if (trimmed.startsWith('/*')) {
        kind = 'comment';
        if (!trimmed.includes('*/')) inBlockComment = true;
      } else {
        kind = 'code';
        codeLines++;
      }
    } else if (trimmed.startsWith('<!--') || trimmed.startsWith('-->')) {
      kind = 'comment';
    } else if (!frontmatterClosed && /^(import|export|const|let|var|function|def|class)\b/.test(trimmed)) {
      kind = 'code';
      codeLines++;
    }

    const lineFindings = byLine.get(lineNum) || [];
    let risk: LineRiskLevel = 'safe';
    let note: string | undefined;
    let noteAr: string | undefined;

    for (const lf of lineFindings) {
      risk = higherRisk(risk, severityToRisk(lf.severity));
    }

    if (risk === 'safe' && kind !== 'comment' && kind !== 'empty') {
      for (const p of INFO_CAP_PATTERNS) {
        if (p.re.test(text)) {
          risk = 'info';
          note = p.note;
          noteAr = p.noteAr;
          break;
        }
      }
    }

    if (risk === 'critical') {
      criticalLines++;
      flaggedLines++;
    } else if (risk === 'warn') {
      warnLines++;
      flaggedLines++;
    } else if (risk === 'info') {
      infoLines++;
    }

    lines.push({
      lineNumber: lineNum,
      text,
      kind,
      risk,
      findings: lineFindings,
      note,
      noteAr,
    });
  }

  const sha256 = sha256Hex(fullNormalized);
  const expected = input.expectedSha256?.trim().toLowerCase();
  const driftDetected = Boolean(expected && expected.length === 64 && expected !== sha256);

  // Keep reference to analyzers used for tree-shaking / audit traceability
  void runStaticRules;
  void runAstEvasionAnalyzer;
  void runDataflowAnalyzer;
  void runObfuscationAnalyzer;
  void analyzeCapabilitiesAndMcp;

  return {
    report,
    totalLines: rawLines.length,
    codeLines,
    flaggedLines,
    criticalLines,
    warnLines,
    infoLines,
    sha256,
    expectedSha256: expected || undefined,
    driftDetected,
    ...(isTruncated ? { truncated: true } : {}),
    lines,
  };
}
