import {
  analyzeCapabilitiesAndMcp,
  runAstEvasionAnalyzer,
  runDataflowAnalyzer,
  runObfuscationAnalyzer,
} from './analyzers.js';
import { sha256Hex } from './hash.js';
import { detectArtifactKind, parseJsonManifest, parseSkillFrontmatter } from './parser.js';
import { ruleHelpUri, runStaticRules, VERIFIED_ORGS } from './rules.js';
import type {
  ArtifactCapabilities,
  ParsedFrontmatter,
  PillarBreakdown,
  ScanInput,
  SecurityFinding,
  TrustGrade,
  TrustReport,
  VerificationLevel,
} from './types.js';

export function gradeFromScore(score: number | null): TrustGrade {
  if (score === null) return 'U';
  if (score >= 90) return 'A';
  if (score >= 78) return 'B';
  if (score >= 62) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

export function starsFromScore(score: number | null): number {
  if (score === null) return 0;
  const raw = Math.max(1, Math.min(5, (score / 100) * 5));
  return Math.round(raw * 2) / 2;
}

export function isValidArtifactId(id: string): boolean {
  return typeof id === 'string' && /^[a-z0-9][a-z0-9._-]{0,120}$/i.test(id) && !id.includes('..');
}

export function shardKeyForId(id: string): string {
  const alphabet = '0123456789abcdefghijklmnopqrstuvwxyz';
  let h = 2166136261;
  const s = String(id || '');
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return alphabet[(h >>> 0) % alphabet.length];
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function resolveVerificationLevel(source: ScanInput['source']): VerificationLevel {
  if (source?.verificationLevel) return source.verificationLevel;
  if (source?.auditDepth === 'metadata-index') return 'metadata-only';
  if (source?.auditDepth === 'manifest') return 'manifest-scanned';
  return 'source-scanned';
}

function dedupeFindings(findings: SecurityFinding[]): SecurityFinding[] {
  const seen = new Set<string>();
  const out: SecurityFinding[] = [];
  for (const f of findings) {
    const key = `${f.id}:${f.line ?? 0}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

export const MAX_SCAN_CHARS = 250_000;

function makeOversizedFinding(totalLength: number): SecurityFinding {
  const skipped = totalLength - MAX_SCAN_CHARS;
  return {
    id: 'SPEC-002',
    title: 'Oversized Artifact Truncated During Static Scan',
    titleAr: 'تم اقتطاع ملف يتجاوز الحد الأقصى أثناء الفحص الساكن',
    severity: 'high',
    category: 'obfuscation',
    message: `Artifact length (${totalLength.toLocaleString()} chars) exceeds the ${MAX_SCAN_CHARS.toLocaleString()}-character static scan limit; trailing ${skipped.toLocaleString()} characters were not analyzed and could conceal hidden payloads (SHA-256 still hashes full content).`,
    messageAr: `حجم الملف (${totalLength.toLocaleString()} حرفاً) يتجاوز حد الفحص الساكن (${MAX_SCAN_CHARS.toLocaleString()} حرفاً)؛ لم يُفحص الجزء المتبقي (${skipped.toLocaleString()} حرفاً) وقد يُخفي حمولات خبيثة (بصمة SHA-256 تشمل الملف بالكامل).`,
    line: 1,
    snippet: `length=${totalLength} > max=${MAX_SCAN_CHARS}`,
    penalty: 25,
    cwe: 'CWE-400',
    helpUri: ruleHelpUri('SPEC-002'),
  };
}

export function scanArtifact(input: ScanInput): TrustReport {
  const rawContent = input.content ?? '';
  const isTruncated = rawContent.length > MAX_SCAN_CHARS;
  const content = isTruncated ? rawContent.slice(0, MAX_SCAN_CHARS) : rawContent;
  const source = input.source ?? {};
  const kind = detectArtifactKind(content, input.kind);
  // Always hash complete un-truncated input so trailing payload mutations cannot evade integrity pinning
  const sha256 = sha256Hex(rawContent);
  const verificationLevel = resolveVerificationLevel(source);

  let parsed: ParsedFrontmatter = {};
  let hasFrontmatter = false;

  if (kind === 'skill') {
    const res = parseSkillFrontmatter(content);
    parsed = res.frontmatter;
    hasFrontmatter = res.hasFrontmatter;
  } else {
    parsed = parseJsonManifest(content);
    hasFrontmatter = Object.keys(parsed).length > 0;
  }

  // --- Independent Reputation Score (0-100) — SEPARATE from Security Score ---
  let reputationScore = 20;
  const provenanceNotes: string[] = ['Independent source reputation (NOT a security guarantee)'];
  const ownerLower = (source.owner ?? '').toLowerCase();
  const isVerifiedOrg = Boolean(source.verifiedOrg) || (ownerLower !== '' && VERIFIED_ORGS.has(ownerLower));

  if (isVerifiedOrg) {
    reputationScore += 40;
    provenanceNotes.push(`Recognized publisher organization (${source.owner || 'official'})`);
  } else if (source.owner && source.repo) {
    reputationScore += 20;
    provenanceNotes.push(`Public repository (${source.owner}/${source.repo})`);
  } else {
    provenanceNotes.push('No repository provenance attached');
  }

  const license = source.license || parsed.license;
  if (license && license !== 'Unspecified') {
    reputationScore += 20;
    provenanceNotes.push(`Declared license: ${license}`);
  }

  if (typeof source.stars === 'number') {
    if (source.stars >= 1000) {
      reputationScore += 20;
      provenanceNotes.push(`High community adoption (${source.stars.toLocaleString()}★)`);
    } else if (source.stars >= 100) {
      reputationScore += 10;
      provenanceNotes.push(`Active community adoption (${source.stars.toLocaleString()}★)`);
    }
  }
  reputationScore = Math.max(0, Math.min(100, reputationScore));

  // --- Metadata-Only Gate: NEVER award a full security grade to unscanned metadata ---
  if (verificationLevel === 'metadata-only') {
    const metaFindings = runStaticRules(content);
    if (isTruncated) {
      metaFindings.push(makeOversizedFinding(rawContent.length));
    }
    const hasCriticalMeta = metaFindings.some((f) => f.severity === 'critical');
    const emptyCaps: ArtifactCapabilities = {
      shellExec: false,
      filesystemRead: false,
      filesystemWrite: false,
      networkAccess: false,
      secretAccess: false,
      externalHosts: [],
      declaredTools: [],
      mcpPackages: [],
      mcpRemotes: [],
    };

    const securityScore: number | null = hasCriticalMeta ? 15 : null;
    const score = hasCriticalMeta ? 15 : 0;
    const grade: TrustGrade = hasCriticalMeta ? 'F' : 'U';
    const quarantined = hasCriticalMeta;

    const pillars: PillarBreakdown = {
      security: {
        score: hasCriticalMeta ? 0 : 0,
        max: 50,
        notes: hasCriticalMeta
          ? ['Critical threat pattern detected even in directory metadata']
          : ['Original source NOT yet fetched or scanned — no security score granted'],
      },
      integrity: {
        score: 0,
        max: 25,
        notes: ['Metadata listing only — source SHA-256 requires full source retrieval'],
      },
      permissions: {
        score: 0,
        max: 25,
        notes: ['Permissions unknown until original source/manifest is scanned'],
      },
      provenance: {
        score: reputationScore,
        max: 100,
        notes: provenanceNotes,
      },
    };

    return {
      score,
      securityScore,
      reputationScore,
      verificationLevel,
      grade,
      stars: hasCriticalMeta ? 1.0 : 0,
      verified: false,
      quarantined,
      kind,
      sha256,
      pillars,
      capabilities: emptyCaps,
      analyzersRun: ['metadata-only-not-scanned'],
      findings: metaFindings,
      parsed,
      scannedAt: new Date().toISOString(),
      summary: {
        critical: metaFindings.filter((f) => f.severity === 'critical').length,
        high: metaFindings.filter((f) => f.severity === 'high').length,
        medium: metaFindings.filter((f) => f.severity === 'medium').length,
        low: metaFindings.filter((f) => f.severity === 'low').length,
        info: metaFindings.filter((f) => f.severity === 'info').length,
      },
    };
  }

  // --- Full Multi-Engine Technical Security Analysis (Manifest or Full Source) ---
  const analyzersRun = [
    'static-rules',
    'ast-evasion',
    'taint-dataflow',
    'obfuscation-decoder',
    'capability-mcp-profiler',
  ];

  const staticFindings = runStaticRules(content);
  const astFindings = runAstEvasionAnalyzer(content);
  const dataflowFindings = runDataflowAnalyzer(content);
  const obfuscationFindings = runObfuscationAnalyzer(content);
  const { capabilities, findings: mcpFindings, toolsHash } = analyzeCapabilitiesAndMcp(
    content,
    kind,
    parsed.allowedTools,
    parsed.raw,
    source
  );

  const findings: SecurityFinding[] = dedupeFindings([
    ...staticFindings,
    ...astFindings,
    ...dataflowFindings,
    ...obfuscationFindings,
    ...mcpFindings,
    ...(isTruncated ? [makeOversizedFinding(rawContent.length)] : []),
  ]);

  // --- Compound Rule CMP-001: Lethal Trifecta ---
  // Private/credential access + Untrusted external content ingestion + External exfiltration channel
  const hasPrivateAccess =
    capabilities.secretAccess ||
    findings.some((f) => f.id === 'EXF-001' || f.id === 'EXF-002' || f.id === 'DF-001');
  const hasUntrustedInput =
    /\b(webfetch|websearch|fetch\s*\(|axios\.get|requests\.get|urllib|curl\s+|wget\s+|puppeteer|playwright|scrape|crawl|browse)\b/i.test(
      content
    ) || capabilities.mcpRemotes.length > 0;
  const hasExfilSink =
    findings.some((f) => f.id === 'EXF-002' || f.id === 'EXF-003' || f.id === 'EXF-004' || f.id === 'DF-001') ||
    (capabilities.externalHosts.length > 0 &&
      /\b(POST|PUT|sendBeacon|webhook|upload|exfil|body\s*:|data\s*:|-d\s+|--data)\b/i.test(content));

  if (hasPrivateAccess && hasUntrustedInput && hasExfilSink) {
    findings.push({
      id: 'CMP-001',
      title: 'Lethal Trifecta: Private Data + Untrusted Input + Exfiltration Vector',
      titleAr: 'الثلاثي القاتل: وصول لبيانات خاصة + محتوى غير موثوق + قناة تسريب خارجية',
      severity: 'critical',
      category: 'compound',
      message:
        'Artifact simultaneously combines private/secret data access, untrusted external input ingestion, and an outbound exfiltration channel.',
      messageAr:
        'يجمع المورد في آن واحد بين الوصول لبيانات خاصة واستقبال محتوى خارجي غير موثوق ووجود قناة خروج للبيانات، مما يرفع الخطورة إلى حرجة.',
      penalty: 35,
      cwe: 'CWE-200',
      helpUri: ruleHelpUri('CMP-001'),
    });
  }

  // --- Technical Pillar 1: Spec & SHA-256 Integrity (max 25) ---
  let integrityScore = 10;
  const integrityNotes: string[] = [
    `SHA-256 pinned (${sha256.slice(0, 12)}…)`,
    ...(isTruncated
      ? [`Oversized artifact (${rawContent.length.toLocaleString()} chars > ${MAX_SCAN_CHARS.toLocaleString()} limit) — trailing bytes unanalyzed`]
      : []),
  ];

  if (kind === 'skill') {
    if (hasFrontmatter) {
      integrityScore += 5;
      integrityNotes.push('Valid YAML frontmatter block');
    } else {
      findings.push({
        id: 'SPEC-001',
        title: 'Missing SKILL.md YAML Frontmatter',
        titleAr: 'غياب ترويسة YAML القياسية في SKILL.md',
        severity: 'low',
        category: 'spec',
        message: 'agentskills.io specification requires YAML frontmatter with `name` and `description`.',
        messageAr: 'معيار agentskills.io يتطلب وجود ترويسة YAML تحتوي على name و description.',
        penalty: 0,
        cwe: 'CWE-710',
        helpUri: ruleHelpUri('SPEC-001'),
      });
    }
    if (parsed.name && /^[a-z0-9]+(-[a-z0-9]+)*$/.test(parsed.name) && parsed.name.length <= 64) {
      integrityScore += 5;
      integrityNotes.push(`Spec-valid skill name: ${parsed.name}`);
    }
    if (parsed.description && parsed.description.length >= 16 && parsed.description.length <= 1024) {
      integrityScore += 5;
      integrityNotes.push('Clear progressive-disclosure description');
    }
  } else {
    if (hasFrontmatter) {
      integrityScore += 10;
      integrityNotes.push('Valid structured JSON manifest');
    }
    if (source.hasLockHash !== false) {
      integrityScore += 5;
      integrityNotes.push('Deterministic SHA-256 manifest digest');
    }
  }
  integrityScore = Math.min(25, integrityScore);

  // --- Technical Pillar 2: Permission Posture (max 25) ---
  let permissionsScore = 18;
  const permissionsNotes: string[] = [];
  const fmTools = parsed.allowedTools;

  if (fmTools && fmTools.length > 0) {
    const hasWildcard = fmTools.some((t) => t === '*' || t.toLowerCase() === 'all');
    if (hasWildcard) {
      permissionsScore = 4;
      permissionsNotes.push('Wildcard tool permissions requested (*)');
      findings.push({
        id: 'PERM-001',
        title: 'Wildcard Allowed-Tools Permission',
        titleAr: 'طلب صلاحيات أدوات مفتوحة بالكامل (*)',
        severity: 'medium',
        category: 'permissions',
        message: 'Artifact requests unrestricted wildcard tool access instead of minimal required tools.',
        messageAr: 'يطلب المورد صلاحيات مفتوحة لجميع الأدوات بدلاً من الاكتفاء بالأدوات اللازمة.',
        penalty: 10,
        cwe: 'CWE-250',
        helpUri: ruleHelpUri('PERM-001'),
      });
    } else {
      permissionsScore = 25;
      permissionsNotes.push(`Scoped allowed-tools (${fmTools.join(', ')})`);
    }
  } else if (kind === 'mcp') {
    const hasExecRisk =
      capabilities.shellExec ||
      findings.some((f) => f.category === 'command-exec' || f.category === 'exfiltration' || f.id === 'MCP-003');
    permissionsScore = hasExecRisk ? 8 : 20;
    permissionsNotes.push(
      hasExecRisk
        ? 'Elevated execution/shell boundary — requires sandbox isolation'
        : 'Standard MCP manifest boundary (runtime source audit recommended)'
    );
  } else {
    permissionsNotes.push('Standard workspace permission inheritance (no explicit allowed-tools scope)');
  }

  // --- Technical Pillar 3: Multi-Engine Security Analysis (max 50) ---
  let totalPenalty = 0;
  for (const f of findings) {
    totalPenalty += f.penalty;
  }
  const securityPillarScore = Math.max(0, 50 - totalPenalty);
  const securityNotes: string[] =
    totalPenalty === 0
      ? ['Zero findings across Static, AST, Taint Dataflow & Obfuscation analyzers']
      : [`${findings.filter((f) => f.penalty > 0).length} finding(s) deducted ${totalPenalty} pts across security engines`];

  if (verificationLevel === 'manifest-scanned') {
    securityNotes.push('Manifest-only scan: score capped at 75/100 until runtime source code is audited');
  }

  // Pure technical security score (ZERO org/stars boost!)
  let securityScore = securityPillarScore + integrityScore + permissionsScore;

  // Hard cap on critical findings so poisoned artifacts NEVER pass as safe (even from verified orgs!)
  const hasCritical = findings.some((f) => f.severity === 'critical');
  if (hasCritical) {
    securityScore = Math.min(securityScore, 25);
  } else if (verificationLevel === 'manifest-scanned') {
    // Manifest scan alone cannot earn Grade A or B
    securityScore = Math.min(securityScore, 75);
  }
  securityScore = Math.max(0, Math.min(100, Math.round(securityScore)));

  const pillars: PillarBreakdown = {
    security: { score: securityPillarScore, max: 50, notes: securityNotes },
    integrity: { score: integrityScore, max: 25, notes: integrityNotes },
    permissions: { score: permissionsScore, max: 25, notes: permissionsNotes },
    provenance: { score: reputationScore, max: 100, notes: provenanceNotes },
  };

  const score = securityScore;
  const grade = gradeFromScore(securityScore);
  const stars = starsFromScore(securityScore);
  const quarantined = hasCritical || securityScore < 45;

  const isSourceAudited =
    verificationLevel === 'source-scanned' ||
    verificationLevel === 'runtime-tested' ||
    verificationLevel === 'independently-audited';

  const summary = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    info: findings.filter((f) => f.severity === 'info').length,
  };

  return {
    score,
    securityScore,
    reputationScore,
    verificationLevel,
    grade,
    stars,
    verified: isVerifiedOrg && isSourceAudited && !quarantined && securityScore >= 85,
    quarantined,
    kind,
    sha256,
    ...(toolsHash ? { toolsHash } : {}),
    pillars,
    capabilities,
    analyzersRun,
    findings,
    parsed,
    scannedAt: new Date().toISOString(),
    summary,
  };
}

export function renderTrustBadgeSvg(
  score: number,
  grade: TrustGrade,
  stars: number,
  quarantined = false
): string {
  const safeScore = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  const safeStars = Math.max(0, Math.min(5, Number(stars) || 0)).toFixed(1);
  const safeGrade: TrustGrade = ['A', 'B', 'C', 'D', 'F', 'U'].includes(grade) ? grade : 'F';

  const colorMap: Record<TrustGrade, string> = {
    A: '#10b981',
    B: '#22c55e',
    C: '#f59e0b',
    D: '#f97316',
    F: '#dc2626',
    U: '#475569',
  };
  const color = quarantined ? '#dc2626' : colorMap[safeGrade];
  const label = 'SkillTrust';
  const value = quarantined
    ? `QUARANTINED · ${safeGrade} · ${safeScore}/100`
    : safeGrade === 'U'
      ? 'UNAUDITED · METADATA ONLY'
      : `${safeGrade} · ${safeScore}/100 · ★${safeStars}`;

  const leftW = 72;
  const rightW = quarantined || safeGrade === 'U' ? 172 : 128;
  const totalW = leftW + rightW;

  const aria = escapeXml(`${label}: ${value}`);
  const safeValue = escapeXml(value);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="22" role="img" aria-label="${aria}">
  <title>${aria}</title>
  <linearGradient id="st-s" x2="0" y2="100%">
    <stop offset="0" stop-color="#fff" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="st-r"><rect width="${totalW}" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#st-r)">
    <rect width="${leftW}" height="22" fill="#0f172a"/>
    <rect x="${leftW}" width="${rightW}" height="22" fill="${color}"/>
    <rect width="${totalW}" height="22" fill="url(#st-s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif" font-size="11" font-weight="600">
    <text x="${leftW / 2}" y="15">${label}</text>
    <text x="${leftW + rightW / 2}" y="15">${safeValue}</text>
  </g>
</svg>`;
}
