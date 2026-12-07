import { sha256Hex } from './hash.js';
import { detectArtifactKind, parseJsonManifest, parseSkillFrontmatter } from './parser.js';
import { runStaticRules, VERIFIED_ORGS } from './rules.js';
import type {
  PillarBreakdown,
  ScanInput,
  SecurityFinding,
  TrustGrade,
  TrustReport,
} from './types.js';

export function gradeFromScore(score: number): TrustGrade {
  if (score >= 90) return 'A';
  if (score >= 78) return 'B';
  if (score >= 62) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

export function starsFromScore(score: number): number {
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

export function scanArtifact(input: ScanInput): TrustReport {
  const content = (input.content ?? '').slice(0, 250_000); // Hard cap input size against memory DoS
  const source = input.source ?? {};
  const kind = detectArtifactKind(content, input.kind);
  const sha256 = sha256Hex(content);

  let parsed = {};
  let hasFrontmatter = false;

  if (kind === 'skill') {
    const res = parseSkillFrontmatter(content);
    parsed = res.frontmatter;
    hasFrontmatter = res.hasFrontmatter;
  } else {
    parsed = parseJsonManifest(content);
    hasFrontmatter = Object.keys(parsed).length > 0;
  }

  const findings: SecurityFinding[] = runStaticRules(content);

  // --- Pillar 1: Provenance (max 30) ---
  let provenanceScore = 10;
  const provenanceNotes: string[] = ['Open & human-auditable source'];
  const ownerLower = (source.owner ?? '').toLowerCase();
  const isVerifiedOrg = Boolean(source.verifiedOrg) || (ownerLower !== '' && VERIFIED_ORGS.has(ownerLower));

  if (isVerifiedOrg) {
    provenanceScore += 12;
    provenanceNotes.push(`Verified publisher (${source.owner || 'official'})`);
  } else if (source.owner && source.repo) {
    provenanceScore += 6;
    provenanceNotes.push(`Public repository (${source.owner}/${source.repo})`);
  } else {
    provenanceNotes.push('No repository provenance attached');
  }

  const license = source.license || (parsed as { license?: string }).license;
  if (license && license !== 'Unspecified') {
    provenanceScore += 4;
    provenanceNotes.push(`Declared license: ${license}`);
  }

  if (typeof source.stars === 'number') {
    if (source.stars >= 1000) {
      provenanceScore += 4;
      provenanceNotes.push(`High community adoption (${source.stars.toLocaleString()}★)`);
    } else if (source.stars >= 100) {
      provenanceScore += 2;
      provenanceNotes.push(`Active community adoption (${source.stars.toLocaleString()}★)`);
    }
  }
  provenanceScore = Math.min(30, provenanceScore);

  // --- Pillar 2: Spec Compliance & Integrity (max 25) ---
  const auditDepth = source.auditDepth || 'deep-source';
  let integrityScore = auditDepth === 'metadata-index' ? 6 : 10;
  const integrityNotes: string[] = [
    auditDepth === 'metadata-index'
      ? 'Metadata-indexed (full source scan pending on install)'
      : `SHA-256 pinned (${sha256.slice(0, 12)}…)`,
  ];

  if (auditDepth === 'metadata-index') {
    if (hasFrontmatter) {
      integrityScore += 5;
      integrityNotes.push('Structured repository metadata verified');
    }
  } else if (kind === 'skill') {
    const fm = parsed as { name?: string; description?: string };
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
      });
    }
    if (fm.name && /^[a-z0-9]+(-[a-z0-9]+)*$/.test(fm.name) && fm.name.length <= 64) {
      integrityScore += 5;
      integrityNotes.push(`Spec-valid skill name: ${fm.name}`);
    }
    if (fm.description && fm.description.length >= 16 && fm.description.length <= 1024) {
      integrityScore += 5;
      integrityNotes.push('Clear progressive-disclosure description');
    }
  } else {
    if (hasFrontmatter) {
      integrityScore += 10;
      integrityNotes.push('Valid structured manifest metadata');
    }
    if (source.hasLockHash !== false) {
      integrityScore += 5;
      integrityNotes.push('Deterministic content digest');
    }
  }
  integrityScore = Math.min(25, integrityScore);

  // --- Pillar 3: Static Security Analysis (max 35) ---
  let totalPenalty = 0;
  for (const f of findings) {
    totalPenalty += f.penalty;
  }
  const securityScore = Math.max(0, 35 - totalPenalty);
  const securityNotes: string[] =
    totalPenalty === 0
      ? ['Zero dangerous patterns across all static rules']
      : [`${findings.filter((f) => f.penalty > 0).length} security finding(s) deducted ${totalPenalty} pts`];

  // --- Pillar 4: Permission Posture (max 10) ---
  let permissionsScore = 6;
  const permissionsNotes: string[] = [];
  const fmTools = (parsed as { allowedTools?: string[] }).allowedTools;

  if (fmTools && fmTools.length > 0) {
    const hasWildcard = fmTools.some((t) => t === '*' || t.toLowerCase() === 'all');
    if (hasWildcard) {
      permissionsScore = 2;
      permissionsNotes.push('Wildcard tool permissions requested');
      findings.push({
        id: 'PERM-001',
        title: 'Wildcard Allowed-Tools Permission',
        titleAr: 'طلب صلاحيات أدوات مفتوحة بالكامل (*)',
        severity: 'medium',
        category: 'permissions',
        message: 'Artifact requests unrestricted wildcard tool access instead of minimal required tools.',
        messageAr: 'يطلب المورد صلاحيات مفتوحة لجميع الأدوات بدلاً من الاكتفاء بالأدوات اللازمة.',
        penalty: 8,
      });
    } else {
      permissionsScore = 10;
      permissionsNotes.push(`Scoped allowed-tools (${fmTools.join(', ')})`);
    }
  } else if (kind === 'mcp') {
    const hasExecRisk = findings.some((f) => f.category === 'command-exec' || f.category === 'exfiltration');
    permissionsScore = hasExecRisk ? 3 : 8;
    permissionsNotes.push(hasExecRisk ? 'Elevated execution risk detected' : 'Standard MCP tool boundary');
  } else {
    permissionsNotes.push('Standard workspace permission inheritance');
  }

  const pillars: PillarBreakdown = {
    provenance: { score: provenanceScore, max: 30, notes: provenanceNotes },
    integrity: { score: integrityScore, max: 25, notes: integrityNotes },
    security: { score: securityScore, max: 35, notes: securityNotes },
    permissions: { score: permissionsScore, max: 10, notes: permissionsNotes },
  };

  let score = provenanceScore + integrityScore + securityScore + permissionsScore;

  // Hard cap on critical findings so poisoned artifacts NEVER pass as safe
  const hasCritical = findings.some((f) => f.severity === 'critical');
  if (hasCritical) {
    score = Math.min(score, 44);
  }
  score = Math.max(0, Math.min(100, Math.round(score)));

  const grade = gradeFromScore(score);
  const stars = starsFromScore(score);
  const quarantined = hasCritical || score < 45;

  const summary = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    info: findings.filter((f) => f.severity === 'info').length,
  };

  return {
    score,
    grade,
    stars,
    verified: isVerifiedOrg && !quarantined && score >= 85,
    quarantined,
    kind,
    sha256,
    pillars,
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
  const safeStars = Math.max(1, Math.min(5, Number(stars) || 1)).toFixed(1);
  const safeGrade: TrustGrade = ['A', 'B', 'C', 'D', 'F'].includes(grade) ? grade : 'F';

  const colorMap: Record<TrustGrade, string> = {
    A: '#10b981',
    B: '#22c55e',
    C: '#f59e0b',
    D: '#f97316',
    F: '#dc2626',
  };
  const color = quarantined ? '#dc2626' : colorMap[safeGrade];
  const label = 'SkillTrust';
  const value = quarantined
    ? `QUARANTINED · ${safeGrade} · ${safeScore}/100`
    : `${safeGrade} · ${safeScore}/100 · ★${safeStars}`;

  const leftW = 72;
  const rightW = quarantined ? 168 : 128;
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
