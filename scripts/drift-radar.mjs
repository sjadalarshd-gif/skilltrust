#!/usr/bin/env node
/**
 * SkillTrust Security Advisories (STSA / OSV 1.6.0) & Rug-Pull / Drift Radar Engine
 *
 * Generates three verifiable static API feeds from real audited registry items:
 *   1. apps/web/public/api/v1/advisories/index.json  — Bilingual EN/AR STSA Security Advisories catalog
 *   2. apps/web/public/api/v1/advisories/osv.json    — OSV 1.6.0 compatible vulnerability feed
 *   3. apps/web/public/api/v1/drift-radar.json       — Longitudinal grade / SHA-256 / toolsHash / capability drift radar
 *
 * Persists stable STSA-2026-XXXX ID mappings and per-artifact snapshots in:
 *   - data/trust-history.json
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const OSV_SCHEMA_VERSION = '1.6.0';
const MAX_HISTORY_EVENTS = 500;
const BASELINE_ALERT_LIMIT = 60;

export const ATTACK_TYPE_META = {
  exfiltration: {
    label: 'Secret Exfiltration',
    labelAr: 'تسريب الأسرار والبيانات',
    defaultCwe: 'CWE-200',
  },
  'command-exec': {
    label: 'Command Execution / RCE',
    labelAr: 'تنفيذ أوامر خطرة (RCE)',
    defaultCwe: 'CWE-78',
  },
  'prompt-injection': {
    label: 'Prompt Injection',
    labelAr: 'حقن الأوامر (Prompt Injection)',
    defaultCwe: 'CWE-77',
  },
  dataflow: {
    label: 'Tainted Dataflow',
    labelAr: 'تدفق بيانات ملوّث (AST Taint)',
    defaultCwe: 'CWE-200',
  },
  'ast-evasion': {
    label: 'AST / Dynamic Evasion',
    labelAr: 'تجاوز ديناميكي (AST Evasion)',
    defaultCwe: 'CWE-95',
  },
  obfuscation: {
    label: 'Obfuscation & Smuggling',
    labelAr: 'تمويه وتهريب كود',
    defaultCwe: 'CWE-116',
  },
  'mcp-capability': {
    label: 'MCP Tool Poisoning / Rug-Pull',
    labelAr: 'تسميم أدوات MCP / انقلاب أمني',
    defaultCwe: 'CWE-74',
  },
  'supply-chain': {
    label: 'Supply-Chain Risk',
    labelAr: 'مخاطر سلسلة التوريد',
    defaultCwe: 'CWE-829',
  },
  permissions: {
    label: 'Privilege Escalation',
    labelAr: 'تصعيد الصلاحيات',
    defaultCwe: 'CWE-250',
  },
  compound: {
    label: 'Lethal Trifecta (Compound)',
    labelAr: 'الثالوث الخطر المركّب',
    defaultCwe: 'CWE-269',
  },
  spec: {
    label: 'Specification Violation',
    labelAr: 'مخالفة المواصفات القياسية',
    defaultCwe: 'CWE-20',
  },
};

export const RULE_CWE_FALLBACK = {
  'PI-001': 'CWE-77',
  'PI-002': 'CWE-77',
  'PI-003': 'CWE-116',
  'PI-004': 'CWE-74',
  'CMD-001': 'CWE-78',
  'CMD-002': 'CWE-78',
  'CMD-003': 'CWE-94',
  'CMD-004': 'CWE-95',
  'CMD-005': 'CWE-250',
  'EXF-001': 'CWE-522',
  'EXF-002': 'CWE-200',
  'EXF-003': 'CWE-200',
  'EXF-004': 'CWE-200',
  'SUP-001': 'CWE-829',
  'SUP-002': 'CWE-319',
  'SUP-003': 'CWE-506',
  'OBF-001': 'CWE-506',
  'OBF-002': 'CWE-506',
  'OBF-003': 'CWE-1007',
  'OBF-004': 'CWE-150',
  'AST-001': 'CWE-95',
  'AST-002': 'CWE-78',
  'AST-003': 'CWE-95',
  'AST-004': 'CWE-78',
  'DF-001': 'CWE-200',
  'MCP-001': 'CWE-250',
  'MCP-002': 'CWE-269',
  'MCP-003': 'CWE-319',
  'MCP-004': 'CWE-74',
  'MCP-005': 'CWE-494',
  'CMP-001': 'CWE-269',
  'SPEC-001': 'CWE-20',
};

const CAPABILITY_BITS = [
  ['shellExec', 1],
  ['filesystemRead', 2],
  ['filesystemWrite', 4],
  ['networkAccess', 8],
  ['secretAccess', 16],
];

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const GRADE_RANK = { A: 5, B: 4, C: 3, D: 2, F: 1, U: 0 };
const VERIF_CODE = {
  'independently-audited': 'a',
  'runtime-tested': 'r',
  'source-scanned': 's',
  'manifest-scanned': 'm',
  'metadata-only': 'u',
};
const VERIF_RANK = {
  'independently-audited': 5,
  'runtime-tested': 4,
  'source-scanned': 3,
  'manifest-scanned': 2,
  'metadata-only': 1,
};

export function encodeCapabilitiesMask(caps) {
  if (!caps || typeof caps !== 'object') return 0;
  let mask = 0;
  for (const [key, bit] of CAPABILITY_BITS) {
    if (caps[key]) mask |= bit;
  }
  return mask;
}

export function decodeCapabilitiesMask(mask) {
  const num = Number(mask || 0);
  const out = [];
  for (const [key, bit] of CAPABILITY_BITS) {
    if ((num & bit) !== 0) out.push(key);
  }
  return out;
}

function hasLethalTrifecta(mask) {
  const secret = (mask & 16) !== 0;
  const net = (mask & 8) !== 0;
  const fsOrShell = (mask & (1 | 2)) !== 0;
  return secret && net && fsOrShell;
}

function normalizeIso(ts, fallbackIso) {
  if (typeof ts === 'string' && ts.trim()) {
    const d = new Date(ts);
    if (!Number.isNaN(d.getTime()) && d.getUTCFullYear() >= 2024 && d.getUTCFullYear() <= 2100) {
      return d.toISOString();
    }
  }
  return fallbackIso;
}

function safeHttps(url) {
  if (typeof url !== 'string' || !url.trim()) return null;
  try {
    const u = new URL(url.trim());
    return u.protocol === 'https:' ? u.toString() : null;
  } catch {
    return null;
  }
}

function parseGithubCanonical(repoUrl) {
  const clean = safeHttps(repoUrl);
  if (!clean) return null;
  const m = clean.match(/^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/|$)/i);
  if (!m) return null;
  const owner = m[1];
  const repo = m[2].replace(/\.git$/i, '');
  return {
    owner,
    repo,
    gitUrl: `https://github.com/${owner}/${repo}`,
    purl: `pkg:github/${owner.toLowerCase()}/${repo.toLowerCase()}`,
  };
}

/**
 * Strip potential leaked credential literals before exposing snippets in public advisories.
 */
export function sanitizeSnippet(snippet) {
  if (typeof snippet !== 'string' || !snippet.trim()) return undefined;
  return snippet
    .replace(/\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}\b/g, '$1_[REDACTED]')
    .replace(/\b(sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g, '[REDACTED_SECRET]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 180);
}

function cvssProfile(severity, primaryAttackType) {
  if (severity === 'critical') {
    if (primaryAttackType === 'command-exec' || primaryAttackType === 'ast-evasion') {
      return { score: 9.6, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H' };
    }
    if (primaryAttackType === 'prompt-injection' || primaryAttackType === 'mcp-capability') {
      return { score: 9.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N' };
    }
    if (primaryAttackType === 'exfiltration' || primaryAttackType === 'dataflow') {
      return { score: 9.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N' };
    }
    return { score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N' };
  }
  if (severity === 'high') {
    return { score: 8.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N' };
  }
  if (severity === 'medium') {
    return { score: 6.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L' };
  }
  return { score: 3.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N' };
}

function mitigationForAttack(attackType) {
  switch (attackType) {
    case 'exfiltration':
    case 'dataflow':
      return {
        en: 'Keep this artifact disabled/quarantined. Audit all environment-variable reads and outbound network calls, scope credentials strictly, and re-verify with `npx @skilltrust/cli scan` before pinning via `skilltrust.lock`.',
        ar: 'أبقِ هذه الأداة معزولة ومعطّلة. راجع جميع قراءات متغيرات البيئة والاتصالات الشبكية الصادرة وقيّد الصلاحيات ثم أعد الفحص عبر `npx @skilltrust/cli scan` قبل التثبيت في `skilltrust.lock`.',
      };
    case 'command-exec':
    case 'ast-evasion':
      return {
        en: 'Block execution immediately. Remove remote shell piping (`curl|bash`), dynamic `eval`/`Function`, or unrestricted `child_process` calls, pin exact commit SHA-256, and re-scan.',
        ar: 'أوقف التنفيذ فوراً. أزل أوامر تنفيذ السكربتات عن بُعد (`curl|bash`) أو الاستدعاءات الديناميكية (`eval`/`child_process`)، وثبّت بصمة SHA-256 ثم أعد الفحص.',
      };
    case 'prompt-injection':
    case 'mcp-capability':
    case 'obfuscation':
      return {
        en: 'Do not load this skill or MCP schema into an agent context. Strip hidden Unicode tags, HTML comment payloads, or poisoned tool descriptions, verify canonical `toolsHash`, and re-scan.',
        ar: 'لا تحمّل هذه المهارة أو مخطط MCP في سياق الوكيل. أزل أحرف يونيكود المخفية أو تعليقات HTML أو أوصاف الأدوات المسمّمة وتحقق من بصمة `toolsHash` قبل إعادة التفعيل.',
      };
    default:
      return {
        en: 'Do not install or enable this artifact until flagged findings are remediated, pinned to a verified SHA-256 digest, and confirmed clean by `npx @skilltrust/cli scan`.',
        ar: 'لا تقم بتثبيت أو تفعيل هذه الأداة حتى تُعالج جميع الملاحظات الأمنية وتُثبّت ببصمة SHA-256 موثّقة ويجتاز الفحص عبر `npx @skilltrust/cli scan`.',
      };
  }
}

function topSeverityOf(findings) {
  let best = 'low';
  let bestRank = 0;
  for (const f of findings || []) {
    const r = SEVERITY_RANK[f.severity] ?? 0;
    if (r > bestRank) {
      bestRank = r;
      best = f.severity;
    }
  }
  return best;
}

function sortFindingsBySeverity(findings) {
  return [...(findings || [])].sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
      (b.penalty ?? 0) - (a.penalty ?? 0) ||
      String(a.id || '').localeCompare(String(b.id || ''))
  );
}

function loadTrustHistory(historyFile) {
  if (!fs.existsSync(historyFile)) {
    return {
      schemaVersion: '3.1.0',
      startedAt: null,
      updatedAt: null,
      cyclesTracked: 0,
      nextAdvisorySeq: 1,
      advisoryRegistry: {},
      events: [],
      snapshots: {},
    };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(historyFile, 'utf8'));
    return {
      schemaVersion: parsed.schemaVersion || '3.1.0',
      startedAt: parsed.startedAt || null,
      updatedAt: parsed.updatedAt || null,
      cyclesTracked: Number(parsed.cyclesTracked || 0),
      nextAdvisorySeq: Math.max(1, Number(parsed.nextAdvisorySeq || 1)),
      advisoryRegistry:
        parsed.advisoryRegistry && typeof parsed.advisoryRegistry === 'object' ? parsed.advisoryRegistry : {},
      events: Array.isArray(parsed.events) ? parsed.events : [],
      snapshots: parsed.snapshots && typeof parsed.snapshots === 'object' ? parsed.snapshots : {},
    };
  } catch {
    return {
      schemaVersion: '3.1.0',
      startedAt: null,
      updatedAt: null,
      cyclesTracked: 0,
      nextAdvisorySeq: 1,
      advisoryRegistry: {},
      events: [],
      snapshots: {},
    };
  }
}

function makeEventId(parts) {
  return `dr-${crypto.createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 14)}`;
}

function buildOsvRecord(adv, siteUrl, engineVersion) {
  const gh = parseGithubCanonical(adv.repoUrl);
  const pkgName = gh ? `${gh.owner}/${gh.repo}` : `${adv.owner}/${adv.repo}`.replace(/^\/+|\/+$/g, '') || adv.artifactId;
  const affectedEntry = {
    package: {
      ecosystem: 'SkillTrust',
      name: pkgName,
      ...(gh ? { purl: gh.purl } : {}),
    },
    ...(gh
      ? {
          ranges: [
            {
              type: 'GIT',
              repo: gh.gitUrl,
              events: [{ introduced: '0' }],
            },
          ],
        }
      : {}),
    database_specific: {
      artifact_id: adv.artifactId,
      kind: adv.kind,
      path: adv.path,
      sha256: adv.sha256,
      verification_level: adv.verificationLevel,
      trust_grade: adv.grade,
      security_score: adv.securityScore,
      quarantined: adv.quarantined,
    },
  };

  const findingLines = adv.findings
    .slice(0, 6)
    .map(
      (f) =>
        `- **${f.ruleId}** (${String(f.severity).toUpperCase()}${f.cwe ? `, ${f.cwe}` : ''}): ${f.title}${
          f.line ? ` (line ${f.line})` : ''
        } — ${f.message}`
    )
    .join('\n');

  const details = [
    `SkillTrust automated deterministic security scanning flagged **${adv.title}** (\`${adv.artifactId}\`, kind: \`${adv.kind}\`) with severity **${adv.severity.toUpperCase()}** (Trust Grade **${adv.grade}**, Security Score **${adv.securityScore ?? 0}/100**).`,
    '',
    '### Security Findings',
    findingLines,
    '',
    '### Artifact Fingerprint',
    `- SHA-256: \`${adv.sha256}\``,
    `- Verification Tier: \`${adv.verificationLevel}\``,
    ...(adv.path ? [`- Audited Path: \`${adv.path}\``] : []),
    '',
    '### Mitigation',
    adv.mitigation,
  ].join('\n');

  const references = [
    { type: 'ADVISORY', url: adv.skillUrl },
    ...(adv.repoUrl ? [{ type: 'PACKAGE', url: adv.repoUrl }] : []),
    ...(adv.ruleIds[0]
      ? [{ type: 'WEB', url: `${siteUrl}/?rule=${encodeURIComponent(adv.ruleIds[0])}` }]
      : []),
  ];

  return {
    schema_version: OSV_SCHEMA_VERSION,
    id: adv.id,
    modified: adv.modifiedAt,
    published: adv.publishedAt,
    summary: adv.summary.slice(0, 120),
    details,
    severity: [
      {
        type: 'CVSS_V3',
        score: adv.cvssVector,
      },
    ],
    affected: [affectedEntry],
    references,
    credits: [
      {
        name: 'SkillTrust Autonomous Security Scanner',
        type: 'FINDER',
      },
    ],
    database_specific: {
      severity: adv.severity.toUpperCase(),
      cvss_score: adv.cvssScore,
      attack_type: adv.attackType,
      attack_types: adv.attackTypes,
      rule_ids: adv.ruleIds,
      cwe_ids: adv.cwes,
      scanner_version: engineVersion,
      quarantined: adv.quarantined,
    },
  };
}

/**
 * Main generator wired into scripts/sync-registry.mjs
 */
export function generateAdvisoriesAndDrift({
  fullDetails,
  siteUrl,
  engineVersion = '3.1.0',
  nowIso = new Date().toISOString(),
  dataDir = path.join(ROOT, 'data'),
  apiDir = path.join(ROOT, 'apps', 'web', 'public', 'api', 'v1'),
  writeHistory = true,
}) {
  const cleanSiteUrl = String(siteUrl || 'https://skilltrust.pages.dev').replace(/\/$/, '');
  const advisoriesDir = path.join(apiDir, 'advisories');
  const historyFile = path.join(dataDir, 'trust-history.json');

  fs.mkdirSync(advisoriesDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });

  const history = loadTrustHistory(historyFile);
  const isInitialSeed = history.cyclesTracked === 0 && Object.keys(history.snapshots).length === 0;
  const advisoryRegistry = { ...history.advisoryRegistry };
  let nextAdvisorySeq = history.nextAdvisorySeq;

  // Ensure nextAdvisorySeq is always strictly higher than any existing STSA-YYYY-NNNN sequence
  for (const reg of Object.values(advisoryRegistry)) {
    const m = String(reg?.stsaId || '').match(/^STSA-\d{4}-(\d+)$/);
    if (m) {
      const seq = Number.parseInt(m[1], 10);
      if (Number.isFinite(seq) && seq >= nextAdvisorySeq) {
        nextAdvisorySeq = seq + 1;
      }
    }
  }

  // 1. Identify all real quarantined or critical-finding artifacts deterministically
  const eligible = [];
  for (const detail of fullDetails) {
    const findings = Array.isArray(detail.findings) ? detail.findings : [];
    const hasCritical = findings.some((f) => f.severity === 'critical');
    if (!detail.trust?.quarantined && !hasCritical) continue;
    if (findings.length === 0) continue;
    eligible.push(detail);
  }

  // Canonical deterministic ordering before assigning any brand-new STSA IDs
  eligible.sort((a, b) => {
    const sevA = SEVERITY_RANK[topSeverityOf(a.findings)] ?? 0;
    const sevB = SEVERITY_RANK[topSeverityOf(b.findings)] ?? 0;
    if (sevB !== sevA) return sevB - sevA;
    const vA = VERIF_RANK[a.verificationLevel] ?? 0;
    const vB = VERIF_RANK[b.verificationLevel] ?? 0;
    if (vB !== vA) return vB - vA;
    const critA = (a.findings || []).filter((f) => f.severity === 'critical').length;
    const critB = (b.findings || []).filter((f) => f.severity === 'critical').length;
    if (critB !== critA) return critB - critA;
    const scoreA = a.trust?.securityScore ?? a.trust?.score ?? 100;
    const scoreB = b.trust?.securityScore ?? b.trust?.score ?? 100;
    if (scoreA !== scoreB) return scoreA - scoreB;
    return String(a.id).localeCompare(String(b.id));
  });

  const advisories = [];
  const osvVulnerabilities = [];
  const stsaByArtifactId = new Map();
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byAttackType = {};
  const byKind = { mcp: 0, skill: 0, plugin: 0 };

  for (const detail of eligible) {
    const sortedFindings = sortFindingsBySeverity(detail.findings);
    const primary = sortedFindings[0];
    const severity = topSeverityOf(sortedFindings);
    const primaryAttackType = ATTACK_TYPE_META[primary.category] ? primary.category : 'supply-chain';
    const attackMeta = ATTACK_TYPE_META[primaryAttackType] || ATTACK_TYPE_META['supply-chain'];

    const attackTypes = [...new Set(sortedFindings.map((f) => (ATTACK_TYPE_META[f.category] ? f.category : 'supply-chain')))];
    const ruleIds = [...new Set(sortedFindings.map((f) => f.id).filter(Boolean))];
    const cwes = [
      ...new Set(
        sortedFindings
          .map((f) => f.cwe || RULE_CWE_FALLBACK[f.id] || ATTACK_TYPE_META[f.category]?.defaultCwe)
          .filter(Boolean)
      ),
    ];

    const scannedIso = normalizeIso(detail.scannedAt, nowIso);
    let regEntry = advisoryRegistry[detail.id];
    if (!regEntry?.stsaId) {
      const year = Math.max(2026, new Date(scannedIso).getUTCFullYear());
      const stsaId = `STSA-${year}-${String(nextAdvisorySeq++).padStart(4, '0')}`;
      regEntry = {
        stsaId,
        publishedAt: scannedIso,
        status: detail.trust.quarantined ? 'quarantined' : 'active',
      };
      advisoryRegistry[detail.id] = regEntry;
    } else {
      regEntry = {
        ...regEntry,
        status: detail.trust.quarantined ? 'quarantined' : 'active',
      };
      advisoryRegistry[detail.id] = regEntry;
    }

    stsaByArtifactId.set(detail.id, regEntry.stsaId);
    const cvss = cvssProfile(severity, primaryAttackType);
    const mit = mitigationForAttack(primaryAttackType);
    const safeRepo = safeHttps(detail.repoUrl);
    const skillUrl = `${cleanSiteUrl}/?skill=${encodeURIComponent(detail.id)}`;

    const advisoryRecord = {
      id: regEntry.stsaId,
      artifactId: detail.id,
      title: detail.title,
      kind: detail.kind,
      owner: detail.owner,
      repo: detail.repo,
      repoUrl: safeRepo,
      path: detail.path || (detail.kind === 'skill' ? 'SKILL.md' : 'package.json'),
      category: detail.category,
      verificationLevel: detail.verificationLevel || 'source-scanned',
      severity,
      cvssScore: cvss.score,
      cvssVector: cvss.vector,
      attackType: primaryAttackType,
      attackTypeLabel: attackMeta.label,
      attackTypeLabelAr: attackMeta.labelAr,
      attackTypes,
      ruleIds,
      cwes,
      summary: `${primary.title} in ${detail.title} (${detail.owner}/${detail.repo})`.slice(0, 160),
      summaryAr: `${primary.titleAr || primary.title} في ${detail.title} (${detail.owner}/${detail.repo})`.slice(0, 180),
      mitigation: mit.en,
      mitigationAr: mit.ar,
      trustScore: detail.trust.score,
      securityScore: detail.trust.securityScore ?? detail.trust.score,
      grade: detail.trust.grade,
      quarantined: Boolean(detail.trust.quarantined),
      sha256: detail.trust.sha256,
      publishedAt: normalizeIso(regEntry.publishedAt, scannedIso),
      modifiedAt: scannedIso,
      status: detail.trust.quarantined ? 'quarantined' : 'active',
      skillUrl,
      findings: sortedFindings.slice(0, 8).map((f) => ({
        ruleId: f.id,
        title: f.title,
        titleAr: f.titleAr || f.title,
        severity: f.severity,
        category: f.category,
        cwe: f.cwe || RULE_CWE_FALLBACK[f.id] || ATTACK_TYPE_META[f.category]?.defaultCwe,
        ...(typeof f.line === 'number' && f.line > 0 ? { line: f.line } : {}),
        ...(f.snippet ? { snippet: sanitizeSnippet(f.snippet) } : {}),
        message: f.message,
        messageAr: f.messageAr || f.message,
      })),
    };

    advisories.push(advisoryRecord);
    osvVulnerabilities.push(buildOsvRecord(advisoryRecord, cleanSiteUrl, engineVersion));

    if (bySeverity[severity] !== undefined) bySeverity[severity]++;
    for (const at of attackTypes) {
      byAttackType[at] = (byAttackType[at] || 0) + 1;
    }
    if (byKind[detail.kind] !== undefined) byKind[detail.kind]++;
  }

  // Sort final advisories & OSV entries cleanly by severity desc, then STSA ID asc
  advisories.sort(
    (a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || a.id.localeCompare(b.id)
  );
  const osvById = new Map(osvVulnerabilities.map((v) => [v.id, v]));
  const orderedOsv = advisories.map((a) => osvById.get(a.id)).filter(Boolean);

  const attackTypesList = Object.entries(byAttackType)
    .map(([id, count]) => ({
      id,
      label: ATTACK_TYPE_META[id]?.label || id,
      labelAr: ATTACK_TYPE_META[id]?.labelAr || id,
      count,
    }))
    .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));

  const advisoriesIndexPayload = {
    schemaVersion: engineVersion,
    spec: 'STSA-1.0',
    osvSchemaVersion: OSV_SCHEMA_VERSION,
    generatedAt: nowIso,
    siteUrl: cleanSiteUrl,
    osvFeedUrl: `${cleanSiteUrl}/api/v1/advisories/osv.json`,
    driftRadarUrl: `${cleanSiteUrl}/api/v1/drift-radar.json`,
    stats: {
      total: advisories.length,
      bySeverity,
      byAttackType,
      byKind,
      quarantinedCount: advisories.filter((a) => a.quarantined).length,
    },
    attackTypes: attackTypesList,
    advisories,
  };

  const osvPayload = {
    schema_version: OSV_SCHEMA_VERSION,
    source: 'SkillTrust Security Advisories (STSA)',
    generated_at: nowIso,
    count: orderedOsv.length,
    vulnerabilities: orderedOsv,
  };

  // 2. Rug-Pull & Trust Drift Radar (longitudinal comparison against data/trust-history.json)
  const nextSnapshots = { ...history.snapshots };
  const newEvents = [];
  let sha256Pinned = 0;
  let toolsHashPinned = 0;
  const highRiskCapabilities = {
    shellExec: 0,
    secretAccess: 0,
    networkAccess: 0,
    lethalTrifecta: 0,
  };

  for (const detail of fullDetails) {
    const capMask = encodeCapabilitiesMask(detail.capabilities);
    const vCode = VERIF_CODE[detail.verificationLevel] || 'u';
    const currShaShort = typeof detail.trust?.sha256 === 'string' ? detail.trust.sha256.slice(0, 16) : '';
    const currToolsHashShort =
      typeof detail.trust?.toolsHash === 'string' ? detail.trust.toolsHash.slice(0, 16) : undefined;
    const criticalHighRules = [
      ...new Set(
        (detail.findings || [])
          .filter((f) => f.severity === 'critical' || f.severity === 'high')
          .map((f) => f.id)
          .filter(Boolean)
      ),
    ].sort();

    if (vCode !== 'u' && currShaShort) sha256Pinned++;
    if (currToolsHashShort) toolsHashPinned++;
    if ((capMask & 1) !== 0) highRiskCapabilities.shellExec++;
    if ((capMask & 16) !== 0) highRiskCapabilities.secretAccess++;
    if ((capMask & 8) !== 0) highRiskCapabilities.networkAccess++;
    if (hasLethalTrifecta(capMask)) highRiskCapabilities.lethalTrifecta++;

    const currSnap = {
      g: detail.trust.grade,
      s: detail.trust.securityScore ?? null,
      q: detail.trust.quarantined ? 1 : 0,
      v: vCode,
      h: currShaShort,
      ...(currToolsHashShort ? { th: currToolsHashShort } : {}),
      c: capMask,
      ...(criticalHighRules.length > 0 ? { f: criticalHighRules } : {}),
      t: normalizeIso(detail.scannedAt, nowIso).slice(0, 10),
    };

    const prev = history.snapshots[detail.id];
    const hasMcp005 = (detail.findings || []).some((f) => f.id === 'MCP-005');
    const skillUrl = `${cleanSiteUrl}/?skill=${encodeURIComponent(detail.id)}`;
    const safeRepo = safeHttps(detail.repoUrl);
    const stsaId = stsaByArtifactId.get(detail.id) || null;

    if (prev) {
      const prevCapMask = Number(prev.c || 0);
      const addedCapMask = capMask & ~prevCapMask;
      const removedCapMask = prevCapMask & ~capMask;
      const addedCaps = decodeCapabilitiesMask(addedCapMask);
      const removedCaps = decodeCapabilitiesMask(removedCapMask);
      const prevRules = new Set(Array.isArray(prev.f) ? prev.f : []);
      const newRules = criticalHighRules.filter((r) => !prevRules.has(r));
      const isNewMcp005 = hasMcp005 && !prevRules.has('MCP-005');

      const toolsHashMutated = Boolean(prev.th && currToolsHashShort && prev.th !== currToolsHashShort);
      const shaMutated = Boolean(prev.h && currShaShort && prev.h !== currShaShort);
      const becameQuarantined = prev.q === 0 && currSnap.q === 1;
      const recoveredFromQuarantine = prev.q === 1 && currSnap.q === 0;
      const wasTrusted = ['A', 'B', 'C'].includes(prev.g) && prev.q === 0;
      const scoreDrop =
        typeof prev.s === 'number' && typeof currSnap.s === 'number' ? prev.s - currSnap.s : 0;
      const gradeWorsened =
        prev.g !== 'U' && currSnap.g !== 'U' && (GRADE_RANK[currSnap.g] ?? 0) < (GRADE_RANK[prev.g] ?? 0);
      const gradeImproved =
        prev.g !== 'U' && currSnap.g !== 'U' && (GRADE_RANK[currSnap.g] ?? 0) > (GRADE_RANK[prev.g] ?? 0);
      const sensitiveCapAdded =
        (addedCapMask & (1 | 16)) !== 0 || (!hasLethalTrifecta(prevCapMask) && hasLethalTrifecta(capMask));

      let eventType = null;
      let severity = 'info';
      let summary = '';
      let summaryAr = '';

      if (isNewMcp005 || toolsHashMutated || (wasTrusted && becameQuarantined) || (prev.v === 's' && currSnap.v === 's' && scoreDrop >= 30 && newRules.length > 0)) {
        eventType = 'rug-pull';
        severity = 'critical';
        summary = toolsHashMutated || isNewMcp005
          ? `MCP tools schema mutated unexpectedly (${prev.th || 'prev'} -> ${currToolsHashShort || 'new'}); Grade ${prev.g} -> ${currSnap.g}.`
          : `Previously Grade ${prev.g} artifact degraded to Grade ${currSnap.g}${currSnap.q ? ' (QUARANTINED)' : ''} (${scoreDrop >= 0 ? `-${scoreDrop}` : `+${Math.abs(scoreDrop)}`} pts).`;
        summaryAr = toolsHashMutated || isNewMcp005
          ? `تغيّر غير متوقع في مخطط أدوات MCP (${prev.th || 'السابق'} ← ${currToolsHashShort || 'الجديد'})؛ التقدير ${prev.g} ← ${currSnap.g}.`
          : `تراجع حاد من التقدير ${prev.g} إلى ${currSnap.g}${currSnap.q ? ' (معزول أمنياً)' : ''} (${scoreDrop >= 0 ? `-${scoreDrop}` : `+${Math.abs(scoreDrop)}`} نقطة).`;
      } else if (becameQuarantined) {
        eventType = 'quarantine-entered';
        severity = 'critical';
        summary = `Entered Quarantine (Grade ${prev.g} -> ${currSnap.g})${newRules.length ? ` — triggered ${newRules.join(', ')}` : ''}.`;
        summaryAr = `دخول العزل الأمني (التقدير ${prev.g} ← ${currSnap.g})${newRules.length ? ` — القواعد: ${newRules.join(', ')}` : ''}.`;
      } else if (prev.v === currSnap.v && sensitiveCapAdded) {
        eventType = 'capability-escalation';
        severity = hasLethalTrifecta(capMask) ? 'critical' : 'high';
        summary = `New sensitive capabilities introduced: ${addedCaps.join(', ')} (Grade ${prev.g} -> ${currSnap.g}).`;
        summaryAr = `ظهور صلاحيات حساسة جديدة: ${addedCaps.join(', ')} (التقدير ${prev.g} ← ${currSnap.g}).`;
      } else if (gradeWorsened) {
        const dropSteps = (GRADE_RANK[prev.g] ?? 0) - (GRADE_RANK[currSnap.g] ?? 0);
        eventType = 'grade-downgrade';
        severity = dropSteps >= 2 || currSnap.g === 'F' || currSnap.g === 'D' ? 'high' : 'medium';
        summary = `Trust Grade dropped from ${prev.g} (${prev.s ?? '?'}) to ${currSnap.g} (${currSnap.s ?? '?'}).`;
        summaryAr = `انخفاض التقدير الأمني من ${prev.g} (${prev.s ?? '?'}) إلى ${currSnap.g} (${currSnap.s ?? '?'}).`;
      } else if (recoveredFromQuarantine || (gradeImproved && prev.v === currSnap.v)) {
        eventType = 'grade-recovery';
        severity = 'info';
        summary = recoveredFromQuarantine
          ? `Remediated and cleared from Quarantine (Grade ${prev.g} -> ${currSnap.g}).`
          : `Trust Grade improved from ${prev.g} to ${currSnap.g}.`;
        summaryAr = recoveredFromQuarantine
          ? `تمت معالجة الثغرة ورفع العزل الأمني (التقدير ${prev.g} ← ${currSnap.g}).`
          : `تحسّن التقدير الأمني من ${prev.g} إلى ${currSnap.g}.`;
      } else if (prev.v === 's' && currSnap.v === 's' && shaMutated) {
        eventType = 'hash-mutation';
        severity = 'medium';
        summary = `Upstream source SHA-256 changed (${prev.h} -> ${currShaShort}) while retaining Grade ${currSnap.g}.`;
        summaryAr = `تغيّرت بصمة المصدر SHA-256 (${prev.h} ← ${currShaShort}) مع الحفاظ على التقدير ${currSnap.g}.`;
      }

      if (eventType) {
        newEvents.push({
          eventId: makeEventId([detail.id, eventType, prev.g, currSnap.g, prev.h, currShaShort, nowIso.slice(0, 13)]),
          timestamp: nowIso,
          eventType,
          severity,
          isBaseline: false,
          artifactId: detail.id,
          title: detail.title,
          kind: detail.kind,
          owner: detail.owner,
          repo: detail.repo,
          repoUrl: safeRepo,
          skillUrl,
          stsaId,
          summary,
          summaryAr,
          changes: {
            previousGrade: prev.g,
            currentGrade: currSnap.g,
            previousScore: prev.s,
            currentScore: currSnap.s,
            previousSha256: prev.h || null,
            currentSha256: currShaShort || null,
            previousToolsHash: prev.th || null,
            currentToolsHash: currToolsHashShort || null,
            addedCapabilities: addedCaps,
            removedCapabilities: removedCaps,
            newRules,
          },
        });
      }
    } else if (hasMcp005) {
      // Genuine MCP-005 rug-pull detected directly via tools-hashes.json
      newEvents.push({
        eventId: makeEventId([detail.id, 'rug-pull', currShaShort, currToolsHashShort || '']),
        timestamp: normalizeIso(detail.scannedAt, nowIso),
        eventType: 'rug-pull',
        severity: 'critical',
        isBaseline: false,
        artifactId: detail.id,
        title: detail.title,
        kind: detail.kind,
        owner: detail.owner,
        repo: detail.repo,
        repoUrl: safeRepo,
        skillUrl,
        stsaId,
        summary: `MCP-005 Rug-Pull detected: tools schema mutated silently without version bump.`,
        summaryAr: `تم رصد انقلاب أمني (MCP-005): تغيّر مخطط أدوات MCP بصمت دون ترقية الإصدار.`,
        changes: {
          previousGrade: null,
          currentGrade: currSnap.g,
          previousScore: null,
          currentScore: currSnap.s,
          previousSha256: null,
          currentSha256: currShaShort || null,
          previousToolsHash: null,
          currentToolsHash: currToolsHashShort || null,
          addedCapabilities: decodeCapabilitiesMask(capMask),
          removedCapabilities: [],
          newRules: criticalHighRules,
        },
      });
    }

    nextSnapshots[detail.id] = currSnap;
  }

  // Seed authentic baseline quarantine timeline ONLY on first-ever history creation
  const baselineEvents = [];
  if (isInitialSeed && history.events.length === 0) {
    const recentQuarantined = advisories
      .filter((a) => a.quarantined && a.verificationLevel === 'source-scanned')
      .sort((a, b) => b.modifiedAt.localeCompare(a.modifiedAt) || a.id.localeCompare(b.id))
      .slice(0, BASELINE_ALERT_LIMIT);

    const detailById = new Map(fullDetails.map((d) => [d.id, d]));
    for (const adv of recentQuarantined) {
      const d = detailById.get(adv.artifactId);
      const caps = decodeCapabilitiesMask(encodeCapabilitiesMask(d?.capabilities));
      baselineEvents.push({
        eventId: makeEventId(['baseline', adv.artifactId, adv.sha256.slice(0, 16)]),
        timestamp: adv.modifiedAt,
        eventType: 'quarantine-detected',
        severity: adv.severity,
        isBaseline: true,
        artifactId: adv.artifactId,
        title: adv.title,
        kind: adv.kind,
        owner: adv.owner,
        repo: adv.repo,
        repoUrl: adv.repoUrl,
        skillUrl: adv.skillUrl,
        stsaId: adv.id,
        summary: `Baseline source audit quarantined artifact (Grade ${adv.grade} · ${adv.securityScore ?? 0}/100) — rules: ${adv.ruleIds.join(', ')}.`,
        summaryAr: `عزل أمني عند فحص المصدر الأساسي (تقدير ${adv.grade} · ${adv.securityScore ?? 0}/100) — القواعد: ${adv.ruleIds.join(', ')}.`,
        changes: {
          previousGrade: null,
          currentGrade: adv.grade,
          previousScore: null,
          currentScore: adv.securityScore ?? 0,
          previousSha256: null,
          currentSha256: adv.sha256.slice(0, 16),
          previousToolsHash: null,
          currentToolsHash: d?.trust?.toolsHash ? d.trust.toolsHash.slice(0, 16) : null,
          addedCapabilities: caps,
          removedCapabilities: [],
          newRules: adv.ruleIds,
        },
      });
    }
  }

  // Merge events, deduplicate by eventId, sort newest first (prioritizing live events on equal timestamp)
  const eventMap = new Map();
  for (const ev of [...newEvents, ...history.events, ...baselineEvents]) {
    if (ev?.eventId && !eventMap.has(ev.eventId)) {
      eventMap.set(ev.eventId, ev);
    }
  }
  const mergedEvents = [...eventMap.values()]
    .sort(
      (a, b) =>
        Number(Boolean(a.isBaseline)) - Number(Boolean(b.isBaseline)) ||
        String(b.timestamp || '').localeCompare(String(a.timestamp || '')) ||
        String(a.eventId).localeCompare(String(b.eventId))
    )
    .slice(0, MAX_HISTORY_EVENTS);

  const validStsaIds = new Set(advisories.map((a) => a.id));
  for (const ev of mergedEvents) {
    if (ev.stsaId && !validStsaIds.has(ev.stsaId)) {
      ev.stsaId = null;
    }
  }

  const countByType = (t) => mergedEvents.filter((e) => e.eventType === t).length;
  const liveDriftEvents = mergedEvents.filter((e) => !e.isBaseline).length;
  const baselineAlerts = mergedEvents.filter((e) => e.isBaseline).length;

  const driftSummary = {
    monitoredArtifacts: Object.keys(nextSnapshots).length,
    sha256Pinned,
    toolsHashPinned,
    totalEvents: mergedEvents.length,
    liveDriftEvents,
    baselineAlerts,
    rugPulls: countByType('rug-pull'),
    quarantineAlerts: countByType('quarantine-entered') + countByType('quarantine-detected'),
    gradeDowngrades: countByType('grade-downgrade'),
    capabilityEscalations: countByType('capability-escalation'),
    hashMutations: countByType('hash-mutation'),
    recoveries: countByType('grade-recovery'),
  };

  const nextCyclesTracked = history.cyclesTracked + 1;
  const historyStartedAt = history.startedAt || nowIso;

  const driftRadarPayload = {
    schemaVersion: engineVersion,
    generatedAt: nowIso,
    siteUrl: cleanSiteUrl,
    cyclesTracked: nextCyclesTracked,
    historyStartedAt,
    summary: driftSummary,
    watchMetrics: {
      highRiskCapabilities,
    },
    events: mergedEvents,
  };

  // Write static API feeds
  const advisoriesIndexStr = JSON.stringify(advisoriesIndexPayload);
  const osvStr = JSON.stringify(osvPayload);
  const driftRadarStr = JSON.stringify(driftRadarPayload, null, 2);

  fs.writeFileSync(path.join(advisoriesDir, 'index.json'), advisoriesIndexStr);
  fs.writeFileSync(path.join(advisoriesDir, 'osv.json'), osvStr);
  fs.writeFileSync(path.join(apiDir, 'drift-radar.json'), driftRadarStr);

  // Persist longitudinal trust-history.json when permitted
  let historyWritten = false;
  if (writeHistory) {
    const historyPayload = {
      schemaVersion: engineVersion,
      startedAt: historyStartedAt,
      updatedAt: nowIso,
      cyclesTracked: nextCyclesTracked,
      nextAdvisorySeq,
      advisoryRegistry,
      events: mergedEvents,
      snapshots: nextSnapshots,
    };
    fs.writeFileSync(historyFile, JSON.stringify(historyPayload));
    historyWritten = true;
  }

  return {
    advisoriesStats: advisoriesIndexPayload.stats,
    driftSummary,
    sha256: {
      advisoriesIndex: crypto.createHash('sha256').update(advisoriesIndexStr).digest('hex'),
      advisoriesOsv: crypto.createHash('sha256').update(osvStr).digest('hex'),
      driftRadar: crypto.createHash('sha256').update(driftRadarStr).digest('hex'),
    },
    historyWritten,
  };
}

// Allow direct standalone execution against already-generated shards (e.g., `node scripts/drift-radar.mjs`)
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const apiDir = path.join(ROOT, 'apps', 'web', 'public', 'api', 'v1');
  const shardsDir = path.join(apiDir, 'shards');
  if (!fs.existsSync(shardsDir)) {
    console.error('[SkillTrust Drift Radar] Shards directory not found. Run `npm run sync` first.');
    process.exit(1);
  }
  const fullDetails = [];
  for (const file of fs.readdirSync(shardsDir).filter((f) => f.endsWith('.json')).sort()) {
    const shardObj = JSON.parse(fs.readFileSync(path.join(shardsDir, file), 'utf8'));
    for (const detail of Object.values(shardObj)) {
      fullDetails.push(detail);
    }
  }
  const result = generateAdvisoriesAndDrift({
    fullDetails,
    siteUrl: (process.env.SKILLTRUST_SITE_URL || 'https://skilltrust.pages.dev').replace(/\/$/, ''),
    engineVersion: '3.1.0',
    writeHistory: process.env.SKILLTRUST_WRITE_HISTORY !== '0',
  });
  console.log(
    `[SkillTrust Drift Radar] Generated ${result.advisoriesStats.total} STSA advisories (OSV 1.6.0) & ${result.driftSummary.totalEvents} drift radar events (monitored=${result.driftSummary.monitoredArtifacts}, rugPulls=${result.driftSummary.rugPulls}).`
  );
}
