#!/usr/bin/env node
/**
 * SkillTrust CLI v2.0 (Security & Governance Edition)
 * Hardened:
 *  - Strict ID validation (blocks path traversal)
 *  - Unconditional SHA-256 integrity verification (NEVER installs truncated previews!)
 *  - Blocks installation of Metadata-Only / unaudited or quarantined artifacts
 *  - Re-scans exact bytes before writing to disk (blocks rug-pull / tampering)
 *  - Built-in Read-Only Pre-Install Security Gate (`skilltrust gate`) for OpenCode, OpenClaw, Claude Code, Cursor & VS Code
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import {
  auditSourceLineByLine,
  isValidArtifactId,
  scanArtifact,
  sha256Hex,
  shardKeyForId,
  toSarifLog,
} from '@skilltrust/scanner';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LOCAL_API_DIR = path.resolve(__dirname, '../../../apps/web/public/api/v1');
const DEFAULT_REMOTE_REGISTRY = 'https://sjadalarshd-gif.github.io/skilltrust/api/v1';
const CLI_VERSION = '3.2.0';

function getAuthFilePath() {
  const base = process.env.SKILLTRUST_CONFIG_DIR
    ? path.resolve(process.env.SKILLTRUST_CONFIG_DIR)
    : path.join(os.homedir(), '.config', 'skilltrust');
  return path.join(base, 'auth.json');
}

function loadAuthSession() {
  const file = getAuthFilePath();
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function saveAuthSession(session) {
  const file = getAuthFilePath();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify(session, null, 2), { encoding: 'utf8', mode: 0o600 });
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    // Non-POSIX filesystems ignore chmod
  }
  return file;
}

function buildFetchHeaders(url) {
  const headers = { 'User-Agent': 'SkillTrust-CLI/3.0' };
  const session = loadAuthSession();
  if (session?.token && /^https:\/\/(api\.github\.com|raw\.githubusercontent\.com)\//i.test(url)) {
    headers.Authorization = `Bearer ${session.token}`;
  }
  return headers;
}

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(token);
    }
  }
  return { command: positional[0] || 'help', args: positional.slice(1), flags };
}

async function loadJson(relPath, registryBase) {
  const effectiveBase =
    registryBase ||
    process.env.SKILLTRUST_REGISTRY_URL ||
    (fs.existsSync(LOCAL_API_DIR) ? LOCAL_API_DIR : DEFAULT_REMOTE_REGISTRY);
  if (effectiveBase && /^https?:\/\//i.test(effectiveBase)) {
    const url = `${effectiveBase.replace(/\/$/, '')}/${relPath.replace(/^\//, '')}`;
    const res = await fetch(url, { headers: { 'User-Agent': `SkillTrust-CLI/${CLI_VERSION}` } });
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
    return res.json();
  }
  const base = path.resolve(effectiveBase);
  const full = path.resolve(base, relPath);
  if (!full.startsWith(base + path.sep) && full !== base) {
    throw new Error('Invalid registry path');
  }
  if (!fs.existsSync(full)) {
    throw new Error(`Registry file not found: ${relPath}`);
  }
  return JSON.parse(fs.readFileSync(full, 'utf8'));
}

async function loadDetail(id, registryBase) {
  if (!isValidArtifactId(id)) {
    throw new Error(`Invalid artifact ID: "${id}"`);
  }
  try {
    return await loadJson(`skills/${id}.json`, registryBase);
  } catch {
    const shardKey = shardKeyForId(id);
    const shard = await loadJson(`shards/${shardKey}.json`, registryBase);
    const detail = shard[id];
    if (!detail) {
      throw new Error(`Artifact not found in registry: "${id}"`);
    }
    return detail;
  }
}

async function readTargetContent(target) {
  let content;
  let source = {};
  if (/^https:\/\//i.test(target)) {
    const res = await fetch(target, { headers: buildFetchHeaders(target) });
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${target}`);
    content = await res.text();
    const ghMatch = target.match(/github(?:usercontent)?\.com\/([^/]+)\/([^/]+)/i);
    if (ghMatch) {
      source = { owner: ghMatch[1], repo: ghMatch[2], url: target, verificationLevel: 'source-scanned' };
    } else {
      source = { url: target, verificationLevel: 'source-scanned' };
    }
  } else if (/^http:\/\//i.test(target)) {
    throw new Error('Refusing insecure plaintext HTTP URL. Use HTTPS.');
  } else {
    content = fs.readFileSync(path.resolve(target), 'utf8');
    source = { verificationLevel: 'source-scanned' };
  }
  return { content, source };
}

async function cmdSearch(args, flags) {
  const query = args.join(' ').trim().toLowerCase();
  const data = await loadJson('index.json', flags.registry);
  let items = data.items || [];

  if (query) {
    items = items.filter((item) => {
      const hay = [
        item.id,
        item.title,
        item.titleAr || '',
        item.description,
        item.category,
        item.owner,
        ...(item.tags || []),
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(query);
    });
  }
  if (flags.kind) items = items.filter((i) => i.kind === flags.kind);
  if (flags.region) items = items.filter((i) => i.region === flags.region);
  if (flags.verified) items = items.filter((i) => i.trust.verified);
  if (flags.quarantined) items = items.filter((i) => i.trust.quarantined);
  if (flags['source-only']) items = items.filter((i) => i.verificationLevel === 'source-scanned');
  if (flags.level) items = items.filter((i) => i.verificationLevel === flags.level);
  if (flags['min-score']) {
    const min = Number(flags['min-score']);
    items = items.filter((i) => typeof i.trust.securityScore === 'number' && i.trust.securityScore >= min);
  }

  const limit = flags.limit ? Math.max(1, Number(flags.limit)) : 50;
  const total = items.length;
  const sliced = items.slice(0, limit);

  if (flags.json) {
    console.log(JSON.stringify({ total, returned: sliced.length, items: sliced }, null, 2));
    return;
  }

  if (sliced.length === 0) {
    console.log('No matching skills or plugins found.');
    return;
  }

  console.log(`SkillTrust Global Registry — ${total} match(es) (showing ${sliced.length})\n`);
  for (const item of sliced) {
    const level = item.verificationLevel || 'metadata-only';
    const secLabel = item.trust.securityScore === null ? 'UNAUDITED' : `${item.trust.securityScore}/100`;
    const repLabel = typeof item.trust.reputationScore === 'number' ? `Rep ${item.trust.reputationScore}/100` : '';
    const badge = item.trust.quarantined
      ? ' [QUARANTINED]'
      : item.trust.verified
        ? ' ✓ VERIFIED'
        : ` [${level.toUpperCase()}]`;
    console.log(`[${item.trust.grade}] Sec ${secLabel} | ${repLabel}  ${item.id}  [${item.kind}]${badge}`);
    console.log(`    ${item.title} — ${item.owner}/${item.repo}`);
    if (item.installCmd && !item.trust.quarantined && level !== 'metadata-only') {
      console.log(`    Install: ${item.installCmd}\n`);
    } else {
      console.log(`    Inspect: skilltrust inspect ${item.id}\n`);
    }
  }
}

async function cmdInspect(args, flags) {
  const id = args[0];
  if (!id) {
    console.error('Usage: skilltrust inspect <id> [--json]');
    process.exit(1);
  }
  const detail = await loadDetail(id, flags.registry);

  if (flags.json) {
    console.log(JSON.stringify(detail, null, 2));
    return;
  }

  const level = detail.verificationLevel || 'metadata-only';
  const secStr = detail.trust.securityScore === null ? 'UNAUDITED (Metadata Only)' : `${detail.trust.securityScore}/100`;
  const repStr = typeof detail.trust.reputationScore === 'number' ? `${detail.trust.reputationScore}/100` : 'N/A';

  console.log(`\n=== ${detail.title} (${detail.id}) ===`);
  console.log(`Source   : ${detail.repoUrl}`);
  console.log(`Kind     : ${detail.kind.toUpperCase()} | Category: ${detail.category} | License: ${detail.license}`);
  console.log(`Tier     : ${level}`);
  console.log(`Security : Grade ${detail.trust.grade} — ${secStr}${detail.trust.quarantined ? ' [QUARANTINED]' : detail.trust.verified ? ' [VERIFIED]' : ''}`);
  console.log(`Repute   : ${repStr} (Independent source reputation — NOT a security guarantee)`);
  console.log(`SHA-256  : ${detail.trust.sha256}`);

  if (detail.trust.quarantined) {
    console.log('Notice   : Payload content is WITHHELD due to critical security risk. Audit findings remain public.');
  } else if (level === 'metadata-only') {
    console.log('Notice   : Metadata-Only listing. Original source has NOT been scanned yet; installation is blocked by default.');
  }

  if (detail.capabilities) {
    const c = detail.capabilities;
    console.log('\nDetected Capabilities:');
    console.log(
      `  Shell: ${c.shellExec ? 'YES' : 'no'} | FS Read: ${c.filesystemRead ? 'YES' : 'no'} | FS Write: ${c.filesystemWrite ? 'YES' : 'no'} | Network: ${c.networkAccess ? 'YES' : 'no'} | Secrets: ${c.secretAccess ? 'YES' : 'no'}`
    );
    if (c.externalHosts?.length) console.log(`  External Hosts: ${c.externalHosts.join(', ')}`);
  }

  console.log('\nTechnical Breakdown:');
  console.log(`  Security    : ${detail.trust.pillars.security.score}/${detail.trust.pillars.security.max}`);
  console.log(`  Integrity   : ${detail.trust.pillars.integrity.score}/${detail.trust.pillars.integrity.max}`);
  console.log(`  Permissions : ${detail.trust.pillars.permissions.score}/${detail.trust.pillars.permissions.max}`);
  console.log(`  Reputation  : ${detail.trust.pillars.provenance.score}/${detail.trust.pillars.provenance.max} (separate)`);

  if (detail.findings && detail.findings.length > 0) {
    console.log(`\nSecurity Findings (${detail.findings.length}):`);
    for (const f of detail.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.id}: ${f.title}${f.line ? ` (line ${f.line})` : ''}`);
      console.log(`    ${f.message}`);
    }
  } else {
    console.log('\nSecurity Findings: None detected.');
  }
  console.log('');
}

const DISCOVERABLE_ARTIFACT_RE = /^(?:SKILL\.md|mcp\.json|server\.json|plugin\.json|\.cursorrules|.*\.mdc)$/i;

function collectTargetFiles(target) {
  if (/^https?:\/\//i.test(target)) return [{ target, uri: target }];
  const abs = path.resolve(target);
  const stat = fs.statSync(abs);
  if (!stat.isDirectory()) {
    const rel = path.relative(process.cwd(), abs) || path.basename(abs);
    return [{ target: abs, uri: rel.replace(/\\/g, '/') }];
  }
  const found = [];
  const walk = (dir) => {
    if (found.length >= 200) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (found.length >= 200) break;
      if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'dist') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (DISCOVERABLE_ARTIFACT_RE.test(entry.name)) {
        const rel = path.relative(process.cwd(), full) || entry.name;
        found.push({ target: full, uri: rel.replace(/\\/g, '/') });
      }
    }
  };
  walk(abs);
  return found;
}

function writeSarifIfRequested(entries, flags) {
  const sarifLog = toSarifLog(entries, { toolVersion: CLI_VERSION });
  const sarifOutPath = typeof flags['sarif-out'] === 'string'
    ? flags['sarif-out']
    : typeof flags.sarif === 'string'
      ? flags.sarif
      : null;
  if (sarifOutPath) {
    const resolved = path.resolve(sarifOutPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, JSON.stringify(sarifLog, null, 2), 'utf8');
  }
  return { sarifLog, sarifOutPath, printSarifToStdout: flags.sarif === true };
}

async function cmdScan(args, flags) {
  const target = args[0];
  if (!target) {
    console.error('Usage: skilltrust scan <file-dir-or-https-url> [--fail-below <score>] [--sarif [file]] [--sarif-out <file>] [--json]');
    process.exit(1);
  }

  const targets = collectTargetFiles(target);
  if (targets.length === 0) {
    throw new Error(`No SKILL.md, mcp.json, server.json, plugin.json, or .cursorrules files found in "${target}"`);
  }

  const failBelow = flags['fail-below'] ? Number(flags['fail-below']) : 0;
  const scannedEntries = [];
  for (const t of targets) {
    const { content, source } = await readTargetContent(t.target);
    const report = scanArtifact({ content, source });
    scannedEntries.push({ uri: t.uri, report });
  }

  const singleReport = scannedEntries.length === 1 ? scannedEntries[0].report : null;
  const { sarifLog, sarifOutPath, printSarifToStdout } =
    flags.sarif || flags['sarif-out']
      ? writeSarifIfRequested(scannedEntries, flags)
      : { sarifLog: null, sarifOutPath: null, printSarifToStdout: false };

  if (printSarifToStdout && sarifLog) {
    console.log(JSON.stringify(sarifLog, null, 2));
  } else if (flags.json) {
    if (singleReport) {
      console.log(JSON.stringify(singleReport, null, 2));
    } else {
      console.log(
        JSON.stringify(
          {
            scannedFiles: scannedEntries.length,
            sarifFile: sarifOutPath || undefined,
            results: scannedEntries.map((e) => ({ uri: e.uri, ...e.report })),
          },
          null,
          2
        )
      );
    }
  } else {
    for (const { uri, report } of scannedEntries) {
      console.log(`\nSkillTrust Multi-Engine Scan — ${uri}`);
      console.log(`Tier       : ${report.verificationLevel}`);
      console.log(
        `Security   : Grade ${report.grade} (${report.securityScore ?? 'N/A'}/100 · ★${report.stars.toFixed(1)})${report.quarantined ? ' [QUARANTINED]' : ''}`
      );
      console.log(`Reputation : ${report.reputationScore}/100 (independent of security score)`);
      console.log(`SHA-256    : ${report.sha256}`);
      console.log(`Engines    : ${report.analyzersRun.join(', ')}`);
      console.log(
        `Summary    : ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low`
      );
      for (const f of report.findings) {
        console.log(`  - [${f.severity.toUpperCase()}] ${f.id} ${f.title}${f.line ? ` (L${f.line})` : ''}: ${f.message}`);
      }
    }
    if (sarifOutPath) {
      console.log(`SARIF 2.1.0 report written to: ${sarifOutPath}`);
    }
    console.log('');
  }

  const anyFailed = scannedEntries.some(
    ({ report }) =>
      report.quarantined ||
      report.summary.critical > 0 ||
      (failBelow > 0 && (report.securityScore === null || report.securityScore < failBelow))
  );
  if (anyFailed) {
    process.exitCode = 2;
  }
}

/**
 * Read-Only Pre-Install Security Gate for OpenCode, OpenClaw, Claude Code, Cursor, VS Code & CI/CD
 */
async function cmdGate(args, flags) {
  const target = args[0];
  if (!target) {
    console.error('Usage: skilltrust gate <file-dir-or-https-url> [--min-score 78] [--sarif [file]] [--sarif-out <file>] [--json]');
    process.exit(1);
  }
  const minScore = flags['min-score'] ? Number(flags['min-score']) : 78;
  const targets = collectTargetFiles(target);
  if (targets.length === 0) {
    throw new Error(`No scannable AI skill/MCP artifacts found in "${target}"`);
  }

  const scannedEntries = [];
  for (const t of targets) {
    const { content, source } = await readTargetContent(t.target);
    const report = scanArtifact({ content, source });
    scannedEntries.push({ uri: t.uri, report });
  }

  const { sarifLog, sarifOutPath, printSarifToStdout } =
    flags.sarif || flags['sarif-out']
      ? writeSarifIfRequested(scannedEntries, flags)
      : { sarifLog: null, sarifOutPath: null, printSarifToStdout: false };

  const worst = scannedEntries.reduce((acc, cur) => {
    const curScore = cur.report.securityScore ?? 0;
    const accScore = acc.report.securityScore ?? 0;
    if (cur.report.quarantined && !acc.report.quarantined) return cur;
    return curScore < accScore ? cur : acc;
  }, scannedEntries[0]);

  const anyQuarantined = scannedEntries.some((e) => e.report.quarantined);
  const anyCritical = scannedEntries.some((e) => e.report.summary.critical > 0);
  const allowed =
    !anyQuarantined &&
    !anyCritical &&
    scannedEntries.every((e) => e.report.securityScore !== null && e.report.securityScore >= minScore);

  const report = worst.report;
  const gateResult = {
    decision: allowed ? 'ALLOW' : 'BLOCK',
    minScore,
    target,
    scannedFiles: scannedEntries.length,
    sarifFile: sarifOutPath || undefined,
    verificationLevel: report.verificationLevel,
    securityScore: report.securityScore,
    reputationScore: report.reputationScore,
    grade: report.grade,
    quarantined: anyQuarantined,
    sha256: report.sha256,
    capabilities: report.capabilities,
    analyzersRun: report.analyzersRun,
    summary: report.summary,
    findings: scannedEntries.length === 1 ? report.findings : scannedEntries.flatMap((e) => e.report.findings),
  };

  if (printSarifToStdout && sarifLog) {
    console.log(JSON.stringify(sarifLog, null, 2));
  } else if (flags.json) {
    console.log(JSON.stringify(gateResult, null, 2));
  } else {
    console.log(
      `[SkillTrust Gate] ${gateResult.decision} | Files ${scannedEntries.length} | Security ${report.securityScore ?? 'N/A'}/100 (min ${minScore}) | Grade ${report.grade} | SHA-256 ${report.sha256.slice(0, 16)}…`
    );
    if (sarifOutPath) {
      console.log(`[SkillTrust Gate] SARIF 2.1.0 written to ${sarifOutPath}`);
    }
    if (!allowed) {
      for (const e of scannedEntries) {
        for (const f of e.report.findings) {
          console.error(`  [${f.severity.toUpperCase()}] ${f.id} (${e.uri}): ${f.title}`);
        }
      }
    }
  }

  if (!allowed) {
    process.exitCode = 2;
  }
}

async function cmdInstall(args, flags) {
  const id = args[0];
  if (!id) {
    console.error('Usage: skilltrust install <id> [--target <dir>] [--fetch-source] [--allow-risk] [--json]');
    process.exit(1);
  }

  const detail = await loadDetail(id, flags.registry);
  const level = detail.verificationLevel || (detail.auditDepth === 'metadata-index' ? 'metadata-only' : 'source-scanned');

  // P0 #2 & #5: Block Quarantined artifacts unconditionally
  if (detail.trust.quarantined || detail.contentRedacted) {
    const payload = {
      installed: false,
      blocked: true,
      quarantined: true,
      reason: `Quarantined by SkillTrust security policy (Grade ${detail.trust.grade}, security ${detail.trust.securityScore ?? 0}/100, ${detail.trust.summary.critical} critical findings). Payload content is withheld.`,
      id,
      trust: detail.trust,
    };
    if (flags.json) console.log(JSON.stringify(payload, null, 2));
    else console.error(`[QUARANTINED] ${payload.reason}`);
    process.exitCode = 2;
    return;
  }

  // P0 #2 & #5: Block Metadata-Only / Unaudited artifacts by default
  if (level === 'metadata-only' || detail.trust.grade === 'U' || detail.trust.securityScore === null) {
    const payload = {
      installed: false,
      blocked: true,
      unaudited: true,
      reason: `Blocked: "${id}" is Metadata-Only (original source has NOT been scanned). Run \`skilltrust gate <https-raw-url>\` on the upstream SKILL.md first.`,
      id,
      verificationLevel: level,
      repoUrl: detail.repoUrl,
    };
    if (flags.json) console.log(JSON.stringify(payload, null, 2));
    else console.error(`[BLOCKED: UNAUDITED] ${payload.reason}`);
    process.exitCode = 2;
    return;
  }

  // P0 #1: NEVER install previews — require complete inline `contentFull` OR fetch exact verified source from `rawUrl`
  let content = !detail.contentTruncated && typeof detail.contentFull === 'string' ? detail.contentFull : null;

  if (!content) {
    if (typeof detail.rawUrl === 'string' && /^https:\/\//i.test(detail.rawUrl)) {
      const res = await fetch(detail.rawUrl, { headers: { 'User-Agent': 'SkillTrust-CLI/2.1' } });
      if (!res.ok) throw new Error(`HTTP ${res.status} fetching full source from ${detail.rawUrl}`);
      content = await res.text();
    } else {
      const payload = {
        installed: false,
        blocked: true,
        missingFullSource: true,
        reason: `Refusing to install "${id}" without complete verified source (previews are never installed and no upstream HTTPS rawUrl is pinned).`,
        id,
      };
      if (flags.json) console.log(JSON.stringify(payload, null, 2));
      else console.error(`[BLOCKED: NO FULL SOURCE] ${payload.reason}`);
      process.exitCode = 2;
      return;
    }
  }

  // P0 #1 & #4: Unconditional exact SHA-256 verification (ZERO length bypass!)
  const actualHash = sha256Hex(content);
  if (actualHash !== detail.trust.sha256) {
    throw new Error(
      `Integrity verification failed (possible tampering or upstream rug-pull)! Expected SHA-256 ${detail.trust.sha256}, got ${actualHash}`
    );
  }

  // P0 #4: Live re-scan the exact bytes right before writing to disk
  const liveReport = scanArtifact({
    content,
    kind: detail.kind,
    source: {
      owner: detail.owner,
      repo: detail.repo,
      url: detail.repoUrl,
      license: detail.license,
      verificationLevel: level,
    },
  });

  if (liveReport.quarantined || liveReport.summary.critical > 0) {
    const payload = {
      installed: false,
      blocked: true,
      quarantined: true,
      reason: `Pre-install live scan blocked "${id}" (${liveReport.summary.critical} critical findings).`,
      id,
      findings: liveReport.findings,
    };
    if (flags.json) console.log(JSON.stringify(payload, null, 2));
    else console.error(`[BLOCKED] ${payload.reason}`);
    process.exitCode = 2;
    return;
  }

  if ((liveReport.securityScore ?? 0) < 62 && !flags['allow-risk']) {
    const payload = {
      installed: false,
      blocked: true,
      reason: `Blocked by SkillTrust security gate (Grade ${liveReport.grade}, security ${liveReport.securityScore}/100). Pass --allow-risk to override.`,
      id,
      trust: detail.trust,
    };
    if (flags.json) console.log(JSON.stringify(payload, null, 2));
    else console.error(`[BLOCKED] ${payload.reason}`);
    process.exitCode = 2;
    return;
  }

  const baseTarget = flags.target ? path.resolve(flags.target) : path.join(os.homedir(), '.agents', 'skills');
  const destDir = path.resolve(baseTarget, id);
  if (!destDir.startsWith(baseTarget + path.sep)) {
    throw new Error('Unsafe install target path');
  }
  fs.mkdirSync(destDir, { recursive: true });

  const fileName = detail.kind === 'skill' ? 'SKILL.md' : detail.kind === 'mcp' ? 'mcp.json' : 'plugin.json';
  const destFile = path.join(destDir, fileName);
  fs.writeFileSync(destFile, content, 'utf8');
  const session = loadAuthSession();
  fs.writeFileSync(
    path.join(destDir, '.skilltrust.lock.json'),
    JSON.stringify(
      {
        id: detail.id,
        sha256: actualHash,
        verificationLevel: level,
        securityScore: liveReport.securityScore,
        reputationScore: liveReport.reputationScore,
        grade: liveReport.grade,
        verified: detail.trust.verified,
        auditedBy: session?.login || session?.name || 'anonymous',
        installedAt: new Date().toISOString(),
        source: detail.repoUrl,
      },
      null,
      2
    )
  );

  const clientSnippet = typeof flags.client === 'string'
    ? buildClientSnippet(flags.client, detail, destFile)
    : null;

  if (flags.json) {
    console.log(
      JSON.stringify(
        {
          installed: true,
          id,
          path: destFile,
          sha256: actualHash,
          verificationLevel: level,
          securityScore: liveReport.securityScore,
          grade: liveReport.grade,
          ...(clientSnippet ? { client: clientSnippet } : {}),
        },
        null,
        2
      )
    );
  } else {
    console.log(`[OK] Installed ${id} (Grade ${liveReport.grade} · Security ${liveReport.securityScore}/100 · ${level})`);
    console.log(`     File   : ${destFile}`);
    console.log(`     Pinned : SHA-256 ${actualHash}`);
    if (clientSnippet) {
      console.log(`\nClient Config (${clientSnippet.client} → ${clientSnippet.configPath}):`);
      console.log(clientSnippet.snippet);
    }
  }
}

const SUPPORTED_CLIENTS = {
  claude: { label: 'Claude Code', configPath: '~/.claude/settings.json (or .mcp.json)', skillsDir: '.claude/skills' },
  cursor: { label: 'Cursor', configPath: '.cursor/mcp.json', skillsDir: '.cursor/rules' },
  windsurf: { label: 'Windsurf', configPath: '~/.codeium/windsurf/mcp_config.json', skillsDir: '.windsurf/rules' },
  codex: { label: 'OpenAI Codex', configPath: '~/.codex/config.toml', skillsDir: '.agents/skills' },
  opencode: { label: 'OpenCode', configPath: '~/.config/opencode/opencode.json', skillsDir: '.config/opencode/skills' },
  agy: { label: 'Antigravity (AGY)', configPath: '~/.gemini/antigravity-cli/mcp_config.json', skillsDir: '.gemini/config/skills' },
  vscode: { label: 'VS Code', configPath: '.vscode/mcp.json', skillsDir: '.github/copilot-instructions.md' },
};

function buildClientSnippet(rawClient, detail = null, destFile = null) {
  const key = String(rawClient || '').trim().toLowerCase();
  const meta = SUPPORTED_CLIENTS[key];
  if (!meta) {
    throw new Error(`Unsupported --client "${rawClient}". Supported: ${Object.keys(SUPPORTED_CLIENTS).join(', ')}`);
  }
  const serverName = detail ? detail.id : 'skilltrust';
  const mcpServerEntry = detail && detail.kind === 'mcp'
    ? { command: 'npx', args: ['-y', '@skilltrust/cli', 'gate', detail.id] }
    : { command: 'npx', args: ['-y', '@skilltrust/mcp'] };

  let snippet;
  if (key === 'codex') {
    snippet = [
      `[mcp_servers.${serverName.replace(/[^a-zA-Z0-9_-]/g, '_')}]`,
      `command = "${mcpServerEntry.command}"`,
      `args = ${JSON.stringify(mcpServerEntry.args)}`,
    ].join('\n');
  } else if (key === 'vscode') {
    snippet = JSON.stringify({ servers: { [serverName]: { type: 'stdio', ...mcpServerEntry } } }, null, 2);
  } else if (key === 'opencode') {
    snippet = JSON.stringify({ mcp: { [serverName]: { type: 'local', command: [mcpServerEntry.command, ...mcpServerEntry.args] } } }, null, 2);
  } else {
    snippet = JSON.stringify({ mcpServers: { [serverName]: mcpServerEntry } }, null, 2);
  }

  return {
    client: key,
    label: meta.label,
    configPath: meta.configPath,
    skillsDir: meta.skillsDir,
    ...(destFile ? { installedPath: destFile } : {}),
    snippet,
  };
}

function defaultLocalAuditDirs() {
  const home = os.homedir();
  const candidates = [
    path.join(home, '.claude'),
    path.join(home, '.cursor'),
    path.join(home, '.config', 'opencode'),
    path.join(home, '.gemini'),
    path.join(home, '.agents'),
    path.join(process.cwd(), '.claude'),
    path.join(process.cwd(), '.cursor'),
    path.join(process.cwd(), '.agents'),
  ];
  return [...new Set(candidates.filter((d) => fs.existsSync(d)))];
}

async function cmdAuditDirectory(dirs, flags) {
  const targets = [];
  const seen = new Set();
  for (const dir of dirs) {
    for (const item of collectTargetFiles(dir)) {
      if (!seen.has(item.target)) {
        seen.add(item.target);
        targets.push(item);
      }
    }
  }

  const failBelow = flags['fail-below'] ? Number(flags['fail-below']) : 0;
  const scannedEntries = [];
  for (const t of targets) {
    const { content, source } = await readTargetContent(t.target);
    const report = scanArtifact({ content, source });
    scannedEntries.push({ uri: t.uri, path: t.target, report });
  }

  const quarantinedCount = scannedEntries.filter((e) => e.report.quarantined).length;
  const criticalCount = scannedEntries.reduce((s, e) => s + e.report.summary.critical, 0);
  const highCount = scannedEntries.reduce((s, e) => s + e.report.summary.high, 0);
  const minScore = scannedEntries.length
    ? Math.min(...scannedEntries.map((e) => e.report.securityScore ?? e.report.score))
    : 100;

  const { sarifLog, sarifOutPath, printSarifToStdout } =
    flags.sarif || flags['sarif-out']
      ? writeSarifIfRequested(scannedEntries, flags)
      : { sarifLog: null, sarifOutPath: null, printSarifToStdout: false };

  const payload = {
    mode: 'directory-audit',
    scannedDirectories: dirs,
    scannedFiles: scannedEntries.length,
    minSecurityScore: minScore,
    quarantinedCount,
    summary: { critical: criticalCount, high: highCount },
    ...(sarifOutPath ? { sarifFile: sarifOutPath } : {}),
    files: scannedEntries.map((e) => ({
      uri: e.uri,
      sha256: e.report.sha256,
      grade: e.report.grade,
      securityScore: e.report.securityScore,
      quarantined: e.report.quarantined,
      findingsCount: e.report.findings.length,
    })),
  };

  if (printSarifToStdout && sarifLog) {
    console.log(JSON.stringify(sarifLog, null, 2));
  } else if (flags.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(`\nSkillTrust Local Workspace Audit — ${scannedEntries.length} artifact(s) scanned`);
    console.log(`Min Security Score: ${minScore}/100 | Quarantined: ${quarantinedCount} | Critical: ${criticalCount}, High: ${highCount}`);
    for (const f of payload.files) {
      console.log(`  [${f.grade}] ${f.securityScore ?? 'N/A'}/100  ${f.uri}${f.quarantined ? ' [QUARANTINED]' : ''}`);
    }
    if (sarifOutPath) console.log(`SARIF 2.1.0 written to: ${sarifOutPath}`);
    console.log('');
  }

  if (quarantinedCount > 0 || (failBelow > 0 && minScore < failBelow)) {
    process.exitCode = 2;
  }
}

async function cmdLock(args, flags) {
  const dir = path.resolve(args[0] || '.');
  const lockFile = path.resolve(typeof flags.file === 'string' ? flags.file : path.join(dir, 'skilltrust.lock'));

  if (flags.verify) {
    if (!fs.existsSync(lockFile)) {
      throw new Error(`Lockfile not found: ${lockFile}`);
    }
    const lock = JSON.parse(fs.readFileSync(lockFile, 'utf8'));
    const entries = Array.isArray(lock.entries) ? lock.entries : [];
    const drift = [];
    for (const entry of entries) {
      const abs = path.resolve(dir, entry.path);
      if (!fs.existsSync(abs)) {
        drift.push({ path: entry.path, status: 'missing', expectedSha256: entry.sha256 });
        continue;
      }
      const actualSha = sha256Hex(fs.readFileSync(abs, 'utf8'));
      if (actualSha !== entry.sha256) {
        drift.push({ path: entry.path, status: 'modified', expectedSha256: entry.sha256, actualSha256: actualSha });
      }
    }
    const result = { verified: drift.length === 0, lockFile, totalEntries: entries.length, drift };
    if (flags.json) console.log(JSON.stringify(result, null, 2));
    else if (result.verified) console.log(`[OK] Verified ${entries.length} pinned artifact(s) in ${lockFile} — zero drift.`);
    else {
      console.log(`[DRIFT DETECTED] ${drift.length} artifact(s) failed SHA-256 verification:`);
      for (const d of drift) console.log(`  - ${d.path}: ${d.status}`);
    }
    if (!result.verified) process.exitCode = 2;
    return;
  }

  const targets = collectTargetFiles(dir);
  const entries = [];
  for (const t of targets) {
    const raw = fs.readFileSync(t.target, 'utf8');
    const report = scanArtifact({ content: raw, source: { verificationLevel: 'source-scanned' } });
    entries.push({
      path: path.relative(dir, t.target).replace(/\\/g, '/'),
      sha256: report.sha256,
      grade: report.grade,
      securityScore: report.securityScore,
      quarantined: report.quarantined,
      findingsCount: report.findings.length,
    });
  }
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const lockDoc = {
    schemaVersion: '1.0',
    tool: `@skilltrust/cli@${CLI_VERSION}`,
    generatedAt: new Date().toISOString(),
    root: '.',
    entries,
  };
  fs.writeFileSync(lockFile, JSON.stringify(lockDoc, null, 2) + '\n', 'utf8');
  if (flags.json) console.log(JSON.stringify({ locked: true, lockFile, count: entries.length, entries }, null, 2));
  else console.log(`[OK] Wrote ${lockFile} pinning ${entries.length} artifact(s) with SHA-256 digests.`);
}

async function cmdConfig(args, flags) {
  const client = flags.client || args[0];
  const id = flags.client ? args[0] : args[1];
  if (!client) {
    console.error(`Usage: skilltrust config <${Object.keys(SUPPORTED_CLIENTS).join('|')}> [artifact-id] [--json]`);
    process.exit(1);
  }
  const detail = id ? await loadDetail(id, flags.registry) : null;
  const out = buildClientSnippet(client, detail);
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`# ${out.label} (${out.configPath})`);
    console.log(out.snippet);
  }
}

async function cmdLogin(args, flags) {
  let token = typeof flags.token === 'string' ? flags.token.trim() : '';

  if (!token && flags['from-gh']) {
    try {
      token = execFileSync('gh', ['auth', 'token'], { encoding: 'utf8' }).trim();
    } catch {
      throw new Error('Could not read token from `gh auth token`. Run `gh auth login` or pass --token <pat>.');
    }
  }

  // Option A: Verified GitHub Identity (PAT or gh CLI)
  if (token) {
    const res = await fetch('https://api.github.com/user', {
      headers: {
        'User-Agent': 'SkillTrust-CLI/3.0',
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
      },
    });
    if (!res.ok) {
      throw new Error(`GitHub token verification failed (HTTP ${res.status}). Check your token and try again.`);
    }
    const user = await res.json();
    const session = {
      mode: 'github',
      login: user.login,
      name: user.name || user.login,
      avatarUrl: user.avatar_url || null,
      email: user.email || null,
      token,
      loggedInAt: new Date().toISOString(),
    };
    const file = saveAuthSession(session);
    const publicView = {
      loggedIn: true,
      mode: 'github',
      login: session.login,
      name: session.name,
      authFile: file,
      rateLimitTier: '5,000 req/hr',
    };
    if (flags.json) console.log(JSON.stringify(publicView, null, 2));
    else console.log(`[OK] Signed in to SkillTrust as @${session.login} (GitHub · saved 0600 to ${file})`);
    return;
  }

  // Option B: Local Developer Profile (zero-token optional identity)
  const name = (typeof flags.name === 'string' ? flags.name : args[0] || '').trim();
  const email = typeof flags.email === 'string' ? flags.email.trim() : null;
  if (!name) {
    console.error('Usage:\n  skilltrust login --from-gh\n  skilltrust login --token <github-pat>\n  skilltrust login --name "<Your Name>" [--email you@example.com]');
    process.exit(1);
  }
  const session = {
    mode: 'local',
    login: name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-'),
    name,
    email,
    loggedInAt: new Date().toISOString(),
  };
  const file = saveAuthSession(session);
  const publicView = { loggedIn: true, mode: 'local', login: session.login, name: session.name, email, authFile: file };
  if (flags.json) console.log(JSON.stringify(publicView, null, 2));
  else console.log(`[OK] Saved local SkillTrust profile "${session.name}" (0600 to ${file})`);
}

function cmdWhoami(flags) {
  const session = loadAuthSession();
  const file = getAuthFilePath();
  if (!session) {
    const out = { loggedIn: false, mode: 'anonymous', note: 'Optional login not configured. Run `skilltrust login`.' };
    if (flags.json) console.log(JSON.stringify(out, null, 2));
    else console.log('Not signed in (anonymous mode — all core features remain available). Run `skilltrust login` to sign in.');
    return;
  }
  const out = {
    loggedIn: true,
    mode: session.mode,
    login: session.login,
    name: session.name,
    email: session.email || null,
    hasToken: Boolean(session.token),
    loggedInAt: session.loggedInAt,
    authFile: file,
  };
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else console.log(`Signed in as ${session.name} (@${session.login}) [${session.mode}] — ${file}`);
}

function cmdLogout(flags) {
  const file = getAuthFilePath();
  const existed = fs.existsSync(file);
  if (existed) fs.unlinkSync(file);
  const out = { loggedOut: true, cleared: existed };
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else console.log(existed ? '[OK] Signed out and removed local SkillTrust credentials.' : 'Already signed out.');
}

async function cmdAudit(args, flags) {
  const target = args[0];
  if (!target) {
    const dirs = defaultLocalAuditDirs();
    return cmdAuditDirectory(dirs, flags);
  }
  if (!/^https?:\/\//i.test(target) && fs.existsSync(path.resolve(target)) && fs.statSync(path.resolve(target)).isDirectory()) {
    return cmdAuditDirectory([path.resolve(target)], flags);
  }

  let content = '';
  let source = {};
  let expectedSha256;
  let kind;

  if (/^https?:\/\//i.test(target) || fs.existsSync(path.resolve(target))) {
    const loaded = await readTargetContent(target);
    content = loaded.content;
    source = loaded.source;
  } else {
    const detail = await loadDetail(target, flags.registry);
    kind = detail.kind;
    expectedSha256 = detail.trust.sha256;
    source = { owner: detail.owner, repo: detail.repo, url: detail.repoUrl, license: detail.license };
    if (typeof detail.contentFull === 'string') {
      content = detail.contentFull;
    } else if (typeof detail.rawUrl === 'string' && /^https:\/\//i.test(detail.rawUrl)) {
      const res = await fetch(detail.rawUrl, { headers: buildFetchHeaders(detail.rawUrl) });
      if (!res.ok) throw new Error(`HTTP ${res.status} fetching source from ${detail.rawUrl}`);
      content = await res.text();
    } else {
      throw new Error(`No fetchable full source pinned for "${target}". Pass a local file or HTTPS URL directly.`);
    }
  }

  const audit = auditSourceLineByLine({ content, kind, source, expectedSha256 });

  if (flags.json) {
    console.log(JSON.stringify(audit, null, 2));
  } else {
    console.log(`\nSkillTrust Line-by-Line Guardian Audit — ${target}`);
    console.log(
      `Security : Grade ${audit.report.grade} (${audit.report.securityScore ?? 'N/A'}/100) | Reputation: ${audit.report.reputationScore}/100`
    );
    console.log(
      `Lines    : ${audit.totalLines} total (${audit.codeLines} code) | ${audit.criticalLines} critical, ${audit.warnLines} warn, ${audit.infoLines} info`
    );
    console.log(`SHA-256  : ${audit.sha256}${audit.driftDetected ? '  [DRIFT / RUG-PULL DETECTED!]' : '  [PINNED MATCH]'}\n`);

    const toPrint = flags['flagged-only'] ? audit.lines.filter((l) => l.risk !== 'safe') : audit.lines.slice(0, 120);
    for (const l of toPrint) {
      const tag = l.risk === 'critical' ? 'CRIT' : l.risk === 'warn' ? 'WARN' : l.risk === 'info' ? 'INFO' : 'SAFE';
      console.log(`${String(l.lineNumber).padStart(4, ' ')} | ${tag} | ${l.text}`);
      for (const f of l.findings) {
        console.log(`       ↳ [${f.severity.toUpperCase()} ${f.id}] ${f.title}: ${f.message}`);
      }
      if (l.findings.length === 0 && l.note) {
        console.log(`       ↳ [INFO] ${l.note}`);
      }
    }
    if (!flags['flagged-only'] && audit.lines.length > 120) {
      console.log(`... (${audit.lines.length - 120} more lines; use --flagged-only or --json for full output)`);
    }
    console.log('');
  }

  if (audit.report.quarantined || audit.driftDetected) {
    process.exitCode = 2;
  }
}

function cmdBadge(args, flags) {
  const id = args[0];
  if (!id || !isValidArtifactId(id)) {
    console.error('Usage: skilltrust badge <valid-id> [--base-url https://sjadalarshd-gif.github.io/skilltrust] [--static]');
    process.exit(1);
  }
  const base = (flags['base-url'] || 'https://sjadalarshd-gif.github.io/skilltrust').replace(/\/$/, '');
  const encodedId = encodeURIComponent(id);
  if (flags.static) {
    console.log(`[![SkillTrust Security](${base}/api/v1/badges/${encodedId}.svg)](${base}/?skill=${encodedId})`);
    return;
  }
  const shard = shardKeyForId(id);
  const badgeShardUrl = `${base}/api/v1/badge-shards/${encodeURIComponent(shard)}.json`;
  const jsonPath = `$["${id}"]`;
  const badgeUrl = `https://img.shields.io/badge/dynamic/json?url=${encodeURIComponent(badgeShardUrl)}&query=${encodeURIComponent(
    jsonPath
  )}&label=SkillTrust&color=10b981`;
  console.log(`[![SkillTrust Security](${badgeUrl})](${base}/?skill=${encodedId})`);
}

function showHelp() {
  console.log(`SkillTrust CLI v${CLI_VERSION} — 24/7 Guardian Agent, SARIF 2.1.0 Gate, STSA Advisories & Lockfile

Usage:
  skilltrust search [query] [--kind skill|mcp|plugin] [--level source-scanned|manifest-scanned|metadata-only] [--source-only] [--verified] [--min-score N] [--limit N] [--json]
  skilltrust inspect <id> [--json]
  skilltrust audit [id|file|dir|https-url] [--flagged-only] [--fail-below N] [--sarif [file]] [--sarif-out <file>] [--json]
  skilltrust scan <file|dir|https-url> [--fail-below N] [--sarif [file]] [--sarif-out <file>] [--json]
  skilltrust gate <file|dir|https-url> [--min-score 78] [--sarif [file]] [--sarif-out <file>] [--json]
  skilltrust install <id> [--target <dir>] [--client claude|cursor|windsurf|codex|opencode|agy|vscode] [--allow-risk] [--json]
  skilltrust lock [dir] [--file skilltrust.lock] [--verify] [--json]
  skilltrust config <claude|cursor|windsurf|codex|opencode|agy|vscode> [id] [--json]
  skilltrust login [--from-gh | --token <github-pat> | --name <name> --email <email>] [--json]
  skilltrust whoami [--json]
  skilltrust logout [--json]
  skilltrust badge <id> [--base-url <url>] [--static]

Options:
  --registry <url|dir>  Override registry API base URL or local directory
  --client <name>       Generate ready-to-paste client config (claude|cursor|windsurf|codex|opencode|agy|vscode)
  --sarif [file]        Emit OASIS SARIF 2.1.0 (to stdout or specified file path)
  --sarif-out <file>    Write OASIS SARIF 2.1.0 to file while keeping CLI/JSON stdout
  --json                Emit machine-readable JSON output for AI agents
`);
}

async function main() {
  const { command, args, flags } = parseArgs(process.argv.slice(2));
  switch (command) {
    case 'search':
      await cmdSearch(args, flags);
      break;
    case 'inspect':
      await cmdInspect(args, flags);
      break;
    case 'audit':
      await cmdAudit(args, flags);
      break;
    case 'scan':
      await cmdScan(args, flags);
      break;
    case 'gate':
      await cmdGate(args, flags);
      break;
    case 'install':
      await cmdInstall(args, flags);
      break;
    case 'lock':
      await cmdLock(args, flags);
      break;
    case 'config':
      await cmdConfig(args, flags);
      break;
    case 'login':
      await cmdLogin(args, flags);
      break;
    case 'whoami':
      cmdWhoami(flags);
      break;
    case 'logout':
      cmdLogout(flags);
      break;
    case 'badge':
      cmdBadge(args, flags);
      break;
    default:
      showHelp();
  }
}

main().catch((err) => {
  console.error(`[SkillTrust Error] ${err.message}`);
  process.exit(1);
});
