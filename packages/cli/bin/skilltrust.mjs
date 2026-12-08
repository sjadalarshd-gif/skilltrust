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

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import {
  isValidArtifactId,
  scanArtifact,
  sha256Hex,
  shardKeyForId,
} from '../../scanner/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LOCAL_API_DIR = path.resolve(__dirname, '../../../apps/web/public/api/v1');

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
  if (registryBase && /^https?:\/\//i.test(registryBase)) {
    const url = `${registryBase.replace(/\/$/, '')}/${relPath.replace(/^\//, '')}`;
    const res = await fetch(url, { headers: { 'User-Agent': 'SkillTrust-CLI/2.0' } });
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
    return res.json();
  }
  const base = path.resolve(registryBase || LOCAL_API_DIR);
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
    const res = await fetch(target, { headers: { 'User-Agent': 'SkillTrust-CLI/2.0' } });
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

async function cmdScan(args, flags) {
  const target = args[0];
  if (!target) {
    console.error('Usage: skilltrust scan <file-path-or-https-url> [--fail-below <score>] [--json]');
    process.exit(1);
  }

  const { content, source } = await readTargetContent(target);
  const report = scanArtifact({ content, source });
  const failBelow = flags['fail-below'] ? Number(flags['fail-below']) : 0;

  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\nSkillTrust Multi-Engine Scan — ${target}`);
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
    console.log('');
  }

  if (
    report.quarantined ||
    report.summary.critical > 0 ||
    (failBelow > 0 && (report.securityScore === null || report.securityScore < failBelow))
  ) {
    process.exitCode = 2;
  }
}

/**
 * Read-Only Pre-Install Security Gate for OpenCode, OpenClaw, Claude Code, Cursor, VS Code & CI/CD
 */
async function cmdGate(args, flags) {
  const target = args[0];
  if (!target) {
    console.error('Usage: skilltrust gate <file-or-https-url> [--min-score 78] [--json]');
    process.exit(1);
  }
  const minScore = flags['min-score'] ? Number(flags['min-score']) : 78;
  const { content, source } = await readTargetContent(target);
  const report = scanArtifact({ content, source });

  const allowed =
    !report.quarantined &&
    report.summary.critical === 0 &&
    report.securityScore !== null &&
    report.securityScore >= minScore;

  const gateResult = {
    decision: allowed ? 'ALLOW' : 'BLOCK',
    minScore,
    target,
    verificationLevel: report.verificationLevel,
    securityScore: report.securityScore,
    reputationScore: report.reputationScore,
    grade: report.grade,
    quarantined: report.quarantined,
    sha256: report.sha256,
    capabilities: report.capabilities,
    analyzersRun: report.analyzersRun,
    summary: report.summary,
    findings: report.findings,
  };

  if (flags.json) {
    console.log(JSON.stringify(gateResult, null, 2));
  } else {
    console.log(
      `[SkillTrust Gate] ${gateResult.decision} | Security ${report.securityScore ?? 'N/A'}/100 (min ${minScore}) | Grade ${report.grade} | SHA-256 ${report.sha256.slice(0, 16)}…`
    );
    if (!allowed) {
      for (const f of report.findings) {
        console.error(`  [${f.severity.toUpperCase()}] ${f.id}: ${f.title}`);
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

  // P0 #1: NEVER install truncated previews — require complete content verified by exact SHA-256
  let content = typeof detail.contentFull === 'string' ? detail.contentFull : null;
  if (!content && !detail.contentTruncated && typeof detail.contentPreview === 'string') {
    content = detail.contentPreview;
  }

  if (!content) {
    if (flags['fetch-source'] && typeof detail.rawUrl === 'string' && /^https:\/\//i.test(detail.rawUrl)) {
      const res = await fetch(detail.rawUrl, { headers: { 'User-Agent': 'SkillTrust-CLI/2.0' } });
      if (!res.ok) throw new Error(`HTTP ${res.status} fetching full source from ${detail.rawUrl}`);
      content = await res.text();
    } else {
      const payload = {
        installed: false,
        blocked: true,
        truncated: true,
        reason: `Refusing to install truncated preview for "${id}". Full verified source is required (pass --fetch-source if upstream rawUrl is pinned).`,
        id,
      };
      if (flags.json) console.log(JSON.stringify(payload, null, 2));
      else console.error(`[BLOCKED: TRUNCATED] ${payload.reason}`);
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
        installedAt: new Date().toISOString(),
        source: detail.repoUrl,
      },
      null,
      2
    )
  );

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
        },
        null,
        2
      )
    );
  } else {
    console.log(`[OK] Installed ${id} (Grade ${liveReport.grade} · Security ${liveReport.securityScore}/100 · ${level})`);
    console.log(`     File   : ${destFile}`);
    console.log(`     Pinned : SHA-256 ${actualHash}`);
  }
}

function cmdBadge(args, flags) {
  const id = args[0];
  if (!id || !isValidArtifactId(id)) {
    console.error('Usage: skilltrust badge <valid-id> [--base-url https://sjadalarshd-gif.github.io/skilltrust]');
    process.exit(1);
  }
  const base = (flags['base-url'] || 'https://sjadalarshd-gif.github.io/skilltrust').replace(/\/$/, '');
  console.log(`[![SkillTrust Security](${base}/api/v1/badges/${id}.svg)](${base}/?skill=${id})`);
}

function showHelp() {
  console.log(`SkillTrust CLI v2.0 — AI Agent Skills, MCP & Plugins Security & Governance

Usage:
  skilltrust search [query] [--kind skill|mcp|plugin] [--level source-scanned|manifest-scanned|metadata-only] [--source-only] [--verified] [--min-score N] [--limit N] [--json]
  skilltrust inspect <id> [--json]
  skilltrust scan <file-or-https-url> [--fail-below N] [--json]
  skilltrust gate <file-or-https-url> [--min-score 78] [--json]
  skilltrust install <id> [--target <dir>] [--fetch-source] [--allow-risk] [--json]
  skilltrust badge <id> [--base-url <url>]

Options:
  --registry <url|dir>  Override registry API base URL or local directory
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
    case 'scan':
      await cmdScan(args, flags);
      break;
    case 'gate':
      await cmdGate(args, flags);
      break;
    case 'install':
      await cmdInstall(args, flags);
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
