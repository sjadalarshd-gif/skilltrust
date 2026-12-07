#!/usr/bin/env node
/**
 * SkillTrust CLI (for developers & AI agents)
 * Hardened v1.0:
 *  - Strict ID validation (blocks path traversal)
 *  - Supports sharded global registries (thousands of artifacts) & direct skill endpoints
 *  - Enforces Quarantine Policy (withholds dangerous payloads; blocks install)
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
    const res = await fetch(url, { headers: { 'User-Agent': 'SkillTrust-CLI/1.0' } });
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
  if (flags['min-score']) {
    const min = Number(flags['min-score']);
    items = items.filter((i) => i.trust.score >= min);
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
    const badge = item.trust.quarantined
      ? ' [QUARANTINED — CONTENT WITHHELD]'
      : item.trust.verified
        ? ' ✓ VERIFIED'
        : '';
    console.log(
      `[${item.trust.grade}] ${item.trust.score}/100 (★${item.trust.stars.toFixed(1)})  ${item.id}  [${item.kind}]${badge}`
    );
    console.log(`    ${item.title} — ${item.owner}/${item.repo}`);
    if (!item.trust.quarantined) {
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

  console.log(`\n=== ${detail.title} (${detail.id}) ===`);
  console.log(`Source   : ${detail.repoUrl}`);
  console.log(`Kind     : ${detail.kind.toUpperCase()} | Category: ${detail.category} | License: ${detail.license}`);
  console.log(
    `Trust    : Grade ${detail.trust.grade} — ${detail.trust.score}/100 (★${detail.trust.stars.toFixed(1)})${
      detail.trust.quarantined ? ' [QUARANTINED]' : detail.trust.verified ? ' [VERIFIED]' : ''
    }`
  );
  console.log(`SHA-256  : ${detail.trust.sha256}`);
  if (detail.trust.quarantined) {
    console.log('Notice   : Payload content is WITHHELD due to critical security risk. Audit findings remain public.');
  }
  console.log('\n4-Pillar Breakdown:');
  console.log(`  Provenance  : ${detail.trust.pillars.provenance.score}/${detail.trust.pillars.provenance.max}`);
  console.log(`  Integrity   : ${detail.trust.pillars.integrity.score}/${detail.trust.pillars.integrity.max}`);
  console.log(`  Security    : ${detail.trust.pillars.security.score}/${detail.trust.pillars.security.max}`);
  console.log(`  Permissions : ${detail.trust.pillars.permissions.score}/${detail.trust.pillars.permissions.max}`);

  if (detail.findings && detail.findings.length > 0) {
    console.log(`\nSecurity Findings (${detail.findings.length}):`);
    for (const f of detail.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.id}: ${f.title}${f.line ? ` (line ${f.line})` : ''}`);
      console.log(`    ${f.message}`);
    }
  } else {
    console.log('\nSecurity Findings: None detected.');
  }
  if (!detail.trust.quarantined) {
    console.log(`\nInstall: ${detail.installCmd}\n`);
  }
}

async function cmdScan(args, flags) {
  const target = args[0];
  if (!target) {
    console.error('Usage: skilltrust scan <file-path-or-url> [--fail-below <score>] [--json]');
    process.exit(1);
  }

  let content;
  let source = {};
  if (/^https:\/\//i.test(target)) {
    const res = await fetch(target, { headers: { 'User-Agent': 'SkillTrust-CLI/1.0' } });
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${target}`);
    content = await res.text();
    const ghMatch = target.match(/github(?:usercontent)?\.com\/([^/]+)\/([^/]+)/i);
    if (ghMatch) {
      source = { owner: ghMatch[1], repo: ghMatch[2], url: target };
    }
  } else if (/^http:\/\//i.test(target)) {
    throw new Error('Refusing insecure plaintext HTTP URL. Use HTTPS.');
  } else {
    content = fs.readFileSync(path.resolve(target), 'utf8');
  }

  const report = scanArtifact({ content, source });
  const failBelow = flags['fail-below'] ? Number(flags['fail-below']) : 0;

  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\nSkillTrust Scan Report — ${target}`);
    console.log(
      `Grade   : ${report.grade} (${report.score}/100 · ★${report.stars.toFixed(1)})${report.quarantined ? ' [QUARANTINED]' : ''}`
    );
    console.log(`SHA-256 : ${report.sha256}`);
    console.log(
      `Summary : ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low`
    );
    for (const f of report.findings) {
      console.log(`  - [${f.severity.toUpperCase()}] ${f.id} ${f.title}${f.line ? ` (L${f.line})` : ''}: ${f.message}`);
    }
    console.log('');
  }

  if (report.quarantined || report.summary.critical > 0 || (failBelow > 0 && report.score < failBelow)) {
    process.exitCode = 2;
  }
}

async function cmdInstall(args, flags) {
  const id = args[0];
  if (!id) {
    console.error('Usage: skilltrust install <id> [--target <dir>] [--allow-risk] [--json]');
    process.exit(1);
  }

  const detail = await loadDetail(id, flags.registry);

  // Quarantined artifacts NEVER have installable payloads
  if (detail.trust.quarantined || detail.contentRedacted || !detail.contentPreview) {
    const payload = {
      installed: false,
      blocked: true,
      quarantined: true,
      reason: `Quarantined by SkillTrust security policy (Grade ${detail.trust.grade}, score ${detail.trust.score}/100, ${detail.trust.summary.critical} critical findings). Payload content is withheld.`,
      id,
      trust: detail.trust,
    };
    if (flags.json) {
      console.log(JSON.stringify(payload, null, 2));
    } else {
      console.error(`[QUARANTINED] ${payload.reason}`);
    }
    process.exitCode = 2;
    return;
  }

  if (detail.trust.score < 60 && !flags['allow-risk']) {
    const payload = {
      installed: false,
      blocked: true,
      reason: `Blocked by SkillTrust security gate (Grade ${detail.trust.grade}, score ${detail.trust.score}/100). Pass --allow-risk to override.`,
      id,
      trust: detail.trust,
    };
    if (flags.json) {
      console.log(JSON.stringify(payload, null, 2));
    } else {
      console.error(`[BLOCKED] ${payload.reason}`);
    }
    process.exitCode = 2;
    return;
  }

  const content = detail.contentPreview;
  const actualHash = sha256Hex(content);
  if (content.length < 4000 && actualHash !== detail.trust.sha256) {
    throw new Error(`Integrity verification failed! Expected ${detail.trust.sha256}, got ${actualHash}`);
  }

  const baseTarget = flags.target
    ? path.resolve(flags.target)
    : path.join(os.homedir(), '.agents', 'skills');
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
        sha256: detail.trust.sha256,
        grade: detail.trust.grade,
        score: detail.trust.score,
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
        { installed: true, id, path: destFile, sha256: detail.trust.sha256, grade: detail.trust.grade },
        null,
        2
      )
    );
  } else {
    console.log(`[OK] Installed ${id} (Grade ${detail.trust.grade} · ${detail.trust.score}/100)`);
    console.log(`     File   : ${destFile}`);
    console.log(`     Pinned : SHA-256 ${detail.trust.sha256}`);
  }
}

function cmdBadge(args, flags) {
  const id = args[0];
  if (!id || !isValidArtifactId(id)) {
    console.error('Usage: skilltrust badge <valid-id> [--base-url https://skilltrust.dev]');
    process.exit(1);
  }
  const base = (flags['base-url'] || 'https://skilltrust.dev').replace(/\/$/, '');
  console.log(`[![SkillTrust Security](${base}/api/v1/badges/${id}.svg)](${base}/?skill=${id})`);
}

function showHelp() {
  console.log(`SkillTrust CLI v1.0.0 — Global AI Agent Skills & MCP Security Registry

Usage:
  skilltrust search [query] [--kind skill|mcp|plugin] [--region global|mena] [--verified] [--quarantined] [--min-score N] [--limit N] [--json]
  skilltrust inspect <id> [--json]
  skilltrust scan <file-or-https-url> [--fail-below N] [--json]
  skilltrust install <id> [--target <dir>] [--allow-risk] [--json]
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
