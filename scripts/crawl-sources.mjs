#!/usr/bin/env node
/**
 * SkillTrust Rolling Incremental Source Crawler v2.1
 * Progressively fetches REAL upstream source files for MCP servers, plugins, and skills
 * from GitHub (`raw.githubusercontent.com`), scans them with the full 5-engine scanner
 * (Static + Real AST + Taint Dataflow + Obfuscation + Capabilities), and persists results
 * into `data/scan-cache.json` so every build cumulatively expands authentic `source-scanned` coverage.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanArtifact } from '../packages/scanner/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const INDEX_FILE = path.join(ROOT, 'apps', 'web', 'public', 'api', 'v1', 'index.json');
const DATA_DIR = path.join(ROOT, 'data');
const CACHE_FILE = path.join(DATA_DIR, 'scan-cache.json');

const BATCH_SIZE = Math.max(10, Number(process.env.CRAWL_BATCH_SIZE || 500));
const CONCURRENCY = Math.max(4, Math.min(24, Number(process.env.CRAWL_CONCURRENCY || 16)));
const STALE_MS = 14 * 24 * 60 * 60 * 1000; // Re-crawl cached repos after 14 days
const SCANNER_VERSION = '3.1.0';
const RESCAN_OUTDATED = process.env.CRAWL_RESCAN_OUTDATED !== '0';

async function tryFetchRaw(url, timeoutMs = 4000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { 'User-Agent': 'SkillTrust-Source-Crawler/2.1' },
    });
    if (!res.ok) return null;
    const text = await res.text();
    return text.trim().length > 20 ? text : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function parseGithubRepo(url) {
  if (!url) return null;
  const m = String(url).match(/^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i);
  if (!m) return null;
  return { owner: m[1], repo: m[2].replace(/\.git$/, '') };
}

async function fetchRepoSourceFiles(owner, repo, kind) {
  const candidates =
    kind === 'skill'
      ? ['SKILL.md', 'skills/SKILL.md', '.cursorrules', 'prompt.md', 'package.json', 'pyproject.toml']
      : [
          'package.json',
          'pyproject.toml',
          'mcp.json',
          'server.json',
          'plugin.json',
          'smithery.yaml',
          'go.mod',
          'Cargo.toml',
          'Dockerfile',
          'src/index.ts',
          'src/server.ts',
          'index.ts',
          'index.js',
          'server.py',
          'main.py',
          'main.go',
        ];

  for (const branch of ['HEAD', 'main', 'master']) {
    const found = [];
    // Probe first 6 manifest/config files in parallel
    const firstWave = await Promise.all(
      candidates.slice(0, 6).map(async (rel) => {
        const url = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rel}`;
        const text = await tryFetchRaw(url, 3500);
        return text ? { rel, url, text } : null;
      })
    );
    for (const hit of firstWave) if (hit) found.push(hit);

    // Probe key entrypoint code files in parallel
    if (candidates.length > 6) {
      const secondWave = await Promise.all(
        candidates.slice(6).map(async (rel) => {
          const url = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rel}`;
          const text = await tryFetchRaw(url, 3500);
          return text ? { rel, url, text } : null;
        })
      );
      for (const hit of secondWave) if (hit) found.push(hit);
    }

    if (found.length > 0) {
      return { status: 'found', branch, files: found };
    }

    // Check if repo exists at all via README.md on this branch
    const readme = await tryFetchRaw(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/README.md`, 3000);
    if (readme) {
      return { status: 'readme-only', branch, files: [] };
    }
  }

  return { status: 'unreachable', branch: null, files: [] };
}

async function main() {
  if (!fs.existsSync(INDEX_FILE)) {
    console.error('[Crawler] index.json not found — run `npm run sync` first.');
    process.exit(1);
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });

  const idx = JSON.parse(fs.readFileSync(INDEX_FILE, 'utf8'));
  const cache = fs.existsSync(CACHE_FILE)
    ? JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'))
    : { schemaVersion: '2.1.0', updatedAt: null, entries: {} };

  const now = Date.now();
  const entries = cache.entries || {};

  // Pick unscanned, stale, or older-scanner-version GitHub items so v3.1.0 rules re-audit existing repos!
  const queue = [];
  for (const item of idx.items || []) {
    const gh = parseGithubRepo(item.repoUrl);
    if (!gh) continue;
    const prev = entries[item.id];
    const needsUpgradeRescan =
      RESCAN_OUTDATED && prev?.status === 'source-scanned' && prev.scannerVersion !== SCANNER_VERSION;
    if (item.verificationLevel === 'source-scanned' && !needsUpgradeRescan) continue;
    if (!needsUpgradeRescan && prev && prev.crawledAt && now - new Date(prev.crawledAt).getTime() < STALE_MS) continue;
    queue.push({ item, gh, prev });
  }

  // Balance batch across MCPs, Plugins, and remaining Skills
  const mcps = queue.filter((q) => q.item.kind === 'mcp');
  const plugins = queue.filter((q) => q.item.kind === 'plugin');
  const skills = queue.filter((q) => q.item.kind === 'skill');
  const batch = [
    ...mcps.slice(0, Math.ceil(BATCH_SIZE * 0.55)),
    ...plugins.slice(0, Math.ceil(BATCH_SIZE * 0.25)),
    ...skills.slice(0, Math.ceil(BATCH_SIZE * 0.2)),
  ].slice(0, BATCH_SIZE);

  console.log(
    `[SkillTrust Crawler] Queue eligible: ${queue.length.toLocaleString()} | Processing batch: ${batch.length} (concurrency=${CONCURRENCY})`
  );

  let scannedOk = 0;
  let readmeOnly = 0;
  let unreachable = 0;
  let quarantinedFound = 0;
  let cursor = 0;

  async function worker() {
    while (cursor < batch.length) {
      const idxPos = cursor++;
      const { item, gh, prev } = batch[idxPos];
      const res = await fetchRepoSourceFiles(gh.owner, gh.repo, item.kind);
      const crawledAt = new Date().toISOString();

      if (res.status === 'found' && res.files.length > 0) {
        const combined =
          res.files.length === 1
            ? res.files[0].text
            : res.files.map((f) => `// === FILE: ${f.rel} ===\n${f.text.slice(0, 40000)}`).join('\n\n');

        const report = scanArtifact({
          content: combined,
          kind: item.kind,
          source: {
            owner: gh.owner,
            repo: gh.repo,
            url: item.repoUrl,
            rawUrl: res.files[0].url,
            license: item.license !== 'Unspecified' ? item.license : undefined,
            stars: item.githubStars,
            verificationLevel: 'source-scanned',
            previousToolsHash: prev?.toolsHash,
            previousVersion: prev?.version,
          },
        });

        // Store lean verified report (no bulky raw source text in cache!)
        entries[item.id] = {
          status: 'source-scanned',
          scannerVersion: SCANNER_VERSION,
          crawledAt,
          branch: res.branch,
          rawUrl: res.files[0].url,
          filesScanned: res.files.map((f) => f.rel),
          ...(report.toolsHash ? { toolsHash: report.toolsHash } : {}),
          ...(typeof report.parsed?.raw?.version === 'string' ? { version: report.parsed.raw.version } : {}),
          report: {
            score: report.score,
            securityScore: report.securityScore,
            reputationScore: report.reputationScore,
            verificationLevel: 'source-scanned',
            grade: report.grade,
            stars: report.stars,
            verified: report.verified,
            quarantined: report.quarantined,
            kind: report.kind,
            sha256: report.sha256,
            ...(report.toolsHash ? { toolsHash: report.toolsHash } : {}),
            pillars: report.pillars,
            capabilities: report.capabilities,
            analyzersRun: report.analyzersRun,
            findings: report.findings,
            parsed: {
              name: report.parsed.name,
              description: report.parsed.description,
              license: report.parsed.license,
            },
            scannedAt: report.scannedAt,
            summary: report.summary,
          },
        };
        scannedOk++;
        if (report.quarantined) quarantinedFound++;
      } else if (res.status === 'readme-only') {
        entries[item.id] = { status: 'readme-only', crawledAt };
        readmeOnly++;
      } else {
        entries[item.id] = { status: 'unreachable', crawledAt };
        unreachable++;
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, batch.length) }, () => worker()));

  const totalCachedScanned = Object.values(entries).filter((e) => e.status === 'source-scanned').length;
  const totalUnreachable = Object.values(entries).filter((e) => e.status === 'unreachable').length;

  const outPayload = {
    schemaVersion: '2.1.0',
    updatedAt: new Date().toISOString(),
    summary: {
      totalCachedEntries: Object.keys(entries).length,
      totalSourceScanned: totalCachedScanned,
      totalUnreachable,
    },
    entries,
  };
  fs.writeFileSync(CACHE_FILE, JSON.stringify(outPayload));

  console.log(
    `[SkillTrust Crawler] Batch done: +${scannedOk} source-scanned (${quarantinedFound} quarantined), ${readmeOnly} readme-only, ${unreachable} unreachable | Cumulative cache: ${totalCachedScanned} source-scanned, ${totalUnreachable} unreachable`
  );
}

main().catch((err) => {
  console.error('[SkillTrust Crawler] Failed:', err);
  process.exit(1);
});
