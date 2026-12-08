#!/usr/bin/env node
/**
 * SkillTrust 24/7 Autonomous Discovery Agent v3.0
 * Runs continuously via GitHub Actions (every 3h) to discover brand-new public AI Agent Skills,
 * MCP Servers, and AI Agent Plugins from GitHub, fetch their real upstream source files,
 * run line-by-line deterministic security auditing, and persist them to `data/discovered-24x7.json`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditSourceLineByLine } from '../packages/scanner/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.join(ROOT, 'data');
const DISCOVERED_FILE = path.join(DATA_DIR, 'discovered-24x7.json');
const GH_TOKEN = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '';

const DISCOVERY_QUERIES = [
  { q: 'topic:mcp-server stars:>=5 pushed:>=2026-01-01', kind: 'mcp', tag: 'mcp-live-24x7' },
  { q: 'topic:model-context-protocol stars:>=5 pushed:>=2026-01-01', kind: 'mcp', tag: 'mcp-live-24x7' },
  { q: 'topic:agent-skills stars:>=2 pushed:>=2026-01-01', kind: 'skill', tag: 'skills-live-24x7' },
  { q: 'topic:claude-skills stars:>=2 pushed:>=2026-01-01', kind: 'skill', tag: 'skills-live-24x7' },
  { q: 'topic:claude-code-plugin stars:>=2 pushed:>=2026-01-01', kind: 'plugin', tag: 'plugins-live-24x7' },
  { q: 'topic:ai-agent-plugin stars:>=2 pushed:>=2026-01-01', kind: 'plugin', tag: 'plugins-live-24x7' },
];

function slugify(input) {
  return String(input || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

function ghHeaders() {
  const h = {
    'User-Agent': 'SkillTrust-Guardian-24x7/3.0',
    Accept: 'application/vnd.github+json',
  };
  if (GH_TOKEN) h.Authorization = `Bearer ${GH_TOKEN}`;
  return h;
}

async function fetchJson(url, timeoutMs = 8000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, headers: ghHeaders() });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

async function fetchText(url, timeoutMs = 4500) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, headers: { 'User-Agent': 'SkillTrust-Guardian-24x7/3.0' } });
    if (!res.ok) return null;
    const text = await res.text();
    return text.trim().length >= 30 ? text : null;
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

async function fetchPrimarySource(owner, repo, branch, kind) {
  const candidates =
    kind === 'skill'
      ? ['SKILL.md', 'skills/SKILL.md', '.cursorrules', 'package.json']
      : ['package.json', 'pyproject.toml', 'server.json', 'src/index.ts', 'index.ts', 'server.py', 'main.py'];

  const hits = (
    await Promise.all(
      candidates.slice(0, 5).map(async (rel) => {
        const url = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rel}`;
        const text = await fetchText(url, 3500);
        return text ? { rel, url, text } : null;
      })
    )
  ).filter(Boolean);

  return hits;
}

async function main() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const existing = fs.existsSync(DISCOVERED_FILE)
    ? JSON.parse(fs.readFileSync(DISCOVERED_FILE, 'utf8'))
    : { schemaVersion: '3.0.0', lastCycleAt: null, cyclesRun: 0, items: {} };

  const itemsMap = existing.items || {};
  let newlyDiscovered = 0;
  let sourceScanned = 0;
  let quarantined = 0;

  for (const dq of DISCOVERY_QUERIES) {
    const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(dq.q)}&sort=updated&order=desc&per_page=25`;
    const data = await fetchJson(url, 10000);
    const repos = Array.isArray(data?.items) ? data.items : [];

    for (const r of repos) {
      if (!r?.owner?.login || !r?.name || r.fork || r.archived) continue;
      const owner = r.owner.login;
      const repo = r.name;
      const prefix = dq.kind === 'skill' ? 'skill' : dq.kind === 'plugin' ? 'plugin' : 'mcp';
      const id = `${prefix}-${slugify(`${owner}-${repo}`)}`;
      if (id.length < 6) continue;

      const branch = r.default_branch || 'main';
      const files = await fetchPrimarySource(owner, repo, branch, dq.kind);
      if (files.length === 0) continue;

      const combined =
        files.length === 1
          ? files[0].text
          : files.map((f) => `// === FILE: ${f.rel} ===\n${f.text.slice(0, 35000)}`).join('\n\n');

      const audit = auditSourceLineByLine({
        content: combined,
        kind: dq.kind,
        source: {
          owner,
          repo,
          url: r.html_url,
          rawUrl: files[0].url,
          stars: r.stargazers_count || 0,
          license: r.license?.spdx_id && r.license.spdx_id !== 'NOASSERTION' ? r.license.spdx_id : undefined,
          verificationLevel: 'source-scanned',
        },
      });

      const isNew = !itemsMap[id];
      if (isNew) newlyDiscovered++;
      sourceScanned++;
      if (audit.report.quarantined) quarantined++;

      itemsMap[id] = {
        id,
        title: (r.name || id).slice(0, 90),
        description: String(r.description || `${dq.kind.toUpperCase()} discovered 24/7 from ${owner}/${repo}`).slice(0, 220),
        kind: dq.kind,
        category: 'AI & Agents',
        region: /arab|mena|saudi|iraq|egypt|uae|rtl/i.test(`${r.name} ${r.description || ''}`) ? 'mena' : 'global',
        tags: [dq.kind, dq.tag, ...(Array.isArray(r.topics) ? r.topics.slice(0, 2) : [])].slice(0, 4),
        owner,
        repo,
        repoUrl: r.html_url,
        rawUrl: files[0].url,
        path: files[0].rel,
        filesScanned: files.map((f) => f.rel),
        license: r.license?.spdx_id && r.license.spdx_id !== 'NOASSERTION' ? r.license.spdx_id : 'Unspecified',
        stars: r.stargazers_count || 0,
        discoveredAt: itemsMap[id]?.discoveredAt || new Date().toISOString(),
        lastAuditedAt: new Date().toISOString(),
        totalLinesAudited: audit.totalLines,
        flaggedLines: audit.flaggedLines,
        report: audit.report,
      };
    }
  }

  const out = {
    schemaVersion: '3.0.0',
    lastCycleAt: new Date().toISOString(),
    cyclesRun: (existing.cyclesRun || 0) + 1,
    totalDiscovered: Object.keys(itemsMap).length,
    lastBatch: { newlyDiscovered, sourceScanned, quarantined },
    items: itemsMap,
  };
  fs.writeFileSync(DISCOVERED_FILE, JSON.stringify(out));
  console.log(
    `[SkillTrust 24/7 Discovery] Cycle #${out.cyclesRun} done: +${newlyDiscovered} new tools (${sourceScanned} source-audited, ${quarantined} quarantined) | Total 24/7 discovered: ${out.totalDiscovered}`
  );
}

main().catch((err) => {
  console.error('[SkillTrust 24/7 Discovery] Failed:', err);
  process.exit(1);
});
