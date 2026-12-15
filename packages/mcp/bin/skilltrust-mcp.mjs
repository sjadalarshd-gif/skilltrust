#!/usr/bin/env node
/**
 * SkillTrust Stdio MCP Server v1.0 (Zero external runtime dependencies)
 * Hardened: strict artifact ID validation, sharded registry lookup, sequential JSON-RPC queue, quarantine enforcement.
 */

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import {
  isValidArtifactId,
  scanArtifact,
  sha256Hex,
  shardKeyForId,
} from '@skilltrust/scanner';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LOCAL_API_DIR = path.resolve(__dirname, '../../../apps/web/public/api/v1');
const DEFAULT_REMOTE_REGISTRY = 'https://sjadalarshd-gif.github.io/skilltrust/api/v1';
const REGISTRY_URL =
  process.env.SKILLTRUST_REGISTRY_URL || (fs.existsSync(LOCAL_API_DIR) ? '' : DEFAULT_REMOTE_REGISTRY);

const TOOLS = [
  {
    name: 'search_skills',
    description:
      'Search the SkillTrust global registry of AI agent skills (SKILL.md), MCP servers, and plugins filtered by query, kind, region, quarantine status, or minimum trust score.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search keyword (e.g. pdf, github, postgres, arabic, salla)' },
        kind: { type: 'string', enum: ['skill', 'mcp', 'plugin'], description: 'Filter by artifact kind' },
        verificationLevel: {
          type: 'string',
          enum: ['source-scanned', 'manifest-scanned', 'metadata-only'],
          description: 'Filter by verification depth (use source-scanned for full audited skills)',
        },
        region: { type: 'string', enum: ['global', 'mena'], description: 'Filter by global or MENA/Arabic catalog' },
        minScore: { type: 'number', description: 'Minimum pure technical security score (0-100)' },
        includeQuarantined: { type: 'boolean', description: 'Include quarantined dangerous items (default true for visibility)' },
        limit: { type: 'number', description: 'Maximum results to return (default 25, max 100)' },
      },
    },
  },
  {
    name: 'inspect_skill_trust',
    description:
      'Fetch the complete 4-pillar security trust report, SHA-256 hash, findings, and quarantine status for a registered SkillTrust item ID.',
    inputSchema: {
      type: 'object',
      required: ['id'],
      properties: {
        id: { type: 'string', description: 'SkillTrust artifact ID' },
      },
    },
  },
  {
    name: 'scan_skill_content',
    description:
      'Run deterministic zero-LLM static security analysis on raw SKILL.md, mcp.json, or plugin.json content to detect prompt injection, command execution risks, and secret exfiltration.',
    inputSchema: {
      type: 'object',
      required: ['content'],
      properties: {
        content: { type: 'string', description: 'Raw SKILL.md or JSON manifest content' },
        owner: { type: 'string', description: 'Optional GitHub owner/org name for provenance scoring' },
        repo: { type: 'string', description: 'Optional repository name' },
      },
    },
  },
  {
    name: 'verify_skill_hash',
    description:
      'Verify whether raw skill content matches the pinned SHA-256 digest in SkillTrust to detect silent rug-pull modifications.',
    inputSchema: {
      type: 'object',
      required: ['id', 'content'],
      properties: {
        id: { type: 'string', description: 'SkillTrust artifact ID' },
        content: { type: 'string', description: 'Local artifact content to verify' },
      },
    },
  },
  {
    name: 'get_security_advisories',
    description:
      'Query the SkillTrust STSA-2026-XXXX Security Advisories database (OSV 1.6.0 compatible) by severity, attackType, kind, stsaId, or search keyword.',
    inputSchema: {
      type: 'object',
      properties: {
        stsaId: { type: 'string', description: 'Exact STSA advisory ID (e.g. STSA-2026-0001)' },
        severity: { type: 'string', enum: ['critical', 'high', 'medium'], description: 'Filter by severity' },
        attackType: { type: 'string', description: 'Filter by attack type ID (e.g. prompt-injection, rce, secret-exfiltration)' },
        kind: { type: 'string', enum: ['skill', 'mcp', 'plugin'], description: 'Filter by artifact kind' },
        query: { type: 'string', description: 'Free-text keyword across title, repo, ruleIds, CWEs' },
        limit: { type: 'number', description: 'Maximum advisories to return (default 20, max 100)' },
      },
    },
  },
  {
    name: 'check_drift_radar',
    description:
      'Query the SkillTrust Rug-Pull & Security Drift Radar for longitudinal grade downgrades, capability escalations, hash mutations, and quarantine events.',
    inputSchema: {
      type: 'object',
      properties: {
        artifactId: { type: 'string', description: 'Optional SkillTrust artifact ID to inspect' },
        eventType: {
          type: 'string',
          enum: ['rug-pull', 'quarantine-entered', 'capability-escalation', 'grade-downgrade', 'grade-recovery', 'hash-mutation'],
          description: 'Filter by drift event type',
        },
        liveOnly: { type: 'boolean', description: 'Return only post-baseline live drift events (default false)' },
        limit: { type: 'number', description: 'Maximum events to return (default 25, max 100)' },
      },
    },
  },
];

async function readRegistryJson(relPath) {
  if (REGISTRY_URL && /^https?:\/\//i.test(REGISTRY_URL)) {
    const res = await fetch(`${REGISTRY_URL.replace(/\/$/, '')}/${relPath.replace(/^\//, '')}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }
  const full = path.resolve(LOCAL_API_DIR, relPath);
  if (!full.startsWith(LOCAL_API_DIR + path.sep) && full !== LOCAL_API_DIR) {
    throw new Error('Invalid registry path');
  }
  return JSON.parse(fs.readFileSync(full, 'utf8'));
}

async function readDetail(id) {
  if (!isValidArtifactId(id)) {
    throw new Error(`Invalid artifact ID: ${id}`);
  }
  try {
    return await readRegistryJson(`skills/${id}.json`);
  } catch {
    const shard = await readRegistryJson(`shards/${shardKeyForId(id)}.json`);
    if (!shard[id]) throw new Error(`Artifact not found: ${id}`);
    return shard[id];
  }
}

async function callTool(name, args = {}) {
  if (name === 'search_skills') {
    const idx = await readRegistryJson('index.json');
    let items = idx.items || [];
    const q = (args.query || '').trim().toLowerCase();
    if (q) {
      items = items.filter((i) =>
        [i.id, i.title, i.titleAr || '', i.description, i.category, i.owner, ...(i.tags || [])]
          .join(' ')
          .toLowerCase()
          .includes(q)
      );
    }
    if (args.kind) items = items.filter((i) => i.kind === args.kind);
    if (args.verificationLevel) items = items.filter((i) => i.verificationLevel === args.verificationLevel);
    if (args.region) items = items.filter((i) => i.region === args.region);
    if (args.includeQuarantined === false) items = items.filter((i) => !i.trust.quarantined);
    if (typeof args.minScore === 'number') {
      items = items.filter((i) => typeof i.trust.securityScore === 'number' && i.trust.securityScore >= args.minScore);
    }

    const limit = Math.min(100, Math.max(1, Number(args.limit) || 25));
    const sliced = items.slice(0, limit);

    return {
      total: items.length,
      returned: sliced.length,
      items: sliced.map((i) => ({
        id: i.id,
        title: i.title,
        kind: i.kind,
        category: i.category,
        verificationLevel: i.verificationLevel || 'metadata-only',
        securityScore: i.trust.securityScore ?? null,
        reputationScore: i.trust.reputationScore ?? null,
        score: i.trust.score,
        grade: i.trust.grade,
        stars: i.trust.stars,
        verified: i.trust.verified,
        quarantined: i.trust.quarantined,
        sha256: i.trust.sha256,
        installCmd: i.trust.quarantined || i.verificationLevel === 'metadata-only' ? null : i.installCmd,
      })),
    };
  }

  if (name === 'inspect_skill_trust') {
    return readDetail(String(args.id || ''));
  }

  if (name === 'scan_skill_content') {
    return scanArtifact({
      content: String(args.content || ''),
      source: { owner: args.owner, repo: args.repo },
    });
  }

  if (name === 'verify_skill_hash') {
    const detail = await readDetail(String(args.id || ''));
    const actual = sha256Hex(String(args.content || ''));
    return {
      id: args.id,
      matches: actual === detail.trust.sha256,
      quarantined: detail.trust.quarantined,
      expectedSha256: detail.trust.sha256,
      actualSha256: actual,
    };
  }

  if (name === 'get_security_advisories') {
    const data = await readRegistryJson('advisories/index.json');
    let list = Array.isArray(data.advisories) ? data.advisories : [];
    if (args.stsaId) {
      const want = String(args.stsaId).trim().toUpperCase();
      list = list.filter((a) => String(a.id || '').toUpperCase() === want);
    }
    if (args.severity) {
      const sev = String(args.severity).trim().toLowerCase();
      list = list.filter((a) => String(a.severity || '').toLowerCase() === sev);
    }
    if (args.attackType) {
      const at = String(args.attackType).trim().toLowerCase();
      list = list.filter(
        (a) =>
          String(a.attackType || '').toLowerCase() === at ||
          (Array.isArray(a.attackTypes) && a.attackTypes.some((x) => String(x).toLowerCase() === at))
      );
    }
    if (args.kind) list = list.filter((a) => a.kind === args.kind);
    if (args.query) {
      const q = String(args.query).trim().toLowerCase();
      list = list.filter((a) =>
        [a.id, a.artifactId, a.title, a.owner, a.repo, a.summary, ...(a.ruleIds || []), ...(a.cwes || [])]
          .join(' ')
          .toLowerCase()
          .includes(q)
      );
    }
    const limit = Math.min(100, Math.max(1, Number(args.limit) || 20));
    return {
      spec: data.spec || 'STSA-1.0',
      osvSchemaVersion: data.osvSchemaVersion || '1.6.0',
      osvFeedUrl: data.osvFeedUrl,
      stats: data.stats,
      total: list.length,
      returned: Math.min(limit, list.length),
      advisories: list.slice(0, limit),
    };
  }

  if (name === 'check_drift_radar') {
    const data = await readRegistryJson('drift-radar.json');
    let events = Array.isArray(data.events) ? data.events : [];
    if (args.artifactId) {
      const aid = String(args.artifactId).trim();
      events = events.filter((e) => e.artifactId === aid);
    }
    if (args.eventType) {
      events = events.filter((e) => e.eventType === args.eventType);
    }
    if (args.liveOnly === true) {
      events = events.filter((e) => !e.isBaseline);
    }
    const limit = Math.min(100, Math.max(1, Number(args.limit) || 25));
    return {
      schemaVersion: data.schemaVersion,
      generatedAt: data.generatedAt,
      cyclesTracked: data.cyclesTracked,
      summary: data.summary,
      watchMetrics: data.watchMetrics,
      total: events.length,
      returned: Math.min(limit, events.length),
      events: events.slice(0, limit),
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let queue = Promise.resolve();

async function handleLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }

  const { id, method, params } = req;

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'skilltrust-mcp', version: '3.2.0' },
      },
    });
    return;
  }

  if (method === 'notifications/initialized') return;

  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }

  if (method === 'tools/call') {
    try {
      const output = await callTool(params?.name, params?.arguments);
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
        },
      });
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: `Error: ${err.message}` }],
        },
      });
    }
    return;
  }

  if (id !== undefined) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  }
}

rl.on('line', (line) => {
  queue = queue.then(() => handleLine(line));
});
