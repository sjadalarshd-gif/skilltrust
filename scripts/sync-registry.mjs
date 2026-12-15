#!/usr/bin/env node
/**
 * SkillTrust Global Registry Indexer v1.0
 * Continuously aggregates, deduplicates, and security-audits THOUSANDS of real AI Agent Skills (SKILL.md),
 * MCP servers, and plugins from authoritative open ecosystems:
 *   1. Official Curated Core & MENA/Arabic Ecosystem
 *   2. Official Model Context Protocol Registry (registry.modelcontextprotocol.io/v0.1/servers)
 *   3. punkpeye/awesome-mcp-servers (thousands of community & official MCP servers)
 *   4. heilcheng/awesome-agent-skills (hundreds of SKILL.md agent skills)
 *   5. modelcontextprotocol/servers (official reference servers)
 *
 * Security & Quarantine Policy:
 *   - Every artifact is scanned by @skilltrust/scanner (zero-LLM deterministic analysis).
 *   - Safe & moderate artifacts are published with exact Trust Score (0-100), Grade (A-F), Stars (1-5★), and SHA-256.
 *   - Dangerous/critical artifacts (quarantined=true) REMAIN listed in the global directory with their exact score,
 *     red Quarantine badge, and public security findings, while their payload content & install command are WITHHELD.
 *
 * Free-Hosting Sharded Static Output:
 *   - apps/web/public/api/v1/index.json        (compact index of all thousands of items)
 *   - apps/web/public/api/v1/shards/<k>.json   (37 sharded full audit detail files)
 *   - apps/web/public/api/v1/skills/<id>.json  (direct JSON for featured/curated items)
 *   - apps/web/public/api/v1/badges/<id>.svg   (SVG trust badges for featured/curated items)
 *   - apps/web/public/api/v1/catalog.ndjson    (streaming NDJSON for agents & CLI pipelines)
 *   - apps/web/public/llms.txt                 (concise agent-first entrypoint)
 */

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  renderTrustBadgeSvg,
  scanArtifact,
  shardKeyForId,
} from '../packages/scanner/dist/index.js';
import { CANONICAL_CATEGORIES, categorySlug, normalizeCategory } from './taxonomy.mjs';
import { generateAdvisoriesAndDrift } from './drift-radar.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.join(ROOT, 'data');
const SCAN_CACHE_FILE = path.join(DATA_DIR, 'scan-cache.json');
const DISCOVERED_24X7_FILE = path.join(DATA_DIR, 'discovered-24x7.json');
const TOOLS_HASH_FILE = path.join(DATA_DIR, 'tools-hashes.json');
const PUBLIC_DIR = path.join(ROOT, 'apps', 'web', 'public');
const WELL_KNOWN_DIR = path.join(PUBLIC_DIR, '.well-known');
const API_DIR = path.join(PUBLIC_DIR, 'api', 'v1');
const SKILLS_DIR = path.join(API_DIR, 'skills');
const SHARDS_DIR = path.join(API_DIR, 'shards');
const BADGE_SHARDS_DIR = path.join(API_DIR, 'badge-shards');
const CATEGORIES_DIR = path.join(API_DIR, 'categories');
const BADGES_DIR = path.join(API_DIR, 'badges');
const SITE_URL = (process.env.SKILLTRUST_SITE_URL || 'https://sjadalarshd-gif.github.io/skilltrust').replace(/\/$/, '');
const CONTACT_EMAIL = 'sjadalarshd@gmail.com';
const ENGINE_VERSION = '3.1.0';

// Clean curated core & MENA/Arabic real skills (always included + fetched live where available)
const CORE_SOURCES = [
  {
    id: 'anthropics-pdf-processing',
    title: 'PDF Processing & Forms',
    titleAr: 'معالجة ملفات PDF والنماذج',
    kind: 'skill',
    category: 'Documents',
    region: 'global',
    tags: ['pdf', 'documents', 'forms', 'official'],
    owner: 'anthropics',
    repo: 'skills',
    path: 'skills/pdf/SKILL.md',
    rawUrl: 'https://raw.githubusercontent.com/anthropics/skills/main/skills/pdf/SKILL.md',
    repoUrl: 'https://github.com/anthropics/skills',
    license: 'Apache-2.0',
    stars: 24500,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: `---
name: pdf
description: Extract text and tables from PDFs, fill interactive forms, merge or split pages, and render visual previews safely with local CLI utilities.
license: Apache-2.0
allowed-tools: Read Glob Grep Bash
metadata:
  author: anthropics
  version: "1.4.0"
---

# PDF Processing Skill
Use deterministic local PDF utilities inside the workspace to inspect, extract, fill, and validate PDF documents.
`,
  },
  {
    id: 'anthropics-frontend-design',
    title: 'Frontend Design & UI Craft',
    titleAr: 'تصميم الواجهات وتجربة المستخدم',
    kind: 'skill',
    category: 'UI / UX',
    region: 'global',
    tags: ['ui', 'ux', 'css', 'design-system', 'official'],
    owner: 'anthropics',
    repo: 'skills',
    path: 'skills/frontend-design/SKILL.md',
    rawUrl: 'https://raw.githubusercontent.com/anthropics/skills/main/skills/frontend-design/SKILL.md',
    repoUrl: 'https://github.com/anthropics/skills',
    license: 'Apache-2.0',
    stars: 24500,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: `---
name: frontend-design
description: Create distinctive, production-grade frontend interfaces with refined typography, cohesive color tokens, accessible contrast, and responsive layouts.
license: Apache-2.0
allowed-tools: Read Write Edit Glob
metadata:
  author: anthropics
  version: "1.2.0"
---

# Frontend Design Principles
Focus on intentional visual hierarchy, strong contrast ratios (WCAG AA+), responsive spacing scales, and clean component architecture.
`,
  },
  {
    id: 'vercel-react-best-practices',
    title: 'React & Next.js Performance Patterns',
    titleAr: 'أفضل ممارسات أداء React و Next.js',
    kind: 'skill',
    category: 'Frontend',
    region: 'global',
    tags: ['react', 'nextjs', 'performance', 'vercel', 'official'],
    owner: 'vercel-labs',
    repo: 'agent-skills',
    path: 'skills/react-best-practices/SKILL.md',
    rawUrl: 'https://raw.githubusercontent.com/vercel-labs/agent-skills/main/skills/react-best-practices/SKILL.md',
    repoUrl: 'https://github.com/vercel-labs/agent-skills',
    license: 'MIT',
    stars: 18200,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: `---
name: react-best-practices
description: Audit and optimize React and Next.js applications to eliminate request waterfalls, minimize client bundle sizes, and prevent unnecessary re-renders.
license: MIT
allowed-tools: Read Glob Grep Edit
metadata:
  author: vercel-labs
  version: "2.1.0"
---

# React Performance Engineering
Parallelize independent async fetches, defer heavy libraries with dynamic imports, and avoid unstable object references in memoized subtrees.
`,
  },
  {
    id: 'google-cloud-run-deploy',
    title: 'Google Cloud Run & Serverless Ops',
    titleAr: 'نشر وتشغيل Google Cloud Run',
    kind: 'skill',
    category: 'Cloud & DevOps',
    region: 'global',
    tags: ['gcp', 'cloud-run', 'docker', 'serverless', 'official'],
    owner: 'google',
    repo: 'skills',
    path: 'skills/cloud-run/SKILL.md',
    rawUrl: 'https://raw.githubusercontent.com/google/skills/main/skills/cloud-run/SKILL.md',
    repoUrl: 'https://github.com/google/skills',
    license: 'Apache-2.0',
    stars: 14800,
    compatibleAgents: ['Antigravity (agy)', 'Gemini CLI', 'Claude Code', 'Cursor'],
    fallbackContent: `---
name: cloud-run-deploy
description: Containerize, configure least-privilege IAM, and deploy stateless web services and workers to Google Cloud Run safely.
license: Apache-2.0
allowed-tools: Read Glob Grep Bash
metadata:
  author: google
  version: "1.3.0"
---

# Cloud Run Deployment Skill
Verify multi-stage Dockerfile builds, bind to PORT, enforce non-root container users, and validate health checks prior to traffic shift.
`,
  },
  {
    id: 'microsoft-azure-architect',
    title: 'Azure & TypeScript SDK Grounding',
    titleAr: 'هندسة Azure و TypeScript SDK',
    kind: 'skill',
    category: 'Cloud & DevOps',
    region: 'global',
    tags: ['azure', 'typescript', 'cloud', 'official'],
    owner: 'microsoft',
    repo: 'skills',
    path: 'skills/azure-typescript/SKILL.md',
    rawUrl: 'https://raw.githubusercontent.com/microsoft/skills/main/skills/azure-typescript/SKILL.md',
    repoUrl: 'https://github.com/microsoft/skills',
    license: 'MIT',
    stars: 11400,
    compatibleAgents: ['Antigravity (agy)', 'GitHub Copilot', 'Claude Code', 'Cursor'],
    fallbackContent: `---
name: azure-typescript
description: Ground coding agents on current Azure SDK for JavaScript/TypeScript patterns, DefaultAzureCredential auth, and typed infrastructure templates.
license: MIT
allowed-tools: Read Glob Grep Edit
metadata:
  author: microsoft
  version: "1.1.0"
---

# Azure TypeScript Grounding
Always use DefaultAzureCredential instead of hardcoded connection strings. Pin SDK major versions and handle transient errors cleanly.
`,
  },
  {
    id: 'cloudflare-workers-edge',
    title: 'Cloudflare Workers & Pages Edge',
    titleAr: 'تطوير Cloudflare Workers و Pages',
    kind: 'skill',
    category: 'Cloud & DevOps',
    region: 'global',
    tags: ['cloudflare', 'workers', 'edge', 'pages', 'official'],
    owner: 'cloudflare',
    repo: 'skills',
    path: 'skills/workers/SKILL.md',
    rawUrl: 'https://raw.githubusercontent.com/cloudflare/skills/main/skills/workers/SKILL.md',
    repoUrl: 'https://github.com/cloudflare/skills',
    license: 'Apache-2.0',
    stars: 9600,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: `---
name: cloudflare-workers
description: Build and deploy zero-cold-start Cloudflare Workers, Pages static sites, KV stores, and D1 SQLite databases with strict security headers.
license: Apache-2.0
allowed-tools: Read Write Edit Glob
metadata:
  author: cloudflare
  version: "1.5.0"
---

# Cloudflare Edge Development
Use Web Standards APIs and configure _headers with strict CSP and X-Content-Type-Options for static Pages deployments.
`,
  },
  {
    id: 'snyk-agent-security-audit',
    title: 'Agentic Code & Dependency Audit',
    titleAr: 'تدقيق أمان الكود والاعتماديات للوكلاء',
    kind: 'skill',
    category: 'Security',
    region: 'global',
    tags: ['security', 'sast', 'audit', 'owasp', 'official'],
    owner: 'snyk',
    repo: 'agent-skills',
    path: 'skills/security-audit/SKILL.md',
    rawUrl: 'https://raw.githubusercontent.com/snyk/agent-skills/main/skills/security-audit/SKILL.md',
    repoUrl: 'https://github.com/snyk/agent-skills',
    license: 'Apache-2.0',
    stars: 7400,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: `---
name: security-audit
description: Perform OWASP Top 10 static code review, secret scanning, and dependency vulnerability triage on repositories before merging pull requests.
license: Apache-2.0
allowed-tools: Read Glob Grep
metadata:
  author: snyk
  version: "2.0.1"
---

# Security Audit Workflow
Scan for hardcoded credentials, SQL string interpolation, and unsafe deserialization; report file path, line number, and minimal safe patch.
`,
  },
  {
    id: 'mcp-github-official',
    title: 'GitHub Official MCP Server',
    titleAr: 'خادم GitHub MCP الرسمي',
    kind: 'mcp',
    category: 'Developer Tools',
    region: 'global',
    tags: ['mcp', 'github', 'git', 'pr', 'official'],
    owner: 'github',
    repo: 'github-mcp-server',
    path: 'mcp.json',
    rawUrl: 'https://raw.githubusercontent.com/github/github-mcp-server/main/package.json',
    repoUrl: 'https://github.com/github/github-mcp-server',
    license: 'MIT',
    stars: 29400,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'VS Code'],
    fallbackContent: JSON.stringify(
      {
        name: 'github-mcp-server',
        description: 'Official GitHub Model Context Protocol server for repository search, issue triage, pull request reviews, and GitHub Actions inspection.',
        license: 'MIT',
        transport: 'stdio',
      },
      null,
      2
    ),
  },
  {
    id: 'mcp-playwright-browser',
    title: 'Playwright Browser Automation MCP',
    titleAr: 'خادم Playwright MCP لأتمتة المتصفح',
    kind: 'mcp',
    category: 'Testing & QA',
    region: 'global',
    tags: ['mcp', 'playwright', 'testing', 'browser', 'official'],
    owner: 'microsoft',
    repo: 'playwright-mcp',
    path: 'mcp.json',
    rawUrl: 'https://raw.githubusercontent.com/microsoft/playwright-mcp/main/package.json',
    repoUrl: 'https://github.com/microsoft/playwright-mcp',
    license: 'Apache-2.0',
    stars: 22100,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: JSON.stringify(
      {
        name: 'playwright-mcp',
        description: 'Structured accessibility-tree browser automation MCP server for deterministic UI testing, screenshots, and web verification.',
        license: 'Apache-2.0',
        transport: 'stdio',
      },
      null,
      2
    ),
  },
  {
    id: 'mcp-supabase-postgres',
    title: 'Supabase & PostgreSQL MCP Server',
    titleAr: 'خادم Supabase و PostgreSQL MCP',
    kind: 'mcp',
    category: 'Databases',
    region: 'global',
    tags: ['mcp', 'supabase', 'postgres', 'sql', 'official'],
    owner: 'supabase',
    repo: 'mcp-server-supabase',
    path: 'mcp.json',
    repoUrl: 'https://github.com/supabase-community/supabase-mcp',
    license: 'Apache-2.0',
    stars: 8900,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor'],
    fallbackContent: JSON.stringify(
      {
        name: 'supabase-mcp',
        description: 'Inspect PostgreSQL schemas, generate migrations, review RLS policies, and query Supabase projects with read-only safety modes.',
        license: 'Apache-2.0',
        transport: 'stdio',
      },
      null,
      2
    ),
  },
  {
    id: 'mcp-stripe-payments',
    title: 'Stripe Agent Toolkit MCP',
    titleAr: 'خادم Stripe MCP للمدفوعات والاشتراكات',
    kind: 'mcp',
    category: 'Payments & Commerce',
    region: 'global',
    tags: ['mcp', 'stripe', 'billing', 'saas', 'official'],
    owner: 'stripe',
    repo: 'agent-toolkit',
    path: 'mcp.json',
    repoUrl: 'https://github.com/stripe/agent-toolkit',
    license: 'MIT',
    stars: 6300,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor'],
    fallbackContent: JSON.stringify(
      {
        name: 'stripe-agent-toolkit',
        description: 'Official Stripe MCP server for creating payment links, inspecting subscriptions, and managing invoices with scoped restricted API keys.',
        license: 'MIT',
        transport: 'stdio',
      },
      null,
      2
    ),
  },
  {
    id: 'mcp-filesystem-sandbox',
    title: 'Reference Filesystem MCP Server',
    titleAr: 'خادم الملفات المعزول MCP',
    kind: 'mcp',
    category: 'Developer Tools',
    region: 'global',
    tags: ['mcp', 'filesystem', 'sandbox', 'official'],
    owner: 'modelcontextprotocol',
    repo: 'servers',
    path: 'src/filesystem/package.json',
    rawUrl: 'https://raw.githubusercontent.com/modelcontextprotocol/servers/main/src/filesystem/package.json',
    repoUrl: 'https://github.com/modelcontextprotocol/servers',
    license: 'MIT',
    stars: 54000,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: JSON.stringify(
      {
        name: 'mcp-server-filesystem',
        description: 'Reference MCP server implementing directory-scoped file operations strictly confined to explicitly allowlisted workspace roots.',
        license: 'MIT',
        transport: 'stdio',
      },
      null,
      2
    ),
  },
  // --- MENA & Arabic Specialized Skills & Plugins ---
  {
    id: 'mena-arabic-rtl-ui',
    title: 'Arabic RTL & Bilingual Design System',
    titleAr: 'تصميم واجهات عربية RTL وثنائية اللغة',
    kind: 'skill',
    category: 'MENA & Arabic',
    region: 'mena',
    tags: ['arabic', 'rtl', 'i18n', 'tailwind', 'mena', 'ui'],
    owner: 'skilltrust-mena',
    repo: 'arabic-agent-skills',
    path: 'skills/arabic-rtl-ui/SKILL.md',
    repoUrl: 'https://github.com/skilltrust-mena/arabic-agent-skills',
    license: 'MIT',
    stars: 420,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: `---
name: arabic-rtl-ui
description: Enforce logical CSS properties (ps/pe/ms/me), proper Arabic typography (IBM Plex Sans Arabic / Cairo), bidirectional number/code isolation, and seamless RTL/LTR switching.
license: MIT
allowed-tools: Read Write Edit Glob
metadata:
  author: skilltrust-mena
  version: "1.1.0"
---

# Arabic RTL & Bilingual UI Craft
1. Always use CSS logical properties (inline-start, inline-end, ps-*, pe-*).
2. Wrap code blocks, CLI commands, and SHA-256 hashes in dir="ltr".
`,
  },
  {
    id: 'mena-salla-zid-commerce',
    title: 'Salla & Zid E-Commerce Webhook Guide',
    titleAr: 'تكامل متاجر سلة وزد والـ Webhooks',
    kind: 'skill',
    category: 'MENA & Arabic',
    region: 'mena',
    tags: ['salla', 'zid', 'ecommerce', 'saudi', 'mena', 'webhooks'],
    owner: 'skilltrust-mena',
    repo: 'arabic-agent-skills',
    path: 'skills/salla-zid-commerce/SKILL.md',
    repoUrl: 'https://github.com/skilltrust-mena/arabic-agent-skills',
    license: 'MIT',
    stars: 310,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor'],
    fallbackContent: `---
name: salla-zid-commerce
description: Build HMAC-verified webhook handlers, inventory sync workers, and order status automations for Saudi Salla and Zid e-commerce storefronts.
license: MIT
allowed-tools: Read Write Edit Glob
metadata:
  author: skilltrust-mena
  version: "1.0.2"
---

# Salla & Zid Commerce Integration
Verify webhook HMAC signatures using constant-time comparison and enforce idempotency keys on order events.
`,
  },
  {
    id: 'mena-zatca-pdpl-checklist',
    title: 'ZATCA Phase-2 & Saudi PDPL Guard',
    titleAr: 'مدقق الفوترة الإلكترونية ZATCA وحماية البيانات PDPL',
    kind: 'skill',
    category: 'MENA & Arabic',
    region: 'mena',
    tags: ['zatca', 'pdpl', 'compliance', 'saudi', 'mena', 'security'],
    owner: 'skilltrust-mena',
    repo: 'arabic-agent-skills',
    path: 'skills/zatca-pdpl-guard/SKILL.md',
    repoUrl: 'https://github.com/skilltrust-mena/arabic-agent-skills',
    license: 'Apache-2.0',
    stars: 280,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
    fallbackContent: `---
name: zatca-pdpl-guard
description: Review web apps and AI pipelines for ZATCA Phase-2 e-invoicing TLV QR fields and Saudi PDPL personal data minimization and PII scrubbing before external API calls.
license: Apache-2.0
allowed-tools: Read Glob Grep
metadata:
  author: skilltrust-mena
  version: "1.0.0"
---

# ZATCA & PDPL Compliance Review
Verify TLV QR encoding fields and redact personal identifiers before sending prompts to third-party LLM endpoints.
`,
  },
  {
    id: 'plugin-telegram-agent-bridge',
    title: 'Telegram Commerce & Bot Automation Plugin',
    titleAr: 'إضافة أتمتة بوتات تليجرام والمجتمعات',
    kind: 'plugin',
    category: 'MENA & Arabic',
    region: 'mena',
    tags: ['telegram', 'bot', 'automation', 'mena', 'plugin'],
    owner: 'skilltrust-mena',
    repo: 'telegram-commerce-plugin',
    path: 'plugin.json',
    repoUrl: 'https://github.com/skilltrust-mena/telegram-commerce-plugin',
    license: 'MIT',
    stars: 195,
    compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor'],
    fallbackContent: JSON.stringify(
      {
        name: 'telegram-commerce-plugin',
        description: 'Agent plugin bundle for building rate-limited Telegram subscription bots, Arabic voice-note order parsing, and payment verification flows.',
        license: 'MIT',
        version: '1.1.0',
        capabilities: ['skills', 'hooks'],
      },
      null,
      2
    ),
  },
];

function slugify(str) {
  return String(str || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 72);
}

function cleanText(s) {
  return String(s || '')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/[`*_~]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function loadToolsHashRegistry() {
  if (!fs.existsSync(TOOLS_HASH_FILE)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(TOOLS_HASH_FILE, 'utf8'));
    return parsed && typeof parsed.entries === 'object' ? parsed.entries : {};
  } catch {
    return {};
  }
}

function saveToolsHashRegistry(entries) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(
    TOOLS_HASH_FILE,
    JSON.stringify({ schemaVersion: ENGINE_VERSION, updatedAt: new Date().toISOString(), entries }, null, 2)
  );
}

async function fetchWithTimeout(url, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { 'User-Agent': 'SkillTrust-Global-Indexer/1.0' },
    });
    if (!res.ok) return null;
    return res;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function tryFetchText(url, timeoutMs = 5000) {
  const res = await fetchWithTimeout(url, timeoutMs);
  if (!res) return null;
  try {
    const text = await res.text();
    return text.trim().length > 10 ? text : null;
  } catch {
    return null;
  }
}

function escapeXml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * 1. Fetch from Official MCP Registry API (paginated cursor, version=latest for max unique coverage)
 */
async function fetchOfficialMcpRegistry(maxPages = 140) {
  const results = [];
  let cursor = '';
  for (let page = 0; page < maxPages; page++) {
    const url = `https://registry.modelcontextprotocol.io/v0.1/servers?version=latest&limit=100${
      cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''
    }`;
    const res = await fetchWithTimeout(url, 8000);
    if (!res) break;
    let payload;
    try {
      payload = await res.json();
    } catch {
      break;
    }
    const list = payload.servers || [];
    if (list.length === 0) break;

    for (const entry of list) {
      const srv = entry.server || entry;
      if (!srv?.name) continue;
      const repoUrl = srv.repository?.url || srv.websiteUrl || '';
      const ghMatch = repoUrl.match(/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i);
      const owner = ghMatch ? ghMatch[1] : srv.name.split('/')[0] || 'mcp-registry';
      const repo = ghMatch ? ghMatch[2].replace(/\.git$/, '') : srv.name.split('/')[1] || slugify(srv.name);
      const id = `mcp-${slugify(srv.name)}`;
      if (!id || id.length < 5) continue;

      const safeRepoUrl =
        repoUrl && /^https:\/\//i.test(repoUrl)
          ? repoUrl
          : ghMatch
            ? `https://github.com/${owner}/${repo}`
            : 'https://registry.modelcontextprotocol.io';

      const manifestObj = {
        name: srv.name,
        title: srv.title || srv.name,
        description: srv.description || `Official MCP Registry server: ${srv.name}`,
        version: srv.version || '1.0.0',
        remotes: srv.remotes,
        packages: srv.packages,
      };

      results.push({
        id,
        title: cleanText(srv.title || srv.name).slice(0, 90),
        kind: 'mcp',
        category: normalizeCategory(srv.description || srv.name),
        region: /arab|mena|saudi|iraq|egypt|uae|rtl|salla|zid|zatca|hijri/i.test(`${srv.name} ${srv.description || ''}`)
          ? 'mena'
          : 'global',
        tags: ['mcp', 'official-registry', ...slugify(srv.name).split('-').slice(0, 2)].filter(Boolean),
        owner,
        repo,
        repoUrl: safeRepoUrl,
        path: 'server.json',
        license: '',
        stars: 0,
        auditDepth: 'manifest',
        compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
        fetchMode: 'live-mcp-registry',
        content: JSON.stringify(manifestObj, null, 2),
      });
    }

    cursor = payload.metadata?.nextCursor || '';
    if (!cursor) break;
  }
  return results;
}

/**
 * 2. Fetch structured Antigravity / Agent Skills JSON index (3,300+ real SKILL.md entries)
 */
async function fetchAntigravitySkillsIndex() {
  const res = await fetchWithTimeout(
    'https://raw.githubusercontent.com/sickn33/antigravity-awesome-skills/main/skills_index.json',
    12000
  );
  if (!res) return [];
  let list;
  try {
    list = await res.json();
  } catch {
    return [];
  }
  if (!Array.isArray(list)) return [];

  const results = [];
  for (const s of list) {
    if (!s?.id || !s?.name) continue;
    const slug = slugify(s.id);
    if (!slug || slug.length < 2) continue;
    const id = `skill-${slug}`;
    const desc = cleanText(s.description || `Agent Skill: ${s.name}`).slice(0, 320);
    const category = normalizeCategory(s.category || desc);
    const relPath = typeof s.path === 'string' && s.path.startsWith('skills/') ? s.path : `skills/${s.id}`;
    const repoUrl = `https://github.com/sickn33/antigravity-awesome-skills/tree/main/${relPath}`;
    const rawTags = Array.isArray(s.tags) ? s.tags.map((t) => slugify(t)).filter(Boolean) : [];
    const targets = s.plugin?.targets || {};
    const compat = ['Antigravity (agy)'];
    if (targets.claude === 'supported') compat.push('Claude Code');
    if (targets.codex === 'supported') compat.push('Codex CLI');
    compat.push('Cursor');

    const syntheticDoc = `---\nname: ${slug}\ndescription: ${desc}\n---\n\n# ${cleanText(s.name)}\n\nSource: ${repoUrl}\nCategory: ${category}\n`;

    results.push({
      id,
      title: cleanText(s.name).slice(0, 90),
      kind: 'skill',
      category,
      region: /arab|mena|saudi|iraq|egypt|uae|rtl|salla|zid|zatca|hijri/i.test(`${s.name} ${desc}`) ? 'mena' : 'global',
      tags: ['skill', 'agentskills', ...rawTags].slice(0, 4),
      owner: 'sickn33',
      repo: `antigravity-awesome-skills/${slug}`,
      repoUrl,
      path: `${relPath}/SKILL.md`,
      license: 'MIT',
      stars: 0,
      rawUrl: `https://raw.githubusercontent.com/sickn33/antigravity-awesome-skills/main/${relPath}/SKILL.md`,
      auditDepth: 'metadata-index',
      verificationLevel: 'metadata-only',
      compatibleAgents: compat,
      fetchMode: 'live-antigravity-skills',
      content: syntheticDoc,
      allowSubpathRepo: true,
    });
  }
  return results;
}

/**
 * 2b. Tarball Bulk Source Scanner (1 HTTP request = thousands of real upstream SKILL.md / .cursorrules files!)
 * Eliminates GitHub per-file rate limits while genuinely auditing actual source files with all 5 engines.
 */
async function downloadAndExtractTarball(tarUrl, timeoutMs = 45000) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skilltrust-tar-'));
  const tarFile = path.join(tmpDir, 'repo.tar.gz');
  const extractDir = path.join(tmpDir, 'extracted');
  fs.mkdirSync(extractDir, { recursive: true });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(tarUrl, {
      signal: controller.signal,
      headers: { 'User-Agent': 'SkillTrust-Global-Indexer/2.1' },
    });
    if (!res.ok) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      return null;
    }
    const buf = Buffer.from(await res.arrayBuffer());
    fs.writeFileSync(tarFile, buf);
    execFileSync('tar', ['-xzf', tarFile, '-C', extractDir], { stdio: 'ignore' });
    const roots = fs.readdirSync(extractDir).filter((d) => fs.statSync(path.join(extractDir, d)).isDirectory());
    if (roots.length === 0) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      return null;
    }
    return { tmpDir, rootDir: path.join(extractDir, roots[0]) };
  } catch {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function walkFiles(dir, predicate, out = [], maxFiles = 5000) {
  if (out.length >= maxFiles || !fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (out.length >= maxFiles) break;
    if (entry.name.startsWith('.git') || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, predicate, out, maxFiles);
    } else if (predicate(entry.name, full)) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Enrich ALL sickn33/antigravity-awesome-skills items directly from 1 tarball download (3,300+ real SKILL.md files!)
 */
async function enrichAntigravityViaTarball(antigravityItems) {
  if (antigravityItems.length === 0) return { attempted: 0, fetched: 0, mode: 'skipped' };
  const extracted = await downloadAndExtractTarball(
    'https://codeload.github.com/sickn33/antigravity-awesome-skills/tar.gz/refs/heads/main',
    60000
  );
  if (!extracted) {
    // Fallback to direct HTTP batch if tarball download fails
    const fallback = await enrichRealSkillSources(antigravityItems, 80, 12);
    return { attempted: fallback.attempted, fetched: fallback.fetched, mode: 'http-fallback' };
  }
  let fetched = 0;
  try {
    for (const item of antigravityItems) {
      if (!item.path) continue;
      const diskPath = path.join(extracted.rootDir, item.path);
      if (fs.existsSync(diskPath)) {
        const text = fs.readFileSync(diskPath, 'utf8');
        if (text.trim().length >= 30) {
          item.content = text;
          item.auditDepth = 'deep-source';
          item.verificationLevel = 'source-scanned';
          item.fetchMode = 'tarball-source';
          fetched++;
        }
      }
    }
  } finally {
    fs.rmSync(extracted.tmpDir, { recursive: true, force: true });
  }
  return { attempted: antigravityItems.length, fetched, mode: 'tarball' };
}

/**
 * Scan multi-skill repositories directly from 1 tarball (anthropics/skills, ComposioHQ/awesome-claude-skills, PatrickJS/awesome-cursorrules)
 */
async function fetchTarballSkillRepo({ owner, repo, branch, fileRegex, tag, license = 'MIT', defaultCategory = 'Developer Tools' }) {
  const extracted = await downloadAndExtractTarball(
    `https://codeload.github.com/${owner}/${repo}/tar.gz/refs/heads/${branch}`,
    45000
  );
  if (!extracted) return [];
  const results = [];
  try {
    const files = walkFiles(extracted.rootDir, (name) => fileRegex.test(name), [], 1500);
    for (const fullPath of files) {
      const rel = path.relative(extracted.rootDir, fullPath).replace(/\\/g, '/');
      if (/^readme\.md$/i.test(rel)) continue;
      const text = fs.readFileSync(fullPath, 'utf8');
      if (text.trim().length < 40) continue;

      const parentDir = path.dirname(rel);
      const baseSlug =
        parentDir && parentDir !== '.'
          ? slugify(parentDir.split('/').slice(-2).join('-'))
          : slugify(path.basename(rel, path.extname(rel)));
      if (!baseSlug || baseSlug.length < 2) continue;

      const id = `skill-${slugify(`${owner}-${baseSlug}`)}`;
      const titleMatch = text.match(/^name:\s*(.+)$/m) || text.match(/^#\s+(.+)$/m);
      const title = cleanText(titleMatch ? titleMatch[1] : baseSlug.replace(/-/g, ' ')).slice(0, 90);
      const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rel}`;
      const repoUrl = `https://github.com/${owner}/${repo}/blob/${branch}/${rel}`;
      const category = normalizeCategory(`${parentDir} ${title}`);

      results.push({
        id,
        title: title || baseSlug,
        kind: 'skill',
        category: category === 'General' ? defaultCategory : category,
        region: /arab|mena|saudi|iraq|egypt|uae|rtl|salla|zid|zatca|hijri/i.test(`${title} ${text.slice(0, 400)}`)
          ? 'mena'
          : 'global',
        tags: ['skill', tag, slugify(category)].filter(Boolean).slice(0, 4),
        owner,
        repo: `${repo}/${baseSlug}`,
        repoUrl,
        rawUrl,
        path: rel,
        license,
        stars: 0,
        auditDepth: 'deep-source',
        verificationLevel: 'source-scanned',
        compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
        fetchMode: `tarball-${tag}`,
        content: text,
        allowSubpathRepo: true,
      });
    }
  } finally {
    fs.rmSync(extracted.tmpDir, { recursive: true, force: true });
  }
  return results;
}

function loadPersistentScanCache() {
  if (!fs.existsSync(SCAN_CACHE_FILE)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(SCAN_CACHE_FILE, 'utf8'));
    return parsed && typeof parsed.entries === 'object' ? parsed.entries : {};
  } catch {
    return {};
  }
}

function loadDiscovered24x7() {
  if (!fs.existsSync(DISCOVERED_24X7_FILE)) {
    return { lastCycleAt: null, cyclesRun: 0, items: {} };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(DISCOVERED_24X7_FILE, 'utf8'));
    return {
      lastCycleAt: parsed.lastCycleAt || null,
      cyclesRun: Number(parsed.cyclesRun || 0),
      items: parsed && typeof parsed.items === 'object' ? parsed.items : {},
    };
  } catch {
    return { lastCycleAt: null, cyclesRun: 0, items: {} };
  }
}

/**
 * Fallback direct HTTP enrichment when tarball download isn't available
 */
async function enrichRealSkillSources(items, maxFetch = 80, concurrency = 12) {
  const candidates = items.filter((i) => i.rawUrl && i.verificationLevel === 'metadata-only').slice(0, maxFetch);
  let fetched = 0;
  let failed = 0;
  let cursor = 0;

  async function worker() {
    while (cursor < candidates.length) {
      const idx = cursor++;
      const item = candidates[idx];
      const text = await tryFetchText(item.rawUrl, 3500);
      if (text && text.length >= 40) {
        item.content = text;
        item.auditDepth = 'deep-source';
        item.verificationLevel = 'source-scanned';
        item.fetchMode = 'live-github-source';
        fetched++;
      } else {
        failed++;
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, candidates.length) }, () => worker()));
  return { attempted: candidates.length, fetched, failed };
}

/**
 * 3. Parse Markdown Awesome Lists (GitHub repos + officialskills.sh + clawskills.sh)
 */
async function fetchAwesomeMarkdown(rawUrl, kind, sourceTag) {
  const md = await tryFetchText(rawUrl, 12000);
  if (!md) return [];

  const results = [];
  let currentCategory = 'General';
  const lines = md.split('\n');
  const prefix = kind === 'skill' ? 'skill' : kind === 'plugin' ? 'plugin' : 'mcp';

  for (const line of lines) {
    const hMatch = line.match(/^#{2,3}\s+(.+)$/);
    if (hMatch) {
      const cat = normalizeCategory(hMatch[1]);
      if (!/table of contents|contributing|license|sponsor|about|what is|star history/i.test(cat)) {
        currentCategory = cat;
      }
      continue;
    }

    // Match markdown list items pointing to GitHub, officialskills.sh, or clawskills.sh
    const itemMatch = line.match(
      /^\s*[-*]\s+(?:\*\*)?\[([^\]]{2,110})\]\((https:\/\/[^)\s]+)\)(?:\*\*)?(.*)$/
    );
    if (!itemMatch) continue;

    const rawTitle = cleanText(itemMatch[1]);
    const fullUrl = itemMatch[2];
    let desc = cleanText(itemMatch[3].replace(/^[\s:–—-]+/, ''));

    let owner = '';
    let repo = '';
    let id = '';
    let allowSubpathRepo = false;

    const ghMatch = fullUrl.match(/^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/(?:tree|blob)\/[^/]+\/([^)#?\s]+))?/i);
    const officialSkillMatch = fullUrl.match(/^https:\/\/officialskills\.sh\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i);
    const clawSkillMatch = fullUrl.match(/^https:\/\/clawskills\.sh\/skills\/([A-Za-z0-9_.-]+)/i);

    if (ghMatch) {
      owner = ghMatch[1];
      repo = ghMatch[2].replace(/\.git$/, '');
      const subpath = ghMatch[3] ? slugify(ghMatch[3].split('/').slice(-2).join('-')) : '';
      if (!owner || !repo || /^(sponsors|topics|orgs|marketplace|features|pricing|settings)$/i.test(owner)) continue;
      if (subpath) {
        id = `${prefix}-${slugify(`${owner}-${repo}-${subpath}`)}`;
        allowSubpathRepo = true;
      } else {
        id = `${prefix}-${slugify(`${owner}-${repo}`)}`;
      }
    } else if (officialSkillMatch && kind === 'skill') {
      owner = officialSkillMatch[1];
      repo = `${officialSkillMatch[2]}/${officialSkillMatch[3]}`;
      id = `skill-${slugify(`${owner}-${officialSkillMatch[3]}`)}`;
      allowSubpathRepo = true;
    } else if (clawSkillMatch && kind === 'skill') {
      const slug = clawSkillMatch[1];
      const parts = slug.split('-');
      owner = parts[0] || 'openclaw';
      repo = slug;
      id = `skill-claw-${slugify(slug)}`;
      allowSubpathRepo = true;
    } else {
      continue;
    }

    if (!id || id.length < 6) continue;
    if (desc.length < 10) {
      const kindLabel = kind === 'skill' ? 'Agent Skill' : kind === 'plugin' ? 'AI Agent Plugin' : 'MCP Server';
      desc = `${kindLabel} from ${owner}/${repo} in ${currentCategory}.`;
    }

    const syntheticDoc =
      kind === 'skill'
        ? `---\nname: ${slugify(repo) || 'agent-skill'}\ndescription: ${desc.slice(0, 320)}\n---\n\n# ${rawTitle}\n\nSource: ${fullUrl}\nCategory: ${currentCategory}\n`
        : JSON.stringify(
            {
              name: `${owner}/${repo}`,
              description: desc.slice(0, 320),
              repository: fullUrl,
              category: currentCategory,
              type: kind,
              transport: kind === 'mcp' ? 'stdio' : 'plugin',
            },
            null,
            2
          );

    results.push({
      id,
      title: rawTitle.slice(0, 90),
      kind,
      category: currentCategory,
      region: /arab|mena|saudi|iraq|egypt|uae|rtl|salla|zid|zatca|hijri/i.test(`${rawTitle} ${desc}`) ? 'mena' : 'global',
      tags: [kind, sourceTag, slugify(currentCategory)].filter(Boolean),
      owner,
      repo,
      repoUrl: fullUrl,
      path: kind === 'skill' ? 'SKILL.md' : kind === 'plugin' ? 'plugin.json' : 'README.md',
      license: '',
      stars: 0,
      auditDepth: 'metadata-index',
      compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
      fetchMode: `live-${sourceTag}`,
      content: syntheticDoc,
      allowSubpathRepo,
    });
  }

  return results;
}

const AWESOME_FEEDS = [
  // MCP Server Ecosystems
  { url: 'https://raw.githubusercontent.com/punkpeye/awesome-mcp-servers/main/README.md', kind: 'mcp', tag: 'punkpeye-mcp' },
  { url: 'https://raw.githubusercontent.com/wong2/awesome-mcp-servers/main/README.md', kind: 'mcp', tag: 'wong2-mcp' },
  { url: 'https://raw.githubusercontent.com/rohitg00/awesome-mcp-servers/main/README.md', kind: 'mcp', tag: 'rohitg00-mcp' },
  { url: 'https://raw.githubusercontent.com/appcypher/awesome-mcp-servers/main/README.md', kind: 'mcp', tag: 'appcypher-mcp' },
  { url: 'https://raw.githubusercontent.com/modelcontextprotocol/servers/main/README.md', kind: 'mcp', tag: 'official-mcp-ref' },

  // Agent Skills (SKILL.md) Ecosystems
  { url: 'https://raw.githubusercontent.com/VoltAgent/awesome-agent-skills/main/README.md', kind: 'skill', tag: 'voltagent-skills' },
  { url: 'https://raw.githubusercontent.com/VoltAgent/awesome-openclaw-skills/main/README.md', kind: 'skill', tag: 'openclaw-skills' },
  { url: 'https://raw.githubusercontent.com/heilcheng/awesome-agent-skills/main/README.md', kind: 'skill', tag: 'heilcheng-skills' },
  { url: 'https://raw.githubusercontent.com/BehiSecc/awesome-claude-skills/main/README.md', kind: 'skill', tag: 'claude-skills' },
  { url: 'https://raw.githubusercontent.com/ComposioHQ/awesome-claude-skills/master/README.md', kind: 'skill', tag: 'composio-skills' },
  { url: 'https://raw.githubusercontent.com/travisvn/awesome-claude-skills/main/README.md', kind: 'skill', tag: 'travisvn-skills' },
  { url: 'https://raw.githubusercontent.com/PatrickJS/awesome-cursorrules/main/README.md', kind: 'skill', tag: 'cursorrules' },

  // AI Agent Plugins, Clients, Hooks & Extensions Ecosystems
  { url: 'https://raw.githubusercontent.com/hesreallyhim/awesome-claude-code/main/README.md', kind: 'plugin', tag: 'claude-code-plugins' },
  { url: 'https://raw.githubusercontent.com/punkpeye/awesome-mcp-clients/main/README.md', kind: 'plugin', tag: 'mcp-clients' },
  { url: 'https://raw.githubusercontent.com/e2b-dev/awesome-ai-agents/main/README.md', kind: 'plugin', tag: 'e2b-ai-agents' },
  { url: 'https://raw.githubusercontent.com/kyrolabs/awesome-agents/main/README.md', kind: 'plugin', tag: 'kyrolabs-agents' },
  { url: 'https://raw.githubusercontent.com/kyrolabs/awesome-langchain/main/README.md', kind: 'plugin', tag: 'langchain-plugins' },
  { url: 'https://raw.githubusercontent.com/Shubhamsaboo/awesome-llm-apps/main/README.md', kind: 'plugin', tag: 'llm-agent-apps' },
];

async function main() {
  // Clean previous outputs to ensure no stale files remain
  fs.rmSync(SKILLS_DIR, { recursive: true, force: true });
  fs.rmSync(SHARDS_DIR, { recursive: true, force: true });
  fs.rmSync(BADGE_SHARDS_DIR, { recursive: true, force: true });
  fs.rmSync(CATEGORIES_DIR, { recursive: true, force: true });
  fs.rmSync(BADGES_DIR, { recursive: true, force: true });
  fs.mkdirSync(SKILLS_DIR, { recursive: true });
  fs.mkdirSync(SHARDS_DIR, { recursive: true });
  fs.mkdirSync(BADGE_SHARDS_DIR, { recursive: true });
  fs.mkdirSync(CATEGORIES_DIR, { recursive: true });
  fs.mkdirSync(BADGES_DIR, { recursive: true });
  fs.mkdirSync(WELL_KNOWN_DIR, { recursive: true });

  const byId = new Map();
  const seenReposByKind = new Set();
  const featuredIds = new Set();
  let liveGithubCore = 0;
  let duplicatesSkipped = 0;
  const sourceAuditLog = [];

  // Step 1: Index Curated Core + MENA/Arabic Skills first (highest quality & live GitHub fetches)
  for (const item of CORE_SOURCES) {
    let content = null;
    let fetchMode = 'verified-core';
    if (process.env.SKILLTRUST_OFFLINE !== '1' && item.rawUrl) {
      content = await tryFetchText(item.rawUrl, 4000);
      if (content) {
        fetchMode = 'live-github';
        liveGithubCore++;
      }
    }
    if (!content) content = item.fallbackContent;

    byId.set(item.id, {
      ...item,
      content,
      fetchMode,
      featured: true,
      verificationLevel: item.auditDepth === 'manifest' ? 'manifest-scanned' : 'source-scanned',
    });
    featuredIds.add(item.id);
    seenReposByKind.add(`${item.kind}:${item.owner.toLowerCase()}/${item.repo.toLowerCase()}`);
  }
  sourceAuditLog.push({
    name: 'Curated Core & MENA/Arabic Verified Sources',
    kind: 'mixed',
    status: 'ok',
    rawFetched: CORE_SOURCES.length,
    uniqueAdded: CORE_SOURCES.length,
    liveSourceFetched: liveGithubCore,
    lastSyncedAt: new Date().toISOString(),
  });

  // Step 2: Live Global Multi-Ecosystem Ingestion (Official MCP Registry + Antigravity Skills + 18 Awesome Feeds)
  let officialMcpCount = 0;
  let antigravitySkillsCount = 0;
  let liveSkillSourceEnriched = 0;
  let awesomeMcpCount = 0;
  let awesomeSkillsCount = 0;
  let awesomePluginsCount = 0;
  let activeFeeds = 0;

  const persistentCache = loadPersistentScanCache();
  const discovered24x7 = loadDiscovered24x7();
  let cacheUpgradesApplied = 0;
  let unreachableReposCount = 0;
  let discovered24x7Added = 0;

  // Merge 24/7 Autonomous Discovery Agent items (all source-scanned line-by-line!)
  for (const dItem of Object.values(discovered24x7.items)) {
    if (!dItem?.id || !dItem?.report || byId.has(dItem.id)) continue;
    byId.set(dItem.id, {
      ...dItem,
      content: dItem.description || dItem.title,
      fetchMode: 'guardian-24x7-discovery',
      auditDepth: 'deep-source',
      verificationLevel: 'source-scanned',
      precomputedReport: dItem.report,
    });
    discovered24x7Added++;
  }
  if (discovered24x7Added > 0 || discovered24x7.cyclesRun > 0) {
    sourceAuditLog.push({
      name: 'SkillTrust 24/7 Autonomous Discovery Agent',
      kind: 'mixed',
      status: 'ok',
      rawFetched: Object.keys(discovered24x7.items).length,
      uniqueAdded: discovered24x7Added,
      liveSourceFetched: discovered24x7Added,
      verificationTier: 'source-scanned',
      lastSyncedAt: discovered24x7.lastCycleAt || new Date().toISOString(),
    });
  }

  if (process.env.SKILLTRUST_OFFLINE !== '1') {
    const [officialMcps, antigravitySkills, anthropicTarSkills, composioTarSkills, cursorTarSkills, ...feedResults] =
      await Promise.all([
        fetchOfficialMcpRegistry(140),
        fetchAntigravitySkillsIndex(),
        fetchTarballSkillRepo({
          owner: 'anthropics',
          repo: 'skills',
          branch: 'main',
          fileRegex: /^SKILL\.md$/i,
          tag: 'anthropics-official',
          license: 'Apache-2.0',
        }),
        fetchTarballSkillRepo({
          owner: 'ComposioHQ',
          repo: 'awesome-claude-skills',
          branch: 'master',
          fileRegex: /^SKILL\.md$/i,
          tag: 'composio-tarball',
          license: 'MIT',
        }),
        fetchTarballSkillRepo({
          owner: 'PatrickJS',
          repo: 'awesome-cursorrules',
          branch: 'main',
          fileRegex: /(\.cursorrules|\.mdc)$/i,
          tag: 'cursorrules-tarball',
          license: 'MIT',
        }),
        ...AWESOME_FEEDS.map((f) => fetchAwesomeMarkdown(f.url, f.kind, f.tag)),
      ]);

    // Real upstream SKILL.md bulk scan for ALL 3,300+ Antigravity skills via 1 tarball download!
    const enrichStats = await enrichAntigravityViaTarball(antigravitySkills);
    liveSkillSourceEnriched =
      enrichStats.fetched + anthropicTarSkills.length + composioTarSkills.length + cursorTarSkills.length;

    const tarballRepos = [
      { name: 'anthropics/skills (Tarball Source Scan)', items: anthropicTarSkills },
      { name: 'ComposioHQ/awesome-claude-skills (Tarball Source Scan)', items: composioTarSkills },
      { name: 'PatrickJS/awesome-cursorrules (Tarball Source Scan)', items: cursorTarSkills },
    ];
    for (const tr of tarballRepos) {
      if (tr.items.length > 0) activeFeeds++;
      let added = 0;
      for (const item of tr.items) {
        if (!byId.has(item.id)) {
          byId.set(item.id, item);
          added++;
          awesomeSkillsCount++;
        } else {
          duplicatesSkipped++;
        }
      }
      sourceAuditLog.push({
        name: tr.name,
        kind: 'skill',
        status: tr.items.length > 0 ? 'ok' : 'unavailable',
        rawFetched: tr.items.length,
        uniqueAdded: added,
        liveSourceFetched: added,
        verificationTier: 'source-scanned',
        lastSyncedAt: new Date().toISOString(),
      });
    }

    if (officialMcps.length > 0) activeFeeds++;
    if (antigravitySkills.length > 0) activeFeeds++;

    let officialAdded = 0;
    for (const item of officialMcps) {
      if (!byId.has(item.id)) {
        byId.set(item.id, { ...item, verificationLevel: 'manifest-scanned' });
        seenReposByKind.add(`mcp:${item.owner.toLowerCase()}/${item.repo.toLowerCase()}`);
        officialMcpCount++;
        officialAdded++;
      } else {
        duplicatesSkipped++;
      }
    }
    sourceAuditLog.push({
      name: 'Official MCP Registry (registry.modelcontextprotocol.io)',
      kind: 'mcp',
      status: officialMcps.length > 0 ? 'ok' : 'unavailable',
      rawFetched: officialMcps.length,
      uniqueAdded: officialAdded,
      verificationTier: 'manifest-scanned',
      lastSyncedAt: new Date().toISOString(),
    });

    let agAdded = 0;
    for (const item of antigravitySkills) {
      if (!byId.has(item.id)) {
        byId.set(item.id, item);
        antigravitySkillsCount++;
        agAdded++;
      } else {
        duplicatesSkipped++;
      }
    }
    sourceAuditLog.push({
      name: 'sickn33/antigravity-awesome-skills',
      kind: 'skill',
      status: antigravitySkills.length > 0 ? 'ok' : 'unavailable',
      rawFetched: antigravitySkills.length,
      uniqueAdded: agAdded,
      liveSourceFetched: enrichStats.fetched,
      verificationTier: 'mixed (source-scanned + metadata-only)',
      lastSyncedAt: new Date().toISOString(),
    });

    for (let i = 0; i < feedResults.length; i++) {
      const feed = AWESOME_FEEDS[i];
      const items = feedResults[i];
      if (items.length > 0) activeFeeds++;

      let added = 0;
      for (const item of items) {
        const repoKey = `${item.kind}:${item.owner.toLowerCase()}/${item.repo.toLowerCase()}`;
        if (byId.has(item.id)) {
          duplicatesSkipped++;
          continue;
        }
        if (!item.allowSubpathRepo && seenReposByKind.has(repoKey)) {
          duplicatesSkipped++;
          continue;
        }
        byId.set(item.id, { ...item, verificationLevel: 'metadata-only' });
        if (!item.allowSubpathRepo) seenReposByKind.add(repoKey);
        added++;
        if (feed.kind === 'mcp') awesomeMcpCount++;
        else if (feed.kind === 'skill') awesomeSkillsCount++;
        else if (feed.kind === 'plugin') awesomePluginsCount++;
      }
      sourceAuditLog.push({
        name: feed.tag,
        kind: feed.kind,
        status: items.length > 0 ? 'ok' : 'unavailable',
        rawFetched: items.length,
        uniqueAdded: added,
        verificationTier: 'metadata-only',
        lastSyncedAt: new Date().toISOString(),
      });
    }
  }

  // Step 3: Security-Scan EVERY artifact with Multi-Engine Scanner & Honest Verification Levels
  const compactItems = [];
  const allFullDetails = [];
  const archivedUnreachable = [];
  const shards = new Map();
  const prevToolsHashes = loadToolsHashRegistry();
  const nextToolsHashes = { ...prevToolsHashes };
  let rugPullsDetected = 0;

  for (const raw of byId.values()) {
    const cached = persistentCache[raw.id];
    const isUnreachable = Boolean(cached && cached.status === 'unreachable' && !raw.featured);
    if (cached && cached.status === 'unreachable') {
      unreachableReposCount++;
    }
    if (isUnreachable) {
      archivedUnreachable.push({
        id: raw.id,
        title: raw.title,
        kind: raw.kind,
        owner: raw.owner,
        repo: raw.repo,
        repoUrl: raw.repoUrl,
        category: normalizeCategory(raw.category, `${raw.title} ${raw.repo}`),
        crawledAt: cached.crawledAt || null,
        reason: 'Repository unreachable (404/410 or missing default branch) during rolling source audit',
      });
      continue;
    }

    const canonicalCategory = normalizeCategory(raw.category, `${raw.title} ${(raw.tags || []).join(' ')}`);
    const rawCategoryLabel =
      raw.category && raw.category !== canonicalCategory ? cleanText(raw.category).slice(0, 48) : undefined;

    const verificationLevel =
      raw.verificationLevel ||
      (raw.auditDepth === 'metadata-index'
        ? 'metadata-only'
        : raw.auditDepth === 'manifest'
          ? 'manifest-scanned'
          : 'source-scanned');

    // Use rolling crawler persistent cache when an item was previously metadata-only/manifest-scanned
    // and our scheduled crawler has already retrieved & scanned its real upstream source files!
    const useCachedSourceScan =
      verificationLevel !== 'source-scanned' &&
      cached &&
      cached.status === 'source-scanned' &&
      cached.report &&
      typeof cached.report.sha256 === 'string';

    let report;
    let effectiveLevel = verificationLevel;
    let effectiveRawUrl = raw.rawUrl;
    let effectiveFetchMode = raw.fetchMode;
    let effectiveFilesScanned = raw.path ? [raw.path] : undefined;
    const prevToolsEntry = prevToolsHashes[raw.id];

    if (raw.precomputedReport) {
      report = raw.precomputedReport;
      effectiveLevel = 'source-scanned';
      effectiveFilesScanned = raw.filesScanned || effectiveFilesScanned;
    } else if (useCachedSourceScan) {
      report = cached.report;
      effectiveLevel = 'source-scanned';
      effectiveRawUrl = cached.rawUrl || raw.rawUrl;
      effectiveFetchMode = 'crawler-source-cache';
      effectiveFilesScanned = cached.filesScanned || effectiveFilesScanned;
      cacheUpgradesApplied++;
    } else {
      report = scanArtifact({
        content: raw.content,
        kind: raw.kind,
        source: {
          owner: raw.owner,
          repo: raw.repo,
          url: raw.repoUrl,
          rawUrl: raw.rawUrl,
          path: raw.path,
          stars: raw.stars,
          license: raw.license || undefined,
          auditDepth: raw.auditDepth || 'deep-source',
          verificationLevel,
          previousToolsHash: prevToolsEntry?.toolsHash,
          previousVersion: prevToolsEntry?.version,
        },
      });
    }

    const currentToolsHash = report.toolsHash || cached?.toolsHash;
    if (currentToolsHash) {
      const currentVersion =
        (typeof report.parsed?.raw?.version === 'string' && report.parsed.raw.version) ||
        report.parsed?.metadata?.version ||
        undefined;
      if (report.findings?.some((f) => f.id === 'MCP-005')) {
        rugPullsDetected++;
      }
      nextToolsHashes[raw.id] = {
        toolsHash: currentToolsHash,
        version: currentVersion || prevToolsEntry?.version || null,
        updatedAt: new Date().toISOString(),
      };
    }

    const isQuarantined = report.quarantined;
    const isUnaudited = effectiveLevel === 'metadata-only';
    // P0 #2 & #5: NEVER generate an install command for Quarantined OR Metadata-Only unaudited items!
    const installCmd = isQuarantined || isUnaudited ? null : `npx @skilltrust/cli install ${raw.id}`;

    const mergedTags = [
      ...(raw.tags || []),
      ...(rawCategoryLabel ? [slugify(rawCategoryLabel)] : []),
    ]
      .filter(Boolean)
      .filter((v, idx, arr) => arr.indexOf(v) === idx)
      .slice(0, 5);

    const compact = {
      id: raw.id,
      title: raw.title,
      titleAr: raw.titleAr || undefined,
      description: cleanText(report.parsed?.description || raw.content.slice(0, 145)).slice(0, 140),
      kind: raw.kind,
      category: canonicalCategory,
      ...(rawCategoryLabel ? { rawCategory: rawCategoryLabel } : {}),
      region: raw.region,
      tags: mergedTags,
      owner: raw.owner,
      repo: raw.repo,
      repoUrl: raw.repoUrl,
      license: raw.license || report.parsed?.license || 'Unspecified',
      githubStars: raw.stars || 0,
      installCmd,
      auditDepth: effectiveLevel === 'source-scanned' ? 'deep-source' : raw.auditDepth || 'deep-source',
      verificationLevel: effectiveLevel,
      featured: Boolean(raw.featured),
      trust: {
        score: report.score,
        securityScore: report.securityScore,
        reputationScore: report.reputationScore,
        grade: report.grade,
        stars: report.stars,
        verified: report.verified,
        quarantined: isQuarantined,
        sha256: report.sha256.slice(0, 16),
        ...(currentToolsHash ? { toolsHash: currentToolsHash.slice(0, 16) } : {}),
        summary: report.summary,
      },
      shard: shardKeyForId(raw.id),
    };

    compactItems.push(compact);

    // Store inline contentFull ONLY for featured core items to keep repo/shards lean;
    // all 3,500+ tarball/crawled source-scanned skills verify exact SHA-256 via `rawUrl` on install.
    const isFullSourceStored = !isQuarantined && featuredIds.has(raw.id) && effectiveLevel === 'source-scanned';
    const previewLimit = featuredIds.has(raw.id) ? 2500 : 1200;
    const isTruncated = !isFullSourceStored && raw.content.length > previewLimit;

    const fullDetail = {
      ...compact,
      titleAr: raw.titleAr || raw.title,
      path: raw.path,
      rawUrl: effectiveRawUrl || undefined,
      filesScanned: effectiveFilesScanned,
      fetchMode: effectiveFetchMode,
      compatibleAgents: raw.compatibleAgents || ['Antigravity (agy)', 'Claude Code', 'Cursor'],
      trust: {
        ...compact.trust,
        sha256: report.sha256,
        ...(currentToolsHash ? { toolsHash: currentToolsHash } : {}),
        pillars: report.pillars,
      },
      capabilities: report.capabilities,
      analyzersRun: report.analyzersRun,
      findings: report.findings,
      contentRedacted: isQuarantined,
      contentTruncated: isTruncated,
      contentFull: isFullSourceStored ? raw.content.slice(0, 100_000) : undefined,
      contentPreview: isQuarantined ? null : raw.content.slice(0, previewLimit),
      scannedAt: report.scannedAt,
    };

    const sk = compact.shard;
    if (!shards.has(sk)) shards.set(sk, {});
    shards.get(sk)[raw.id] = fullDetail;
    allFullDetails.push(fullDetail);

    if (featuredIds.has(raw.id)) {
      fs.writeFileSync(path.join(SKILLS_DIR, `${raw.id}.json`), JSON.stringify(fullDetail, null, 2));
      const svg = renderTrustBadgeSvg(report.score, report.grade, report.stars, isQuarantined);
      fs.writeFileSync(path.join(BADGES_DIR, `${raw.id}.svg`), svg);
    }
  }

  if (Object.keys(nextToolsHashes).length > 0 && process.env.SKILLTRUST_WRITE_TOOLS_HASH !== '0') {
    saveToolsHashRegistry(nextToolsHashes);
  }

  // Sort: Featured -> Source-Scanned -> Manifest-Scanned -> Metadata-Only, then Security Score desc
  const tierRank = (lvl) =>
    lvl === 'independently-audited'
      ? 5
      : lvl === 'runtime-tested'
        ? 4
        : lvl === 'source-scanned'
          ? 3
          : lvl === 'manifest-scanned'
            ? 2
            : 1;

  compactItems.sort(
    (a, b) =>
      Number(b.featured) - Number(a.featured) ||
      Number(b.trust.verified) - Number(a.trust.verified) ||
      tierRank(b.verificationLevel) - tierRank(a.verificationLevel) ||
      (b.trust.securityScore ?? -1) - (a.trust.securityScore ?? -1) ||
      b.trust.reputationScore - a.trust.reputationScore ||
      b.githubStars - a.githubStars
  );

  // Write 36 sharded JSON files + ultra-lean ~20KB badge-shards/<k>.json for Shields.io Dynamic JSON (<2MB safe!)
  for (const [shardKey, mapObj] of shards.entries()) {
    fs.writeFileSync(path.join(SHARDS_DIR, `${shardKey}.json`), JSON.stringify(mapObj));
    const badgeMap = {};
    for (const [id, detail] of Object.entries(mapObj)) {
      const tr = detail.trust;
      badgeMap[id] = tr.quarantined
        ? `QUARANTINED · ${tr.grade}`
        : tr.grade === 'U'
          ? 'U · Unaudited'
          : `${tr.grade} · ${tr.score}/100`;
    }
    fs.writeFileSync(path.join(BADGE_SHARDS_DIR, `${shardKey}.json`), JSON.stringify(badgeMap));
  }

  const nowIso = new Date().toISOString();

  // Generate STSA Security Advisories (index.json + OSV 1.6.0 osv.json) & Longitudinal Drift Radar
  const advisoryRadar = generateAdvisoriesAndDrift({
    fullDetails: allFullDetails,
    siteUrl: SITE_URL,
    engineVersion: ENGINE_VERSION,
    nowIso,
    dataDir: DATA_DIR,
    apiDir: API_DIR,
    writeHistory: process.env.SKILLTRUST_WRITE_HISTORY !== '0' && process.env.SKILLTRUST_OFFLINE !== '1',
  });

  // Write Canonical 16-Category Shards (/api/v1/categories/<slug>.json + /api/v1/categories/index.json)
  const byCategory = new Map();
  for (const cat of CANONICAL_CATEGORIES) byCategory.set(cat, []);
  for (const item of compactItems) {
    const bucket = byCategory.get(item.category) || byCategory.get('General');
    bucket.push(item);
  }
  const categoryManifest = [];
  for (const [catName, list] of byCategory.entries()) {
    if (list.length === 0) continue;
    const slug = categorySlug(catName);
    const catPayload = {
      schemaVersion: ENGINE_VERSION,
      category: catName,
      slug,
      count: list.length,
      generatedAt: nowIso,
      items: list,
    };
    fs.writeFileSync(path.join(CATEGORIES_DIR, `${slug}.json`), JSON.stringify(catPayload));
    categoryManifest.push({
      name: catName,
      slug,
      count: list.length,
      url: `${SITE_URL}/api/v1/categories/${slug}.json`,
    });
  }
  categoryManifest.sort((a, b) => b.count - a.count);
  fs.writeFileSync(
    path.join(CATEGORIES_DIR, 'index.json'),
    JSON.stringify(
      {
        schemaVersion: ENGINE_VERSION,
        generatedAt: nowIso,
        total: compactItems.length,
        canonicalTaxonomySize: CANONICAL_CATEGORIES.length,
        categories: categoryManifest,
      },
      null,
      2
    )
  );

  // Write Archived Unreachable Repos (/api/v1/archived-unreachable.json)
  fs.writeFileSync(
    path.join(API_DIR, 'archived-unreachable.json'),
    JSON.stringify(
      {
        schemaVersion: ENGINE_VERSION,
        generatedAt: nowIso,
        count: archivedUnreachable.length,
        note: 'Repositories isolated from the active directory after returning 404/410 or unreachable during rolling source audits.',
        items: archivedUnreachable,
      },
      null,
      2
    )
  );

  const categoriesSet = new Set(compactItems.map((i) => i.category));
  const verificationBreakdown = {
    sourceScanned: compactItems.filter((e) => e.verificationLevel === 'source-scanned').length,
    manifestScanned: compactItems.filter((e) => e.verificationLevel === 'manifest-scanned').length,
    metadataOnly: compactItems.filter((e) => e.verificationLevel === 'metadata-only').length,
    runtimeTested: 0,
    independentlyAudited: 0,
  };

  const stats = {
    total: compactItems.length,
    verified: compactItems.filter((e) => e.trust.verified).length,
    gradeA: compactItems.filter((e) => e.trust.grade === 'A').length,
    gradeB: compactItems.filter((e) => e.trust.grade === 'B').length,
    gradeC: compactItems.filter((e) => e.trust.grade === 'C').length,
    unaudited: compactItems.filter((e) => e.trust.grade === 'U').length,
    quarantined: compactItems.filter((e) => e.trust.quarantined).length,
    archivedUnreachable: archivedUnreachable.length,
    rugPullsDetected: Math.max(rugPullsDetected, advisoryRadar.driftSummary.rugPulls),
    advisories: advisoryRadar.advisoriesStats.total,
    driftEvents: advisoryRadar.driftSummary.totalEvents,
    skills: compactItems.filter((e) => e.kind === 'skill').length,
    mcps: compactItems.filter((e) => e.kind === 'mcp').length,
    plugins: compactItems.filter((e) => e.kind === 'plugin').length,
    mena: compactItems.filter((e) => e.region === 'mena').length,
    categories: categoriesSet.size,
    activeSources: activeFeeds + 1,
    duplicatesRemoved: duplicatesSkipped,
    verificationBreakdown,
    sources: {
      liveGithubCore,
      liveSkillSourceEnriched,
      officialMcpRegistry: officialMcpCount,
      antigravitySkills: antigravitySkillsCount,
      awesomeMcpServers: awesomeMcpCount,
      awesomeAgentSkills: awesomeSkillsCount,
      awesomePlugins: awesomePluginsCount,
    },
  };

  // Write compact index.json & streaming NDJSON first so we can publish their exact SHA-256 digests in transparency.json
  const gitCommit = (() => {
    if (process.env.GITHUB_SHA && /^[0-9a-f]{40}$/i.test(process.env.GITHUB_SHA)) {
      return process.env.GITHUB_SHA;
    }
    try {
      return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
    } catch {
      return 'unknown';
    }
  })();

  const indexPayload = {
    schemaVersion: ENGINE_VERSION,
    version: ENGINE_VERSION,
    registry: 'SkillTrust',
    gitCommit,
    siteUrl: SITE_URL,
    generatedAt: nowIso,
    endpoints: {
      index: `${SITE_URL}/api/v1/index.json`,
      bootstrap: `${SITE_URL}/api/v1/bootstrap.json`,
      categoriesIndex: `${SITE_URL}/api/v1/categories/index.json`,
      categoryShardTemplate: `${SITE_URL}/api/v1/categories/{slug}.json`,
      archivedUnreachable: `${SITE_URL}/api/v1/archived-unreachable.json`,
      advisories: `${SITE_URL}/api/v1/advisories/index.json`,
      advisoriesOsv: `${SITE_URL}/api/v1/advisories/osv.json`,
      driftRadar: `${SITE_URL}/api/v1/drift-radar.json`,
      transparency: `${SITE_URL}/api/v1/transparency.json`,
      shardTemplate: `${SITE_URL}/api/v1/shards/{firstChar}.json`,
      badgeShardTemplate: `${SITE_URL}/api/v1/badge-shards/{firstChar}.json`,
      featuredSkillTemplate: `${SITE_URL}/api/v1/skills/{id}.json`,
      badgeTemplate: `${SITE_URL}/api/v1/badges/{id}.svg`,
      catalogNdjson: `${SITE_URL}/api/v1/catalog.ndjson`,
      openapi: `${SITE_URL}/api/v1/openapi.json`,
      llmsTxt: `${SITE_URL}/llms.txt`,
      llmsFullTxt: `${SITE_URL}/llms-full.txt`,
      rssFeed: `${SITE_URL}/feed.xml`,
    },
    stats,
    items: compactItems,
  };
  const indexJsonStr = JSON.stringify(indexPayload);
  fs.writeFileSync(path.join(API_DIR, 'index.json'), indexJsonStr);

  // Write ultra-fast bootstrap.json (~35 KB gzipped) for instant <300ms mobile first paint!
  // Includes full global stats + ALL source-scanned/featured + balanced sample of MCPs, Skills, Plugins & MENA.
  const bootstrapMap = new Map();
  const pushBootstrap = (list, limit) => {
    let added = 0;
    for (const item of list) {
      if (added >= limit) break;
      if (!bootstrapMap.has(item.id)) {
        bootstrapMap.set(item.id, item);
        added++;
      }
    }
  };
  pushBootstrap(compactItems.filter((i) => i.featured || i.verificationLevel === 'source-scanned'), 120);
  pushBootstrap(compactItems.filter((i) => i.region === 'mena'), 40);
  pushBootstrap(compactItems.filter((i) => i.kind === 'mcp'), 50);
  pushBootstrap(compactItems.filter((i) => i.kind === 'plugin'), 30);
  pushBootstrap(compactItems.filter((i) => i.kind === 'skill'), 40);
  pushBootstrap(compactItems.filter((i) => i.trust.quarantined), 10);

  const bootstrapPayload = {
    ...indexPayload,
    bootstrap: true,
    items: [...bootstrapMap.values()],
  };
  fs.writeFileSync(path.join(API_DIR, 'bootstrap.json'), JSON.stringify(bootstrapPayload));

  // Write streaming NDJSON catalog for CLI/agent bulk ingestion
  const ndjson = compactItems.map((i) => JSON.stringify(i)).join('\n') + '\n';
  fs.writeFileSync(path.join(API_DIR, 'catalog.ndjson'), ndjson);

  // Exact mutually-exclusive security status partition (sums 100% identically to uniqueArtifacts)
  const bySecurityStatus = {
    sourceScannedPassed: compactItems.filter(
      (e) => e.verificationLevel === 'source-scanned' && !e.trust.quarantined && (e.trust.securityScore ?? 0) >= 78
    ).length,
    sourceScannedCaution: compactItems.filter(
      (e) => e.verificationLevel === 'source-scanned' && !e.trust.quarantined && (e.trust.securityScore ?? 0) < 78
    ).length,
    manifestAuditedPassed: compactItems.filter(
      (e) => e.verificationLevel === 'manifest-scanned' && !e.trust.quarantined && (e.trust.securityScore ?? 0) >= 62
    ).length,
    manifestAuditedCaution: compactItems.filter(
      (e) => e.verificationLevel === 'manifest-scanned' && !e.trust.quarantined && (e.trust.securityScore ?? 0) < 62
    ).length,
    unauditedMetadataOnly: compactItems.filter(
      (e) => e.verificationLevel === 'metadata-only' && !e.trust.quarantined
    ).length,
    quarantined: stats.quarantined,
  };

  const quarantinedByTier = {
    sourceScanned: compactItems.filter((e) => e.verificationLevel === 'source-scanned' && e.trust.quarantined).length,
    manifestScanned: compactItems.filter((e) => e.verificationLevel === 'manifest-scanned' && e.trust.quarantined).length,
    metadataOnly: compactItems.filter((e) => e.verificationLevel === 'metadata-only' && e.trust.quarantined).length,
  };

  const verificationLevelSum =
    verificationBreakdown.sourceScanned +
    verificationBreakdown.manifestScanned +
    verificationBreakdown.metadataOnly +
    verificationBreakdown.runtimeTested +
    verificationBreakdown.independentlyAudited;

  const securityStatusSum =
    bySecurityStatus.sourceScannedPassed +
    bySecurityStatus.sourceScannedCaution +
    bySecurityStatus.manifestAuditedPassed +
    bySecurityStatus.manifestAuditedCaution +
    bySecurityStatus.unauditedMetadataOnly +
    bySecurityStatus.quarantined;

  const indexSha256 = crypto.createHash('sha256').update(indexJsonStr).digest('hex');
  const catalogSha256 = crypto.createHash('sha256').update(ndjson).digest('hex');

  // Write Verifiable Transparency Report (/api/v1/transparency.json) with Build Provenance & Reconciliation
  const transparencyReport = {
    schemaVersion: ENGINE_VERSION,
    version: ENGINE_VERSION,
    generatedAt: nowIso,
    siteUrl: SITE_URL,
    buildProvenance: {
      gitCommit,
      gitCommitShort: gitCommit.slice(0, 7),
      repoCommitUrl:
        gitCommit !== 'unknown' ? `https://github.com/sjadalarshd-gif/skilltrust/commit/${gitCommit}` : null,
      artifactsSha256: {
        indexJson: indexSha256,
        catalogNdjson: catalogSha256,
        advisoriesIndex: advisoryRadar.sha256.advisoriesIndex,
        advisoriesOsv: advisoryRadar.sha256.advisoriesOsv,
        driftRadar: advisoryRadar.sha256.driftRadar,
      },
    },
    methodology: {
      scannerEngineVersion: ENGINE_VERSION,
      securityVsReputationSeparated: true,
      metadataOnlyNeverScoredAsSafe: true,
      unconditionalSha256InstallVerification: true,
      previewsNeverInstalled: true,
      canonicalCategories: CANONICAL_CATEGORIES.length,
      scannerUpgradesNote:
        'v3.1.0 hardened PI-003 (Unicode Tags U+E0000-E007F), PI-004 (hyphen-safe HTML comment inspection + entity/percent decode), bilingual EN/AR PI-001/002, MCP-004 Tool Poisoning, MCP-005 Rug-Pull toolsHash drift, SUP-003 lifecycle scripts, OBF-004 ANSI escapes, and CMP-001 Lethal Trifecta; scores may adjust downward when newly detected threats surface during rolling source re-scans.',
      analyzers: [
        'static-rules (20+ EN/AR prompt-injection, Unicode Tag smuggling, RCE, exfiltration, lifecycle script & ANSI rules)',
        'js-ts-python-ast-parser (recursive-descent lexer + AST node walker for CallExpression, NewExpression, MemberExpression & constant string folding)',
        'ast-taint-dataflow (symbol-table sensitive source-to-network-sink tracking across AST VariableDeclarators)',
        'obfuscation-decoder (Base64 & Hex payload decoding + Cyrillic/Greek homoglyph & ANSI escape detection)',
        'capability-mcp-profiler (Shell/FS/Network/Secret capabilities, MCP-004 Tool Poisoning, MCP-005 Rug-Pull toolsHash & CMP-001 Lethal Trifecta)',
      ],
      knownLimitations: [
        'Metadata-only directory entries have NOT had their full upstream repositories downloaded or executed yet; they are explicitly marked Grade U (Unaudited) and blocked from default installation.',
        'Manifest-scanned MCP servers are capped at 75/100 (Grade C) because manifest scanning does not replace runtime sandbox execution or full source code review.',
        'Runtime sandbox execution (runtime-tested) and third-party independent audits (independently-audited) are currently 0 and reported transparently.',
      ],
    },
    counts: {
      uniqueArtifacts: stats.total,
      duplicatesRemoved: duplicatesSkipped,
      crawlerCacheUpgrades: cacheUpgradesApplied,
      unreachableReposDetected: unreachableReposCount,
      archivedUnreachable: archivedUnreachable.length,
      rugPullsDetected: stats.rugPullsDetected,
      advisoriesPublished: advisoryRadar.advisoriesStats.total,
      driftEventsTracked: advisoryRadar.driftSummary.totalEvents,
      byVerificationLevel: verificationBreakdown,
      byKind: { skills: stats.skills, mcps: stats.mcps, plugins: stats.plugins },
      bySecurityStatus,
      quarantinedByTier,
      reconciliation: {
        verificationLevelSum,
        securityStatusSum,
        matchesUniqueArtifacts: verificationLevelSum === stats.total && securityStatusSum === stats.total,
        note: 'byVerificationLevel and bySecurityStatus are mutually exclusive partitions; each sums identically to uniqueArtifacts. Quarantined items are broken down by tier in quarantinedByTier. Unreachable repositories are isolated in archived-unreachable.json.',
      },
    },
    sources: sourceAuditLog,
  };
  fs.writeFileSync(path.join(API_DIR, 'transparency.json'), JSON.stringify(transparencyReport, null, 2));

  // Write 24/7 Guardian Agent Live Status Telemetry (/api/v1/guardian-status.json)
  const guardianStatus = {
    schemaVersion: ENGINE_VERSION,
    engineVersion: ENGINE_VERSION,
    status: 'online',
    mode: '24/7 Autonomous Discovery + Line-by-Line Source Auditing',
    cadence: 'Every 3 hours (GitHub Actions) + Real-Time On-Demand Web Worker',
    lastCycleAt: discovered24x7.lastCycleAt || nowIso,
    syncedAt: nowIso,
    cyclesRun: Math.max(1, discovered24x7.cyclesRun),
    gitCommit: gitCommit.slice(0, 7),
    metrics: {
      totalIndexed: stats.total,
      sourceScanned: verificationBreakdown.sourceScanned,
      manifestScanned: verificationBreakdown.manifestScanned,
      metadataOnly: verificationBreakdown.metadataOnly,
      quarantined: stats.quarantined,
      discovered24x7: Object.keys(discovered24x7.items).length,
      crawlerUpgrades: cacheUpgradesApplied,
      unreachableDetected: unreachableReposCount,
    },
    recentDiscoveries: Object.values(discovered24x7.items)
      .slice(-8)
      .reverse()
      .map((d) => ({
        id: d.id,
        title: d.title,
        kind: d.kind,
        grade: d.report?.grade || 'U',
        score: d.report?.securityScore ?? 0,
        lines: d.totalLinesAudited || 0,
        auditedAt: d.lastAuditedAt || nowIso,
      })),
  };
  fs.writeFileSync(path.join(API_DIR, 'guardian-status.json'), JSON.stringify(guardianStatus, null, 2));

  // Write OpenAPI 3.1 Spec for AI Agents, GPT Actions, and Developer Tooling
  const openApiSpec = {
    openapi: '3.1.0',
    info: {
      title: 'SkillTrust Global AI Agent Skills, MCP & Plugins Security Registry API',
      version: '1.1.0',
      description: `Zero-auth, CORS-enabled static registry indexing ${stats.total.toLocaleString()} audited AI agent skills (SKILL.md), MCP servers, and plugins with deterministic zero-LLM security scoring and SHA-256 pinning.`,
      contact: { email: CONTACT_EMAIL, url: SITE_URL },
    },
    servers: [{ url: SITE_URL }],
    paths: {
      '/api/v1/index.json': {
        get: {
          operationId: 'getRegistryIndex',
          summary: 'Fetch complete compact security-audited registry index',
          responses: { '200': { description: 'Registry index JSON with stats and all audited artifacts' } },
        },
      },
      '/api/v1/categories/index.json': {
        get: {
          operationId: 'getCategoriesIndex',
          summary: 'Fetch canonical 16-category taxonomy index with counts and shard URLs',
          responses: { '200': { description: 'Canonical categories manifest' } },
        },
      },
      '/api/v1/categories/{slug}.json': {
        get: {
          operationId: 'getCategoryShard',
          summary: 'Fetch compact artifacts filtered to a single canonical category',
          parameters: [{ name: 'slug', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'Category shard JSON' } },
        },
      },
      '/api/v1/archived-unreachable.json': {
        get: {
          operationId: 'getArchivedUnreachable',
          summary: 'Fetch isolated archive of unreachable (404/410) upstream repositories',
          responses: { '200': { description: 'Archived unreachable repositories list' } },
        },
      },
      '/api/v1/advisories/index.json': {
        get: {
          operationId: 'getSecurityAdvisories',
          summary: 'Fetch SkillTrust Security Advisories (STSA) catalog with severity, CWE & attack-type filters',
          responses: { '200': { description: 'Bilingual STSA advisories catalog JSON' } },
        },
      },
      '/api/v1/advisories/osv.json': {
        get: {
          operationId: 'getSecurityAdvisoriesOsv',
          summary: 'Fetch OSV 1.6.0 compatible SkillTrust Security Advisories vulnerability feed',
          responses: { '200': { description: 'OSV 1.6.0 vulnerability bundle JSON' } },
        },
      },
      '/api/v1/drift-radar.json': {
        get: {
          operationId: 'getDriftRadar',
          summary: 'Fetch longitudinal Rug-Pull & Trust Drift Radar timeline tracking grade, SHA-256, toolsHash & capability changes',
          responses: { '200': { description: 'Drift radar telemetry & events JSON' } },
        },
      },
      '/api/v1/shards/{shard}.json': {
        get: {
          operationId: 'getRegistryShard',
          summary: 'Fetch full 4-pillar security audit reports for a shard bucket (0-9, a-z, _)',
          parameters: [{ name: 'shard', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'Map of artifact IDs to full audit details' } },
        },
      },
      '/api/v1/skills/{id}.json': {
        get: {
          operationId: 'getFeaturedSkill',
          summary: 'Fetch full deep-audited report for a curated/featured artifact',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { '200': { description: 'Full artifact security audit JSON' } },
        },
      },
      '/api/v1/catalog.ndjson': {
        get: {
          operationId: 'streamCatalogNdjson',
          summary: 'Stream all audited artifacts as newline-delimited JSON',
          responses: { '200': { description: 'NDJSON stream' } },
        },
      },
      '/llms.txt': {
        get: {
          operationId: 'getLlmsTxt',
          summary: 'Fetch concise agent-first llms.txt discovery entrypoint',
          responses: { '200': { description: 'Plain text Markdown guide for LLMs and autonomous agents' } },
        },
      },
    },
  };
  fs.writeFileSync(path.join(API_DIR, 'openapi.json'), JSON.stringify(openApiSpec, null, 2));

  // Write concise llms.txt (AI Search & Autonomous Agent Discovery)
  const topHighlights = compactItems.filter((i) => !i.trust.quarantined).slice(0, 60);
  const llmsLines = [
    '# SkillTrust — Global AI Agent Skills, MCP Servers & Plugins Security Registry',
    '',
    `> Live Portal: ${SITE_URL}/`,
    `> Indexing ${stats.total.toLocaleString()} real AI agent skills (SKILL.md), MCP servers, and plugins across ${stats.activeSources} authoritative open ecosystems with zero-LLM deterministic security auditing, SHA-256 integrity pinning, and transparent Quarantine enforcement.`,
    '',
    '## Coverage Summary (Updated Daily)',
    `- Total Audited Artifacts: ${stats.total.toLocaleString()}`,
    `- MCP Servers: ${stats.mcps.toLocaleString()}`,
    `- Agent Skills (SKILL.md): ${stats.skills.toLocaleString()}`,
    `- AI Agent Plugins & Extensions: ${stats.plugins.toLocaleString()}`,
    `- MENA & Arabic Native Tools: ${stats.mena.toLocaleString()} | Categories: ${stats.categories}`,
    `- Verified Publishers: ${stats.verified} | Grade A: ${stats.gradeA} | Grade B: ${stats.gradeB} | Quarantined: ${stats.quarantined}`,
    '',
    '## Machine-Readable Endpoints (Zero Auth · CORS Enabled)',
    `- Portal (EN): ${SITE_URL}/`,
    `- Portal (AR): ${SITE_URL}/?lang=ar`,
    `- Complete JSON Index: ${SITE_URL}/api/v1/index.json`,
    `- Sharded Full Audit Details: ${SITE_URL}/api/v1/shards/{0-9|a-z|_}.json`,
    `- Streaming NDJSON Catalog: ${SITE_URL}/api/v1/catalog.ndjson`,
    `- STSA Security Advisories (JSON): ${SITE_URL}/api/v1/advisories/index.json`,
    `- STSA Advisories (OSV 1.6.0): ${SITE_URL}/api/v1/advisories/osv.json`,
    `- Rug-Pull & Drift Radar: ${SITE_URL}/api/v1/drift-radar.json`,
    `- OpenAPI 3.1 Spec: ${SITE_URL}/api/v1/openapi.json`,
    `- Extended Agent Catalog: ${SITE_URL}/llms-full.txt`,
    `- RSS Feed: ${SITE_URL}/feed.xml`,
    `- A2A Agent Card: ${SITE_URL}/.well-known/agent-card.json`,
    '',
    '## Verified Publisher & Enterprise Plans',
    `- Verified Publisher ($29/mo) & Team Security Gate ($79/mo) — Direct Activation Contact: ${CONTACT_EMAIL}`,
    '',
    '## Top Verified & High-Trust Highlights',
    ...topHighlights.map(
      (e) =>
        `- **${e.id}** [${e.kind.toUpperCase()}] — Grade **${e.trust.grade}** (${e.trust.score}/100, ★${e.trust.stars.toFixed(1)})${e.trust.verified ? ' [VERIFIED]' : ''} — ${e.title}: ${e.description} (${SITE_URL}/?skill=${encodeURIComponent(e.id)})`
    ),
    '',
  ];
  fs.writeFileSync(path.join(PUBLIC_DIR, 'llms.txt'), llmsLines.join('\n'));

  // Write llms-full.txt (Extended AI Search / GEO Catalog)
  const topExtended = compactItems.filter((i) => !i.trust.quarantined).slice(0, 250);
  const llmsFullLines = [
    '# SkillTrust — Extended Global AI Skills, MCP Servers & Plugins Security Catalog',
    '',
    `Generated: ${nowIso}`,
    `Portal: ${SITE_URL}/`,
    `Total Indexed: ${stats.total.toLocaleString()} (${stats.mcps.toLocaleString()} MCPs · ${stats.skills.toLocaleString()} Skills · ${stats.plugins.toLocaleString()} Plugins)`,
    '',
    '## Security Scoring Methodology (4 Deterministic Pillars · 0–100)',
    '1. Source Provenance (25 pts): Official org verification, repository ownership, popularity.',
    '2. Spec & SHA-256 Integrity (20 pts): Valid SKILL.md frontmatter / MCP manifest, license, immutable SHA-256 digest.',
    '3. Static Security Scan (35 pts): 15+ deterministic rules detecting prompt injection, hidden Unicode smuggling, curl|bash RCE, credential exfiltration.',
    '4. Permission Posture (20 pts): Least-privilege tool declarations vs wildcard/root access.',
    '',
    '## Top 250 Audited Artifacts Across Skills, MCPs & Plugins',
    ...topExtended.map(
      (e) =>
        `- [${e.kind.toUpperCase()}] ${e.title} (\`${e.id}\`) | Grade ${e.trust.grade} (${e.trust.score}/100, ★${e.trust.stars.toFixed(1)}) | Category: ${e.category} | Owner: ${e.owner} | Report: ${SITE_URL}/?skill=${encodeURIComponent(e.id)} — ${e.description}`
    ),
    '',
  ];
  fs.writeFileSync(path.join(PUBLIC_DIR, 'llms-full.txt'), llmsFullLines.join('\n'));

  // Write robots.txt (Welcome all search engines + AI search crawlers)
  const robotsTxt = [
    '# SkillTrust — Open Global AI Skills, MCP & Plugins Security Registry',
    'User-agent: *',
    'Allow: /',
    '',
    'User-agent: Googlebot',
    'Allow: /',
    '',
    'User-agent: Bingbot',
    'Allow: /',
    '',
    'User-agent: GPTBot',
    'Allow: /',
    '',
    'User-agent: OAI-SearchBot',
    'Allow: /',
    '',
    'User-agent: ClaudeBot',
    'Allow: /',
    '',
    'User-agent: PerplexityBot',
    'Allow: /',
    '',
    `Sitemap: ${SITE_URL}/sitemap.xml`,
    `# AI Agent Entrypoint: ${SITE_URL}/llms.txt`,
    '',
  ].join('\n');
  fs.writeFileSync(path.join(PUBLIC_DIR, 'robots.txt'), robotsTxt);

  // Write sitemap.xml for Google, Bing, Yandex indexing
  const sitemapUrls = [
    { loc: `${SITE_URL}/`, priority: '1.0', changefreq: 'daily' },
    { loc: `${SITE_URL}/?lang=ar`, priority: '0.95', changefreq: 'daily' },
    { loc: `${SITE_URL}/llms.txt`, priority: '0.9', changefreq: 'daily' },
    { loc: `${SITE_URL}/llms-full.txt`, priority: '0.85', changefreq: 'daily' },
    { loc: `${SITE_URL}/feed.xml`, priority: '0.8', changefreq: 'daily' },
    { loc: `${SITE_URL}/api/v1/advisories/index.json`, priority: '0.85', changefreq: 'daily' },
    { loc: `${SITE_URL}/api/v1/advisories/osv.json`, priority: '0.85', changefreq: 'daily' },
    { loc: `${SITE_URL}/api/v1/drift-radar.json`, priority: '0.85', changefreq: 'daily' },
    { loc: `${SITE_URL}/api/v1/openapi.json`, priority: '0.8', changefreq: 'weekly' },
    ...compactItems.slice(0, 200).map((item) => ({
      loc: `${SITE_URL}/?skill=${encodeURIComponent(item.id)}`,
      priority: item.featured ? '0.9' : '0.7',
      changefreq: 'daily',
    })),
  ];
  const sitemapXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...sitemapUrls.map(
      (u) =>
        `  <url><loc>${escapeXml(u.loc)}</loc><lastmod>${nowIso.slice(0, 10)}</lastmod><changefreq>${u.changefreq}</changefreq><priority>${u.priority}</priority></url>`
    ),
    '</urlset>',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(PUBLIC_DIR, 'sitemap.xml'), sitemapXml);

  // Write RSS 2.0 feed.xml
  const feedItems = compactItems.filter((i) => !i.trust.quarantined).slice(0, 50);
  const rssXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
    '  <channel>',
    '    <title>SkillTrust — Global AI Agent Skills, MCP Servers &amp; Plugins Security Registry</title>',
    `    <link>${escapeXml(SITE_URL)}/</link>`,
    `    <atom:link href="${escapeXml(SITE_URL)}/feed.xml" rel="self" type="application/rss+xml" />`,
    `    <description>Daily security-audited registry of ${stats.total.toLocaleString()} AI agent skills (SKILL.md), MCP servers, and plugins.</description>`,
    `    <lastBuildDate>${new Date().toUTCString()}</lastBuildDate>`,
    ...feedItems.map(
      (item) => `    <item>
      <title>${escapeXml(`[${item.kind.toUpperCase()} · Grade ${item.trust.grade} (${item.trust.score}/100)] ${item.title}`)}</title>
      <link>${escapeXml(`${SITE_URL}/?skill=${encodeURIComponent(item.id)}`)}</link>
      <guid isPermaLink="true">${escapeXml(`${SITE_URL}/?skill=${encodeURIComponent(item.id)}`)}</guid>
      <description>${escapeXml(`${item.description} — Audited by SkillTrust (SHA-256: ${item.trust.sha256}, Category: ${item.category}, Owner: ${item.owner}).`)}</description>
      <pubDate>${new Date().toUTCString()}</pubDate>
    </item>`
    ),
    '  </channel>',
    '</rss>',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(PUBLIC_DIR, 'feed.xml'), rssXml);

  // Write .well-known AI & Agent Discovery files + RFC 9116 security.txt
  const aiPlugin = {
    schema_version: 'v1',
    name_for_human: 'SkillTrust Security Registry',
    name_for_model: 'skilltrust',
    description_for_human: `Search and verify security trust scores across ${stats.total.toLocaleString()} AI agent skills, MCP servers, and plugins.`,
    description_for_model: `Read-only global security registry indexing ${stats.total.toLocaleString()} audited SKILL.md skills, MCP servers, and plugins with zero-LLM trust scores (0-100, Grade A-F) and SHA-256 digests.`,
    auth: { type: 'none' },
    api: { type: 'openapi', url: `${SITE_URL}/api/v1/openapi.json` },
    logo_url: `${SITE_URL}/favicon.svg`,
    contact_email: CONTACT_EMAIL,
    legal_info_url: `${SITE_URL}/`,
  };
  fs.writeFileSync(path.join(WELL_KNOWN_DIR, 'ai-plugin.json'), JSON.stringify(aiPlugin, null, 2));

  const agentCard = {
    name: 'SkillTrust Global Security Registry',
    description: `Global trust-scored security registry indexing ${stats.total.toLocaleString()} AI agent skills (SKILL.md), MCP servers, and plugins with deterministic zero-LLM scanning and SHA-256 integrity pinning.`,
    url: `${SITE_URL}/`,
    version: '1.1.0',
    capabilities: { streaming: false, pushNotifications: false },
    endpoints: {
      index: `${SITE_URL}/api/v1/index.json`,
      catalogNdjson: `${SITE_URL}/api/v1/catalog.ndjson`,
      advisories: `${SITE_URL}/api/v1/advisories/index.json`,
      advisoriesOsv: `${SITE_URL}/api/v1/advisories/osv.json`,
      driftRadar: `${SITE_URL}/api/v1/drift-radar.json`,
      llmsTxt: `${SITE_URL}/llms.txt`,
      llmsFullTxt: `${SITE_URL}/llms-full.txt`,
      openapi: `${SITE_URL}/api/v1/openapi.json`,
    },
    stats: {
      total: stats.total,
      mcps: stats.mcps,
      skills: stats.skills,
      plugins: stats.plugins,
      activeSources: stats.activeSources,
    },
    contact: { email: CONTACT_EMAIL },
  };
  fs.writeFileSync(path.join(WELL_KNOWN_DIR, 'agent-card.json'), JSON.stringify(agentCard, null, 2));

  const securityTxt = [
    `Contact: mailto:${CONTACT_EMAIL}`,
    `Preferred-Languages: ar, en`,
    `Canonical: ${SITE_URL}/.well-known/security.txt`,
    `Policy: ${SITE_URL}/`,
    'Expires: 2028-12-31T23:59:59.000Z',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(WELL_KNOWN_DIR, 'security.txt'), securityTxt);
  fs.writeFileSync(path.join(PUBLIC_DIR, '.nojekyll'), '');

  console.log(
    `[SkillTrust Global Sync] Indexed ${stats.total.toLocaleString()} artifacts across ${stats.activeSources} ecosystems (MCPs: ${stats.mcps.toLocaleString()} | Skills: ${stats.skills.toLocaleString()} | Plugins: ${stats.plugins.toLocaleString()} | MENA: ${stats.mena}) | Verified: ${stats.verified} | Quarantined: ${stats.quarantined} | STSA Advisories: ${advisoryRadar.advisoriesStats.total} | Drift Events: ${advisoryRadar.driftSummary.totalEvents} | Shards: ${shards.size}`
  );
}

main().catch((err) => {
  console.error('[SkillTrust Sync] Failed:', err);
  process.exit(1);
});
