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

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  renderTrustBadgeSvg,
  scanArtifact,
  shardKeyForId,
} from '../packages/scanner/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'apps', 'web', 'public');
const API_DIR = path.join(PUBLIC_DIR, 'api', 'v1');
const SKILLS_DIR = path.join(API_DIR, 'skills');
const SHARDS_DIR = path.join(API_DIR, 'shards');
const BADGES_DIR = path.join(API_DIR, 'badges');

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

function normalizeCategory(raw) {
  const s = cleanText(raw)
    .replace(/[\p{Emoji_Presentation}\p{Extended_Pictographic}]/gu, '')
    .trim();
  if (!s) return 'General';
  if (/data|sql|db|postgres|mongo|redis/i.test(s)) return 'Databases';
  if (/cloud|devops|docker|kuber|infra|deploy|aws|azure|gcp/i.test(s)) return 'Cloud & DevOps';
  if (/secur|auth|audit|crypto|privac/i.test(s)) return 'Security';
  if (/browser|web|scrap|search|fetch|crawl/i.test(s)) return 'Web & Browser';
  if (/code|dev|git|ide|terminal|shell|test|qa/i.test(s)) return 'Developer Tools';
  if (/pay|fin|bank|commerce|shop|stripe/i.test(s)) return 'Payments & Commerce';
  if (/comm|chat|slack|discord|mail|telegram|whatsapp/i.test(s)) return 'Communication';
  if (/file|doc|pdf|note|knowledge|memory/i.test(s)) return 'Documents';
  if (/design|ui|ux|art|image|video|audio|media/i.test(s)) return 'UI / UX & Media';
  if (/ai|agent|llm|ml|research/i.test(s)) return 'AI & Agents';
  return s.slice(0, 28);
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

/**
 * 1. Fetch from Official MCP Registry API (paginated cursor)
 */
async function fetchOfficialMcpRegistry(maxPages = 10) {
  const results = [];
  let cursor = '';
  for (let page = 0; page < maxPages; page++) {
    const url = `https://registry.modelcontextprotocol.io/v0.1/servers?limit=100${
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
        region: 'global',
        tags: ['mcp', 'official-registry', ...slugify(srv.name).split('-').slice(0, 3)].filter(Boolean),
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
 * 2. Parse Markdown Awesome Lists (punkpeye/awesome-mcp-servers & heilcheng/awesome-agent-skills)
 */
async function fetchAwesomeMarkdown(rawUrl, kind, sourceTag) {
  const md = await tryFetchText(rawUrl, 10000);
  if (!md) return [];

  const results = [];
  let currentCategory = 'General';
  const lines = md.split('\n');

  for (const line of lines) {
    const hMatch = line.match(/^#{2,3}\s+(.+)$/);
    if (hMatch) {
      const cat = normalizeCategory(hMatch[1]);
      if (!/table of contents|contributing|license|sponsor|about|what is/i.test(cat)) {
        currentCategory = cat;
      }
      continue;
    }

    // Match markdown list items pointing to a GitHub repo
    const itemMatch = line.match(
      /^[-*]\s+(?:\*\*)?\[([^\]]{2,100})\]\((https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:[^)]*))\)(?:\*\*)?(.*)$/
    );
    if (!itemMatch) continue;

    const rawTitle = cleanText(itemMatch[1]);
    const fullUrl = itemMatch[2];
    const owner = itemMatch[3];
    const repo = itemMatch[4].replace(/\.git$/, '');
    let desc = cleanText(itemMatch[5].replace(/^[\s:–—-]+/, ''));

    if (!owner || !repo || owner.toLowerCase() === 'sponsors') continue;
    if (desc.length < 10) {
      desc = `${kind === 'skill' ? 'Agent Skill' : 'MCP Server'} from ${owner}/${repo} in ${currentCategory}.`;
    }

    const prefix = kind === 'skill' ? 'skill' : 'mcp';
    const id = `${prefix}-${slugify(`${owner}-${repo}`)}`;
    if (!id || id.length < 6) continue;

    const syntheticDoc =
      kind === 'skill'
        ? `---\nname: ${slugify(repo) || 'agent-skill'}\ndescription: ${desc.slice(0, 320)}\n---\n\n# ${rawTitle}\n\nSource: ${fullUrl}\nCategory: ${currentCategory}\n`
        : JSON.stringify(
            {
              name: `${owner}/${repo}`,
              description: desc.slice(0, 320),
              repository: fullUrl,
              category: currentCategory,
              transport: 'stdio',
            },
            null,
            2
          );

    results.push({
      id,
      title: rawTitle.slice(0, 90),
      kind,
      category: currentCategory,
      region: /arab|mena|saudi|rtl|salla|zid|zatca|hijri/i.test(`${rawTitle} ${desc}`) ? 'mena' : 'global',
      tags: [kind, sourceTag, slugify(currentCategory)].filter(Boolean),
      owner,
      repo,
      repoUrl: fullUrl,
      path: kind === 'skill' ? 'SKILL.md' : 'README.md',
      license: '',
      stars: 0,
      auditDepth: 'metadata-index',
      compatibleAgents: ['Antigravity (agy)', 'Claude Code', 'Cursor', 'Codex CLI'],
      fetchMode: `live-${sourceTag}`,
      content: syntheticDoc,
    });
  }

  return results;
}

async function main() {
  // Clean previous outputs to ensure no stale files remain
  fs.rmSync(SKILLS_DIR, { recursive: true, force: true });
  fs.rmSync(SHARDS_DIR, { recursive: true, force: true });
  fs.rmSync(BADGES_DIR, { recursive: true, force: true });
  fs.mkdirSync(SKILLS_DIR, { recursive: true });
  fs.mkdirSync(SHARDS_DIR, { recursive: true });
  fs.mkdirSync(BADGES_DIR, { recursive: true });

  const byId = new Map();
  const seenRepos = new Set();
  const featuredIds = new Set();
  let liveGithubCore = 0;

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

    byId.set(item.id, { ...item, content, fetchMode, featured: true });
    featuredIds.add(item.id);
    seenRepos.add(`${item.owner.toLowerCase()}/${item.repo.toLowerCase()}`);
  }

  // Step 2: Live Global Ingestion (Official MCP Registry + Awesome MCP + Awesome Agent Skills)
  let officialMcpCount = 0;
  let awesomeMcpCount = 0;
  let awesomeSkillsCount = 0;

  if (process.env.SKILLTRUST_OFFLINE !== '1') {
    const [officialMcps, awesomeMcps, awesomeSkills] = await Promise.all([
      fetchOfficialMcpRegistry(10),
      fetchAwesomeMarkdown(
        'https://raw.githubusercontent.com/punkpeye/awesome-mcp-servers/main/README.md',
        'mcp',
        'awesome-mcp'
      ),
      fetchAwesomeMarkdown(
        'https://raw.githubusercontent.com/heilcheng/awesome-agent-skills/main/README.md',
        'skill',
        'awesome-skills'
      ),
    ]);

    for (const item of officialMcps) {
      if (!byId.has(item.id)) {
        byId.set(item.id, item);
        officialMcpCount++;
      }
    }

    for (const item of awesomeSkills) {
      const repoKey = `${item.owner.toLowerCase()}/${item.repo.toLowerCase()}`;
      if (!byId.has(item.id) && !seenRepos.has(repoKey)) {
        byId.set(item.id, item);
        seenRepos.add(repoKey);
        awesomeSkillsCount++;
      }
    }

    for (const item of awesomeMcps) {
      const repoKey = `${item.owner.toLowerCase()}/${item.repo.toLowerCase()}`;
      if (!byId.has(item.id) && !seenRepos.has(repoKey)) {
        byId.set(item.id, item);
        seenRepos.add(repoKey);
        awesomeMcpCount++;
      }
    }
  }

  // Step 3: Security-Scan EVERY artifact & Enforce Quarantine Policy
  const compactItems = [];
  const shards = new Map();

  for (const raw of byId.values()) {
    const report = scanArtifact({
      content: raw.content,
      kind: raw.kind,
      source: {
        owner: raw.owner,
        repo: raw.repo,
        url: raw.repoUrl,
        path: raw.path,
        stars: raw.stars,
        license: raw.license || undefined,
        auditDepth: raw.auditDepth || 'deep-source',
      },
    });

    const isQuarantined = report.quarantined;
    const installCmd = isQuarantined ? null : `npx skilltrust install ${raw.id}`;

    // Ultra-lean summary for fast index.json browsing across 5,000+ entries
    const compact = {
      id: raw.id,
      title: raw.title,
      titleAr: raw.titleAr || undefined,
      description: cleanText(report.parsed.description || raw.content.slice(0, 150)).slice(0, 145),
      kind: raw.kind,
      category: raw.category,
      region: raw.region,
      tags: (raw.tags || []).slice(0, 4),
      owner: raw.owner,
      repo: raw.repo,
      repoUrl: raw.repoUrl,
      license: raw.license || report.parsed.license || 'Unspecified',
      githubStars: raw.stars || 0,
      installCmd,
      auditDepth: raw.auditDepth || 'deep-source',
      featured: Boolean(raw.featured),
      trust: {
        score: report.score,
        grade: report.grade,
        stars: report.stars,
        verified: report.verified,
        quarantined: isQuarantined,
        sha256: report.sha256.slice(0, 16),
        summary: report.summary,
      },
      shard: shardKeyForId(raw.id),
    };

    compactItems.push(compact);

    // Full audit detail stored inside balanced 36-bucket shard (and individual file for featured items)
    // QUARANTINE POLICY: Withhold raw payload content while publishing full audit findings & trust score!
    const fullDetail = {
      ...compact,
      titleAr: raw.titleAr || raw.title,
      path: raw.path,
      fetchMode: raw.fetchMode,
      compatibleAgents: raw.compatibleAgents || ['Antigravity (agy)', 'Claude Code', 'Cursor'],
      trust: {
        ...compact.trust,
        sha256: report.sha256,
        pillars: report.pillars,
      },
      findings: report.findings,
      contentRedacted: isQuarantined,
      contentPreview: isQuarantined ? null : raw.content.slice(0, 4000),
      scannedAt: report.scannedAt,
    };

    const sk = compact.shard;
    if (!shards.has(sk)) shards.set(sk, {});
    shards.get(sk)[raw.id] = fullDetail;

    if (featuredIds.has(raw.id)) {
      fs.writeFileSync(path.join(SKILLS_DIR, `${raw.id}.json`), JSON.stringify(fullDetail, null, 2));
      const svg = renderTrustBadgeSvg(report.score, report.grade, report.stars, isQuarantined);
      fs.writeFileSync(path.join(BADGES_DIR, `${raw.id}.svg`), svg);
    }
  }

  // Sort: Featured & Verified Grade A first, then Trust Score desc, then GitHub Stars desc
  compactItems.sort(
    (a, b) =>
      Number(b.featured) - Number(a.featured) ||
      Number(b.trust.verified) - Number(a.trust.verified) ||
      b.trust.score - a.trust.score ||
      b.githubStars - a.githubStars
  );

  // Write 37 sharded JSON files
  for (const [shardKey, mapObj] of shards.entries()) {
    fs.writeFileSync(path.join(SHARDS_DIR, `${shardKey}.json`), JSON.stringify(mapObj));
  }

  // Compute global stats
  const categoriesSet = new Set(compactItems.map((i) => i.category));
  const stats = {
    total: compactItems.length,
    verified: compactItems.filter((e) => e.trust.verified).length,
    gradeA: compactItems.filter((e) => e.trust.grade === 'A').length,
    gradeB: compactItems.filter((e) => e.trust.grade === 'B').length,
    quarantined: compactItems.filter((e) => e.trust.quarantined).length,
    skills: compactItems.filter((e) => e.kind === 'skill').length,
    mcps: compactItems.filter((e) => e.kind === 'mcp').length,
    plugins: compactItems.filter((e) => e.kind === 'plugin').length,
    mena: compactItems.filter((e) => e.region === 'mena').length,
    categories: categoriesSet.size,
    sources: {
      liveGithubCore,
      officialMcpRegistry: officialMcpCount,
      awesomeMcpServers: awesomeMcpCount,
      awesomeAgentSkills: awesomeSkillsCount,
    },
  };

  // Write compact index.json
  const indexPayload = {
    schemaVersion: '1.0.0',
    registry: 'SkillTrust',
    generatedAt: new Date().toISOString(),
    endpoints: {
      index: '/api/v1/index.json',
      shardTemplate: '/api/v1/shards/{firstChar}.json',
      featuredSkillTemplate: '/api/v1/skills/{id}.json',
      badgeTemplate: '/api/v1/badges/{id}.svg',
      catalogNdjson: '/api/v1/catalog.ndjson',
      llmsTxt: '/llms.txt',
    },
    stats,
    items: compactItems,
  };
  fs.writeFileSync(path.join(API_DIR, 'index.json'), JSON.stringify(indexPayload));

  // Write streaming NDJSON catalog for CLI/agent bulk ingestion
  const ndjson = compactItems.map((i) => JSON.stringify(i)).join('\n') + '\n';
  fs.writeFileSync(path.join(API_DIR, 'catalog.ndjson'), ndjson);

  // Write concise agent-first llms.txt (top 60 verified/featured highlights + endpoint schema)
  const topHighlights = compactItems.filter((i) => !i.trust.quarantined).slice(0, 60);
  const llmsLines = [
    '# SkillTrust — Global AI Agent Skills & MCP Security Registry',
    '',
    `> Indexing ${stats.total.toLocaleString()} real AI agent skills (SKILL.md), MCP servers, and plugins with zero-LLM deterministic security auditing, SHA-256 integrity pinning, and transparent Quarantine enforcement.`,
    '',
    '## Security & Quarantine Policy',
    '- All skills, MCP servers, and plugins are welcomed and audited transparently.',
    '- Safe artifacts receive Grade A–C with verified trust stars and SHA-256 digests.',
    '- Dangerous artifacts (critical findings or score < 45) remain listed with Grade F/D and public security findings, while raw payload content and install commands are strictly WITHHELD (Quarantined).',
    '',
    '## Machine-Readable Endpoints',
    '- Complete JSON Index: `/api/v1/index.json`',
    '- Sharded Full Audit Details: `/api/v1/shards/{0-9|a-z|_}.json`',
    '- Streaming NDJSON Catalog: `/api/v1/catalog.ndjson`',
    '- Featured Badges: `/api/v1/badges/{id}.svg`',
    '',
    '## CLI & MCP Usage',
    '```bash',
    'skilltrust search <query> --min-score 80 --json',
    'skilltrust inspect <id> --json',
    'skilltrust scan ./SKILL.md --fail-below 78',
    'skilltrust install <id> --target ~/.agents/skills',
    '```',
    '',
    `## Registry Statistics`,
    `- Total Indexed: ${stats.total.toLocaleString()}`,
    `- MCP Servers: ${stats.mcps.toLocaleString()} | SKILL.md Skills: ${stats.skills.toLocaleString()} | Plugins: ${stats.plugins}`,
    `- Verified Publishers: ${stats.verified} | Grade A: ${stats.gradeA} | Quarantined: ${stats.quarantined}`,
    '',
    '## Top Verified & High-Trust Highlights',
    ...topHighlights.map(
      (e) =>
        `- **${e.id}** [${e.kind.toUpperCase()}] — Grade **${e.trust.grade}** (${e.trust.score}/100, ★${e.trust.stars.toFixed(1)})${e.trust.verified ? ' [VERIFIED]' : ''} — ${e.title}: ${e.description}`
    ),
    '',
  ];
  fs.writeFileSync(path.join(PUBLIC_DIR, 'llms.txt'), llmsLines.join('\n'));

  console.log(
    `[SkillTrust Global Sync] Indexed ${stats.total.toLocaleString()} artifacts (MCP Registry: ${officialMcpCount}, Awesome MCP: ${awesomeMcpCount}, Awesome Skills: ${awesomeSkillsCount}, Core: ${CORE_SOURCES.length}) | Verified: ${stats.verified} | Quarantined: ${stats.quarantined} | Shards: ${shards.size}`
  );
}

main().catch((err) => {
  console.error('[SkillTrust Sync] Failed:', err);
  process.exit(1);
});
