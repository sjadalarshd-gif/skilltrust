# SkillTrust — Global AI Agent Skills & MCP Security Registry

Zero-LLM deterministic security auditing, SHA-256 integrity pinning, and trust scoring (`0–100`, Grade `A–F`, `1–5★`) for **`SKILL.md`** (`agentskills.io`), **MCP servers**, and **AI agent plugins**.

Designed for **100% free static edge hosting** (Cloudflare Pages, Vercel, or GitHub Pages) with zero server or LLM API bills.

## Architecture

- **`packages/scanner`** — Isomorphic TypeScript security engine (15+ static rules for prompt injection, invisible Unicode smuggling, command execution, secret exfiltration, and permission scoping + pure-TS SHA-256 + SVG badge renderer).
- **`scripts/sync-registry.mjs`** — Automated GitHub indexer & static generator creating `/api/v1/index.json`, `/api/v1/skills/<id>.json`, `/api/v1/badges/<id>.svg`, `/llms.txt`, and `/llms-full.txt`.
- **`packages/cli`** — `skilltrust` terminal CLI (`search`, `inspect`, `scan`, `install`, `badge`) with `--json` output and SHA-256 lockfile verification.
- **`packages/mcp`** — Zero-dependency stdio MCP server exposing `search_skills`, `inspect_skill_trust`, `scan_skill_content`, and `verify_skill_hash` directly to AI agents (`agy`, Claude Code, Cursor, Codex).
- **`apps/web`** — Bilingual (`EN` LTR + `AR` RTL) dark developer portal with Registry Explorer, 4-Pillar Security Audit Inspector, Client-Side Live Security Scanner, Agent/CLI Docs, and Pro/Teams Plans.

## Quick Start

```bash
npm install
npm run build   # Builds scanner, syncs & scans registry, builds web app
npm test        # Runs scanner + CLI + MCP test suites
```

## CLI Usage

```bash
node packages/cli/bin/skilltrust.mjs search pdf --json
node packages/cli/bin/skilltrust.mjs inspect anthropics-pdf-processing
node packages/cli/bin/skilltrust.mjs scan ./SKILL.md --fail-below 80
node packages/cli/bin/skilltrust.mjs install mena-arabic-rtl-ui --target ~/.agents/skills
```

## Free Deployment (0$/month)

### Option A: Cloudflare Pages (Recommended — Unlimited Bandwidth)
1. Push this repo to GitHub.
2. Connect repo in **Cloudflare Pages**:
   - **Build command:** `npm run build`
   - **Build output directory:** `apps/web/dist`
   - **Node version:** `22` (`NODE_VERSION=22`)
3. `_headers` and `_redirects` are already preconfigured in `apps/web/public/`.

### Option B: Vercel
- Push to GitHub and import into Vercel — `vercel.json` is already preconfigured.
