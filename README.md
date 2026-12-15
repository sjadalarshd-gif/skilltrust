<div align="center">

# SkillTrust

**Global AI Agent Skills (`SKILL.md`), MCP Servers & Plugins Security Registry**

Zero-LLM deterministic security auditing · SHA-256 integrity pinning · 24/7 Guardian Agent · SARIF 2.1.0 CI Security Gate

[![Live Portal](https://img.shields.io/badge/Live_Portal-sjadalarshd--gif.github.io%2Fskilltrust-10b981?style=for-the-badge)](https://sjadalarshd-gif.github.io/skilltrust/)
[![Version](https://img.shields.io/badge/Version-v3.1.0-0ea5e9?style=for-the-badge)](https://github.com/sjadalarshd-gif/skilltrust/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/sjadalarshd-gif/skilltrust/ci.yml?branch=main&label=CI&style=for-the-badge)](https://github.com/sjadalarshd-gif/skilltrust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](./package.json)

[Live Portal (EN)](https://sjadalarshd-gif.github.io/skilltrust/) · [البوابة الحية (عربي RTL)](https://sjadalarshd-gif.github.io/skilltrust/?lang=ar) · [Transparency Report](https://sjadalarshd-gif.github.io/skilltrust/api/v1/transparency.json) · [OpenAPI 3.1](https://sjadalarshd-gif.github.io/skilltrust/api/v1/openapi.json) · [`llms.txt`](https://sjadalarshd-gif.github.io/skilltrust/llms.txt)

</div>

---

## Why SkillTrust?

AI coding agents (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Codex CLI`, `Gemini CLI`) install third-party **`SKILL.md`** files, **MCP servers**, and plugins with broad access to local terminals, filesystems, and secrets. Traditional directories rank tools by GitHub stars—leaving developers exposed to **prompt injection**, **Unicode Tag ASCII smuggling**, **MCP Tool Poisoning**, **post-approval Rug-Pulls**, and **multi-line secret exfiltration**.

**SkillTrust** solves this with **zero server costs and zero LLM calls**:

- **28,000+ Unique Artifacts Indexed** across **23 open ecosystems** (Official MCP Registry, Anthropic Skills, Antigravity Skills, Awesome MCP/Skills/Plugins, and native MENA/Arabic tools).
- **Strict Separation of Security vs. Reputation:** A verified organization's star count NEVER boosts its technical `securityScore` (`0–100`), and any critical threat hard-caps the artifact and triggers **Quarantine**.
- **Honest Verification Tiers:** Unscanned directory entries are explicitly marked **`Grade U` (`metadata-only`)** and blocked from installation by default; manifest-only MCP entries are capped at `75/100 (Grade C)` until source code is audited.
- **24/7 Autonomous Guardian & Rolling Crawler:** Runs continuously on GitHub Actions every 3 hours with verifiable SHA-256 build provenance in `/api/v1/transparency.json`.

---

## 5-Engine Deterministic Scanner (`@skilltrust/scanner v3.1.0`)

| Engine | Rules & Capabilities |
| :--- | :--- |
| **1. Static Prompt & Supply-Chain Rules** | `PI-001..004` (EN + Arabic prompt overrides with NFKC/tashkeel normalization, **Unicode Tags `U+E0000–E007F`** ASCII smuggling, hyphen-safe & decoded HTML comment inspection), `CMD-001..005` (`curl\|bash`, `rm -rf`, Base64 exec), `EXF-001..004`, `SUP-001..003` (unpinned `npx`, HTTP, malicious `preinstall`/`postinstall` scripts), `OBF-004` (ANSI terminal escape obfuscation). |
| **2. Recursive-Descent JS/TS/Python AST** | `AST-001..004`: Strips comments to prevent false positives, folds string concatenation (`globalThis['ev' + 'al']`), detects `new Function`, `vm.runIn*`, Python `__import__`/`getattr(__builtins__)`/`pickle.loads`, and `/dev/tcp` reverse shells. |
| **3. AST Symbol-Table Taint Dataflow** | `DF-001`: Traces sensitive sources (`process.env.*`, `os.environ`, `.env`, `~/.ssh`) across multi-line variable reassignments into outbound network sinks (`fetch`, `axios`, `requests`, `curl`) without flagging benign keys like `NODE_ENV`. |
| **4. Hidden Payload Obfuscation Decoder** | `OBF-001..003`: Decodes embedded Base64 blobs and `\x..` hex payloads and re-scans inner instructions; detects Cyrillic/Greek homoglyph spoofing inside Latin identifiers. |
| **5. MCP Capability, Poisoning & Compound Rules** | `MCP-001..005` (unpinned packages, plaintext HTTP remotes, shell tools, **`MCP-004` Tool Poisoning** inside `tools[].description`/`inputSchema`, and **`MCP-005` Rug-Pull** `toolsHash` drift detection) + **`CMP-001` Lethal Trifecta** compound escalation + **OASIS SARIF 2.1.0** exporter with CWE tags. |

---

## Quick Usage

### 1. GitHub Action Security Gate (with GitHub Code Scanning SARIF)

Block poisoned `SKILL.md` or `mcp.json` pull requests automatically and surface findings directly in your repository's **Security -> Code Scanning** tab:

```yaml
name: SkillTrust Security Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  skilltrust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sjadalarshd-gif/skilltrust@v3
        with:
          target: '.'
          min-score: '78'
          sarif-file: 'skilltrust.sarif'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'skilltrust.sarif'
```

### 2. Terminal CLI (`@skilltrust/cli`)

```bash
# Search the global registry (falls back automatically to live GitHub Pages API)
npx @skilltrust/cli search pdf --source-only --json

# Inspect full 4-pillar trust report, capabilities & SHA-256
npx @skilltrust/cli inspect anthropics-pdf-processing

# Run deterministic security gate + emit OASIS SARIF 2.1.0
npx @skilltrust/cli gate ./SKILL.md --min-score 78 --sarif-out skilltrust.sarif

# Line-by-line Guardian source audit & SHA-256 drift check
npx @skilltrust/cli audit ./SKILL.md --flagged-only

# Safe SHA-256-verified installation (blocks Quarantined & Metadata-Only items)
npx @skilltrust/cli install mena-arabic-rtl-ui --target ~/.agents/skills

# Generate a live Shields.io Dynamic JSON Trust Badge for any of the 28,000+ tools
npx @skilltrust/cli badge mcp-github-official
```

### 3. Stdio MCP Server (`@skilltrust/mcp`)

Give your AI agent native access to `search_skills`, `inspect_skill_trust`, `scan_skill_content`, and `verify_skill_hash`:

```json
{
  "mcpServers": {
    "skilltrust": {
      "command": "npx",
      "args": ["-y", "@skilltrust/mcp"]
    }
  }
}
```

### 4. Dynamic Trust Badges for Any Repository (Zero Repo Bloat)

Every indexed skill, MCP server, and plugin gets a live auto-updating **Shields.io Dynamic JSON** badge backed directly by its ultra-lean ~20 KB badge shard (`/api/v1/badge-shards/{k}.json`)—or copy the Markdown snippet with one click from any artifact modal on the [Live Portal](https://sjadalarshd-gif.github.io/skilltrust/).

---

## Static Machine-Readable API (Zero Auth · CORS Enabled)

| Endpoint | Purpose |
| :--- | :--- |
| `/api/v1/bootstrap.json` | Ultra-fast initial payload (`~39 KB` gzipped) for instant portal paint |
| `/api/v1/categories/index.json` & `/api/v1/categories/{slug}.json` | Clean **16-category canonical taxonomy** shards for fast on-demand browsing |
| `/api/v1/index.json` & `/api/v1/catalog.ndjson` | Full backward-compatible registry index & streaming NDJSON catalog |
| `/api/v1/shards/{0-9\|a-z}.json` | 36 sharded full audit detail buckets (4 pillars, findings, capabilities, `toolsHash`) |
| `/api/v1/transparency.json` | Verifiable SHA-256 build provenance, exact count reconciliation & methodology |
| `/api/v1/archived-unreachable.json` | Isolated archive of unreachable (`404`/`410`) upstream repositories |
| `/api/v1/openapi.json` · `/llms.txt` · `/.well-known/agent-card.json` | OpenAPI 3.1, LLM discovery guide, and A2A Agent Card |

---

## Monorepo Architecture & Local Development

```text
skilltrust/
├── action.yml                    # Official GitHub Action Security Gate (SARIF 2.1.0)
├── packages/
│   ├── scanner/                  # @skilltrust/scanner — 5-engine zero-LLM auditor & SARIF exporter
│   ├── cli/                      # @skilltrust/cli — search, inspect, audit, scan, gate, install, badge
│   └── mcp/                      # @skilltrust/mcp — zero-dependency stdio MCP server
├── apps/web/                     # Bilingual EN/AR RTL developer portal + Web Worker Guardian
├── scripts/
│   ├── taxonomy.mjs              # Strict 16-category canonical taxonomy normalizer
│   ├── sync-registry.mjs         # Multi-ecosystem indexer, category shards & transparency builder
│   └── crawl-sources.mjs         # Rolling incremental source crawler & toolsHash tracker
└── .github/workflows/            # CI, 24/7 Guardian, Crawler, Sync, Pages Deploy & npm Provenance Publish
```

```bash
npm install
npm run build:scanner   # Compile @skilltrust/scanner TypeScript engine
npm test                # Run full scanner, security corpus, CLI, MCP & integration suites
npm run build:web       # Build bilingual React/Vite portal
```

---

## Security & Browser Privacy

- **Zero `localStorage` PAT Persistence:** Optional GitHub tokens entered in the web portal stay in **RAM only** by default (or optional tab-scoped `sessionStorage`), are never written to `localStorage`, never logged, and legacy entries are automatically scrubbed on load.
- **Supply-Chain Hardened Workflows:** All GitHub Actions workflows enforce least-privilege `permissions`, commit-SHA pinning, and `--provenance` npm publishing.
