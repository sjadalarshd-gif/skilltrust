# SkillTrust v3.2.0 — Global Launch Kit (ORB Channel Model)

**Goal:** Establish SkillTrust as the global trust & security standard for AI agent skills (`SKILL.md`), MCP servers, and AI plugins (`Snyk + npm + OSV` for the agent ecosystem).  
**Framework:** **ORB Channel Model** — Owned / Rented / Borrowed.

---

## Channel Matrix (ORB)

| Channel | Type | Role | Priority |
|---|---|---|---|
| **GitHub Repo + Live Portal + `api/v1` + `action.yml` + `llms.txt`** | Owned | Core product, static JSON/OSV feeds, zero-server-cost portal | P0 |
| **GitHub Marketplace · npm Registry (`@skilltrust/*`) · X/Twitter · LinkedIn · Reddit** | Rented | Developer acquisition, README badges, CLI/Action distribution | P0 |
| **Show HN · Product Hunt · Awesome-MCP · Awesome-Claude-Code · MCP Official Registry · Glama** | Borrowed | High-intent ecosystem discovery & backlinks | P1 |

---

## 1. Owned Channels (Foundation Ready in v3.2.0)

### 1.1 npm OIDC Trusted Publishing (Zero Long-Lived Secrets)
`publish-npm.yml` already supports `--provenance` with `id-token: write`, and gracefully falls back to `--dry-run` on `release` events until credentials are configured.

**Activation steps on npmjs.com:**
1. Create/claim the `@skilltrust` org (or publish initial packages once with `npm login`).
2. Under each package (`@skilltrust/scanner`, `@skilltrust/cli`, `@skilltrust/mcp`) → **Settings → Trusted Publisher (GitHub Actions)**:
   - Repository: `sjadalarshd-gif/skilltrust`
   - Workflow filename: `publish-npm.yml`
3. Re-run `Publish npm Packages (with Provenance)` on the `v3.2.0` release (or add `NPM_TOKEN` under `Settings → Secrets and variables → Actions`).

### 1.2 GitHub Marketplace — "SkillTrust Security Gate"
`action.yml` at repo root already includes required Marketplace `branding` (`icon: shield`, `color: green`), `inputs`, `outputs`, and OASIS SARIF 2.1.0 support.

**Marketplace Listing Copy:**
> **SkillTrust Security Gate**  
> Zero-LLM deterministic security gate & SARIF 2.1.0 scanner for `SKILL.md`, MCP servers, and AI agent plugins. Blocks prompt injection, Unicode smuggling, MCP tool poisoning, multi-line secret exfiltration, and rug-pulls in CI with zero API keys.
>
> ```yaml
> - uses: sjadalarshd-gif/skilltrust@v3.2.0
>   with:
>     target: '.'
>     min-score: '78'
>     sarif-file: 'skilltrust.sarif'
> ```
>
> **Categories:** `Security`, `Continuous Integration` · **Pricing:** Free

---

## 2. Rented Channels (Ready-to-Publish Copy)

### 2.1 X / Twitter Thread (English)
```text
🚀 SkillTrust v3.2.0 is live — the open, zero-LLM security registry for AI agent skills & MCP servers.

28,000+ SKILL.md files, MCP servers & plugins indexed across 23 ecosystems — with:
🔐 339+ STSA Security Advisories (OSV 1.6.0 compatible)
📡 Live Rug-Pull & Security Drift Radar
🛡️ GitHub Action Security Gate + SARIF 2.1.0
🔒 `skilltrust audit` & cryptographic `skilltrust.lock` for 7 AI clients

Portal: https://sjadalarshd-gif.github.io/skilltrust/
Repo: https://github.com/sjadalarshd-gif/skilltrust

#AIAgents #MCP #ClaudeCode #AISecurity #OpenSource
```

### 2.2 X / Twitter Thread (Arabic — العربية)
```text
🚀 إطلاق SkillTrust v3.2.0 — المرجع العالمي المفتوح لأمان مهارات الذكاء الاصطناعي وخوادم MCP!

أكثر من 28,000 مهارة (SKILL.md) وخادم MCP وإضافة مفحوصة بمحرك حتمي بدون استدعاءات LLM:
🔐 أكثر من 339 نشرة أمنية STSA متوافقة مع معيار OSV 1.6.0
📡 رادار حي لرصد الانقلاب الأمني (Rug-Pull & Drift Radar)
🛡️ بوابة GitHub Action مع تقارير SARIF 2.1.0
🔒 أمر `skilltrust audit` وملف القفل `skilltrust.lock` لـ 7 بيئات وكلاء (Claude Code, Cursor, OpenCode, Codex, Windsurf, Antigravity, VS Code)

البوابة الحية (عربي RTL): https://sjadalarshd-gif.github.io/skilltrust/?lang=ar
المستودع: https://github.com/sjadalarshd-gif/skilltrust

#أمن_الذكاء_الاصطناعي #MCP #وكلاء_الذكاء_الاصطناعي #مفتوح_المصدر
```

### 2.3 Reddit Targeted Posts
| Subreddit | Suggested Title | Core Angle |
|---|---|---|
| `r/LocalLLaMA` | `SkillTrust v3.2: Open, zero-LLM security scanner & OSV 1.6.0 advisories for 28,000+ AI skills and MCP servers` | Local privacy, deterministic AST/taint analysis, zero API keys |
| `r/ClaudeAI` | `Audit your Claude Code skills & MCP servers locally with SHA-256 lockfiles (SkillTrust v3.2)` | `skilltrust audit`, `skilltrust lock --verify`, prompt injection & Unicode smuggling defense |
| `r/MCP` | `We indexed 19,500+ MCP servers & built an OSV-compatible Security Advisory feed + Rug-Pull Radar` | MCP Tool Poisoning, Lethal Trifecta tracking, STSA advisories |

---

## 3. Borrowed Channels (Curated Lists, Show HN & Product Hunt)

### 3.1 Show HN (Hacker News)
- **Title:** `Show HN: SkillTrust – Zero-LLM security scanner, OSV 1.6 advisories & rug-pull radar for 28k AI skills and MCPs`
- **Body:** Built SkillTrust to solve supply-chain security for `SKILL.md` skills and MCP servers without relying on LLM judges or cloud servers. It combines static rules, JS/TS/Python AST & taint dataflow analysis, invisible Unicode/HTML5 comment decoders, OASIS SARIF 2.1.0 CI gating, cryptographic `skilltrust.lock` verification, and an OSV 1.6.0-compatible advisory feed (`STSA-2026-XXXX`). Everything runs statically on GitHub Pages + GitHub Actions. Feedback and bypass attempts welcome!

### 3.2 Product Hunt
- **Tagline:** `The trust layer & OSV advisory registry for 28,000+ AI agent skills and MCP servers`
- **Topics:** `Developer Tools`, `Artificial Intelligence`, `Open Source`, `Cybersecurity`

### 3.3 Curated Awesome-List PR Targets (Verified Active)
1. **`punkpeye/awesome-mcp-servers`** (~99k stars) — Submit under **Security / Utilities**
2. **`hesreallyhim/awesome-claude-code`** (~60k stars) — Submit under **Security / Developer Tooling**
3. **`wshobson/agents`** (~43k stars) — Submit as multi-client security auditor
4. **`registry.modelcontextprotocol.io`** — Official MCP Registry submission for `@skilltrust/mcp`
5. **`glama.ai/mcp/servers`** & **`skills.sh`** — Free directory listings
*(Note: `appcypher/awesome-mcp-servers` is archived — skipped.)*

**PR Entry Template (Markdown):**
```markdown
- [SkillTrust](https://github.com/sjadalarshd-gif/skilltrust) — Zero-LLM deterministic security scanner, 28,000+ audited AI skills & MCP registry, OSV 1.6.0 STSA advisories, Rug-Pull Radar, CLI lockfile (`skilltrust.lock`), and SARIF 2.1.0 GitHub Action.
```

---

## 4. Launch Checklist

- [x] Zero-failure GitHub Actions workflows (graceful npm dry-run + staggered race-free crons)
- [x] `action.yml` Marketplace branding (`icon: shield`, `color: green`)
- [x] 20 GitHub repository topics configured for discovery
- [x] Official `v3.2.0` GitHub Release published
- [ ] Enable **Publish this Action to the GitHub Marketplace** in the Release editor UI
- [ ] Configure npm Trusted Publishing (OIDC) or `NPM_TOKEN` and publish `@skilltrust/{scanner,cli,mcp}@3.2.0`
- [ ] Submit PRs to `punkpeye/awesome-mcp-servers`, `hesreallyhim/awesome-claude-code`, and Official MCP Registry
- [ ] Post Show HN, Reddit (`r/MCP`, `r/ClaudeAI`, `r/LocalLLaMA`), and X/Twitter (EN + AR)
