# Contributing to SkillTrust / المساهمة في SkillTrust

Welcome to the **SkillTrust** community! Thank you for helping build the open, deterministic security standard for AI agent skills (`SKILL.md`), MCP servers, and plugins.

---

## Quick Start

1. **Open an issue first** for major features, new scanner rules, or architectural proposals.
2. **Fork & branch** from `main` using a descriptive branch name (`feat/...`, `fix/...`, `security/...`).
3. **Keep changes focused** and include unit/regression tests for every new rule or behavior.
4. **Run verification locally:**
   ```bash
   npm run build:scanner
   npm test
   npm run build:web
   ```
5. **Open a Pull Request** referencing the related issue with clear test output.

---

## High-Impact Contribution Areas

| Area | What to Contribute | Primary Paths |
|---|---|---|
| **Security Rules & AST/Taint** | Prompt injection (EN/AR/multilingual), MCP tool poisoning, obfuscation & exfiltration detectors | `packages/scanner/src/`, `packages/scanner/test/` |
| **CLI & MCP Tools** | Multi-client adapters, lockfile verification, SARIF 2.1.0 & MCP tooling | `packages/cli/`, `packages/mcp/` |
| **STSA Advisories & Drift Radar** | OSV 1.6.0 enrichment, capability escalation tracking, registry sync | `scripts/drift-radar.mjs`, `scripts/sync-registry.mjs` |
| **Web Portal (EN + AR RTL)** | UI/UX polish, WCAG AA accessibility, performance, translations | `apps/web/src/` |
| **Taxonomy & Docs** | Category normalization, security guides, translations | `scripts/taxonomy.mjs`, `README.md`, `docs/` |

---

## Engineering Standards

- **Zero-LLM Auditing:** Every scanner rule and analyzer must be 100% deterministic with zero external LLM calls.
- **Cryptographic Integrity:** Artifact hashes must always be full-content SHA-256 digests (`sha256Hex`).
- **Strict Type Safety:** Scanner and web TypeScript must compile cleanly (`tsc`) with zero errors.
- **No Secret Leakage:** Never store GitHub PATs or tokens in `localStorage` or commit credentials/raw secrets.
- **Conventional Commits:** Use `feat:`, `fix:`, `security:`, `docs:`, `test:`, or `chore:`.

---

## Code of Conduct

We are committed to a welcoming, respectful, and harassment-free environment for contributors worldwide. Report issues via GitHub Issues or Discussions.
