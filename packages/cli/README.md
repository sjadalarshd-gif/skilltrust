# @skilltrust/cli

Terminal CLI for **SkillTrust** — search 28,000+ audited AI agent skills (`SKILL.md`), MCP servers, and plugins, run deterministic security gates with **SARIF 2.1.0** output, audit source line-by-line, and install with unconditional SHA-256 verification.

## Quick Usage

```bash
npx @skilltrust/cli search pdf --source-only
npx @skilltrust/cli inspect anthropics-pdf-processing
npx @skilltrust/cli gate ./SKILL.md --min-score 78 --sarif-out skilltrust.sarif
npx @skilltrust/cli scan . --sarif
npx @skilltrust/cli audit ./SKILL.md --flagged-only
npx @skilltrust/cli install mena-arabic-rtl-ui --target ~/.agents/skills
npx @skilltrust/cli badge mcp-github-official
```

Portal & Docs: https://sjadalarshd-gif.github.io/skilltrust/
