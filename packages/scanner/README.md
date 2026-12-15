# @skilltrust/scanner

Zero-LLM deterministic security scanner, AST/taint analyzer, OASIS **SARIF 2.1.0** exporter, and trust-scoring engine for AI agent skills (`SKILL.md`), **MCP servers**, and plugins.

## Install

```bash
npm install @skilltrust/scanner
```

## Usage

```js
import { scanArtifact, toSarifLog, computeToolsHash } from '@skilltrust/scanner';

const report = scanArtifact({
  content: skillMarkdownOrMcpJson,
  kind: 'skill',
  source: { owner: 'anthropics', repo: 'skills', verificationLevel: 'source-scanned' },
});

console.log(report.grade, report.securityScore, report.quarantined, report.findings);

const sarif = toSarifLog({ uri: 'SKILL.md', report });
```

## Security Engines (v3.1.0)
- **Static Rules:** EN + Arabic prompt-injection (`PI-001..004` with Unicode Tags `U+E0000–E007F` & padding-resistant HTML comment decoding), shell RCE (`CMD-001..005`), exfiltration (`EXF-001..004`), supply-chain (`SUP-001..003` including npm `pre/postinstall`), ANSI obfuscation (`OBF-004`).
- **JS/TS/Python AST & Taint Dataflow:** `AST-001..004`, `DF-001`.
- **Obfuscation Decoder:** Base64, Hex, Homoglyphs (`OBF-001..003`).
- **MCP & Compound Rules:** `MCP-001..005` (Tool Poisoning + Rug-Pull `toolsHash`), `CMP-001` (Lethal Trifecta).

Portal & Docs: https://sjadalarshd-gif.github.io/skilltrust/
