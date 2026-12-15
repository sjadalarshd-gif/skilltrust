# @skilltrust/mcp

Zero-dependency stdio **Model Context Protocol (MCP)** server exposing the SkillTrust global security registry (`search_skills`, `inspect_skill_trust`, `scan_skill_content`, `verify_skill_hash`) directly to AI agents (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Codex CLI`).

## MCP Client Configuration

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

Portal & Docs: https://sjadalarshd-gif.github.io/skilltrust/
