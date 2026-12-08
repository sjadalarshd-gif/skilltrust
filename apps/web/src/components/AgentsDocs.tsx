import { useState } from 'react';
import { Check, Copy, Cpu, FileJson, GitBranch, Terminal } from 'lucide-react';
import type { Lang } from '../types';
import { appBaseUrl } from '../types';
import { getCopy } from '../i18n';

function CodePanel({ title, icon, code }: { title: string; icon: React.ReactNode; code: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard?.writeText(code).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };
  return (
    <div className="overflow-hidden rounded-2xl border border-slate-800 bg-[#0d111a]">
      <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-950/60 px-4 py-3">
        <div className="flex items-center gap-2 text-xs font-bold text-slate-200">
          {icon}
          <span>{title}</span>
        </div>
        <button
          type="button"
          onClick={copy}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-emerald-300 hover:border-emerald-500/50"
        >
          {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre dir="ltr" className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-slate-300">
        {code}
      </pre>
    </div>
  );
}

export function AgentsDocs({ lang }: { lang: Lang }) {
  const t = getCopy(lang).agents;
  const origin = appBaseUrl();

  return (
    <section className="space-y-6">
      <div className="rounded-2xl border border-cyan-500/25 bg-gradient-to-br from-cyan-500/10 via-[#0d121d] to-emerald-500/5 p-6">
        <h2 className="text-2xl font-bold text-white">{t.title}</h2>
        <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-slate-300">{t.subtitle}</p>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <CodePanel
          title={t.endpointsTitle}
          icon={<FileJson className="h-4 w-4 text-cyan-400" />}
          code={`# Agent-friendly llms.txt & extended llms-full.txt discovery
curl -sS ${origin}/llms.txt
curl -sS ${origin}/llms-full.txt

# Streaming NDJSON catalog (26,000+ audited skills, MCPs & plugins)
curl -sS ${origin}/api/v1/catalog.ndjson | head -n 5

# Complete JSON index, Transparency Report & OpenAPI 3.1 spec (zero auth, CORS enabled)
curl -sS ${origin}/api/v1/index.json | jq '.stats'
curl -sS ${origin}/api/v1/transparency.json | jq '.counts'
curl -sS ${origin}/api/v1/openapi.json

# A2A Agent Card & RSS Feed
curl -sS ${origin}/.well-known/agent-card.json
curl -sS ${origin}/feed.xml`}
        />

        <CodePanel
          title={t.cliTitle}
          icon={<Terminal className="h-4 w-4 text-emerald-400" />}
          code={`# 1. Search ONLY source-scanned verified skills (JSON mode for agents)
skilltrust search postgres --source-only --min-score 80 --limit 10 --json

# 2. Pre-Install Read-Only Security Gate (OpenCode, OpenClaw, Claude Code, Cursor, VS Code)
skilltrust gate https://raw.githubusercontent.com/owner/repo/main/SKILL.md --min-score 78 --json

# 3. Inspect separated Security Score, Source Reputation & Capability Profile
skilltrust inspect mena-arabic-rtl-ui

# 4. Install safely (unconditional SHA-256 verification; blocks unaudited & quarantined!)
skilltrust install anthropics-pdf-processing --target ~/.agents/skills`}
        />

        <CodePanel
          title={t.mcpTitle}
          icon={<Cpu className="h-4 w-4 text-indigo-400" />}
          code={`// Add to ~/.gemini/antigravity-cli/mcp_config.json, Claude Code, or Cursor:
{
  "mcpServers": {
    "skilltrust": {
      "command": "npx",
      "args": ["-y", "@skilltrust/mcp"],
      "env": {
        "SKILLTRUST_REGISTRY_URL": "${origin}/api/v1"
      }
    }
  }
}
// Exposed Tools: search_skills, inspect_skill_trust, scan_skill_content, verify_skill_hash`}
        />

        <CodePanel
          title={t.ciTitle}
          icon={<GitBranch className="h-4 w-4 text-amber-400" />}
          code={`# .github/workflows/skill-security-gate.yml
name: SkillTrust Security Gate
on: [pull_request]
jobs:
  audit-skills:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - name: Block unsafe SKILL.md changes (< Grade B)
        run: |
          for f in $(find . -name "SKILL.md"); do
            npx skilltrust scan "$f" --fail-below 78
          done`}
        />
      </div>
    </section>
  );
}
