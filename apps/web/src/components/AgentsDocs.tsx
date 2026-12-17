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
    <div className="overflow-hidden rounded-2xl border border-white/[0.07] bg-[#0c0e14] shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
      <div className="flex items-center justify-between border-b border-white/[0.06] bg-white/[0.02] px-4 py-3">
        <div className="flex items-center gap-2.5 text-xs font-semibold text-zinc-200">
          {icon}
          <span>{title}</span>
        </div>
        <button
          type="button"
          onClick={copy}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 font-mono text-[11px] text-zinc-300 transition hover:border-emerald-500/40 hover:text-emerald-300"
        >
          {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre dir="ltr" className="overflow-x-auto bg-[#080a0f] p-4 font-mono text-[11.5px] leading-relaxed text-zinc-300">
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
      <div className="glass-25d-elevated rounded-2xl p-6 sm:p-8">
        <h2 className="text-xl font-extrabold tracking-tight text-zinc-50 sm:text-2xl">{t.title}</h2>
        <p className="mt-2 max-w-2xl text-xs leading-relaxed text-zinc-400 sm:text-sm">{t.subtitle}</p>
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
