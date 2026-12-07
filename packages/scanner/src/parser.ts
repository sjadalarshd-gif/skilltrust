import type { ArtifactKind, ParsedFrontmatter } from './types.js';

/**
 * Lightweight, zero-dependency frontmatter parser compliant with agentskills.io SKILL.md
 * as well as JSON manifests (mcp.json / plugin.json).
 */
export function detectArtifactKind(content: string, hint?: ArtifactKind): ArtifactKind {
  if (hint) return hint;
  const trimmed = content.trim();
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      if (obj.mcpServers || obj.transport || obj.command || obj.serverUrl) {
        return 'mcp';
      }
      return 'plugin';
    } catch {
      return 'plugin';
    }
  }
  return 'skill';
}

export function parseSkillFrontmatter(content: string): {
  frontmatter: ParsedFrontmatter;
  body: string;
  hasFrontmatter: boolean;
} {
  const normalized = content.replace(/\r\n/g, '\n');
  const match = normalized.match(/^---\n([\s\S]*?)\n---\n?([\s\S]*)$/);
  if (!match) {
    return {
      frontmatter: {},
      body: normalized,
      hasFrontmatter: false,
    };
  }

  const yamlBlock = match[1];
  const body = match[2] ?? '';
  const raw: Record<string, unknown> = {};
  const metadata: Record<string, string> = {};
  let inMetadata = false;

  for (const line of yamlBlock.split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;

    if (inMetadata && /^\s{2,}/.test(line)) {
      const sub = line.trim().match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (sub) {
        metadata[sub[1]] = stripQuotes(sub[2]);
      }
      continue;
    }

    inMetadata = false;
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    const val = kv[2].trim();

    if (key === 'metadata' && val === '') {
      inMetadata = true;
      continue;
    }
    raw[key] = stripQuotes(val);
  }

  const allowedRaw =
    typeof raw['allowed-tools'] === 'string'
      ? raw['allowed-tools']
      : typeof raw['allowedTools'] === 'string'
        ? raw['allowedTools']
        : '';

  const allowedTools = allowedRaw
    ? allowedRaw
        .replace(/^\[|\]$/g, '')
        .split(/[\s,]+/)
        .map((t) => stripQuotes(t.trim()))
        .filter(Boolean)
    : undefined;

  const frontmatter: ParsedFrontmatter = {
    name: typeof raw.name === 'string' ? raw.name : undefined,
    description: typeof raw.description === 'string' ? raw.description : undefined,
    license: typeof raw.license === 'string' ? raw.license : undefined,
    compatibility: typeof raw.compatibility === 'string' ? raw.compatibility : undefined,
    allowedTools,
    metadata: Object.keys(metadata).length > 0 ? metadata : undefined,
    raw,
  };

  return { frontmatter, body, hasFrontmatter: true };
}

export function parseJsonManifest(content: string): ParsedFrontmatter {
  try {
    const parsed = JSON.parse(content) as Record<string, unknown>;
    return {
      name: typeof parsed.name === 'string' ? parsed.name : undefined,
      description: typeof parsed.description === 'string' ? parsed.description : undefined,
      license: typeof parsed.license === 'string' ? parsed.license : undefined,
      raw: parsed,
    };
  } catch {
    return {};
  }
}

function stripQuotes(s: string): string {
  const trimmed = s.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}
