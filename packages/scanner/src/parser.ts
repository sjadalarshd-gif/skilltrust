import type { ArtifactKind, ParsedFrontmatter } from './types.js';

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function sanitizeNullProto(value: unknown, depth = 0): unknown {
  if (depth > 20 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeNullProto(item, depth + 1));
  }
  const clean: Record<string, unknown> = Object.create(null);
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
    clean[k] = sanitizeNullProto(v, depth + 1);
  }
  return clean;
}

/**
 * Lightweight, zero-dependency frontmatter parser compliant with agentskills.io SKILL.md
 * as well as JSON manifests (mcp.json / plugin.json).
 * Uses null-prototype maps (`Object.create(null)`) to prevent prototype pollution.
 */
export function detectArtifactKind(content: string, hint?: ArtifactKind): ArtifactKind {
  if (hint) return hint;
  const trimmed = content.trim();
  if (trimmed.startsWith('{')) {
    try {
      const obj = sanitizeNullProto(JSON.parse(trimmed)) as Record<string, unknown>;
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
  const raw: Record<string, unknown> = Object.create(null);
  const metadata: Record<string, string> = Object.create(null);
  let inMetadata = false;
  let currentListKey: string | null = null;
  let currentListItems: string[] = [];

  const flushList = () => {
    if (currentListKey && currentListItems.length > 0 && !FORBIDDEN_PROTO_KEYS.has(currentListKey)) {
      raw[currentListKey] = [...currentListItems];
    }
    currentListKey = null;
    currentListItems = [];
  };

  for (const line of yamlBlock.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Multi-line YAML sequence item (`  - Read` or `- Read` under active list key)
    if (currentListKey) {
      const seqItem = line.match(/^\s*-\s+(.*)$/);
      if (seqItem) {
        const cleaned = stripQuotes(seqItem[1].replace(/\s+#.*$/, '').trim());
        if (cleaned) currentListItems.push(cleaned);
        continue;
      }
      flushList();
    }

    if (inMetadata && /^\s{2,}/.test(line)) {
      const sub = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (sub && !FORBIDDEN_PROTO_KEYS.has(sub[1])) {
        metadata[sub[1]] = stripQuotes(sub[2]);
      }
      continue;
    }

    inMetadata = false;
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    const val = kv[2].trim();

    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      continue;
    }

    if (key === 'metadata' && val === '') {
      inMetadata = true;
      continue;
    }

    if (val === '') {
      // Potentially a multi-line YAML sequence (e.g., `allowed-tools:\n  - Read\n  - Bash`)
      currentListKey = key;
      currentListItems = [];
      continue;
    }

    raw[key] = stripQuotes(val);
  }
  flushList();

  const rawAllowed = raw['allowed-tools'] ?? raw['allowedTools'];
  let allowedTools: string[] | undefined;

  if (Array.isArray(rawAllowed)) {
    const cleaned = rawAllowed
      .map((item) => stripQuotes(String(item ?? '').trim()))
      .filter(Boolean);
    allowedTools = cleaned.length > 0 ? cleaned : undefined;
  } else if (typeof rawAllowed === 'string' && rawAllowed.trim()) {
    const cleaned = rawAllowed
      .replace(/^\[|\]$/g, '')
      .split(/[\s,]+/)
      .map((t) => stripQuotes(t.trim()))
      .filter(Boolean);
    allowedTools = cleaned.length > 0 ? cleaned : undefined;
  }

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
    const parsed = sanitizeNullProto(JSON.parse(content)) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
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
