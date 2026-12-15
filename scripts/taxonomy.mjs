/**
 * SkillTrust Canonical 16-Category Taxonomy
 * Replaces unbounded raw category extraction (previously 2,833 noisy labels)
 * with a deterministic, closed set of 16 clean categories.
 */

export const CANONICAL_CATEGORIES = [
  'AI & Agents',
  'Developer Tools',
  'Cloud & DevOps',
  'Databases',
  'Security',
  'Web & Browser',
  'Documents',
  'Communication',
  'UI / UX & Media',
  'Payments & Commerce',
  'Testing & QA',
  'Data & Analytics',
  'Productivity',
  'Blockchain & Web3',
  'MENA & Arabic',
  'General',
];

const CANONICAL_SET = new Set(CANONICAL_CATEGORIES);

function cleanLabel(s) {
  return String(s || '')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/[`*_~]/g, '')
    .replace(/[\p{Emoji_Presentation}\p{Extended_Pictographic}]/gu, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function categorySlug(category) {
  return String(category || 'general')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'general';
}

/**
 * Strictly maps any raw category / description string into one of the 16 CANONICAL_CATEGORIES.
 * Never returns an unbounded or raw string outside the canonical set.
 */
export function normalizeCategory(raw, fallbackText = '') {
  const s = cleanLabel(raw);
  if (CANONICAL_SET.has(s)) return s;

  const combined = `${s} ${cleanLabel(fallbackText)}`.trim();
  if (!combined) return 'General';

  if (/\b(arab|arabic|mena|rtl|saudi|iraq|egypt|uae|salla|zid|zatca|pdpl|hijri)\b/i.test(combined)) {
    return 'MENA & Arabic';
  }
  if (/\b(secur|auth|oauth|audit|vuln|pentest|sast|dast|cve|secret|vault|privac|complian|guard|firewall|trust)\b/i.test(combined)) {
    return 'Security';
  }
  if (/\b(test|qa|playwright|cypress|selenium|jest|vitest|e2e|benchmark|lint|assert|fuzz)\b/i.test(combined)) {
    return 'Testing & QA';
  }
  if (/\b(blockchain|web3|crypto|ethereum|solana|wallet|defi|nft|solidity|smart\s*contract|bitcoin|evm)\b/i.test(combined)) {
    return 'Blockchain & Web3';
  }
  if (/\b(pay|stripe|paypal|fin|fintech|bank|invoice|commerce|ecommerce|shop|shopify|billing|trading|stock|market)\b/i.test(combined)) {
    return 'Payments & Commerce';
  }
  if (/\b(sql|database|db|postgres|postgresql|mysql|sqlite|mongo|mongodb|redis|supabase|prisma|drizzle|neo4j|qdrant|pinecone|weaviate|vector|milvus|elasticsearch|clickhouse|snowflake|bigquery)\b/i.test(combined)) {
    return 'Databases';
  }
  if (/\b(cloud|devops|docker|kuber|k8s|terraform|ansible|infra|deploy|ci\/cd|aws|azure|gcp|cloudflare|vercel|netlify|heroku|linux|monitoring|observability|prometheus|grafana|datadog|sentry|helm)\b/i.test(combined)) {
    return 'Cloud & DevOps';
  }
  if (/\b(browser|web|scrap|crawl|search|fetch|http|rest|graphql|seo|url|dom|puppeteer|firecrawl|tavily|brave|perplexity|maps|weather|news)\b/i.test(combined)) {
    return 'Web & Browser';
  }
  if (/\b(comm|chat|slack|discord|mail|email|gmail|outlook|telegram|whatsapp|sms|twilio|teams|zoom|social|twitter|linkedin|reddit|youtube)\b/i.test(combined)) {
    return 'Communication';
  }
  if (/\b(design|ui|ux|frontend|css|tailwind|figma|art|image|video|audio|voice|tts|speech|media|music|3d|blender|svg|animation|react|nextjs|vue|svelte|mobile|ios|android|flutter)\b/i.test(combined)) {
    return 'UI / UX & Media';
  }
  if (/\b(doc|docs|pdf|markdown|word|docx|excel|xlsx|pptx|slides|note|notion|obsidian|confluence|wiki|file|filesystem|storage|drive|s3|knowledge|memory|rag)\b/i.test(combined)) {
    return 'Documents';
  }
  if (/\b(analytics|data|csv|pandas|bi|chart|visualiz|metrics|telemetry|report|tableau|stats|science|math|research|arxiv|academic|bio|health)\b/i.test(combined)) {
    return 'Data & Analytics';
  }
  if (/\b(productiv|calendar|todo|task|jira|linear|trello|asana|clickup|monday|crm|hubspot|salesforce|zendesk|automation|workflow|zapier|n8n|schedule|time|project\s*manage)\b/i.test(combined)) {
    return 'Productivity';
  }
  if (/\b(code|dev|developer|git|github|gitlab|ide|vscode|cursor|terminal|shell|cli|sdk|api|compiler|debug|refactor|typescript|javascript|python|rust|golang|java|programming|software|package|npm|pypi)\b/i.test(combined)) {
    return 'Developer Tools';
  }
  if (/\b(ai|agent|llm|ml|model|openai|anthropic|claude|gemini|mcp|prompt|embedding|inference|hugging\s*face|langchain|langgraph|crewai|autogen|ollama|deep\s*learning)\b/i.test(combined)) {
    return 'AI & Agents';
  }

  return 'General';
}
