import type {
  ArtifactCapabilities,
  ArtifactKind,
  PillarBreakdown,
  SecurityFinding,
  TrustGrade,
  VerificationLevel,
} from '@skilltrust/scanner';

export type Lang = 'en' | 'ar';

export interface RegistryStats {
  total: number;
  verified: number;
  gradeA: number;
  gradeB: number;
  gradeC?: number;
  unaudited?: number;
  quarantined: number;
  skills: number;
  mcps: number;
  plugins: number;
  mena: number;
  categories: number;
  activeSources?: number;
  duplicatesRemoved?: number;
  verificationBreakdown?: {
    sourceScanned: number;
    manifestScanned: number;
    metadataOnly: number;
    runtimeTested: number;
    independentlyAudited: number;
  };
  sources?: Record<string, number>;
}

export interface RegistryItem {
  id: string;
  title: string;
  titleAr?: string;
  description: string;
  kind: ArtifactKind;
  category: string;
  rawCategory?: string;
  region: 'global' | 'mena';
  tags: string[];
  owner: string;
  repo: string;
  repoUrl: string;
  license: string;
  githubStars: number;
  installCmd: string | null;
  auditDepth: 'deep-source' | 'manifest' | 'metadata-index';
  verificationLevel?: VerificationLevel;
  featured?: boolean;
  trust: {
    score: number;
    securityScore?: number | null;
    reputationScore?: number;
    grade: TrustGrade;
    stars: number;
    verified: boolean;
    quarantined: boolean;
    sha256: string;
    summary: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
    };
  };
  shard: string;
}

export interface RegistryDetail extends RegistryItem {
  path?: string;
  rawUrl?: string;
  filesScanned?: string[];
  fetchMode?: string;
  compatibleAgents: string[];
  trust: RegistryItem['trust'] & {
    pillars: PillarBreakdown;
  };
  capabilities?: ArtifactCapabilities;
  analyzersRun?: string[];
  findings: SecurityFinding[];
  contentRedacted: boolean;
  contentTruncated?: boolean;
  contentFull?: string;
  contentPreview: string | null;
  scannedAt: string;
}

export interface RegistryIndex {
  schemaVersion: string;
  registry: string;
  generatedAt: string;
  stats: RegistryStats;
  items: RegistryItem[];
}

export interface CategoryManifestEntry {
  name: string;
  slug: string;
  count: number;
  url: string;
}

export interface CategoriesIndex {
  schemaVersion: string;
  generatedAt: string;
  total: number;
  canonicalTaxonomySize: number;
  categories: CategoryManifestEntry[];
}

export interface CategoryShard {
  schemaVersion: string;
  category: string;
  slug: string;
  count: number;
  generatedAt: string;
  items: RegistryItem[];
}

export function safeHttpsUrl(url: string | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' ? u.toString() : null;
  } catch {
    return null;
  }
}

export function appBaseUrl(): string {
  if (typeof window === 'undefined') return 'https://skilltrust.dev';
  const base = import.meta.env.BASE_URL || './';
  if (base.startsWith('/')) {
    return new URL(base, window.location.origin).href.replace(/\/$/, '');
  }
  return new URL('./', window.location.href).href.replace(/\/$/, '');
}
