import type { ArtifactKind, PillarBreakdown, SecurityFinding, TrustGrade } from '@skilltrust/scanner';

export type Lang = 'en' | 'ar';

export interface RegistryStats {
  total: number;
  verified: number;
  gradeA: number;
  gradeB: number;
  quarantined: number;
  skills: number;
  mcps: number;
  plugins: number;
  mena: number;
  categories: number;
  activeSources?: number;
  sources?: Record<string, number>;
}

export interface RegistryItem {
  id: string;
  title: string;
  titleAr?: string;
  description: string;
  kind: ArtifactKind;
  category: string;
  region: 'global' | 'mena';
  tags: string[];
  owner: string;
  repo: string;
  repoUrl: string;
  license: string;
  githubStars: number;
  installCmd: string | null;
  auditDepth: 'deep-source' | 'manifest' | 'metadata-index';
  featured?: boolean;
  trust: {
    score: number;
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
  fetchMode?: string;
  compatibleAgents: string[];
  trust: RegistryItem['trust'] & {
    pillars: PillarBreakdown;
  };
  findings: SecurityFinding[];
  contentRedacted: boolean;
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
