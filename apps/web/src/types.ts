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
  advisories?: number;
  driftEvents?: number;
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

export type AdvisorySeverity = 'critical' | 'high' | 'medium' | 'low';

export interface AdvisoryFinding {
  ruleId: string;
  title: string;
  titleAr?: string;
  severity: AdvisorySeverity | 'info';
  category: string;
  cwe?: string;
  line?: number;
  snippet?: string;
  message: string;
  messageAr?: string;
}

export interface StsaAdvisory {
  id: string;
  artifactId: string;
  title: string;
  kind: ArtifactKind;
  owner: string;
  repo: string;
  repoUrl: string | null;
  path?: string;
  category: string;
  verificationLevel: VerificationLevel;
  severity: AdvisorySeverity;
  cvssScore: number;
  cvssVector: string;
  attackType: string;
  attackTypeLabel: string;
  attackTypeLabelAr: string;
  attackTypes: string[];
  ruleIds: string[];
  cwes: string[];
  summary: string;
  summaryAr: string;
  mitigation: string;
  mitigationAr: string;
  trustScore: number;
  securityScore: number | null;
  grade: TrustGrade;
  quarantined: boolean;
  sha256: string;
  publishedAt: string;
  modifiedAt: string;
  status: string;
  skillUrl: string;
  findings: AdvisoryFinding[];
}

export interface AttackTypeSummary {
  id: string;
  label: string;
  labelAr: string;
  count: number;
}

export interface AdvisoriesIndexResponse {
  schemaVersion: string;
  spec: string;
  osvSchemaVersion: string;
  generatedAt: string;
  siteUrl?: string;
  osvFeedUrl: string;
  driftRadarUrl: string;
  stats: {
    total: number;
    bySeverity: Record<AdvisorySeverity, number>;
    byAttackType: Record<string, number>;
    byKind: Record<ArtifactKind, number>;
    quarantinedCount: number;
  };
  attackTypes: AttackTypeSummary[];
  advisories: StsaAdvisory[];
}

export type DriftEventType =
  | 'rug-pull'
  | 'quarantine-entered'
  | 'quarantine-detected'
  | 'capability-escalation'
  | 'grade-downgrade'
  | 'grade-recovery'
  | 'hash-mutation';

export interface DriftRadarEvent {
  eventId: string;
  timestamp: string;
  eventType: DriftEventType | (string & {});
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  isBaseline: boolean;
  artifactId: string;
  title: string;
  kind: ArtifactKind;
  owner: string;
  repo: string;
  repoUrl: string | null;
  skillUrl: string;
  stsaId: string | null;
  summary: string;
  summaryAr: string;
  changes: {
    previousGrade: TrustGrade | null;
    currentGrade: TrustGrade;
    previousScore: number | null;
    currentScore: number | null;
    previousSha256: string | null;
    currentSha256: string | null;
    previousToolsHash: string | null;
    currentToolsHash: string | null;
    addedCapabilities: string[];
    removedCapabilities: string[];
    newRules: string[];
  };
}

export interface DriftRadarResponse {
  schemaVersion: string;
  generatedAt: string;
  siteUrl?: string;
  cyclesTracked: number;
  historyStartedAt: string;
  summary: {
    monitoredArtifacts: number;
    sha256Pinned: number;
    toolsHashPinned: number;
    totalEvents: number;
    liveDriftEvents: number;
    baselineAlerts: number;
    rugPulls: number;
    quarantineAlerts: number;
    gradeDowngrades: number;
    capabilityEscalations: number;
    hashMutations: number;
    recoveries: number;
  };
  watchMetrics: {
    highRiskCapabilities: {
      shellExec: number;
      secretAccess: number;
      networkAccess: number;
      lethalTrifecta: number;
    };
  };
  events: DriftRadarEvent[];
}

export function safeHttpsUrl(url: string | undefined | null): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' ? u.toString() : null;
  } catch {
    return null;
  }
}

export function appBaseUrl(): string {
  if (typeof window === 'undefined') return 'https://sjadalarshd-gif.github.io/skilltrust';
  const base = import.meta.env.BASE_URL || './';
  if (base.startsWith('/')) {
    return new URL(base, window.location.origin).href.replace(/\/$/, '');
  }
  return new URL('./', window.location.href).href.replace(/\/$/, '');
}
