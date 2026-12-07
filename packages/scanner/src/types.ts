export type ArtifactKind = 'skill' | 'mcp' | 'plugin';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type TrustGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface SourceMetadata {
  owner?: string;
  repo?: string;
  url?: string;
  path?: string;
  stars?: number;
  license?: string;
  verifiedOrg?: boolean;
  hasLockHash?: boolean;
  auditDepth?: 'deep-source' | 'manifest' | 'metadata-index';
  updatedAt?: string;
}

export interface ParsedFrontmatter {
  name?: string;
  description?: string;
  license?: string;
  compatibility?: string;
  allowedTools?: string[];
  metadata?: Record<string, string>;
  raw?: Record<string, unknown>;
}

export interface SecurityFinding {
  id: string;
  title: string;
  titleAr: string;
  severity: Severity;
  category:
    | 'prompt-injection'
    | 'command-exec'
    | 'exfiltration'
    | 'obfuscation'
    | 'permissions'
    | 'spec'
    | 'supply-chain';
  message: string;
  messageAr: string;
  line?: number;
  snippet?: string;
  penalty: number;
}

export interface PillarBreakdown {
  provenance: { score: number; max: 30; notes: string[] };
  integrity: { score: number; max: 25; notes: string[] };
  security: { score: number; max: 35; notes: string[] };
  permissions: { score: number; max: 10; notes: string[] };
}

export interface TrustReport {
  score: number; // 0-100
  grade: TrustGrade;
  stars: number; // 1.0 - 5.0 (0.5 steps)
  verified: boolean;
  quarantined: boolean;
  kind: ArtifactKind;
  sha256: string;
  pillars: PillarBreakdown;
  findings: SecurityFinding[];
  parsed: ParsedFrontmatter;
  scannedAt: string;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

export interface ScanInput {
  content: string;
  kind?: ArtifactKind;
  source?: SourceMetadata;
}
