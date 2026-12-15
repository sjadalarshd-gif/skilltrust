export type ArtifactKind = 'skill' | 'mcp' | 'plugin';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * TrustGrade:
 *  - A..F: Assigned ONLY when actual source or manifest content was scanned.
 *  - U   : Unaudited (Metadata Only — original source has NOT been fetched/scanned yet).
 */
export type TrustGrade = 'A' | 'B' | 'C' | 'D' | 'F' | 'U';

export type VerificationLevel =
  | 'metadata-only'
  | 'manifest-scanned'
  | 'source-scanned'
  | 'runtime-tested'
  | 'independently-audited';

export interface SourceMetadata {
  owner?: string;
  repo?: string;
  url?: string;
  rawUrl?: string;
  path?: string;
  stars?: number;
  license?: string;
  verifiedOrg?: boolean;
  hasLockHash?: boolean;
  auditDepth?: 'deep-source' | 'manifest' | 'metadata-index';
  verificationLevel?: VerificationLevel;
  updatedAt?: string;
  /** Previous SHA-256 of canonicalized MCP tools[] schema for rug-pull detection (MCP-005) */
  previousToolsHash?: string;
  /** Version associated with previousToolsHash */
  previousVersion?: string;
  /** Current artifact version for comparing against previousVersion */
  currentVersion?: string;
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
    | 'supply-chain'
    | 'ast-evasion'
    | 'dataflow'
    | 'mcp-capability'
    | 'compound';
  message: string;
  messageAr: string;
  line?: number;
  snippet?: string;
  penalty: number;
  cwe?: string;
  helpUri?: string;
}

export interface ArtifactCapabilities {
  shellExec: boolean;
  filesystemRead: boolean;
  filesystemWrite: boolean;
  networkAccess: boolean;
  secretAccess: boolean;
  externalHosts: string[];
  declaredTools: string[];
  mcpPackages: string[];
  mcpRemotes: string[];
}

export interface PillarBreakdown {
  /** Purely technical security pillars (no popularity/org boost) */
  security: { score: number; max: 50; notes: string[] };
  integrity: { score: number; max: 25; notes: string[] };
  permissions: { score: number; max: 25; notes: string[] };
  /** Separate source reputation indicator (NOT added into securityScore) */
  provenance: { score: number; max: 100; notes: string[] };
}

export interface TrustReport {
  /** Bounded overall trust score (0-100; 0 for unaudited metadata-only) */
  score: number;
  /** Pure technical security score (0-100) with ZERO org/stars boost; null when metadata-only */
  securityScore: number | null;
  /** Independent source/publisher reputation score (0-100) — NOT a security guarantee */
  reputationScore: number;
  /** Explicit assurance tier answering whether real source was actually scanned */
  verificationLevel: VerificationLevel;
  grade: TrustGrade;
  stars: number; // 0 for unaudited, 1.0 - 5.0 (0.5 steps) for scanned
  verified: boolean;
  quarantined: boolean;
  kind: ArtifactKind;
  sha256: string;
  /** Canonical SHA-256 of MCP tools[] names/descriptions/schemas for rug-pull tracking */
  toolsHash?: string;
  pillars: PillarBreakdown;
  capabilities: ArtifactCapabilities;
  analyzersRun: string[];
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
