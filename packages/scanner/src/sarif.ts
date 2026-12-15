import { ruleHelpUri } from './rules.js';
import type { SecurityFinding, Severity, TrustReport } from './types.js';

export type SarifLevel = 'error' | 'warning' | 'note';

export interface SarifEntry {
  uri: string;
  report: TrustReport;
}

export interface SarifRuleDescriptor {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  helpUri: string;
  defaultConfiguration: { level: SarifLevel };
  properties: {
    tags: string[];
    category: string;
    severity: Severity;
    cwe?: string;
    'security-severity': string;
  };
}

export interface SarifResult {
  ruleId: string;
  level: SarifLevel;
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region?: { startLine: number; snippet?: { text: string } };
    };
  }>;
  properties?: {
    severity: Severity;
    category: string;
    cwe?: string;
    penalty: number;
  };
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRuleDescriptor[];
      };
    };
    results: SarifResult[];
  }>;
}

export function severityToSarifLevel(severity: Severity): SarifLevel {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function severityToCvssScore(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.8';
    case 'medium':
      return '5.5';
    case 'low':
      return '3.1';
    default:
      return '1.0';
  }
}

function findingToRuleDescriptor(f: SecurityFinding): SarifRuleDescriptor {
  const tags = ['security', f.category];
  if (f.cwe) tags.push(f.cwe);

  return {
    id: f.id,
    name: f.title,
    shortDescription: { text: f.title },
    fullDescription: { text: f.message },
    helpUri: f.helpUri || ruleHelpUri(f.id),
    defaultConfiguration: {
      level: severityToSarifLevel(f.severity),
    },
    properties: {
      tags,
      category: f.category,
      severity: f.severity,
      ...(f.cwe ? { cwe: f.cwe } : {}),
      'security-severity': severityToCvssScore(f.severity),
    },
  };
}

/**
 * Convert one or more SkillTrust scan reports into an OASIS SARIF 2.1.0 log
 * compatible with GitHub Code Scanning (`github/codeql-action/upload-sarif`).
 */
export function toSarifLog(
  input: SarifEntry | SarifEntry[],
  options?: { toolVersion?: string; informationUri?: string }
): SarifLog {
  const entries = Array.isArray(input) ? input : [input];
  const rulesMap = new Map<string, SarifRuleDescriptor>();
  const results: SarifResult[] = [];

  for (const entry of entries) {
    const cleanUri = String(entry.uri || 'SKILL.md').replace(/\\/g, '/').replace(/^\.\//, '');
    for (const f of entry.report.findings) {
      if (!rulesMap.has(f.id)) {
        rulesMap.set(f.id, findingToRuleDescriptor(f));
      }
      const startLine = typeof f.line === 'number' && f.line >= 1 ? Math.floor(f.line) : 1;
      results.push({
        ruleId: f.id,
        level: severityToSarifLevel(f.severity),
        message: { text: f.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: cleanUri },
              region: {
                startLine,
                ...(f.snippet ? { snippet: { text: f.snippet } } : {}),
              },
            },
          },
        ],
        properties: {
          severity: f.severity,
          category: f.category,
          ...(f.cwe ? { cwe: f.cwe } : {}),
          penalty: f.penalty,
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'SkillTrust',
            version: options?.toolVersion || '3.1.0',
            informationUri: options?.informationUri || 'https://sjadalarshd-gif.github.io/skilltrust/',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}
