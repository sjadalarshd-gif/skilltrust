import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  FileCode2,
  FileJson,
  Flame,
  GitCommit,
  Lock,
  Plug,
  Radar,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type { ArtifactKind } from '@skilltrust/scanner';
import {
  appBaseUrl,
  safeHttpsUrl,
  type AdvisoriesIndexResponse,
  type AdvisorySeverity,
  type DriftRadarEvent,
  type DriftRadarResponse,
  type Lang,
  type StsaAdvisory,
} from '../types';
import { getCopy } from '../i18n';

interface Props {
  lang: Lang;
  initialSection?: 'advisories' | 'radar';
  onInspectArtifact?: (artifactId: string) => void;
}

type ClientId = 'claude' | 'cursor' | 'windsurf' | 'codex' | 'opencode' | 'antigravity' | 'vscode';

interface ClientPreset {
  id: ClientId;
  label: string;
  badge: string;
  skillsTarget: string;
  configPath: string;
  sampleSkill: string;
}

const CLIENT_PRESETS: ClientPreset[] = [
  {
    id: 'claude',
    label: 'Claude Code',
    badge: 'Anthropic CLI',
    skillsTarget: '~/.claude/skills',
    configPath: '~/.claude.json',
    sampleSkill: 'anthropics-pdf-processing',
  },
  {
    id: 'cursor',
    label: 'Cursor',
    badge: 'AI IDE',
    skillsTarget: '.cursor/skills',
    configPath: '.cursor/mcp.json',
    sampleSkill: 'anthropics-pdf-processing',
  },
  {
    id: 'windsurf',
    label: 'Windsurf',
    badge: 'Cascade IDE',
    skillsTarget: '~/.codeium/windsurf/skills',
    configPath: '~/.codeium/windsurf/mcp_config.json',
    sampleSkill: 'anthropics-pdf-processing',
  },
  {
    id: 'codex',
    label: 'Codex',
    badge: 'OpenAI CLI',
    skillsTarget: '~/.codex/skills',
    configPath: '~/.codex/config.toml',
    sampleSkill: 'anthropics-pdf-processing',
  },
  {
    id: 'opencode',
    label: 'OpenCode',
    badge: 'Terminal Agent',
    skillsTarget: '~/.config/opencode/skills',
    configPath: '~/.config/opencode/opencode.json',
    sampleSkill: 'mena-arabic-rtl-ui',
  },
  {
    id: 'antigravity',
    label: 'Antigravity',
    badge: 'AGY 2.0',
    skillsTarget: '~/.gemini/antigravity-cli/skills',
    configPath: '~/.gemini/antigravity-cli/mcp_config.json',
    sampleSkill: 'mena-arabic-rtl-ui',
  },
  {
    id: 'vscode',
    label: 'VS Code',
    badge: 'Copilot / MCP',
    skillsTarget: '.github/skills',
    configPath: '.vscode/mcp.json',
    sampleSkill: 'anthropics-pdf-processing',
  },
];

function buildOsvRecordClient(adv: StsaAdvisory, siteOrigin: string) {
  const cleanRepo = safeHttpsUrl(adv.repoUrl);
  const ghMatch = cleanRepo?.match(/^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/|$)/i);
  const pkgName = ghMatch ? `${ghMatch[1]}/${ghMatch[2].replace(/\.git$/i, '')}` : `${adv.owner}/${adv.repo}`;
  const purl = ghMatch
    ? `pkg:github/${ghMatch[1].toLowerCase()}/${ghMatch[2].replace(/\.git$/i, '').toLowerCase()}`
    : undefined;
  const gitUrl = ghMatch ? `https://github.com/${ghMatch[1]}/${ghMatch[2].replace(/\.git$/i, '')}` : undefined;

  const findingLines = adv.findings
    .slice(0, 6)
    .map(
      (f) =>
        `- **${f.ruleId}** (${String(f.severity).toUpperCase()}${f.cwe ? `, ${f.cwe}` : ''}): ${f.title}${
          f.line ? ` (line ${f.line})` : ''
        } — ${f.message}`
    )
    .join('\n');

  const details = [
    `SkillTrust automated deterministic security scanning flagged **${adv.title}** (\`${adv.artifactId}\`, kind: \`${adv.kind}\`) with severity **${adv.severity.toUpperCase()}** (Trust Grade **${adv.grade}**, Security Score **${adv.securityScore ?? 0}/100**).`,
    '',
    '### Security Findings',
    findingLines,
    '',
    '### Artifact Fingerprint',
    `- SHA-256: \`${adv.sha256}\``,
    `- Verification Tier: \`${adv.verificationLevel}\``,
    ...(adv.path ? [`- Audited Path: \`${adv.path}\``] : []),
    '',
    '### Mitigation',
    adv.mitigation,
  ].join('\n');

  const skillLink = safeHttpsUrl(adv.skillUrl) || `${siteOrigin}/?skill=${encodeURIComponent(adv.artifactId)}`;

  return {
    schema_version: '1.6.0',
    id: adv.id,
    modified: adv.modifiedAt,
    published: adv.publishedAt,
    summary: adv.summary.slice(0, 120),
    details,
    severity: [{ type: 'CVSS_V3', score: adv.cvssVector }],
    affected: [
      {
        package: {
          ecosystem: 'SkillTrust',
          name: pkgName,
          ...(purl ? { purl } : {}),
        },
        ...(gitUrl
          ? {
              ranges: [
                {
                  type: 'GIT',
                  repo: gitUrl,
                  events: [{ introduced: '0' }],
                },
              ],
            }
          : {}),
        database_specific: {
          artifact_id: adv.artifactId,
          kind: adv.kind,
          path: adv.path,
          sha256: adv.sha256,
          verification_level: adv.verificationLevel,
          trust_grade: adv.grade,
          security_score: adv.securityScore,
          quarantined: adv.quarantined,
        },
      },
    ],
    references: [
      { type: 'ADVISORY', url: skillLink },
      ...(cleanRepo ? [{ type: 'PACKAGE', url: cleanRepo }] : []),
      ...(adv.ruleIds[0] ? [{ type: 'WEB', url: `${siteOrigin}/?rule=${encodeURIComponent(adv.ruleIds[0])}` }] : []),
    ],
    credits: [{ name: 'SkillTrust Autonomous Security Scanner', type: 'FINDER' }],
    database_specific: {
      severity: adv.severity.toUpperCase(),
      cvss_score: adv.cvssScore,
      attack_type: adv.attackType,
      attack_types: adv.attackTypes,
      rule_ids: adv.ruleIds,
      cwe_ids: adv.cwes,
      scanner_version: '3.1.0',
      quarantined: adv.quarantined,
    },
  };
}

function formatDateShort(iso: string, lang: Lang): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
    return d.toLocaleDateString(lang === 'ar' ? 'ar-EG' : 'en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  } catch {
    return iso.slice(0, 10);
  }
}

const SEVERITY_BADGE: Record<AdvisorySeverity, string> = {
  critical: 'border-rose-500/45 bg-rose-500/15 text-rose-200',
  high: 'border-amber-500/45 bg-amber-500/15 text-amber-200',
  medium: 'border-yellow-500/40 bg-yellow-500/12 text-yellow-200',
  low: 'border-cyan-500/40 bg-cyan-500/12 text-cyan-200',
};

const CAPABILITY_LABELS: Record<string, { en: string; ar: string; tone: string }> = {
  shellExec: { en: 'Shell Exec', ar: 'تنفيذ أوامر طرفية', tone: 'border-rose-500/35 bg-rose-500/12 text-rose-200' },
  secretAccess: { en: 'Secret / Env Read', ar: 'قراءة أسرار البيئة', tone: 'border-amber-500/35 bg-amber-500/12 text-amber-200' },
  networkAccess: { en: 'Outbound Network', ar: 'اتصال شبكي خارجي', tone: 'border-cyan-500/35 bg-cyan-500/12 text-cyan-200' },
  filesystemRead: { en: 'Filesystem Read', ar: 'قراءة ملفات النظام', tone: 'border-indigo-500/35 bg-indigo-500/12 text-indigo-200' },
  filesystemWrite: { en: 'Filesystem Write', ar: 'كتابة ملفات النظام', tone: 'border-purple-500/35 bg-purple-500/12 text-purple-200' },
};

const PAGE_BATCH = 18;

export function AdvisoriesRadarView({ lang, initialSection = 'advisories', onInspectArtifact }: Props) {
  const isAr = lang === 'ar';
  const t = getCopy(lang).advisoriesRadar;
  const siteOrigin = appBaseUrl();

  const [section, setSection] = useState<'advisories' | 'radar'>(initialSection);
  const [advisoriesData, setAdvisoriesData] = useState<AdvisoriesIndexResponse | null>(null);
  const [radarData, setRadarData] = useState<DriftRadarResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);

  // Advisories filter state
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | AdvisorySeverity>('all');
  const [attackFilter, setAttackFilter] = useState<string>('all');
  const [kindFilter, setKindFilter] = useState<'all' | ArtifactKind>('all');
  const [visibleCount, setVisibleCount] = useState(PAGE_BATCH);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Drift Radar filter state
  const [radarMode, setRadarMode] = useState<'all' | 'live' | 'baseline'>('all');
  const [radarSearch, setRadarSearch] = useState('');

  // Multi-Client CLI / skilltrust.lock bar state
  const [client, setClient] = useState<ClientId>('claude');
  const [cliMode, setCliMode] = useState<'cli' | 'lock'>('cli');

  // Clipboard micro-feedback state
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const triggerCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1800);
  };

  useEffect(() => {
    setSection(initialSection);
  }, [initialSection]);

  const loadFeeds = () => {
    setLoading(true);
    setError(false);
    Promise.all([
      fetch(`${import.meta.env.BASE_URL}api/v1/advisories/index.json`).then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json() as Promise<AdvisoriesIndexResponse>;
      }),
      fetch(`${import.meta.env.BASE_URL}api/v1/drift-radar.json`).then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json() as Promise<DriftRadarResponse>;
      }),
    ])
      .then(([advRes, driftRes]) => {
        setAdvisoriesData(advRes);
        setRadarData(driftRes);
        setLoading(false);
      })
      .catch(() => {
        setError(true);
        setLoading(false);
      });
  };

  useEffect(() => {
    loadFeeds();
  }, []);

  useEffect(() => {
    setVisibleCount(PAGE_BATCH);
  }, [search, severityFilter, attackFilter, kindFilter]);

  const filteredAdvisories = useMemo(() => {
    if (!advisoriesData) return [];
    const q = search.trim().toLowerCase();
    return advisoriesData.advisories.filter((adv) => {
      if (severityFilter !== 'all' && adv.severity !== severityFilter) return false;
      if (kindFilter !== 'all' && adv.kind !== kindFilter) return false;
      if (attackFilter !== 'all' && adv.attackType !== attackFilter && !adv.attackTypes.includes(attackFilter)) {
        return false;
      }
      if (!q) return true;
      return (
        adv.id.toLowerCase().includes(q) ||
        adv.artifactId.toLowerCase().includes(q) ||
        adv.title.toLowerCase().includes(q) ||
        adv.owner.toLowerCase().includes(q) ||
        adv.repo.toLowerCase().includes(q) ||
        adv.sha256.toLowerCase().includes(q) ||
        adv.summary.toLowerCase().includes(q) ||
        adv.summaryAr.toLowerCase().includes(q) ||
        adv.ruleIds.some((r) => r.toLowerCase().includes(q)) ||
        adv.cwes.some((c) => c.toLowerCase().includes(q))
      );
    });
  }, [advisoriesData, search, severityFilter, kindFilter, attackFilter]);

  const visibleAdvisories = useMemo(
    () => filteredAdvisories.slice(0, visibleCount),
    [filteredAdvisories, visibleCount]
  );

  const filteredRadarEvents = useMemo(() => {
    if (!radarData) return [];
    const q = radarSearch.trim().toLowerCase();
    return radarData.events.filter((ev) => {
      if (radarMode === 'live' && ev.isBaseline) return false;
      if (radarMode === 'baseline' && !ev.isBaseline) return false;
      if (!q) return true;
      return (
        ev.title.toLowerCase().includes(q) ||
        ev.artifactId.toLowerCase().includes(q) ||
        ev.owner.toLowerCase().includes(q) ||
        ev.repo.toLowerCase().includes(q) ||
        (ev.stsaId ? ev.stsaId.toLowerCase().includes(q) : false) ||
        ev.eventType.toLowerCase().includes(q) ||
        ev.changes.newRules.some((r) => r.toLowerCase().includes(q))
      );
    });
  }, [radarData, radarMode, radarSearch]);

  const handleExportFilteredOsv = () => {
    const records = filteredAdvisories.map((adv) => buildOsvRecordClient(adv, siteOrigin));
    const payload = {
      schema_version: '1.6.0',
      source: 'SkillTrust Security Advisories (STSA)',
      generated_at: advisoriesData?.generatedAt || new Date().toISOString(),
      count: records.length,
      vulnerabilities: records,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download =
      filteredAdvisories.length === advisoriesData?.advisories.length
        ? 'skilltrust-stsa-osv-1.6.json'
        : `skilltrust-stsa-filtered-${records.length}.osv.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const jumpToStsa = (stsaId: string) => {
    setSection('advisories');
    setSeverityFilter('all');
    setAttackFilter('all');
    setKindFilter('all');
    setSearch(stsaId);
    setExpandedId(stsaId);
    window.scrollTo({ top: 260, behavior: 'smooth' });
  };

  const activeClient = CLIENT_PRESETS.find((c) => c.id === client) || CLIENT_PRESETS[0];

  const clientCliSnippet = useMemo(() => {
    return [
      `# 1. Pre-install deterministic gate for ${activeClient.label} (blocks < Grade B / STSA quarantined)`,
      `npx @skilltrust/cli gate ${activeClient.skillsTarget} --min-score 78 --sarif-out skilltrust.sarif`,
      ``,
      `# 2. Install verified artifact with SHA-256 check & auto-write .skilltrust.lock.json`,
      `npx @skilltrust/cli install ${activeClient.sampleSkill} --target ${activeClient.skillsTarget}`,
      ``,
      `# 3. Continuous rug-pull & line-by-line drift verification (${activeClient.configPath})`,
      `npx @skilltrust/cli audit ${activeClient.skillsTarget}/${activeClient.sampleSkill}/SKILL.md --flagged-only`,
    ].join('\n');
  }, [activeClient]);

  const clientLockSnippet = useMemo(() => {
    return JSON.stringify(
      {
        $schema: `${siteOrigin}/api/v1/openapi.json`,
        lockfileVersion: '3.1.0',
        client: activeClient.id,
        targetDir: activeClient.skillsTarget,
        policy: {
          minSecurityScore: 78,
          minGrade: 'B',
          blockQuarantined: true,
          enforceSha256Pinning: true,
          advisoryFeed: `${siteOrigin}/api/v1/advisories/osv.json`,
        },
        artifacts: {
          [activeClient.sampleSkill]: {
            kind: 'skill',
            grade: 'A',
            securityScore: 96,
            verificationLevel: 'source-scanned',
            sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            lockedAt: '2026-12-15T00:00:00Z',
          },
        },
      },
      null,
      2
    );
  }, [activeClient, siteOrigin]);

  const eventMeta = (ev: DriftRadarEvent) => {
    switch (ev.eventType) {
      case 'rug-pull':
        return {
          label: isAr ? 'انقلاب أمني (Rug-Pull)' : 'Rug-Pull Detected',
          tone: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
          dot: 'bg-rose-400',
        };
      case 'quarantine-entered':
      case 'quarantine-detected':
        return {
          label: ev.isBaseline
            ? isAr
              ? 'عزل أمني مرصود (Quarantined)'
              : 'Quarantine Baseline Alert'
            : isAr
              ? 'دخول حجر أمني جديد'
              : 'Entered Quarantine',
          tone: 'border-rose-500/40 bg-rose-500/14 text-rose-200',
          dot: 'bg-rose-400',
        };
      case 'capability-escalation':
        return {
          label: isAr ? 'تصعيد صلاحيات خطرة' : 'Capability Escalation',
          tone: 'border-amber-500/45 bg-amber-500/15 text-amber-200',
          dot: 'bg-amber-400',
        };
      case 'grade-downgrade':
        return {
          label: isAr ? 'تراجع التقدير الأمني' : 'Grade Downgrade',
          tone: 'border-orange-500/45 bg-orange-500/15 text-orange-200',
          dot: 'bg-orange-400',
        };
      case 'hash-mutation':
        return {
          label: isAr ? 'تغيّر بصمة SHA-256' : 'SHA-256 Mutation',
          tone: 'border-cyan-500/45 bg-cyan-500/15 text-cyan-200',
          dot: 'bg-cyan-400',
        };
      case 'grade-recovery':
        return {
          label: isAr ? 'تعافٍ ورفع العزل' : 'Remediated & Recovered',
          tone: 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200',
          dot: 'bg-emerald-400',
        };
      default:
        return {
          label: ev.eventType,
          tone: 'border-slate-600 bg-slate-800/80 text-slate-200',
          dot: 'bg-slate-400',
        };
    }
  };

  return (
    <div className="space-y-6">
      {/* 1. Cinematic 2.5D Spotlight Hero: STSA + OSV 1.6 + Drift Radar Telemetry */}
      <section className="glass-25d relative overflow-hidden rounded-3xl px-5 py-7 sm:px-9 sm:py-8">
        <div aria-hidden="true" className="spatial-grid-mask pointer-events-none absolute inset-0" />
        <div
          aria-hidden="true"
          className="ambient-float-glow pointer-events-none absolute -top-24 end-10 h-56 w-56 rounded-full bg-rose-500/12 blur-3xl"
        />
        <div
          aria-hidden="true"
          className="ambient-float-glow pointer-events-none absolute -bottom-24 start-8 h-56 w-56 rounded-full bg-emerald-500/12 blur-3xl"
        />

        <div className="relative z-10 flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
          <div className="max-w-3xl">
            <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-rose-500/30 bg-rose-500/10 px-3.5 py-1 text-[11px] font-semibold text-rose-200">
              <span className="relative flex h-2.5 w-2.5 items-center justify-center">
                <span className="radar-pulse-ring absolute inline-flex h-full w-full rounded-full bg-rose-400" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-rose-400" />
              </span>
              <span>{t.eyebrow}</span>
            </div>

            <h1 className="mt-3.5 text-2xl font-extrabold tracking-tight text-white sm:text-3xl lg:text-4xl">
              {t.title}
            </h1>
            <p className="mt-2.5 text-xs leading-relaxed text-slate-300 sm:text-sm">{t.subtitle}</p>
          </div>

          {/* OSV 1.6.0 Machine Feed Actions */}
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <a
              href={`${import.meta.env.BASE_URL}api/v1/advisories/osv.json`}
              download="skilltrust-stsa-osv-1.6.json"
              className="inline-flex items-center gap-2 rounded-2xl bg-emerald-500 px-4 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-emerald-500/20 transition hover:bg-emerald-400"
            >
              <Download className="h-4 w-4" />
              <span>{t.downloadOsv}</span>
            </a>

            <button
              type="button"
              onClick={handleExportFilteredOsv}
              disabled={!advisoriesData || filteredAdvisories.length === 0}
              className="inline-flex items-center gap-1.5 rounded-2xl border border-white/[0.12] bg-white/[0.04] px-3.5 py-2.5 text-xs font-semibold text-slate-100 transition hover:border-cyan-400/50 hover:text-cyan-200 disabled:opacity-40"
            >
              <FileJson className="h-3.5 w-3.5 text-cyan-400" />
              <span>{t.exportFilteredOsv}</span>
            </button>

            <button
              type="button"
              onClick={() => triggerCopy('osv-url', `${siteOrigin}/api/v1/advisories/osv.json`)}
              className="inline-flex items-center gap-1.5 rounded-2xl border border-white/[0.1] bg-[#070a11]/80 px-3.5 py-2.5 font-mono text-[11px] font-semibold text-slate-300 transition hover:border-emerald-500/45 hover:text-emerald-300"
            >
              {copiedKey === 'osv-url' ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5 text-emerald-400" />
              )}
              <span>{copiedKey === 'osv-url' ? t.copiedUrl : t.copyFeedUrl}</span>
            </button>
          </div>
        </div>

        {/* 4-Card 2.5D Telemetry Strip */}
        <div className="relative z-10 mt-6 grid grid-cols-2 gap-3 border-t border-white/[0.07] pt-5 sm:grid-cols-4">
          <button
            type="button"
            onClick={() => setSection('advisories')}
            className="glass-25d-interactive rounded-2xl border border-rose-500/25 bg-rose-950/20 px-4 py-3 text-start"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold text-rose-200/90">
                {isAr ? 'نشرات STSA النشطة' : 'Active STSA Advisories'}
              </span>
              <ShieldAlert className="h-4 w-4 text-rose-400" />
            </div>
            <div dir="ltr" className="mt-1 font-mono text-xl font-extrabold text-white sm:text-2xl">
              {advisoriesData ? advisoriesData.stats.total.toLocaleString() : '—'}
            </div>
            <div dir="ltr" className="mt-0.5 font-mono text-[10px] text-rose-300/90">
              {advisoriesData
                ? `${advisoriesData.stats.bySeverity.critical} CRIT · ${advisoriesData.stats.bySeverity.high} HIGH · OSV 1.6`
                : 'OSV 1.6.0'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setSection('radar')}
            className="glass-25d-interactive rounded-2xl border border-white/[0.08] bg-white/[0.03] px-4 py-3 text-start"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold text-slate-300">{t.radarMonitored}</span>
              <Radar className="h-4 w-4 text-cyan-400" />
            </div>
            <div dir="ltr" className="mt-1 font-mono text-xl font-extrabold text-cyan-300 sm:text-2xl">
              {radarData ? radarData.summary.monitoredArtifacts.toLocaleString() : '—'}
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400">
              {isAr ? 'فحص مستمر عبر دورات المزامنة' : 'Tracked across 24/7 sync cycles'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setSection('radar')}
            className="glass-25d-interactive rounded-2xl border border-white/[0.08] bg-white/[0.03] px-4 py-3 text-start"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold text-slate-300">{t.radarPinned}</span>
              <Lock className="h-4 w-4 text-emerald-400" />
            </div>
            <div dir="ltr" className="mt-1 font-mono text-xl font-extrabold text-emerald-300 sm:text-2xl">
              {radarData ? radarData.summary.sha256Pinned.toLocaleString() : '—'}
            </div>
            <div className="mt-0.5 text-[10px] text-slate-400">
              {isAr ? 'بصمات مصدرية مضادة للتلاعب' : 'Cryptographic SHA-256 digests'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setSection('radar')}
            className="glass-25d-interactive rounded-2xl border border-amber-500/25 bg-amber-950/15 px-4 py-3 text-start"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold text-amber-200">{t.radarTrifecta}</span>
              <Flame className="h-4 w-4 text-amber-400" />
            </div>
            <div dir="ltr" className="mt-1 font-mono text-xl font-extrabold text-amber-300 sm:text-2xl">
              {radarData ? radarData.watchMetrics.highRiskCapabilities.lethalTrifecta.toLocaleString() : '—'}
            </div>
            <div className="mt-0.5 text-[10px] text-amber-200/80">
              {isAr ? 'أسرار + شبكة + قراءة/تنفيذ' : 'Secrets + Network + Shell/FS'}
            </div>
          </button>
        </div>
      </section>

      {/* 2. Interactive Multi-Client CLI Gate & skilltrust.lock Pinning Bar (7 Clients) */}
      <section className="glass-25d-elevated rounded-3xl p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-emerald-400" />
              <h2 className="text-base font-extrabold text-white sm:text-lg">{t.cliBarTitle}</h2>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-300">{t.cliBarSub}</p>
          </div>

          <div
            role="tablist"
            aria-label={isAr ? 'وضع النسخ' : 'Snippet mode'}
            className="inline-flex shrink-0 items-center gap-1 self-start rounded-xl border border-white/[0.09] bg-[#060910]/90 p-1 sm:self-auto"
          >
            <button
              type="button"
              role="tab"
              aria-selected={cliMode === 'cli'}
              onClick={() => setCliMode('cli')}
              className={`rounded-lg px-3 py-1.5 font-mono text-[11px] font-semibold transition ${
                cliMode === 'cli' ? 'bg-emerald-500/20 text-emerald-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              CLI Gate
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={cliMode === 'lock'}
              onClick={() => setCliMode('lock')}
              className={`rounded-lg px-3 py-1.5 font-mono text-[11px] font-semibold transition ${
                cliMode === 'lock' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              skilltrust.lock
            </button>
          </div>
        </div>

        {/* 7-Client Selector Strip */}
        <div
          role="tablist"
          aria-label={isAr ? 'اختر عميل الذكاء الاصطناعي' : 'Select AI Coding Client'}
          className="no-scrollbar mt-4 flex items-center gap-1.5 overflow-x-auto pb-1"
        >
          {CLIENT_PRESETS.map((preset) => {
            const active = preset.id === client;
            return (
              <button
                key={preset.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setClient(preset.id)}
                className={`inline-flex shrink-0 items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-bold transition ${
                  active
                    ? 'border-emerald-400/50 bg-emerald-500/15 text-emerald-200 shadow-sm shadow-emerald-500/15'
                    : 'border-white/[0.07] bg-[#070a11]/75 text-slate-300 hover:border-white/[0.16] hover:text-white'
                }`}
              >
                <span>{preset.label}</span>
                <span className="rounded-md bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-300">
                  {preset.badge}
                </span>
              </button>
            );
          })}
        </div>

        {/* Terminal / Lockfile Code Box */}
        <div className="mt-3 overflow-hidden rounded-2xl border border-white/[0.09] bg-[#05080f]/95">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] bg-white/[0.02] px-4 py-2.5">
            <div dir="ltr" className="flex items-center gap-2 font-mono text-[11px] text-slate-300">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              <span className="font-semibold text-white">{activeClient.label}</span>
              <span className="text-slate-500">·</span>
              <span className="text-cyan-300">
                {cliMode === 'cli' ? activeClient.skillsTarget : `${activeClient.skillsTarget}/skilltrust.lock`}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  triggerCopy(
                    `client-${cliMode}`,
                    cliMode === 'cli' ? clientCliSnippet : clientLockSnippet
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 font-mono text-[11px] font-bold text-emerald-200 transition hover:bg-emerald-500/25"
              >
                {copiedKey === `client-${cliMode}` ? (
                  <Check className="h-3.5 w-3.5 text-emerald-300" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                <span>
                  {copiedKey === `client-${cliMode}`
                    ? cliMode === 'cli'
                      ? t.copiedCli
                      : t.copiedLock
                    : cliMode === 'cli'
                      ? t.copyCli
                      : t.copyLock}
                </span>
              </button>
            </div>
          </div>

          <pre
            dir="ltr"
            className="overflow-x-auto p-4 font-mono text-[11.5px] leading-relaxed text-slate-200 sm:text-xs"
          >
            {cliMode === 'cli' ? clientCliSnippet : clientLockSnippet}
          </pre>
        </div>
      </section>

      {/* 3. Primary Mode Switcher: STSA Security Advisories vs Rug-Pull & Drift Radar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label={isAr ? 'أقسام الرصد الأمني' : 'Security Intelligence Views'}
          className="inline-flex items-center gap-1.5 rounded-2xl border border-white/[0.08] bg-[#0a0f18]/90 p-1.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={section === 'advisories'}
            onClick={() => setSection('advisories')}
            className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-bold transition sm:text-sm ${
              section === 'advisories'
                ? 'bg-rose-500/20 text-rose-200 ring-1 ring-rose-500/45'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            <ShieldAlert className="h-4 w-4" />
            <span>{t.tabAdvisories}</span>
            {advisoriesData && (
              <span
                dir="ltr"
                className="rounded-full bg-rose-500/25 px-2 py-0.5 font-mono text-[11px] text-rose-200"
              >
                {advisoriesData.stats.total}
              </span>
            )}
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={section === 'radar'}
            onClick={() => setSection('radar')}
            className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-bold transition sm:text-sm ${
              section === 'radar'
                ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/45'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            <Activity className="h-4 w-4" />
            <span>{t.tabRadar}</span>
            {radarData && (
              <span
                dir="ltr"
                className="rounded-full bg-cyan-500/25 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
              >
                {radarData.summary.totalEvents}
              </span>
            )}
          </button>
        </div>

        {advisoriesData && (
          <span dir="ltr" className="font-mono text-[11px] text-slate-400">
            Spec: {advisoriesData.spec} · OSV {advisoriesData.osvSchemaVersion} · Synced{' '}
            {formatDateShort(advisoriesData.generatedAt, 'en')}
          </span>
        )}
      </div>

      {/* Loading & Error Handling */}
      {loading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {[1, 2, 3, 4].map((n) => (
            <div key={n} className="glass-25d h-48 animate-pulse rounded-2xl" />
          ))}
        </div>
      ) : error ? (
        <div className="glass-25d-danger rounded-2xl p-10 text-center">
          <p className="text-sm font-bold text-rose-200">
            {isAr
              ? 'تعذّر تحميل بيانات النشرات الأمنية ورادار التغيّر'
              : 'Could not load STSA advisories or Drift Radar telemetry'}
          </p>
          <button
            type="button"
            onClick={loadFeeds}
            className="mt-4 rounded-xl bg-emerald-500 px-5 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-400"
          >
            {isAr ? 'إعادة المحاولة' : 'Retry'}
          </button>
        </div>
      ) : section === 'advisories' && advisoriesData ? (
        /* ====================================================================
           4A. STSA SECURITY ADVISORIES EXPLORER
           ==================================================================== */
        <div className="space-y-5">
          {/* Filter Controls Panel */}
          <div className="glass-25d space-y-3.5 rounded-2xl p-4">
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute top-1/2 start-3.5 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={t.searchPlaceholder}
                  aria-label={t.searchPlaceholder}
                  className="w-full rounded-xl border border-white/[0.1] bg-[#060911]/90 py-2.5 ps-10 pe-9 text-xs text-white placeholder:text-slate-400 outline-none transition focus:border-rose-400/60 sm:text-sm"
                />
                {search && (
                  <button
                    type="button"
                    onClick={() => setSearch('')}
                    aria-label={isAr ? 'مسح البحث' : 'Clear search'}
                    className="absolute top-1/2 end-2.5 -translate-y-1/2 rounded-lg p-1 text-slate-400 hover:text-white"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              {/* Severity Filter Pills */}
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'all', label: t.allSeverities, count: advisoriesData.stats.total },
                    {
                      id: 'critical',
                      label: isAr ? 'حرجة (Critical)' : 'Critical',
                      count: advisoriesData.stats.bySeverity.critical,
                    },
                    {
                      id: 'high',
                      label: isAr ? 'عالية (High)' : 'High',
                      count: advisoriesData.stats.bySeverity.high,
                    },
                  ] as const
                ).map((sev) => (
                  <button
                    key={sev.id}
                    type="button"
                    aria-pressed={severityFilter === sev.id}
                    onClick={() => setSeverityFilter(sev.id)}
                    className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                      severityFilter === sev.id
                        ? 'border-rose-500/50 bg-rose-500/18 text-rose-200'
                        : 'border-white/[0.08] bg-white/[0.02] text-slate-300 hover:text-white'
                    }`}
                  >
                    <span>{sev.label}</span>
                    <span dir="ltr" className="font-mono text-[10px] opacity-80">
                      ({sev.count})
                    </span>
                  </button>
                ))}

                {/* Kind Selector */}
                <select
                  value={kindFilter}
                  onChange={(e) => setKindFilter(e.target.value as 'all' | ArtifactKind)}
                  aria-label={t.allKinds}
                  className="rounded-xl border border-white/[0.09] bg-[#070a12] px-3 py-1.5 text-xs font-semibold text-slate-200 outline-none"
                >
                  <option value="all">{t.allKinds}</option>
                  <option value="mcp">MCP ({advisoriesData.stats.byKind.mcp})</option>
                  <option value="skill">SKILL.md ({advisoriesData.stats.byKind.skill})</option>
                  <option value="plugin">Plugin ({advisoriesData.stats.byKind.plugin})</option>
                </select>
              </div>
            </div>

            {/* Attack-Type Interactive Strip */}
            <div className="no-scrollbar flex items-center gap-1.5 overflow-x-auto border-t border-white/[0.06] pt-3">
              <button
                type="button"
                aria-pressed={attackFilter === 'all'}
                onClick={() => setAttackFilter('all')}
                className={`shrink-0 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                  attackFilter === 'all'
                    ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200'
                    : 'border-white/[0.07] bg-white/[0.02] text-slate-300 hover:text-white'
                }`}
              >
                {t.allAttackTypes}
              </button>
              {advisoriesData.attackTypes.map((atk) => (
                <button
                  key={atk.id}
                  type="button"
                  aria-pressed={attackFilter === atk.id}
                  onClick={() => setAttackFilter(attackFilter === atk.id ? 'all' : atk.id)}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                    attackFilter === atk.id
                      ? 'border-rose-500/50 bg-rose-500/20 text-rose-200'
                      : 'border-white/[0.07] bg-white/[0.02] text-slate-300 hover:border-white/[0.15] hover:text-white'
                  }`}
                >
                  <span>{isAr ? atk.labelAr : atk.label}</span>
                  <span dir="ltr" className="rounded bg-black/35 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                    {atk.count}
                  </span>
                </button>
              ))}
            </div>

            {/* Active Filter Status Row */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.05] pt-2.5 text-[11px] text-slate-300">
              <span className="font-mono">
                {t.showingCount(visibleAdvisories.length, filteredAdvisories.length)}
              </span>
              {(search || severityFilter !== 'all' || attackFilter !== 'all' || kindFilter !== 'all') && (
                <button
                  type="button"
                  onClick={() => {
                    setSearch('');
                    setSeverityFilter('all');
                    setAttackFilter('all');
                    setKindFilter('all');
                  }}
                  className="inline-flex items-center gap-1 text-rose-300 hover:underline"
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>{isAr ? 'إعادة ضبط الفلاتر' : 'Reset filters'}</span>
                </button>
              )}
            </div>
          </div>

          {/* Advisory Cards List */}
          {visibleAdvisories.length === 0 ? (
            <div className="glass-25d rounded-2xl p-12 text-center">
              <p className="text-sm font-bold text-slate-200">
                {isAr ? 'لا توجد نشرات أمنية مطابقة للفلاتر الحالية' : 'No security advisories match your current filters'}
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {visibleAdvisories.map((adv) => {
                const isExpanded = expandedId === adv.id;
                const safeRepo = safeHttpsUrl(adv.repoUrl);
                const KindIcon = adv.kind === 'mcp' ? Cpu : adv.kind === 'plugin' ? Plug : FileCode2;

                return (
                  <article
                    key={adv.id}
                    className={`rounded-2xl p-5 ${
                      adv.severity === 'critical' ? 'glass-25d-danger' : 'glass-25d'
                    } glass-25d-interactive flex flex-col justify-between`}
                  >
                    <div>
                      {/* Top ID & Severity Bar */}
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            dir="ltr"
                            className="rounded-lg border border-white/[0.14] bg-[#060911]/90 px-2.5 py-1 font-mono text-xs font-extrabold text-white"
                          >
                            {adv.id}
                          </span>
                          <span
                            dir="ltr"
                            className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 font-mono text-[11px] font-bold uppercase ${SEVERITY_BADGE[adv.severity]}`}
                          >
                            <AlertOctagon className="h-3 w-3" />
                            <span>
                              {adv.severity} · CVSS {adv.cvssScore.toFixed(1)}
                            </span>
                          </span>
                        </div>

                        <div className="flex items-center gap-1.5">
                          <span className="inline-flex items-center gap-1 rounded-lg border border-white/[0.09] bg-black/35 px-2 py-1 font-mono text-[10px] font-semibold uppercase text-slate-200">
                            <KindIcon className="h-3 w-3 text-cyan-400" />
                            <span>{adv.kind}</span>
                          </span>
                          {adv.quarantined && (
                            <span
                              dir="ltr"
                              className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/20 px-2 py-1 font-mono text-[10px] font-bold text-rose-200"
                            >
                              <Lock className="h-3 w-3" />
                              <span>F · {adv.securityScore ?? adv.trustScore}</span>
                            </span>
                          )}
                        </div>
                      </div>

                      {/* Title & Repository */}
                      <div className="mt-3">
                        <h3 className="text-base font-extrabold tracking-tight text-white">{adv.title}</h3>
                        <p dir="ltr" className="mt-0.5 font-mono text-[11px] text-slate-400 text-start">
                          {adv.owner}/{adv.repo}
                          {adv.path ? ` · ${adv.path}` : ''}
                        </p>
                      </div>

                      {/* Bilingual Summary */}
                      <p className="mt-2.5 text-xs leading-relaxed text-slate-200">
                        {isAr ? adv.summaryAr : adv.summary}
                      </p>

                      {/* Attack Vector, Rules & CWE Chips */}
                      <div className="mt-3 flex flex-wrap items-center gap-1.5">
                        <span className="rounded-lg border border-rose-400/35 bg-rose-500/12 px-2.5 py-0.5 text-[11px] font-semibold text-rose-200">
                          {isAr ? adv.attackTypeLabelAr : adv.attackTypeLabel}
                        </span>
                        {adv.ruleIds.map((rule) => (
                          <span
                            key={rule}
                            dir="ltr"
                            className="rounded-md border border-white/[0.1] bg-[#070a12] px-2 py-0.5 font-mono text-[10.5px] font-semibold text-amber-300"
                          >
                            {rule}
                          </span>
                        ))}
                        {adv.cwes.map((cwe) => (
                          <span
                            key={cwe}
                            dir="ltr"
                            className="rounded-md border border-cyan-500/25 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10.5px] text-cyan-200"
                          >
                            {cwe}
                          </span>
                        ))}
                      </div>

                      {/* Expandable Technical Evidence & Mitigation Drawer */}
                      {isExpanded && (
                        <div className="mt-4 space-y-3 rounded-xl border border-white/[0.09] bg-[#05080f]/95 p-3.5 text-xs">
                          <div>
                            <div className="font-bold text-slate-200">{t.findingsLabel}</div>
                            <div className="mt-2 space-y-2">
                              {adv.findings.map((f, idx) => (
                                <div
                                  key={`${f.ruleId}-${f.line ?? idx}`}
                                  className="rounded-lg border border-white/[0.07] bg-white/[0.02] p-2.5"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-1">
                                    <span dir="ltr" className="font-mono text-[11px] font-bold text-rose-300">
                                      [{f.ruleId}] {isAr && f.titleAr ? f.titleAr : f.title}
                                    </span>
                                    <span dir="ltr" className="font-mono text-[10px] text-slate-400">
                                      {f.cwe ? `${f.cwe} · ` : ''}
                                      {f.line ? `L${f.line}` : f.severity.toUpperCase()}
                                    </span>
                                  </div>
                                  <p className="mt-1 text-[11.5px] leading-relaxed text-slate-300">
                                    {isAr && f.messageAr ? f.messageAr : f.message}
                                  </p>
                                  {f.snippet && (
                                    <pre
                                      dir="ltr"
                                      className="mt-1.5 overflow-x-auto rounded bg-black/60 px-2.5 py-1.5 font-mono text-[10.5px] text-amber-200/95"
                                    >
                                      {f.snippet}
                                    </pre>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>

                          <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.07] p-2.5">
                            <div className="font-bold text-emerald-300">{t.mitigationLabel}</div>
                            <p className="mt-1 text-[11.5px] leading-relaxed text-slate-200">
                              {isAr ? adv.mitigationAr : adv.mitigation}
                            </p>
                          </div>

                          <div
                            dir="ltr"
                            className="flex flex-col gap-1 border-t border-white/[0.06] pt-2 font-mono text-[10.5px] text-slate-400"
                          >
                            <div className="truncate">
                              <span className="text-slate-500">CVSS:</span> {adv.cvssVector}
                            </div>
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate">
                                <span className="text-slate-500">SHA-256:</span> {adv.sha256}
                              </span>
                              <button
                                type="button"
                                onClick={() => triggerCopy(`sha-${adv.id}`, adv.sha256)}
                                className="shrink-0 text-emerald-300 hover:underline"
                              >
                                {copiedKey === `sha-${adv.id}` ? '✓' : 'Copy'}
                              </button>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Card Action Bar */}
                    <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          onClick={() => setExpandedId(isExpanded ? null : adv.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-white/[0.03] px-2.5 py-1.5 text-[11px] font-semibold text-slate-200 transition hover:border-white/[0.22]"
                        >
                          {isExpanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                          <span>
                            {isAr
                              ? `الأدلة (${adv.findings.length})`
                              : `Evidence (${adv.findings.length})`}
                          </span>
                        </button>

                        <button
                          type="button"
                          onClick={() =>
                            triggerCopy(
                              `osv-${adv.id}`,
                              JSON.stringify(buildOsvRecordClient(adv, siteOrigin), null, 2)
                            )
                          }
                          className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1.5 font-mono text-[11px] font-semibold text-cyan-200 transition hover:border-cyan-400/60"
                        >
                          {copiedKey === `osv-${adv.id}` ? (
                            <Check className="h-3 w-3 text-emerald-300" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          <span>{copiedKey === `osv-${adv.id}` ? t.copiedOsv : t.copyOsvRecord}</span>
                        </button>
                      </div>

                      <div className="flex items-center gap-2">
                        {safeRepo && (
                          <a
                            href={safeRepo}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 rounded-lg border border-white/[0.09] px-2.5 py-1.5 text-[11px] font-semibold text-slate-300 transition hover:border-white/[0.22] hover:text-white"
                          >
                            <span>{t.affectedRepo}</span>
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        )}

                        {onInspectArtifact && (
                          <button
                            type="button"
                            onClick={() => onInspectArtifact(adv.artifactId)}
                            className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/12 px-2.5 py-1.5 text-[11px] font-bold text-emerald-200 transition hover:bg-emerald-500/20"
                          >
                            <span>{t.inspectArtifact}</span>
                            <ArrowUpRight className="h-3.5 w-3.5 rtl:rotate-[-90deg]" />
                          </button>
                        )}
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}

          {visibleCount < filteredAdvisories.length && (
            <div className="flex justify-center pt-2">
              <button
                type="button"
                onClick={() => setVisibleCount((prev) => prev + PAGE_BATCH)}
                className="glass-25d glass-25d-interactive rounded-2xl px-6 py-2.5 text-xs font-bold text-emerald-300"
              >
                {t.loadMore} ({filteredAdvisories.length - visibleCount}+)
              </button>
            </div>
          )}
        </div>
      ) : radarData ? (
        /* ====================================================================
           4B. RUG-PULL & CAPABILITY DRIFT RADAR TIMELINE
           ==================================================================== */
        <div className="space-y-5">
          {/* Capability Posture Watch Strip */}
          <div className="glass-25d rounded-2xl p-5">
            <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <div>
                <h2 className="text-base font-extrabold text-white sm:text-lg">{t.radarTimelineTitle}</h2>
                <p className="mt-1 text-xs text-slate-300">{t.radarTimelineSub}</p>
              </div>
              <div
                dir="ltr"
                className={`inline-flex items-center gap-2 self-start rounded-xl border px-3.5 py-2 font-mono text-xs font-bold sm:self-auto ${
                  radarData.summary.rugPulls > 0
                    ? 'border-rose-500/50 bg-rose-500/20 text-rose-200'
                    : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                }`}
              >
                {radarData.summary.rugPulls > 0 ? (
                  <AlertTriangle className="h-4 w-4 text-rose-300" />
                ) : (
                  <ShieldCheck className="h-4 w-4 text-emerald-300" />
                )}
                <span>
                  Rug-Pulls: {radarData.summary.rugPulls} · Cycles: {radarData.cyclesTracked}
                </span>
              </div>
            </div>

            <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              {[
                {
                  label: isAr ? 'الثالوث الخطر (Lethal Trifecta)' : 'Lethal Trifecta Posture',
                  val: radarData.watchMetrics.highRiskCapabilities.lethalTrifecta,
                  accent: 'text-rose-300',
                },
                {
                  label: isAr ? 'تنفيذ أوامر (shellExec)' : 'Shell Execution Capable',
                  val: radarData.watchMetrics.highRiskCapabilities.shellExec,
                  accent: 'text-amber-300',
                },
                {
                  label: isAr ? 'وصول لأسرار البيئة (Secrets)' : 'Secret / Env Readers',
                  val: radarData.watchMetrics.highRiskCapabilities.secretAccess,
                  accent: 'text-cyan-300',
                },
                {
                  label: isAr ? 'اتصال شبكي خارجي (Network)' : 'Outbound Network Capable',
                  val: radarData.watchMetrics.highRiskCapabilities.networkAccess,
                  accent: 'text-indigo-300',
                },
              ].map((m) => (
                <div
                  key={m.label}
                  className="rounded-xl border border-white/[0.07] bg-[#060911]/75 px-3.5 py-2.5"
                >
                  <div dir="ltr" className={`font-mono text-lg font-extrabold ${m.accent}`}>
                    {m.val.toLocaleString()}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-300">{m.label}</div>
                </div>
              ))}
            </div>

            {/* Radar Filter Bar */}
            <div className="mt-4 flex flex-col justify-between gap-3 border-t border-white/[0.07] pt-4 sm:flex-row sm:items-center">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'all', label: t.filterAllEvents, count: radarData.summary.totalEvents },
                    { id: 'live', label: t.filterLiveDrift, count: radarData.summary.liveDriftEvents },
                    { id: 'baseline', label: t.filterBaseline, count: radarData.summary.baselineAlerts },
                  ] as const
                ).map((pill) => (
                  <button
                    key={pill.id}
                    type="button"
                    aria-pressed={radarMode === pill.id}
                    onClick={() => setRadarMode(pill.id)}
                    className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                      radarMode === pill.id
                        ? 'border-cyan-400/50 bg-cyan-500/18 text-cyan-200'
                        : 'border-white/[0.08] bg-white/[0.02] text-slate-300 hover:text-white'
                    }`}
                  >
                    <span>{pill.label}</span>
                    <span dir="ltr" className="font-mono text-[10px] opacity-80">
                      ({pill.count})
                    </span>
                  </button>
                ))}
              </div>

              <div className="relative w-full sm:w-72">
                <Search className="pointer-events-none absolute top-1/2 start-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={radarSearch}
                  onChange={(e) => setRadarSearch(e.target.value)}
                  placeholder={isAr ? 'تصفية سجل الرادار...' : 'Filter timeline events…'}
                  aria-label={isAr ? 'تصفية سجل الرادار' : 'Filter timeline events'}
                  className="w-full rounded-xl border border-white/[0.1] bg-[#060911]/90 py-2 ps-9 pe-7 text-xs text-white placeholder:text-slate-400 outline-none focus:border-cyan-400/60"
                />
                {radarSearch && (
                  <button
                    type="button"
                    onClick={() => setRadarSearch('')}
                    aria-label={isAr ? 'مسح' : 'Clear'}
                    className="absolute top-1/2 end-2 -translate-y-1/2 text-slate-400 hover:text-white"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Chronological Radar Timeline */}
          {filteredRadarEvents.length === 0 ? (
            <div className="glass-25d rounded-2xl p-10 text-center">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-2xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
                <ShieldCheck className="h-6 w-6" />
              </div>
              <h3 className="mt-3 text-sm font-extrabold text-white">{t.zeroLiveDriftTitle}</h3>
              <p className="mx-auto mt-1 max-w-xl text-xs leading-relaxed text-slate-300">{t.zeroLiveDriftSub}</p>
              {radarMode !== 'all' && (
                <button
                  type="button"
                  onClick={() => setRadarMode('all')}
                  className="mt-4 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-bold text-cyan-200"
                >
                  {t.filterAllEvents} ({radarData.summary.totalEvents})
                </button>
              )}
            </div>
          ) : (
            <ol className="relative space-y-3.5 border-s border-white/[0.1] ps-3.5 sm:ps-7">
              {filteredRadarEvents.map((ev) => {
                const meta = eventMeta(ev);
                const safeRepo = safeHttpsUrl(ev.repoUrl);

                return (
                  <li key={ev.eventId} className="relative">
                    <span
                      aria-hidden="true"
                      className={`absolute -start-[19px] top-5 h-2.5 w-2.5 rounded-full ring-4 ring-[#06080e] sm:-start-[33px] sm:h-3 sm:w-3 ${meta.dot}`}
                    />

                    <article className="glass-25d glass-25d-interactive rounded-2xl p-3.5 sm:p-5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`rounded-lg border px-2.5 py-0.5 text-[11px] font-bold ${meta.tone}`}>
                            {meta.label}
                          </span>
                          <span
                            dir="ltr"
                            className="rounded-md border border-white/[0.08] bg-black/35 px-2 py-0.5 font-mono text-[10.5px] uppercase text-slate-300"
                          >
                            {ev.kind}
                          </span>
                          {ev.stsaId && (
                            <button
                              type="button"
                              dir="ltr"
                              onClick={() => jumpToStsa(ev.stsaId!)}
                              className="rounded-md border border-rose-500/35 bg-rose-500/12 px-2 py-0.5 font-mono text-[11px] font-bold text-rose-200 transition hover:bg-rose-500/25"
                            >
                              {ev.stsaId} ↗
                            </button>
                          )}
                        </div>

                        <time dir="ltr" dateTime={ev.timestamp} className="font-mono text-[11px] text-slate-400">
                          {formatDateShort(ev.timestamp, lang)}
                        </time>
                      </div>

                      <div className="mt-2.5 flex flex-wrap items-baseline justify-between gap-2">
                        <div className="min-w-0 max-w-full">
                          <h3 className="break-words text-sm font-extrabold text-white sm:text-base">{ev.title}</h3>
                          <p dir="ltr" className="break-all font-mono text-[11px] text-slate-400 text-start">
                            {ev.owner}/{ev.repo}
                          </p>
                        </div>

                        {/* Grade & SHA-256 Diff Pill */}
                        <div dir="ltr" className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                          <span className="rounded-lg border border-white/[0.1] bg-[#060911] px-2.5 py-1 font-bold text-slate-200">
                            {ev.changes.previousGrade ? `${ev.changes.previousGrade} → ` : 'Grade '}
                            <span className={ev.changes.currentGrade === 'F' ? 'text-rose-300' : 'text-amber-300'}>
                              {ev.changes.currentGrade}
                            </span>
                            {typeof ev.changes.currentScore === 'number' ? ` (${ev.changes.currentScore}/100)` : ''}
                          </span>

                          {ev.changes.currentSha256 && (
                            <span className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#060911] px-2.5 py-1 text-cyan-300">
                              <GitCommit className="h-3 w-3" />
                              {ev.changes.previousSha256
                                ? `${ev.changes.previousSha256.slice(0, 8)}→${ev.changes.currentSha256.slice(0, 8)}`
                                : ev.changes.currentSha256.slice(0, 12)}
                            </span>
                          )}
                        </div>
                      </div>

                      <p className="mt-2 text-xs leading-relaxed text-slate-200">
                        {isAr ? ev.summaryAr : ev.summary}
                      </p>

                      {/* Capabilities & Triggered Rules */}
                      {(ev.changes.addedCapabilities.length > 0 || ev.changes.newRules.length > 0) && (
                        <div className="mt-3 flex flex-wrap items-center gap-1.5">
                          {ev.changes.addedCapabilities.map((cap) => {
                            const info = CAPABILITY_LABELS[cap];
                            return (
                              <span
                                key={cap}
                                className={`rounded-md border px-2 py-0.5 text-[10.5px] font-semibold ${
                                  info?.tone || 'border-white/[0.1] bg-white/[0.04] text-slate-200'
                                }`}
                              >
                                + {info ? (isAr ? info.ar : info.en) : cap}
                              </span>
                            );
                          })}
                          {ev.changes.newRules.map((rule) => (
                            <span
                              key={rule}
                              dir="ltr"
                              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-amber-200"
                            >
                              {rule}
                            </span>
                          ))}
                        </div>
                      )}

                      <div className="mt-3.5 flex flex-wrap items-center justify-end gap-2 border-t border-white/[0.06] pt-2.5">
                        {safeRepo && (
                          <a
                            href={safeRepo}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-300 hover:text-white"
                          >
                            <span>{t.affectedRepo}</span>
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                        {onInspectArtifact && (
                          <button
                            type="button"
                            onClick={() => onInspectArtifact(ev.artifactId)}
                            className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/12 px-2.5 py-1 text-[11px] font-bold text-emerald-200 transition hover:bg-emerald-500/20"
                          >
                            <span>{t.inspectArtifact}</span>
                            <ArrowUpRight className="h-3 w-3 rtl:rotate-[-90deg]" />
                          </button>
                        )}
                      </div>
                    </article>
                  </li>
                );
              })}
            </ol>
          )}
        </div>
      ) : null}
    </div>
  );
}
