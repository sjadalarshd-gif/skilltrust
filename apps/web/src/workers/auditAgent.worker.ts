/// <reference lib="webworker" />
import { auditSourceLineByLine, type ArtifactKind, type LineAuditReport } from '@skilltrust/scanner';

export interface AuditWorkerRequest {
  reqId: string;
  id: string;
  kind: ArtifactKind;
  owner: string;
  repo: string;
  repoUrl: string;
  rawUrl?: string;
  fallbackContent?: string | null;
  expectedSha256?: string;
  githubToken?: string | null;
}

export interface AuditWorkerResponse {
  reqId: string;
  id: string;
  ok: boolean;
  sourceOrigin: 'live-upstream' | 'inline-source' | 'unavailable';
  filesAudited: string[];
  audit?: LineAuditReport;
  error?: string;
}

async function fetchTextSafe(url: string, timeoutMs = 6000): Promise<string | null> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    if (!res.ok) return null;
    const text = await res.text();
    return text.trim().length >= 20 ? text : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function extractGithubOwnerRepo(repoUrl: string): { owner: string; repo: string } | null {
  const m = String(repoUrl || '').match(/^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i);
  if (!m) return null;
  return { owner: m[1], repo: m[2].replace(/\.git$/, '') };
}

async function fetchUpstreamSource(req: AuditWorkerRequest): Promise<{
  content: string | null;
  filesAudited: string[];
  sourceOrigin: AuditWorkerResponse['sourceOrigin'];
}> {
  // 1. Direct pinned rawUrl (exact upstream file — fastest & 100% accurate!)
  if (req.rawUrl && /^https:\/\/raw\.githubusercontent\.com\//i.test(req.rawUrl)) {
    const text = await fetchTextSafe(req.rawUrl, 6000);
    if (text) {
      const fname = req.rawUrl.split('/').slice(-1)[0] || 'SKILL.md';
      return { content: text, filesAudited: [fname], sourceOrigin: 'live-upstream' };
    }
  }

  // 2. Probe upstream GitHub repository for real source files
  const gh = extractGithubOwnerRepo(req.repoUrl);
  if (gh) {
    const candidates =
      req.kind === 'skill'
        ? ['SKILL.md', 'skills/SKILL.md', '.cursorrules', 'package.json']
        : ['package.json', 'pyproject.toml', 'server.json', 'src/index.ts', 'index.ts', 'server.py', 'main.py'];

    for (const branch of ['HEAD', 'main', 'master']) {
      const hits = (
        await Promise.all(
          candidates.slice(0, 5).map(async (rel) => {
            const u = `https://raw.githubusercontent.com/${gh.owner}/${gh.repo}/${branch}/${rel}`;
            const text = await fetchTextSafe(u, 4500);
            return text ? { rel, text } : null;
          })
        )
      ).filter((x): x is { rel: string; text: string } => Boolean(x));

      if (hits.length > 0) {
        const combined =
          hits.length === 1
            ? hits[0].text
            : hits.map((h) => `// === FILE: ${h.rel} ===\n${h.text.slice(0, 30000)}`).join('\n\n');
        return {
          content: combined,
          filesAudited: hits.map((h) => h.rel),
          sourceOrigin: 'live-upstream',
        };
      }
    }
  }

  // 3. Fallback to already-audited inline source content if present
  if (req.fallbackContent && req.fallbackContent.trim().length >= 20) {
    return {
      content: req.fallbackContent,
      filesAudited: ['audited-snapshot'],
      sourceOrigin: 'inline-source',
    };
  }

  return { content: null, filesAudited: [], sourceOrigin: 'unavailable' };
}

self.onmessage = async (event: MessageEvent<AuditWorkerRequest>) => {
  const req = event.data;
  try {
    const fetched = await fetchUpstreamSource(req);
    if (!fetched.content) {
      const res: AuditWorkerResponse = {
        reqId: req.reqId,
        id: req.id,
        ok: false,
        sourceOrigin: 'unavailable',
        filesAudited: [],
        error: 'Could not retrieve upstream source files from GitHub for this artifact.',
      };
      self.postMessage(res);
      return;
    }

    const audit = auditSourceLineByLine({
      content: fetched.content,
      kind: req.kind,
      source: {
        owner: req.owner,
        repo: req.repo,
        url: req.repoUrl,
        rawUrl: req.rawUrl,
        verificationLevel: 'source-scanned',
      },
      expectedSha256: req.expectedSha256,
    });

    const res: AuditWorkerResponse = {
      reqId: req.reqId,
      id: req.id,
      ok: true,
      sourceOrigin: fetched.sourceOrigin,
      filesAudited: fetched.filesAudited,
      audit,
    };
    self.postMessage(res);
  } catch (err) {
    const res: AuditWorkerResponse = {
      reqId: req.reqId,
      id: req.id,
      ok: false,
      sourceOrigin: 'unavailable',
      filesAudited: [],
      error: err instanceof Error ? err.message : 'Background audit error',
    };
    self.postMessage(res);
  }
};
