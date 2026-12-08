import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const API_DIR = path.join(ROOT, 'apps', 'web', 'public', 'api', 'v1');
const CLI = path.join(ROOT, 'packages', 'cli', 'bin', 'skilltrust.mjs');
const MCP = path.join(ROOT, 'packages', 'mcp', 'bin', 'skilltrust-mcp.mjs');

function callMcpInspect(id) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP], { stdio: ['pipe', 'pipe', 'pipe'] });
    const responses = [];
    let buf = '';
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split('\n');
      buf = lines.pop();
      for (const l of lines) if (l.trim()) responses.push(JSON.parse(l));
    });
    child.on('error', reject);
    child.on('close', () => resolve(responses));
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'inspect_skill_trust', arguments: { id } },
      }) + '\n'
    );
    child.stdin.end();
  });
}

test('Integration: all workspace package.json files are aligned at version 3.0.0', () => {
  const files = [
    'package.json',
    'packages/scanner/package.json',
    'packages/cli/package.json',
    'packages/mcp/package.json',
    'apps/web/package.json',
  ];
  for (const rel of files) {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
    assert.equal(pkg.version, '3.0.0', `${rel} must be version 3.0.0`);
  }
});

test('Integration: transparency.json arithmetic reconciles 100% and SHA-256 build digests match disk', () => {
  const transparency = JSON.parse(fs.readFileSync(path.join(API_DIR, 'transparency.json'), 'utf8'));
  const indexBuf = fs.readFileSync(path.join(API_DIR, 'index.json'));
  const catalogBuf = fs.readFileSync(path.join(API_DIR, 'catalog.ndjson'));

  const c = transparency.counts;
  const levelSum =
    c.byVerificationLevel.sourceScanned +
    c.byVerificationLevel.manifestScanned +
    c.byVerificationLevel.metadataOnly +
    c.byVerificationLevel.runtimeTested +
    c.byVerificationLevel.independentlyAudited;

  const statusSum =
    c.bySecurityStatus.sourceScannedPassed +
    c.bySecurityStatus.sourceScannedCaution +
    c.bySecurityStatus.manifestAuditedPassed +
    c.bySecurityStatus.manifestAuditedCaution +
    c.bySecurityStatus.unauditedMetadataOnly +
    c.bySecurityStatus.quarantined;

  const qSum =
    c.quarantinedByTier.sourceScanned +
    c.quarantinedByTier.manifestScanned +
    c.quarantinedByTier.metadataOnly;

  assert.equal(levelSum, c.uniqueArtifacts, 'byVerificationLevel must sum exactly to uniqueArtifacts');
  assert.equal(statusSum, c.uniqueArtifacts, 'bySecurityStatus must sum exactly to uniqueArtifacts');
  assert.equal(qSum, c.bySecurityStatus.quarantined, 'quarantinedByTier must sum exactly to quarantined');
  assert.equal(c.reconciliation.matchesUniqueArtifacts, true);

  const actualIndexSha = crypto.createHash('sha256').update(indexBuf).digest('hex');
  const actualCatalogSha = crypto.createHash('sha256').update(catalogBuf).digest('hex');
  assert.equal(transparency.buildProvenance.artifactsSha256.indexJson, actualIndexSha);
  assert.equal(transparency.buildProvenance.artifactsSha256.catalogNdjson, actualCatalogSha);
  assert.ok(transparency.buildProvenance.gitCommit.length >= 7);
});

test('Integration: Web API, CLI, and MCP Server return 100% identical trust data for the same artifact', async () => {
  const targetId = 'mena-arabic-rtl-ui';
  const webApi = JSON.parse(fs.readFileSync(path.join(API_DIR, 'skills', `${targetId}.json`), 'utf8'));
  const cliOut = JSON.parse(execFileSync(process.execPath, [CLI, 'inspect', targetId, '--json'], { encoding: 'utf8' }));
  const mcpRes = await callMcpInspect(targetId);
  const mcpOut = JSON.parse(mcpRes[1].result.content[0].text);

  for (const field of ['id', 'verificationLevel']) {
    assert.equal(cliOut[field], webApi[field]);
    assert.equal(mcpOut[field], webApi[field]);
  }
  for (const tf of ['securityScore', 'reputationScore', 'grade', 'sha256', 'quarantined']) {
    assert.equal(cliOut.trust[tf], webApi.trust[tf]);
    assert.equal(mcpOut.trust[tf], webApi.trust[tf]);
  }
});

test('Integration: CLI install refuses preview-only truncated entry AND rejects >5000-byte tampered SHA-256', () => {
  const tmpReg = fs.mkdtempSync(path.join(os.tmpdir(), 'skilltrust-reg-'));
  const tmpTarget = fs.mkdtempSync(path.join(os.tmpdir(), 'skilltrust-dst-'));
  fs.mkdirSync(path.join(tmpReg, 'skills'), { recursive: true });

  try {
    // Case A: Preview-only entry without contentFull -> must BLOCK (exit 2)
    fs.writeFileSync(
      path.join(tmpReg, 'skills', 'preview-only-skill.json'),
      JSON.stringify({
        id: 'preview-only-skill',
        title: 'Preview Only',
        kind: 'skill',
        owner: 'test',
        repo: 'test',
        repoUrl: 'https://github.com/test/test',
        license: 'MIT',
        verificationLevel: 'source-scanned',
        trust: {
          score: 95,
          securityScore: 95,
          reputationScore: 50,
          grade: 'A',
          stars: 5,
          verified: false,
          quarantined: false,
          sha256: '0'.repeat(64),
          summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        },
        contentRedacted: false,
        contentTruncated: true,
        contentPreview: '---\nname: preview-only\ndescription: Truncated preview.\n---',
      })
    );

    let failedPreview = false;
    try {
      execFileSync(process.execPath, [CLI, 'install', 'preview-only-skill', '--registry', tmpReg, '--target', tmpTarget, '--json'], {
        encoding: 'utf8',
      });
    } catch (err) {
      failedPreview = true;
      assert.equal(err.status, 2);
      const parsed = JSON.parse(err.stdout);
      assert.equal(parsed.blocked, true);
      assert.equal(parsed.missingFullSource, true);
    }
    assert.equal(failedPreview, true, 'Must refuse preview-only install');

    // Case B: >5000-byte contentFull with mismatched SHA-256 -> must THROW integrity failure (no <4000 bypass!)
    const bigTampered = `---\nname: big-skill\ndescription: Long clean skill exceeding 5000 bytes.\nlicense: MIT\nallowed-tools: Read\n---\n${'Safe line.\n'.repeat(600)}`;
    assert.ok(bigTampered.length > 5000);
    fs.writeFileSync(
      path.join(tmpReg, 'skills', 'tampered-big-skill.json'),
      JSON.stringify({
        id: 'tampered-big-skill',
        title: 'Tampered Big Skill',
        kind: 'skill',
        owner: 'test',
        repo: 'test',
        repoUrl: 'https://github.com/test/test',
        license: 'MIT',
        verificationLevel: 'source-scanned',
        trust: {
          score: 95,
          securityScore: 95,
          reputationScore: 50,
          grade: 'A',
          stars: 5,
          verified: false,
          quarantined: false,
          sha256: 'a'.repeat(64),
          summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        },
        contentRedacted: false,
        contentTruncated: false,
        contentFull: bigTampered,
      })
    );

    let failedTampered = false;
    try {
      execFileSync(process.execPath, [CLI, 'install', 'tampered-big-skill', '--registry', tmpReg, '--target', tmpTarget, '--json'], {
        encoding: 'utf8',
      });
    } catch (err) {
      failedTampered = true;
      assert.ok(String(err.stderr).includes('Integrity verification failed'));
    }
    assert.equal(failedTampered, true, 'Must unconditionally enforce SHA-256 even for >5000 byte files');
  } finally {
    fs.rmSync(tmpReg, { recursive: true, force: true });
    fs.rmSync(tmpTarget, { recursive: true, force: true });
  }
});
