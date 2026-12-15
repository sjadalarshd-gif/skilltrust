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

test('Integration: all workspace package.json files are aligned at version 3.1.0', () => {
  const files = [
    'package.json',
    'packages/scanner/package.json',
    'packages/cli/package.json',
    'packages/mcp/package.json',
    'apps/web/package.json',
  ];
  for (const rel of files) {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
    assert.equal(pkg.version, '3.1.0', `${rel} must be version 3.1.0`);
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

test('Integration: canonical taxonomy strictly normalizes all raw inputs into <= 16 clean categories', async () => {
  const { CANONICAL_CATEGORIES, categorySlug, normalizeCategory } = await import('../scripts/taxonomy.mjs');
  assert.equal(CANONICAL_CATEGORIES.length, 16);
  const canonicalSet = new Set(CANONICAL_CATEGORIES);

  const noisyInputs = [
    '',
    '🚀 Random Unstructured Heading 123',
    'PostgreSQL & Vector DB',
    'Docker / Kubernetes Infrastructure',
    'OWASP Security Audit',
    'Playwright E2E Testing',
    'Arabic RTL ZATCA Salla',
    'Stripe Billing SaaS',
    'Ethereum Solidity DeFi',
    'Slack & Telegram Bots',
    'React Tailwind Figma UI',
    'PDF Markdown Obsidian Docs',
    'Pandas CSV Data Analytics',
    'Jira Linear Workflow Automation',
    'Random Nonsense Category XYZ 9999',
  ];
  for (const raw of noisyInputs) {
    const out = normalizeCategory(raw);
    assert.ok(canonicalSet.has(out), `normalizeCategory("${raw}") returned non-canonical "${out}"`);
    assert.ok(/^[a-z0-9-]+$/.test(categorySlug(out)));
  }
  assert.equal(normalizeCategory('Random Nonsense Category XYZ 9999'), 'General');
  assert.equal(normalizeCategory('PostgreSQL & Vector DB'), 'Databases');
  assert.equal(normalizeCategory('Arabic RTL ZATCA Salla'), 'MENA & Arabic');
});

test('Integration: AuthModal & authStorage NEVER persist GitHub PAT in localStorage and purge legacy tokens', () => {
  const authModalSrc = fs.readFileSync(path.join(ROOT, 'apps', 'web', 'src', 'components', 'AuthModal.tsx'), 'utf8');
  const authStorageSrc = fs.readFileSync(path.join(ROOT, 'apps', 'web', 'src', 'authStorage.ts'), 'utf8');

  // AuthModal itself must delegate storage cleanly and never touch localStorage or log tokens
  assert.equal(/localStorage\.setItem/.test(authModalSrc), false, 'AuthModal.tsx must NEVER call localStorage.setItem');
  assert.equal(/console\.(log|info|warn|error).*token/i.test(authModalSrc), false, 'AuthModal.tsx must never log tokens');

  // Compile authStorage.ts into a temp JS file and exercise its runtime security boundary directly
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skilltrust-auth-test-'));
  try {
    const tscBin = path.join(ROOT, 'node_modules', 'typescript', 'bin', 'tsc');
    execFileSync(
      process.execPath,
      [
        tscBin,
        path.join(ROOT, 'apps', 'web', 'src', 'authStorage.ts'),
        '--outDir',
        tmpDir,
        '--module',
        'esnext',
        '--target',
        'es2022',
        '--skipLibCheck',
      ],
      { encoding: 'utf8' }
    );
    const outJs = path.join(tmpDir, 'authStorage.js');
    assert.ok(fs.existsSync(outJs), 'authStorage.ts must compile cleanly');

    const script = `
      import assert from 'node:assert/strict';
      import { AUTH_STORAGE_KEY, clearStoredAuth, loadStoredAuth, saveStoredAuth } from ${JSON.stringify(outJs)};
      const makeMem = () => {
        const m = new Map();
        return {
          getItem: (k) => (m.has(k) ? m.get(k) : null),
          setItem: (k, v) => m.set(k, String(v)),
          removeItem: (k) => m.delete(k),
        };
      };
      const local = makeMem();
      const session = makeMem();

      // 1. Legacy v3.0.0 token in localStorage MUST be purged automatically on load
      local.setItem(AUTH_STORAGE_KEY, JSON.stringify({ mode: 'github', login: 'alice', name: 'Alice', token: 'ghp_legacy_secret' }));
      const loaded = loadStoredAuth({ local, session });
      assert.equal(loaded, null, 'Legacy localStorage PAT must be rejected and wiped');
      assert.equal(local.getItem(AUTH_STORAGE_KEY), null, 'Legacy localStorage PAT must be removed from localStorage');

      // 2. Saving GitHub user with default persistTabSession=false writes to NEITHER localStorage NOR sessionStorage
      const ghUser = { mode: 'github', login: 'alice', name: 'Alice', token: 'github_pat_secret', signedInAt: new Date().toISOString() };
      saveStoredAuth(ghUser, false, { local, session });
      assert.equal(local.getItem(AUTH_STORAGE_KEY), null);
      assert.equal(session.getItem(AUTH_STORAGE_KEY), null);

      // 3. Saving GitHub user with persistTabSession=true writes ONLY to sessionStorage, NEVER localStorage
      saveStoredAuth(ghUser, true, { local, session });
      assert.equal(local.getItem(AUTH_STORAGE_KEY), null, 'GitHub PAT must NEVER be written to localStorage');
      assert.ok(session.getItem(AUTH_STORAGE_KEY)?.includes('alice'));

      // 4. Sign out wipes sessionStorage cleanly
      clearStoredAuth({ local, session });
      assert.equal(session.getItem(AUTH_STORAGE_KEY), null);
      assert.equal(local.getItem(AUTH_STORAGE_KEY), null);

      // 5. Local zero-token profile saves to localStorage with zero token field
      saveStoredAuth({ mode: 'local', login: 'dev', name: 'Dev', signedInAt: new Date().toISOString() }, false, { local, session });
      const localSaved = JSON.parse(local.getItem(AUTH_STORAGE_KEY));
      assert.equal(localSaved.mode, 'local');
      assert.equal('token' in localSaved, false);
    `;
    execFileSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' });
    assert.ok(authStorageSrc.includes('HARD SECURITY BOUNDARY'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Integration: action.yml & publish-npm.yml pass GitHub Actions security hardening checks', () => {
  const actionYml = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
  const publishYml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'publish-npm.yml'), 'utf8');

  for (const [name, content] of [
    ['action.yml', actionYml],
    ['publish-npm.yml', publishYml],
  ]) {
    assert.equal(/pull_request_target/.test(content), false, `${name} must not use pull_request_target`);

    // Every third-party uses: must be pinned to a 40-char commit SHA
    const usesMatches = [...content.matchAll(/^\s*-?\s*uses:\s*([^\s#]+)/gm)];
    assert.ok(usesMatches.length >= 1, `${name} should declare pinned actions`);
    for (const m of usesMatches) {
      assert.ok(
        /@[0-9a-f]{40}$/.test(m[1]),
        `${name} uses "${m[1]}" which must be pinned to a full 40-char commit SHA`
      );
    }

    // No ${{ github.event.* }} directly interpolated inside run: blocks
    const runBlocks = content.split(/^\s*run:\s*\|?/gm).slice(1);
    for (const blk of runBlocks) {
      assert.equal(
        /\$\{\{\s*github\.event\./.test(blk),
        false,
        `${name} must never interpolate github.event.* directly inside run:`
      );
    }
  }

  // Verify least-privilege permissions & provenance order in publish-npm.yml
  assert.ok(publishYml.includes('permissions: {}'));
  assert.ok(publishYml.includes('contents: read'));
  assert.ok(publishYml.includes('id-token: write'));
  assert.ok(publishYml.includes('--provenance'));
  assert.ok(publishYml.includes('packages/scanner packages/cli packages/mcp'));

  // Verify action.yml uses ESM mode (--input-type=module) and actually executes cleanly end-to-end
  assert.ok(actionYml.includes('node --input-type=module'));
  const nodeScriptMatch = actionYml.match(/node --input-type=module - <<'NODE'\n([\s\S]*?)\n\s*NODE\b/);
  assert.ok(nodeScriptMatch, 'action.yml must contain inline ESM gate script');
  const scriptSrc = nodeScriptMatch[1].replace(/^ {8}/gm, '');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skilltrust-action-e2e-'));
  try {
    const cleanSkill = path.join(tmpDir, 'SKILL.md');
    const ghOut = path.join(tmpDir, 'gh-output.txt');
    const ghSummary = path.join(tmpDir, 'gh-summary.md');
    const sarifOut = path.join(tmpDir, 'result.sarif');
    fs.writeFileSync(
      cleanSkill,
      '---\nname: clean-action-test\ndescription: Clean skill for GitHub Action end-to-end check.\nlicense: MIT\nallowed-tools: Read\n---\n# Clean\n'
    );
    fs.writeFileSync(ghOut, '');
    fs.writeFileSync(ghSummary, '');

    execFileSync(process.execPath, ['--input-type=module', '-e', scriptSrc], {
      encoding: 'utf8',
      env: {
        ...process.env,
        ACTION_DIR: ROOT,
        SKILLTRUST_TARGET: cleanSkill,
        SKILLTRUST_MIN_SCORE: '78',
        SKILLTRUST_SARIF_FILE: sarifOut,
        SKILLTRUST_FAIL_ON_BLOCK: 'true',
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: ghSummary,
      },
    });
    const outText = fs.readFileSync(ghOut, 'utf8');
    assert.ok(outText.includes('decision=ALLOW'));
    assert.ok(outText.includes('grade=A'));
    assert.ok(fs.existsSync(sarifOut));
    assert.ok(fs.readFileSync(ghSummary, 'utf8').includes('SkillTrust Security Gate — ALLOW'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Verify publishable workspace READMEs exist
  for (const pkg of ['scanner', 'cli', 'mcp']) {
    assert.ok(fs.existsSync(path.join(ROOT, 'packages', pkg, 'README.md')), `packages/${pkg}/README.md must exist`);
  }
});
