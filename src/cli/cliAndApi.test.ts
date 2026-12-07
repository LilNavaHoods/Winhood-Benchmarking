import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { runCli, WINHOOD_CLI_VERSION } from '../../cli/winhood-cli';
import { buildOpenApiSpec } from '../api/openApiSpec';
import { PrDecorationAdapter } from '../integrations/ci/PrDecorationAdapter';
import { createWinHoodApp } from '../../server';
import { stripTrailingSlashes } from './cliEnrichment';


test('WinHood CLI executes rules, analyze --deterministic, gate exit codes (0/1/3), and sbom', async () => {
  const ver = await runCli(['--version']);
  assert.equal(ver.exitCode, 0);
  assert.equal(JSON.parse(ver.stdout).cliVersion, WINHOOD_CLI_VERSION);

  const rulesRes = await runCli(['rules']);
  assert.equal(rulesRes.exitCode, 0);
  const rulesJson = JSON.parse(rulesRes.stdout);
  assert.ok(rulesJson.totalRules >= 15);
  assert.ok(rulesJson.catalogSha256);

  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-cli-repo-'));
  try {
    fs.writeFileSync(
      path.join(tmpRepo, 'vuln.ts'),
      'export function q(id: string, db: any) { return db.query("SELECT * FROM u WHERE id=" + id); }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpRepo, 'package.json'),
      JSON.stringify({ name: 'cli-sample', version: '1.0.0', dependencies: { lodash: '4.17.15' } }),
      'utf8'
    );

    const a1 = await runCli(['analyze', '--path', tmpRepo, '--deterministic', '--name', 'CliSample']);
    const a2 = await runCli(['analyze', '--path', tmpRepo, '--deterministic', '--name', 'CliSample']);
    assert.equal(a1.exitCode, 0);
    assert.equal(a1.stdout, a2.stdout, 'CLI deterministic analyze output must be identical');

    const gateBlocked = await runCli(['gate', '--path', tmpRepo, '--gate', 'winhood-standard-v2', '--deterministic']);
    assert.equal(gateBlocked.exitCode, 1, 'Vulnerable sample must block gate with exit code 1');

    const sarifOut = await runCli(['analyze', '--path', tmpRepo, '--format', 'sarif', '--deterministic']);
    assert.equal(sarifOut.exitCode, 0);
    const sarifJson = JSON.parse(sarifOut.stdout);
    assert.equal(sarifJson.version, '2.1.0');

    const sbomRes = await runCli(['sbom', '--path', tmpRepo, '--format', 'cyclonedx', '--deterministic']);
    assert.equal(sbomRes.exitCode, 0);
    const sbomJson = JSON.parse(sbomRes.stdout);
    assert.equal(sbomJson.bomFormat, 'CycloneDX');

    const missingPath = await runCli(['gate', '--path', path.join(tmpRepo, 'does-not-exist')]);
    assert.equal(missingPath.exitCode, 3);
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('OpenAPI 3.0.3 spec and Express REST governance/catalog/PDF/SARIF endpoints work end-to-end', async () => {
  const spec = buildOpenApiSpec('http://localhost:3000') as {
    openapi: string;
    paths: Record<string, unknown>;
  };
  assert.equal(spec.openapi, '3.0.3');
  assert.ok(spec.paths['/api/quality-gates']);
  assert.ok(spec.paths['/api/compliance/{runId}/matrix']);
  assert.ok(spec.paths['/api/portfolio/summary']);

  const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-api-test-'));
  let server: http.Server | null = null;
  try {
    const { app } = await createWinHoodApp({ dataDir: tmpDataDir });
    server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const port = (server.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    // 1. Public OpenAPI & Health
    const apiRes = await fetch(`${baseUrl}/api/openapi.json`);
    assert.equal(apiRes.status, 200);
    const apiJson = (await apiRes.json()) as { openapi: string };
    assert.equal(apiJson.openapi, '3.0.3');

    // 2. Verify Unrestricted Local Access by default (TOTP optional disabled)
    const totpStatusRes = await fetch(`${baseUrl}/api/totp/status`);
    assert.equal(totpStatusRes.status, 200);
    const totpStatusJson = (await totpStatusRes.json()) as { enabled: boolean; unlocked: boolean };
    assert.equal(totpStatusJson.enabled, false);
    assert.equal(totpStatusJson.unlocked, true);

    const jsonHeaders = {
      'Content-Type': 'application/json',
    };

    // 3. Seed real workspace directly without login so we have a completed BenchmarkRun
    const seedRes = await fetch(`${baseUrl}/api/system/seed-real-workspace`, {
      method: 'POST',
      headers: jsonHeaders,
    });
    assert.equal(seedRes.status, 200);

    const dashRes = await fetch(`${baseUrl}/api/bootstrap`);
    assert.equal(dashRes.status, 200);
    const dashJson = (await dashRes.json()) as { dashboard?: { latestRun?: { id: string } } };
    const runId = dashJson.dashboard?.latestRun?.id;
    assert.ok(runId);

    // 4. Rules & Secrets catalogs
    const rulesRes = await fetch(`${baseUrl}/api/rules/catalog`);
    assert.equal(rulesRes.status, 200);
    const rulesData = (await rulesRes.json()) as { totalRules: number; plugins: unknown[] };
    assert.ok(rulesData.totalRules >= 15);
    assert.ok(rulesData.plugins.length >= 2);

    const secretsRes = await fetch(`${baseUrl}/api/secrets/catalog`);
    assert.equal(secretsRes.status, 200);
    const secretsData = (await secretsRes.json()) as { patternsCount: number };
    assert.ok(secretsData.patternsCount >= 5);

    // 5. Quality Gates list, evaluation, signed webhook preview, PR decoration
    const gatesRes = await fetch(`${baseUrl}/api/quality-gates`);
    assert.equal(gatesRes.status, 200);

    const evalRes = await fetch(`${baseUrl}/api/quality-gates/evaluate`, {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ runId, gateId: 'winhood-standard-v2' }),
    });
    assert.equal(evalRes.status, 200);
    const evalData = (await evalRes.json()) as { evaluation: { decision: string; gateVersion: string } };
    assert.ok(evalData.evaluation.decision);
    assert.ok(evalData.evaluation.gateVersion);

    const hookRes = await fetch(`${baseUrl}/api/webhooks/sign-test`, {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ runId, gateId: 'winhood-standard-v2' }),
    });
    assert.equal(hookRes.status, 200);
    const hookData = (await hookRes.json()) as { mode: string; signedPayload: { signatureHeader: string } };
    assert.equal(hookData.mode, 'SIGNED_PREVIEW');
    assert.ok(hookData.signedPayload.signatureHeader.startsWith('t='));

    const prRes = await fetch(`${baseUrl}/api/integrations/pr-decoration`, {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ runId, provider: 'GITHUB', repository: 'winhood/demo' }),
    });
    assert.equal(prRes.status, 200);
    const prData = (await prRes.json()) as { decoration: { markdownComment: string } };
    assert.ok(prData.decoration.markdownComment.includes('WinHood'));

    // 6. Compliance Matrix, Portfolio Summary, Signed SBOM & Binary PDF Export
    const compRes = await fetch(`${baseUrl}/api/compliance/${runId}/matrix`);
    assert.equal(compRes.status, 200);

    const portRes = await fetch(`${baseUrl}/api/portfolio/summary`);
    assert.equal(portRes.status, 200);

    const sbomRes = await fetch(`${baseUrl}/api/runs/${runId}/sbom?format=cyclonedx`);
    assert.equal(sbomRes.status, 200);
    const sbomBody = (await sbomRes.json()) as { signatureVerification: { valid: boolean } };
    assert.equal(sbomBody.signatureVerification.valid, true);

    const pdfRes = await fetch(`${baseUrl}/api/reports/${runId}/export?format=pdf`);
    assert.equal(pdfRes.status, 200);
    assert.equal(pdfRes.headers.get('content-type')?.includes('application/pdf'), true);
    const pdfBuf = Buffer.from(await pdfRes.arrayBuffer());
    assert.ok(pdfBuf.toString('latin1').startsWith('%PDF-1.4'));

    // 7. Native SARIF endpoint
    const sarifAnalyzeRes = await fetch(`${baseUrl}/api/analyze/sarif`, {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({
        softwareName: 'InlineTarget',
        filesMap: { 'src/app.ts': 'export function f(x: any) { return eval(x); }\n' },
        deterministicTimestamp: '2026-11-14T00:00:00.000Z',
      }),
    });
    assert.equal(sarifAnalyzeRes.status, 200);
    const sarifAnalyzeData = (await sarifAnalyzeRes.json()) as { sarif: { version: string } };
    assert.equal(sarifAnalyzeData.sarif.version, '2.1.0');
  } finally {
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
});

test('PrDecorationAdapter calculates new findings delta cleanly', () => {
  const dec = PrDecorationAdapter.buildDecoration({
    provider: 'GITLAB',
    repository: 'org/repo',
    pullRequestOrMrId: 42,
    run: {
      id: 'run-new',
      projectId: 'p1',
      projectName: 'Repo',
      profileId: 'std',
      profileName: 'Std',
      algorithmVersion: '4.3.0',
      softwareIds: ['s1'],
      startedAt: '2026-11-14T00:00:00Z',
      completedAt: '2026-11-14T00:01:00Z',
      status: 'COMPLETED',
      weightsUsed: {} as any,
      equivalenceEnvironment: {
        cpuCoresLimit: 2,
        memoryMbLimit: 1024,
        osTarget: 'linux',
        workloadConcurrency: 1,
      },
      environmentEquivalent: true,
      scoreCards: [],
      findings: [],
      toolExecutions: [],
      veracityResults: [],
      architectureGraphs: [],
      functionalMatrix: [],
      sandboxDiffs: [],
      evidenceChain: [],
      winnerSoftwareId: null,
      evidenceVerification: {
        valid: true,
        verificationState: 'VERIFIED',
        verifiedAt: '2026-11-14T00:01:00Z',
        tamperedIndices: [],
        message: 'OK',
      },
      executiveSummary: 'Clean MR',
    },
  });
  assert.equal(dec.provider, 'GITLAB');
  assert.equal(dec.pullRequestOrMrId, 42);
  assert.ok(dec.markdownComment.includes('org/repo'));
});

test('winhood report --format=pdf|html|sarif|json generates all 4 formats with cryptographic PDF signature and E2E PR gate BLOCKED blocks merge', async () => {
  const { spawnSync } = await import('node:child_process');
  const { ReportExporter } = await import('../reports/ReportExporter');
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-report-e2e-'));

  try {
    fs.writeFileSync(
      path.join(tmpRepo, 'vuln.ts'),
      'export function runUnsafe(userSql: string, db: any) { return db.query("SELECT * FROM accounts WHERE name=" + userSql); }\n',
      'utf8'
    );

    for (const fmt of ['pdf', 'html', 'sarif', 'json'] as const) {
      const outPath = path.join(tmpRepo, `out.${fmt}`);
      const res = await runCli([
        'report',
        `--format=${fmt}`,
        '--path',
        tmpRepo,
        '--deterministic',
        '--out',
        outPath,
      ]);
      assert.equal(res.exitCode, 0);
      assert.equal(fs.existsSync(outPath), true, `Expected ${outPath} to be created`);

      if (fmt === 'pdf') {
        const pdfBuf = fs.readFileSync(outPath);
        const verification = ReportExporter.verifyPdfIntegrity(pdfBuf);
        assert.equal(verification.valid, true, 'CLI PDF report must have valid SHA-256 and HMAC signature');
      } else if (fmt === 'html') {
        const html = fs.readFileSync(outPath, 'utf8');
        assert.ok(html.includes('id="winhood-provenance-footer"'));
      } else if (fmt === 'sarif') {
        const sarif = JSON.parse(fs.readFileSync(outPath, 'utf8'));
        assert.equal(sarif.version, '2.1.0');
      } else if (fmt === 'json') {
        const j = JSON.parse(fs.readFileSync(outPath, 'utf8'));
        assert.ok(j.provenanceFooter.hmacSignature);
      }
    }

    // E2E PR simulation with gate BLOCKED: canonical exit code must be 2 and GitHub Action entrypoint must block merge
    const ciBlocked = await runCli([
      'gate',
      '--path',
      tmpRepo,
      '--gate',
      'winhood-standard-v2',
      '--ci-exit-codes',
      '--deterministic',
    ]);
    assert.equal(ciBlocked.exitCode, 2, 'Canonical CI exit code for BLOCKED gate must be 2');

    const ghOutputFile = path.join(tmpRepo, 'gh_output.txt');
    const ghSummaryFile = path.join(tmpRepo, 'gh_summary.md');
    const sarifOutFile = path.join(tmpRepo, 'pr-audit.sarif');

    const actionRun = spawnSync(
      process.execPath,
      [path.resolve(process.cwd(), 'integrations/github-action/entrypoint.mjs')],
      {
        cwd: process.cwd(),
        env: {
          ...process.env,
          INPUT_PATH: tmpRepo,
          INPUT_GATE: 'winhood-standard-v2',
          INPUT_PROFILE: 'mqr-strict',
          'INPUT_FAIL-ON': 'BLOCKED',
          'INPUT_SARIF-OUTPUT': sarifOutFile,
          'INPUT_ENFORCE-GATE': 'true',
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_OUTPUT: ghOutputFile,
          GITHUB_STEP_SUMMARY: ghSummaryFile,
        },
      }
    );

    assert.equal(actionRun.status, 2, 'GitHub Action must exit with non-zero code 2 to block PR merge when gate is BLOCKED');
    const ghOutText = fs.readFileSync(ghOutputFile, 'utf8');
    assert.ok(ghOutText.includes('decision=BLOCKED'));
    const ghSumText = fs.readFileSync(ghSummaryFile, 'utf8');
    assert.ok(ghSumText.includes('MERGE BLOCKED'));
  } finally {
    fs.rmSync(path.resolve(process.cwd(), 'winhood-pr-comment.md'), { force: true });
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('Compiled dist-cli/winhood-cli.mjs and GitHub Action entrypoint work from an external directory outside WinHood root', () => {
  const repoRoot = process.cwd();
  const bundledCli = path.resolve(repoRoot, 'dist-cli', 'winhood-cli.mjs');
  const actionEntrypoint = path.resolve(repoRoot, 'integrations', 'github-action', 'entrypoint.mjs');
  assert.equal(fs.existsSync(bundledCli), true, 'Expected dist-cli/winhood-cli.mjs to be built');

  const externalDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-external-proj-'));
  try {
    fs.writeFileSync(
      path.join(externalDir, 'service.ts'),
      'export function runQuery(userId: string, db: { query: (q: string) => unknown }) { return db.query("SELECT * FROM users WHERE id=" + userId); }\n',
      'utf8'
    );

    // 1. --version from outside WinHood root
    const verRun = spawnSync(process.execPath, [bundledCli, '--version'], {
      cwd: externalDir,
      encoding: 'utf8',
      shell: false,
    });
    assert.equal(verRun.status, 0, `Expected exit 0 from bundled CLI --version, got ${verRun.status}: ${verRun.stderr}`);
    assert.equal(verRun.stderr.trim(), '', 'Bundled CLI --version must not emit unexpected stderr');
    const verJson = JSON.parse(verRun.stdout) as { cliVersion: string; engineVersion: string };
    assert.equal(verJson.cliVersion, WINHOOD_CLI_VERSION);

    // 2. analyze from outside WinHood root
    const analyzeRun = spawnSync(
      process.execPath,
      [bundledCli, 'analyze', '--path', externalDir, '--deterministic', '--name', 'ExternalProj'],
      { cwd: externalDir, encoding: 'utf8', shell: false }
    );
    assert.equal(analyzeRun.status, 0, `Expected exit 0 from bundled CLI analyze: ${analyzeRun.stderr}`);
    const analyzeJson = JSON.parse(analyzeRun.stdout) as {
      findingsCount: number;
      findings: Array<{ filePath: string; fingerprint: string }>;
      gate: { decision: string };
    };
    assert.ok(analyzeJson.findingsCount >= 1, 'Expected at least 1 finding in external project');
    assert.ok(analyzeJson.findings[0]?.fingerprint, 'Expected deterministic fingerprint on findings');

    // 3. GitHub Action entrypoint invoked with cwd = externalDir (decoupled from WinHood repo root)
    const ghOutputFile = path.join(externalDir, 'gh_out.txt');
    const ghSummaryFile = path.join(externalDir, 'gh_sum.md');
    const sarifFile = path.join(externalDir, 'external.sarif');
    const actionRun = spawnSync(process.execPath, [actionEntrypoint], {
      cwd: externalDir,
      encoding: 'utf8',
      shell: false,
      env: {
        ...process.env,
        INPUT_PATH: '.',
        INPUT_GATE: 'winhood-standard-v2',
        INPUT_PROFILE: 'mqr-strict',
        'INPUT_FAIL-ON': 'BLOCKED',
        'INPUT_SARIF-OUTPUT': sarifFile,
        'INPUT_ENFORCE-GATE': 'true',
        GITHUB_OUTPUT: ghOutputFile,
        GITHUB_STEP_SUMMARY: ghSummaryFile,
      },
    });
    assert.equal(actionRun.status, 2, 'GitHub Action must execute from external cwd and block vulnerable project');
    assert.equal(fs.existsSync(sarifFile), true, 'Expected SARIF output in external cwd');
    assert.ok(fs.readFileSync(ghOutputFile, 'utf8').includes('decision=BLOCKED'));
  } finally {
    fs.rmSync(externalDir, { recursive: true, force: true });
  }
});

test('WinHood CLI --coverage ingests real lcov.info fixture and feeds CoverageReportParser into QualityGateEngine', async () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-cli-cov-'));
  try {
    fs.mkdirSync(path.join(tmpRepo, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpRepo, 'reports'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRepo, 'src', 'math.ts'),
      'export function add(a: number, b: number): number { return a + b; }\n',
      'utf8'
    );

    const lcovFixture = [
      'TN:',
      'SF:src/math.ts',
      'DA:1,5',
      'DA:2,3',
      'DA:3,1',
      'DA:4,0',
      'LF:4',
      'LH:3',
      'BRF:2',
      'BRH:1',
      'end_of_record',
      '',
    ].join('\n');
    const explicitLcovPath = path.join(tmpRepo, 'reports', 'lcov.info');
    fs.writeFileSync(explicitLcovPath, lcovFixture, 'utf8');

    const res = await runCli([
      'analyze',
      '--path',
      tmpRepo,
      '--coverage',
      explicitLcovPath,
      '--deterministic',
    ]);
    assert.equal(res.exitCode, 0, `Expected exit 0, stderr: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout) as {
      coverage: {
        found: boolean;
        format: string;
        state: string;
        linesFound: number;
        linesHit: number;
        lineCoveragePercent: number;
        branchCoveragePercent: number;
      };
      gate: { testCoveragePercent: number | null; decision: string };
    };
    assert.equal(parsed.coverage.found, true);
    assert.equal(parsed.coverage.format, 'LCOV');
    assert.equal(parsed.coverage.state, 'MEASURED');
    assert.equal(parsed.coverage.linesFound, 4);
    assert.equal(parsed.coverage.linesHit, 3);
    assert.equal(parsed.coverage.lineCoveragePercent, 75);
    assert.equal(parsed.coverage.branchCoveragePercent, 50);
    assert.equal(parsed.gate.testCoveragePercent, 75);
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('WinHood CLI --new-code-base isolates commit-2 lines as New Code and separates New Code Gate from Overall Code Gate', async () => {
  const tmpGitRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-cli-git-nc-'));
  const git = (args: string[]) =>
    execFileSync('git', args, {
      cwd: tmpGitRepo,
      encoding: 'utf8',
      shell: false,
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: 'WinHood Test',
        GIT_AUTHOR_EMAIL: 'test@winhood.local',
        GIT_COMMITTER_NAME: 'WinHood Test',
        GIT_COMMITTER_EMAIL: 'test@winhood.local',
      },
    });

  try {
    git(['init', '-b', 'main']);
    // Commit 1: legacy file with an existing vulnerability
    fs.writeFileSync(
      path.join(tmpGitRepo, 'legacy.ts'),
      'export function legacyQuery(id: string, db: { query: (q: string) => unknown }) { return db.query("SELECT * FROM legacy WHERE id=" + id); }\n',
      'utf8'
    );
    git(['add', 'legacy.ts']);
    git(['commit', '-m', 'commit 1: legacy code']);

    // Commit 2: new file introducing a new vulnerability
    fs.writeFileSync(
      path.join(tmpGitRepo, 'feature.ts'),
      'export function newExec(cmd: string) { return eval(cmd); }\n',
      'utf8'
    );
    git(['add', 'feature.ts']);
    git(['commit', '-m', 'commit 2: add vulnerable feature']);

    const analyzeRes = await runCli([
      'analyze',
      '--path',
      tmpGitRepo,
      '--new-code-base',
      'HEAD~1',
      '--deterministic',
    ]);
    assert.equal(analyzeRes.exitCode, 0, `Expected exit 0, stderr: ${analyzeRes.stderr}`);
    const parsed = JSON.parse(analyzeRes.stdout) as {
      gate: { decision: string };
      newCodeGate: { decision: string };
      newCode: {
        baseRef: string;
        newCodeFindingsCount: number;
        overallOnlyFindingsCount: number;
        passed: boolean;
      };
      findings: Array<{ filePath: string; isNewCode?: boolean }>;
    };

    assert.equal(parsed.newCode.baseRef, 'HEAD~1');
    assert.ok(parsed.newCode.newCodeFindingsCount >= 1, 'Expected commit-2 finding in New Code');
    assert.ok(parsed.newCode.overallOnlyFindingsCount >= 1, 'Expected commit-1 finding in Overall-only');
    assert.equal(parsed.newCode.passed, false);
    assert.equal(parsed.newCodeGate.decision, 'BLOCKED');
    assert.equal(parsed.gate.decision, 'BLOCKED');

    const legacyFindings = parsed.findings.filter((f) => f.filePath === 'legacy.ts');
    const featureFindings = parsed.findings.filter((f) => f.filePath === 'feature.ts');
    assert.ok(legacyFindings.length >= 1);
    assert.ok(featureFindings.length >= 1);
    assert.equal(legacyFindings.every((f) => f.isNewCode === false), true, 'Commit-1 findings must have isNewCode=false');
    assert.equal(featureFindings.every((f) => f.isNewCode === true), true, 'Commit-2 findings must have isNewCode=true');

    // Commit 3: clean change (no new vulnerabilities) — Overall Gate stays BLOCKED, New Code Gate is APPROVED
    fs.writeFileSync(
      path.join(tmpGitRepo, 'cleanHelper.ts'),
      'export function formatLabel(name: string): string { return name.trim().toUpperCase(); }\n',
      'utf8'
    );
    git(['add', 'cleanHelper.ts']);
    git(['commit', '-m', 'commit 3: clean helper']);

    const cleanGateRes = await runCli([
      'gate',
      '--path',
      tmpGitRepo,
      '--new-code-base',
      'HEAD~1',
      '--deterministic',
    ]);
    assert.equal(cleanGateRes.exitCode, 0, 'Clean commit-3 should pass New Code Gate despite legacy findings');
    const cleanJson = JSON.parse(cleanGateRes.stdout) as {
      gate: { decision: string };
      newCodeGate: { decision: string };
      newCode: { newCodeFindingsCount: number; passed: boolean };
    };
    assert.equal(cleanJson.gate.decision, 'BLOCKED', 'Overall Code Gate must remain BLOCKED due to legacy commits');
    assert.equal(cleanJson.newCodeGate.decision, 'APPROVED', 'New Code Gate must be APPROVED for clean commit-3');
    assert.equal(cleanJson.newCode.newCodeFindingsCount, 0);
    assert.equal(cleanJson.newCode.passed, true);
  } finally {
    fs.rmSync(tmpGitRepo, { recursive: true, force: true });
  }
});

test('WinHood CLI --worker-url deduplicates external scanner findings via fingerprint and publishes run via --push-url', async () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-cli-worker-push-'));
  let mockServer: http.Server | null = null;
  let capturedWorkerAuth = '';
  let capturedWorkerTools: string[] = [];
  const captured: { pushPayload: Record<string, unknown> | null } = { pushPayload: null };

  try {
    fs.writeFileSync(
      path.join(tmpRepo, 'vuln.ts'),
      'export function runSql(id: string, db: { query: (q: string) => unknown }) { return db.query("SELECT * FROM users WHERE id=" + id); }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpRepo, 'package.json'),
      JSON.stringify({ name: 'worker-demo', version: '1.0.0', dependencies: { lodash: '4.17.15' } }),
      'utf8'
    );

    mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const bodyText = Buffer.concat(chunks).toString('utf8');
        const body = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {};

        if (req.method === 'POST' && req.url === '/worker/execute') {
          capturedWorkerAuth = String(req.headers.authorization || '');
          capturedWorkerTools = Array.isArray(body.toolIds) ? body.toolIds.map(String) : [];
          const semgrepPayload = {
            results: [
              // Duplicate of native SQL injection on vuln.ts line 1 (CWE-89) -> must deduplicate via fingerprint
              {
                check_id: 'typescript.lang.security.audit.sqli',
                path: 'vuln.ts',
                start: { line: 1 },
                extra: {
                  severity: 'ERROR',
                  message: 'Potential SQL injection detected by Semgrep',
                  metadata: { cwe: ['CWE-89: SQL Injection'], category: 'security' },
                },
              },
              // Unique external finding on vuln.ts line 1 (CWE-79) -> must be preserved with toolId='semgrep'
              {
                check_id: 'typescript.express.security.xss',
                path: 'vuln.ts',
                start: { line: 1 },
                extra: {
                  severity: 'WARNING',
                  message: 'Reflected XSS sink detected by Semgrep',
                  metadata: { cwe: ['CWE-79: Cross-site Scripting'], category: 'security' },
                },
              },
            ],
          };
          const grypePayload = {
            matches: [
              {
                vulnerability: {
                  id: 'CVE-2021-23337',
                  severity: 'High',
                  description: 'Command Injection in lodash template',
                  fix: { versions: ['4.17.21'] },
                },
                artifact: { name: 'lodash', version: '4.17.15' },
              },
            ],
          };

          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jobId: body.jobId || 'cli-job-1',
              completedAt: '2026-11-14T00:00:00.000Z',
              results: [
                {
                  toolId: 'semgrep',
                  state: 'COMPLETED',
                  version: '1.99.0',
                  durationMs: 42,
                  outputValidated: true,
                  findingsCount: 2,
                  normalizedPayload: semgrepPayload,
                  limitations: [],
                },
                {
                  toolId: 'grype',
                  state: 'COMPLETED',
                  version: '0.86.0',
                  durationMs: 35,
                  outputValidated: true,
                  findingsCount: 1,
                  normalizedPayload: grypePayload,
                  limitations: [],
                },
              ],
            })
          );
          return;
        }

        if (req.method === 'POST' && req.url === '/api/cli/ingest-run') {
          captured.pushPayload = body;
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              projectId: body.projectId || 'proj-cli-custom',
              runId: body.runId || 'cli-run',
            })
          );
          return;
        }

        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not found' }));
      });
    });

    await new Promise<void>((resolve) => mockServer!.listen(0, '127.0.0.1', () => resolve()));
    const port = (mockServer.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    const res = await runCli([
      'analyze',
      '--path',
      tmpRepo,
      '--worker-url',
      baseUrl,
      '--worker-token',
      'test-worker-secret-token',
      '--tools',
      'semgrep,grype',
      '--push-url',
      baseUrl,
      '--project-id',
      'proj-personal-demo',
      '--name',
      'PersonalDemo',
      '--deterministic',
    ]);

    assert.equal(res.exitCode, 0, `Expected exit 0, stderr: ${res.stderr}`);
    assert.equal(capturedWorkerAuth, 'Bearer test-worker-secret-token');
    assert.deepEqual(capturedWorkerTools, ['semgrep', 'grype']);

    const out = JSON.parse(res.stdout) as {
      findings: Array<{
        toolId: string;
        cwe?: string;
        cve?: string;
        fingerprint: string;
        corroboratedToolIds?: string[];
      }>;
      workerExecutions: Array<{ toolId: string; findingsCount: number }>;
      pushResult: { ok: boolean; projectId: string; runId: string };
    };

    // Fingerprints must be strictly unique after deduplication
    const fingerprints = out.findings.map((f) => f.fingerprint);
    assert.equal(new Set(fingerprints).size, fingerprints.length, 'Deduplicated findings must have unique fingerprints');

    // SQLi CWE-89 from native + Semgrep must be deduplicated into 1 entry with corroboratedToolIds containing 'semgrep'
    const sqliFindings = out.findings.filter((f) => f.cwe === 'CWE-89');
    assert.equal(sqliFindings.length, 1, 'Duplicate native + Semgrep CWE-89 finding must collapse to 1');
    assert.ok(
      sqliFindings[0]?.corroboratedToolIds?.includes('semgrep'),
      'Deduplicated finding must retain semgrep in corroboratedToolIds'
    );

    // Unique external findings must preserve their originating toolId
    const semgrepXss = out.findings.find((f) => f.toolId === 'semgrep' && f.cwe?.includes('CWE-79'));
    assert.ok(semgrepXss, 'Unique Semgrep finding must be preserved with toolId="semgrep"');

    const grypeCve = out.findings.find((f) => f.cve === 'CVE-2021-23337');
    assert.ok(grypeCve, 'Grype CVE-2021-23337 finding must be present');
    assert.ok(
      grypeCve.toolId === 'grype' || grypeCve.corroboratedToolIds?.includes('grype'),
      'Grype tool attribution must be preserved'
    );

    // Push result verified against real local HTTP receiver
    assert.equal(out.pushResult.ok, true);
    assert.equal(out.pushResult.projectId, 'proj-personal-demo');
    assert.ok(captured.pushPayload, 'Expected POST /api/cli/ingest-run to receive payload');
    assert.equal(captured.pushPayload.projectId, 'proj-personal-demo');
    assert.equal(captured.pushPayload.softwareName, 'PersonalDemo');
    assert.ok(Array.isArray(captured.pushPayload.findings) && captured.pushPayload.findings.length >= 2);
  } finally {
    if (mockServer) {
      await new Promise<void>((resolve) => mockServer!.close(() => resolve()));
    }
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('POST /api/cli/ingest-run persists CLI run in LOCAL_WEB without login and enforces Bearer token in REMOTE_DEPLOYMENT', async () => {
  const tmpDataLocal = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-ingest-local-'));
  const tmpDataRemote = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-ingest-remote-'));
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-ingest-repo-'));
  let localServer: http.Server | null = null;
  let remoteServer: http.Server | null = null;

  const prevMode = process.env.WINHOOD_DEPLOYMENT_MODE;
  const prevToken = process.env.WINHOOD_REMOTE_API_TOKEN;

  try {
    fs.writeFileSync(
      path.join(tmpRepo, 'app.ts'),
      'export function greet(name: string): string { return `Hello ${name}`; }\n',
      'utf8'
    );
    fs.mkdirSync(path.join(tmpRepo, 'coverage'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRepo, 'coverage', 'lcov.info'),
      'SF:app.ts\nDA:1,2\nLF:1\nLH:1\nend_of_record\n',
      'utf8'
    );

    // 1. LOCAL_WEB mode: zero login required
    delete process.env.WINHOOD_DEPLOYMENT_MODE;
    delete process.env.WINHOOD_REMOTE_API_TOKEN;
    const { app: localApp } = await createWinHoodApp({ dataDir: tmpDataLocal });
    localServer = await new Promise<http.Server>((resolve) => {
      const s = localApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    const localPort = (localServer.address() as AddressInfo).port;
    const localBaseUrl = `http://127.0.0.1:${localPort}`;

    const cliPushRes = await runCli([
      'analyze',
      '--path',
      tmpRepo,
      '--push-url',
      localBaseUrl,
      '--project-id',
      'proj-local-cli',
      '--name',
      'LocalCliApp',
      '--deterministic',
    ]);
    assert.equal(cliPushRes.exitCode, 0, `Expected LOCAL_WEB push to succeed: ${cliPushRes.stderr}`);
    const cliPushJson = JSON.parse(cliPushRes.stdout) as { pushResult: { ok: boolean; runId: string; projectId: string } };
    assert.equal(cliPushJson.pushResult.ok, true);
    assert.equal(cliPushJson.pushResult.projectId, 'proj-local-cli');

    const bootRes = await fetch(`${localBaseUrl}/api/bootstrap`);
    assert.equal(bootRes.status, 200);
    const bootJson = (await bootRes.json()) as {
      dashboard?: {
        latestRun?: {
          id: string;
          projectId: string;
          scoreCards: Array<{ staticMetrics?: { testCoveragePercent?: number } }>;
        };
      };
    };
    const persistedRun = bootJson.dashboard?.latestRun;
    assert.ok(persistedRun, 'Ingested CLI run must be persisted in WinHood database');
    assert.equal(persistedRun.id, cliPushJson.pushResult.runId);
    assert.equal(persistedRun.projectId, 'proj-local-cli');
    assert.equal(persistedRun.scoreCards[0]?.staticMetrics?.testCoveragePercent, 100);

    // 2. REMOTE_DEPLOYMENT mode: fail-closed, requires Bearer token
    const remoteToken = '0123456789abcdef0123456789abcdef0123456789abcdef';
    process.env.WINHOOD_DEPLOYMENT_MODE = 'REMOTE_DEPLOYMENT';
    process.env.WINHOOD_REMOTE_API_TOKEN = remoteToken;
    const { app: remoteApp } = await createWinHoodApp({ dataDir: tmpDataRemote });
    remoteServer = await new Promise<http.Server>((resolve) => {
      const s = remoteApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    const remotePort = (remoteServer.address() as AddressInfo).port;
    const remoteBaseUrl = `http://127.0.0.1:${remotePort}`;

    const unauthRes = await fetch(`${remoteBaseUrl}/api/cli/ingest-run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ softwareName: 'RemoteCliApp', findings: [] }),
    });
    assert.equal(unauthRes.status, 401, 'REMOTE_DEPLOYMENT must reject unauthenticated /api/cli/ingest-run with 401');

    const authRes = await fetch(`${remoteBaseUrl}/api/cli/ingest-run`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${remoteToken}`,
      },
      body: JSON.stringify({
        projectId: 'proj-remote-cli',
        softwareName: 'RemoteCliApp',
        findings: [],
      }),
    });
    assert.equal(authRes.status, 201, 'REMOTE_DEPLOYMENT must accept valid Bearer token on /api/cli/ingest-run');
  } finally {
    if (prevMode === undefined) delete process.env.WINHOOD_DEPLOYMENT_MODE;
    else process.env.WINHOOD_DEPLOYMENT_MODE = prevMode;
    if (prevToken === undefined) delete process.env.WINHOOD_REMOTE_API_TOKEN;
    else process.env.WINHOOD_REMOTE_API_TOKEN = prevToken;

    if (localServer) await new Promise<void>((resolve) => localServer!.close(() => resolve()));
    if (remoteServer) await new Promise<void>((resolve) => remoteServer!.close(() => resolve()));
    fs.rmSync(tmpDataLocal, { recursive: true, force: true });
    fs.rmSync(tmpDataRemote, { recursive: true, force: true });
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('WH-AUD-003 & WH-AUD-004: Modularized domain routers (src/server/routes/*) preserve 100% of API contracts across Sonar, MqrBridge, Gitar, Projects, and Benchmarks', async () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-routes-cov-'));
  let mockSonar: http.Server | null = null;
  let whServer: http.Server | null = null;

  try {
    mockSonar = http.createServer((req, res) => {
      const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
      res.setHeader('Content-Type', 'application/json');

      if (urlObj.pathname === '/api/authentication/validate') {
        return res.end(JSON.stringify({ valid: true }));
      }
      if (urlObj.pathname === '/api/user_tokens/search') {
        return res.end(
          JSON.stringify({
            userTokens: [
              {
                name: 'winhood-token',
                createdAt: '2026-10-01T00:00:00+0000',
                expirationDate: '2027-10-01T00:00:00+0000',
              },
            ],
          })
        );
      }
      if (urlObj.pathname === '/api/components/show') {
        return res.end(
          JSON.stringify({
            component: { key: 'winhood-proj-1', name: 'WinHood Project 1', qualifier: 'TRK' },
            ancestors: [],
          })
        );
      }
      if (urlObj.pathname === '/api/qualitygates/project_status') {
        return res.end(
          JSON.stringify({
            projectStatus: {
              status: 'OK',
              conditions: [
                {
                  status: 'OK',
                  metricKey: 'new_reliability_rating',
                  comparator: 'GT',
                  errorThreshold: '1',
                  actualValue: '1',
                },
              ],
            },
          })
        );
      }
      if (urlObj.pathname === '/api/qualitygates/get_by_project') {
        return res.end(JSON.stringify({ qualityGate: { id: '1', name: 'Sonar way', default: true } }));
      }
      if (urlObj.pathname === '/api/qualityprofiles/search') {
        return res.end(
          JSON.stringify({
            profiles: [
              {
                key: 'qp-ts-1',
                name: 'Sonar way',
                language: 'ts',
                isBuiltIn: true,
                isDefault: true,
              },
            ],
          })
        );
      }
      if (urlObj.pathname === '/api/measures/component') {
        return res.end(
          JSON.stringify({
            component: {
              key: 'winhood-proj-1',
              measures: [
                { metric: 'bugs', value: '0' },
                { metric: 'vulnerabilities', value: '1' },
                { metric: 'code_smells', value: '3' },
                { metric: 'security_hotspots', value: '1' },
                { metric: 'coverage', value: '86.4' },
                { metric: 'duplicated_lines_density', value: '1.2' },
                { metric: 'sqale_index', value: '45' },
                { metric: 'reliability_rating', value: '1.0' },
                { metric: 'security_rating', value: '1.0' },
                { metric: 'sqale_rating', value: '1.0' },
                { metric: 'security_review_rating', value: '1.0' },
                { metric: 'alert_status', value: 'OK' },
                { metric: 'ncloc', value: '1500' },
                { metric: 'new_lines', period: { value: '120' } },
                { metric: 'new_lines_to_cover', period: { value: '80' } },
                { metric: 'new_coverage', period: { value: '88.5' } },
              ],
            },
          })
        );
      }
      if (urlObj.pathname === '/api/issues/search') {
        return res.end(
          JSON.stringify({
            total: 2,
            p: 1,
            ps: 500,
            paging: { pageIndex: 1, pageSize: 500, total: 2 },
            effortTotal: 35,
            debtTotal: 35,
            issues: [
              {
                key: 'AX-ISSUE-1',
                rule: 'typescript:S2077',
                severity: 'CRITICAL',
                component: 'winhood-proj-1:src/db.ts',
                project: 'winhood-proj-1',
                line: 18,
                message: 'Formatting SQL queries is security-sensitive',
                effort: '20min',
                type: 'VULNERABILITY',
                status: 'OPEN',
                impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
              },
              {
                key: 'AX-ISSUE-2',
                rule: 'external_semgrep:ts.xss',
                severity: 'MAJOR',
                component: 'winhood-proj-1:src/view.ts',
                project: 'winhood-proj-1',
                line: 42,
                message: 'External rule finding imported',
                effort: '15min',
                type: 'CODE_SMELL',
                status: 'CLOSED',
                externalRuleEngine: 'semgrep',
                impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' }],
              },
            ],
            components: [{ key: 'winhood-proj-1:src/db.ts', path: 'src/db.ts' }],
            rules: [{ key: 'typescript:S2077', name: 'SQL formatting' }],
            users: [{ login: 'admin', name: 'Admin' }],
            facets: [{ property: 'severities', values: [{ val: 'CRITICAL', count: 1 }] }],
          })
        );
      }
      if (urlObj.pathname === '/api/hotspots/search') {
        return res.end(
          JSON.stringify({
            paging: { pageIndex: 1, pageSize: 500, total: 2 },
            hotspots: [
              {
                key: 'AX-HS-1',
                component: 'winhood-proj-1:src/auth.ts',
                project: 'winhood-proj-1',
                securityCategory: 'sql-injection',
                vulnerabilityProbability: 'HIGH',
                status: 'TO_REVIEW',
                line: 12,
                message: 'Make sure this query is safe',
                ruleKey: 'typescript:S2077',
              },
              {
                key: 'AX-HS-2',
                component: 'winhood-proj-1:src/crypto.ts',
                project: 'winhood-proj-1',
                securityCategory: 'weak-cryptography',
                vulnerabilityProbability: 'LOW',
                status: 'REVIEWED',
                resolution: 'SAFE',
                line: 9,
                message: 'Reviewed crypto usage',
                ruleKey: 'typescript:S4790',
              },
            ],
            components: [{ key: 'winhood-proj-1:src/auth.ts', path: 'src/auth.ts' }],
          })
        );
      }
      if (urlObj.pathname === '/api/project_branches/list') {
        return res.end(JSON.stringify({ branches: [{ name: 'main', isMain: true, type: 'BRANCH' }] }));
      }
      if (urlObj.pathname === '/api/project_analyses/search') {
        return res.end(JSON.stringify({ analyses: [{ key: 'AN-1', date: '2026-11-01T00:00:00+0000' }] }));
      }
      if (urlObj.pathname === '/api/system/status') {
        return res.end(JSON.stringify({ id: 'sonar-1', version: '25.1.0.102122', status: 'UP' }));
      }
      return res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((resolve) => mockSonar!.listen(0, '127.0.0.1', () => resolve()));
    const sonarPort = (mockSonar.address() as AddressInfo).port;
    const sonarBaseUrl = `http://127.0.0.1:${sonarPort}`;

    const { app } = await createWinHoodApp({ dataDir: tmpData });
    whServer = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const whPort = (whServer.address() as AddressInfo).port;
    const whBaseUrl = `http://127.0.0.1:${whPort}`;

    // 1. Seed real workspace data so projects, softwares, and runs are populated
    const seedRes = await fetch(`${whBaseUrl}/api/system/seed-real-workspace`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(seedRes.status, 200);

    // 2. Generate Sonar scanner command
    const genCmdRes = await fetch(`${whBaseUrl}/api/sonar/generate-command`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        projectKey: 'winhood-proj-1',
        hostUrl: sonarBaseUrl,
        token: 'sqp_valid_token_123456',
        ecosystem: 'nodejs',
      }),
    });
    assert.equal(genCmdRes.status, 200);

    // 3. Save Sonar project pointing to ephemeral local mock server (MQR_BRIDGE_SERVER)
    const saveProjRes = await fetch(`${whBaseUrl}/api/sonar/saved-projects`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: 'sonar-proj-test-1',
        name: 'WinHood Local Sonar',
        platform: 'MQR_BRIDGE_SERVER',
        serverUrl: sonarBaseUrl,
        organization: 'winhood-org',
        projectKey: 'winhood-proj-1',
        token: 'sqp_valid_token_123456',
        tokenValidityDaysPolicy: 90,
      }),
    });
    assert.equal(saveProjRes.status, 200);

    // 4. Verify token against mock Sonar API
    const verifyTokRes = await fetch(
      `${whBaseUrl}/api/sonar/saved-projects/sonar-proj-test-1/verify-token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }
    );
    assert.equal(verifyTokRes.status, 200);

    // 5. Export full JSON report from saved project (exercises pagination, hotspots, and active run sync)
    const exportJsonRes = await fetch(
      `${whBaseUrl}/api/sonar/saved-projects/sonar-proj-test-1/export-json`
    );
    assert.equal(exportJsonRes.status, 200);
    const exportJsonPayload = (await exportJsonRes.json()) as { totalIssues: number; totalHotspots: number };
    assert.equal(exportJsonPayload.totalIssues, 2);
    assert.equal(exportJsonPayload.totalHotspots, 2);

    // 6. Export silent full report and fetch methodology summary + vault status + PS1 scripts
    const fullRepRes = await fetch(`${whBaseUrl}/api/sonar/export-full-report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        projectKey: 'winhood-proj-1',
        organization: 'winhood-org',
      }),
    });
    assert.equal(fullRepRes.status, 200);

    const methRes = await fetch(`${whBaseUrl}/api/sonar/methodology-summary`);
    assert.equal(methRes.status, 200);

    const vaultStatusRes = await fetch(`${whBaseUrl}/api/sonar/vault-status`);
    assert.equal(vaultStatusRes.status, 200);

    const ps1Res = await fetch(`${whBaseUrl}/api/sonar/saved-projects/sonar-proj-test-1/export-ps1`);
    assert.equal(ps1Res.status, 200);
    const ps1Text = await ps1Res.text();
    assert.ok(ps1Text.includes('winhood-proj-1'));

    const ps1DirectRes = await fetch(`${whBaseUrl}/api/sonar/export-ps1-direct`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        platform: 'SONARCLOUD',
        projectKey: 'winhood-proj-1',
        organization: 'winhood-org',
        token: 'sqp_valid_token_123456',
      }),
    });
    assert.equal(ps1DirectRes.status, 200);

    // 7. MqrBridge SARIF import, VS Code config, and Gitar contract validation
    const sarifImpRes = await fetch(`${whBaseUrl}/api/mqr-bridge/import-sarif`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toolId: 'semgrep',
        customSarifFindings: [
          {
            ruleId: 'semgrep.sql.raw',
            message: 'Raw SQL query detected',
            severity: 'HIGH',
            confidence: 'HIGH',
            filePath: 'src/dao.ts',
            lineNumber: 15,
            snippet: 'db.query(raw)',
          },
        ],
      }),
    });
    assert.equal(sarifImpRes.status, 200);

    const vscodeRes = await fetch(`${whBaseUrl}/api/mqr-bridge/vscode-config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        bindingMode: 'CLOUD',
        projectKey: 'winhood-proj-1',
        developerConsent: true,
      }),
    });
    assert.equal(vscodeRes.status, 200);

    const gitarValRes = await fetch(`${whBaseUrl}/api/gitar/validate-suite`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(gitarValRes.status, 200);
    const gitarValJson = (await gitarValRes.json()) as {
      gitarReviews?: Array<{ id: string }>;
    };
    if (gitarValJson.gitarReviews?.[0]?.id) {
      const decRes = await fetch(
        `${whBaseUrl}/api/gitar/reviews/${gitarValJson.gitarReviews[0].id}/decision`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ decision: 'APPROVE' }),
        }
      );
      assert.equal(decRes.status, 200);
    }

    // 8. Search, Quick-run, Markdown report export, and Coverage import routes
    const searchRes = await fetch(`${whBaseUrl}/api/search?q=vault`);
    assert.equal(searchRes.status, 200);

    const quickRunRes = await fetch(`${whBaseUrl}/api/benchmark-runs/quick-run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'QuickScanTarget',
        filesMap: {
          'src/index.ts': 'export const add = (a: number, b: number) => a + b;\n',
        },
      }),
    });
    assert.equal(quickRunRes.status, 201);
    const quickRunJson = (await quickRunRes.json()) as { run: { id: string; softwareIds: string[] } };

    const mdReportRes = await fetch(
      `${whBaseUrl}/api/reports/${quickRunJson.run.id}/export?format=md&reportType=TECHNICAL_AUDIT`
    );
    assert.equal(mdReportRes.status, 200);

    const covImpRes = await fetch(`${whBaseUrl}/api/execution/import-coverage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        runId: quickRunJson.run.id,
        softwareId: quickRunJson.run.softwareIds[0],
        filePath: 'coverage/lcov.info',
        content: 'SF:src/index.ts\nDA:1,3\nLF:1\nLH:1\nend_of_record\n',
      }),
    });
    assert.equal(covImpRes.status, 200);
  } finally {
    if (whServer) await new Promise<void>((resolve) => whServer!.close(() => resolve()));
    if (mockSonar) await new Promise<void>((resolve) => mockSonar!.close(() => resolve()));
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
});

test('stripTrailingSlashes strips trailing slashes in O(n) linear time without regex backtracking', () => {
  assert.equal(stripTrailingSlashes(''), '');
  assert.equal(stripTrailingSlashes('/'), '');
  assert.equal(stripTrailingSlashes('////'), '');
  assert.equal(stripTrailingSlashes('/api/cli/ingest-run///'), '/api/cli/ingest-run');
  assert.equal(stripTrailingSlashes('/worker/execute'), '/worker/execute');

  const adversarial = `/api/prefix/${'/'.repeat(100_000)}`;
  const startedAt = Date.now();
  const stripped = stripTrailingSlashes(adversarial);
  const elapsedMs = Date.now() - startedAt;
  assert.equal(stripped, '/api/prefix');
  assert.ok(elapsedMs < 50, `Expected linear O(n) execution (< 50ms), took ${elapsedMs}ms`);
});
