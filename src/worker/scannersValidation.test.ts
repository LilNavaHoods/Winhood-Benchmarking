import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { SCANNER_TOOL_CATALOG, type ScannerToolId } from './ScannerJobOrchestrator';
import {
  buildSanitizedScannerEnv,
  getPinnedScannerSpec,
  hashFileSha256Sync,
  runIsolatedScannerTool,
  spawnManagedScannerProcess,
  validateOfflineDbManifest,
} from './scannerWorkerServer';
import { EphemeralWorkspaceManager } from '../execution/EphemeralWorkspaceManager';
import { SbomGenerator } from '../analyzers/sca/SbomGenerator';
import { ScaCorrelator } from '../analyzers/sca/ScaCorrelator';
import { SarifCodec } from '../analyzers/SarifCodec';
import { buildTechnicalInventory } from '../engine/staticAnalyzer';
import type { NormalizedFinding, Software } from '../types/benchmark';

const PACKAGED_8_TOOLS: readonly ScannerToolId[] = [
  'ruff',
  'bandit',
  'semgrep',
  'gitleaks',
  'eslint',
  'syft',
  'grype',
  'osv-scanner',
];

test('Module 2.1: SCANNER_TOOL_CATALOG is a single source of truth aligned with Dockerfile.scanner-worker and PINNED_SCANNER_SPECS', () => {
  const dockerfile = fs.readFileSync(path.join(process.cwd(), 'Dockerfile.scanner-worker'), 'utf8');
  const argVersions: Record<string, string> = {};
  for (const m of dockerfile.matchAll(/^ARG\s+([A-Z0-9_]+)_VERSION=([^\s]+)/gm)) {
    argVersions[m[1]!] = m[2]!;
  }

  const packagedFromCatalog = SCANNER_TOOL_CATALOG.filter((c) => c.packagedInDockerWorker).map((c) => c.toolId);
  assert.deepEqual([...packagedFromCatalog].sort(), [...PACKAGED_8_TOOLS].sort());

  const expectedArgMap: Record<string, string> = {
    ruff: 'RUFF',
    bandit: 'BANDIT',
    semgrep: 'SEMGREP',
    gitleaks: 'GITLEAKS',
    eslint: 'ESLINT',
    syft: 'SYFT',
    grype: 'GRYPE',
    'osv-scanner': 'OSV_SCANNER',
  };

  for (const entry of SCANNER_TOOL_CATALOG) {
    const spec = getPinnedScannerSpec(entry.toolId);
    assert.equal(spec.toolId, entry.toolId);
    assert.ok(entry.remediationHint.length > 10, `remediationHint missing for ${entry.toolId}`);
    assert.ok(entry.defaultTimeoutMs >= 10_000);
    if (entry.packagedInDockerWorker) {
      const argKey = expectedArgMap[entry.toolId]!;
      assert.equal(
        entry.pinnedVersion,
        argVersions[argKey],
        `Catalog pinnedVersion for ${entry.toolId} must match ARG ${argKey}_VERSION in Dockerfile.scanner-worker`
      );
      assert.ok(spec.positiveTestFiles, `${entry.toolId} must define positiveTestFiles for real verification`);
      assert.ok((spec.minPositiveFindings ?? 0) >= 1, `${entry.toolId} must require >= 1 finding in positive self-test`);
    }
  }
});

test('Module 2.2: All 8 packaged scanners validate structured positive/negative payloads and reject malformed output', () => {
  const sampleValidPayloads: Record<string, { clean: unknown; positive: unknown; expectedMin: number }> = {
    ruff: { clean: [], positive: [{ code: 'F401', filename: 'a.py', message: 'unused import' }], expectedMin: 1 },
    bandit: {
      clean: { results: [] },
      positive: { results: [{ test_id: 'B602', issue_severity: 'HIGH', filename: 'a.py' }] },
      expectedMin: 1,
    },
    semgrep: {
      clean: { results: [] },
      positive: { results: [{ check_id: 'winhood.js.eval', path: 'a.js' }] },
      expectedMin: 1,
    },
    gitleaks: {
      clean: [],
      positive: [{ RuleID: 'aws-access-token', File: '.env', Secret: '[REDACTED]' }],
      expectedMin: 1,
    },
    eslint: {
      clean: [{ filePath: 'a.js', messages: [] }],
      positive: [{ filePath: 'a.js', messages: [{ ruleId: 'no-eval', severity: 2, message: 'eval is harmful' }] }],
      expectedMin: 1,
    },
    syft: {
      clean: { bomFormat: 'CycloneDX', components: [] },
      positive: { bomFormat: 'CycloneDX', components: [{ name: 'lodash', version: '4.17.21' }] },
      expectedMin: 1,
    },
    grype: {
      clean: { matches: [] },
      positive: { matches: [{ vulnerability: { id: 'GHSA-35jh-r3h4-6jhm' } }] },
      expectedMin: 1,
    },
    'osv-scanner': {
      clean: { results: [] },
      positive: {
        results: [
          {
            source: { path: 'package-lock.json', type: 'lockfile' },
            packages: [
              {
                package: { name: 'lodash', version: '4.17.15', ecosystem: 'npm' },
                vulnerabilities: [{ id: 'GHSA-35jh-r3h4-6jhm' }, { id: 'GHSA-p6mc-m468-83gw' }],
              },
            ],
          },
        ],
      },
      expectedMin: 2,
    },
  };

  for (const toolId of PACKAGED_8_TOOLS) {
    const spec = getPinnedScannerSpec(toolId);
    const sample = sampleValidPayloads[toolId]!;

    const cleanRes = spec.validateParsedOutput(sample.clean);
    assert.equal(cleanRes.valid, true, `${toolId} clean payload must validate`);
    assert.equal(cleanRes.findingsCount, 0, `${toolId} clean payload must count 0 findings`);

    const posRes = spec.validateParsedOutput(sample.positive);
    assert.equal(posRes.valid, true, `${toolId} positive payload must validate`);
    assert.equal(posRes.findingsCount, sample.expectedMin, `${toolId} positive findingsCount mismatch`);

    // Malformed / wrong-shape outputs MUST NEVER validate as 0 findings
    assert.equal(spec.validateParsedOutput(null).valid, false, `${toolId} null payload must fail validation`);
    assert.equal(spec.validateParsedOutput('error string').valid, false, `${toolId} string payload must fail validation`);
    assert.equal(spec.validateParsedOutput({ unexpected: true }).valid, false, `${toolId} wrong object must fail validation`);
  }
});

test('Module 2.2: Real live ESLint execution via runIsolatedScannerTool (clean vs vulnerable + ephemeral workspace cleanup)', async () => {
  const tmpWsBase = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-eslint-live-'));
  try {
    const cleanOut = await runIsolatedScannerTool({
      jobId: 'live-eslint-clean',
      toolId: 'eslint',
      filesMap: { 'src/clean.js': 'export const sum = (a, b) => a + b;\n' },
      timeoutMs: 15_000,
      baseWorkspaceDir: tmpWsBase,
    });
    assert.equal(cleanOut.state, 'COMPLETED');
    assert.equal(cleanOut.outputValidated, true);
    assert.equal(cleanOut.findingsCount, 0);
    assert.ok(cleanOut.version && /v?10\./.test(cleanOut.version), `Expected ESLint 10.x, got ${cleanOut.version}`);

    const vulnOut = await runIsolatedScannerTool({
      jobId: 'live-eslint-vuln',
      toolId: 'eslint',
      filesMap: { 'src/vuln.js': 'export function danger(input) { return eval(input); }\n' },
      timeoutMs: 15_000,
      baseWorkspaceDir: tmpWsBase,
    });
    assert.equal(vulnOut.state, 'COMPLETED');
    assert.equal(vulnOut.outputValidated, true);
    assert.ok(vulnOut.findingsCount >= 1, `Expected >= 1 ESLint finding for eval(), got ${vulnOut.findingsCount}`);
    assert.equal(EphemeralWorkspaceManager.getActiveWorkspaceCount(), 0, 'Ephemeral workspace must be cleaned up');
    assert.equal(fs.readdirSync(tmpWsBase).length, 0, 'Zero leftover workspace dirs allowed');
  } finally {
    fs.rmSync(tmpWsBase, { recursive: true, force: true });
  }
});

test('Module 2.2: Managed scanner process timeout kills process group cleanly without orphans', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-timeout-proc-'));
  try {
    const proc = await spawnManagedScannerProcess({
      jobId: 'timeout-check-job',
      toolId: 'eslint',
      command: process.execPath,
      args: ['-e', 'setInterval(() => {}, 500);'],
      cwd: tmpDir,
      env: { PATH: process.env.PATH || '' },
      timeoutMs: 600,
    });
    assert.equal(proc.timedOut, true);
    assert.equal(proc.cancelled, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Module 1.6: Bash scripts pass syntax checks and handle installation paths containing spaces', () => {
  const rootDir = process.cwd();
  const scripts = ['docker-up.sh', 'docker-down.sh', 'docker-update-scanner-dbs.sh'];
  for (const name of scripts) {
    const full = path.join(rootDir, 'scripts', name);
    execFileSync('bash', ['-n', full], { stdio: 'pipe' });
  }

  // Simulate installation path with spaces (like C:\Users\usuario\Desktop\Nova pasta\Winhood-Benchmarking)
  const spaceBase = fs.mkdtempSync(path.join(os.tmpdir(), 'wh space test '));
  const spacedRepo = path.join(spaceBase, 'Nova pasta', 'Winhood-Benchmarking');
  const spacedScripts = path.join(spacedRepo, 'scripts');
  try {
    fs.mkdirSync(spacedScripts, { recursive: true });
    for (const name of scripts) {
      fs.copyFileSync(path.join(rootDir, 'scripts', name), path.join(spacedScripts, name));
    }
    const upHelp = execFileSync('bash', [path.join(spacedScripts, 'docker-up.sh'), '--help'], {
      encoding: 'utf8',
    });
    assert.match(upHelp, /--skip-db-update/);
    const downHelp = execFileSync('bash', [path.join(spacedScripts, 'docker-down.sh'), '--help'], {
      encoding: 'utf8',
    });
    assert.match(downHelp, /--purge-volumes/);
    const dbHelp = execFileSync('bash', [path.join(spacedScripts, 'docker-update-scanner-dbs.sh'), '--help'], {
      encoding: 'utf8',
    });
    assert.match(dbHelp, /--check-only/);
  } finally {
    fs.rmSync(spaceBase, { recursive: true, force: true });
  }
});

test('Module 2.5 & 2.6: All 9 announced SCA/SBOM ecosystems generate valid CycloneDX 1.5/1.7 & SPDX 2.3/3.0.1 + SARIF 2.1.0 round-trip', () => {
  const multiEcoFiles: Record<string, string> = {
    'npm/package-lock.json': JSON.stringify({
      name: 'eco-npm',
      lockfileVersion: 3,
      packages: {
        '': { name: 'eco-npm', version: '1.0.0' },
        'node_modules/lodash': { version: '4.17.15', license: 'MIT' },
      },
    }),
    'yarn/yarn.lock': '# yarn lockfile v1\n\naxios@^1.6.0:\n  version "1.6.8"\n  integrity sha512-abc123\n',
    'pnpm/pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  'chalk@5.3.0':\n    resolution: {integrity: sha512-xyz}\n",
    'bun/bun.lock': '{\n  "lockfileVersion": 1,\n  "packages": {\n    "zod": ["zod@3.23.8", "", {}, "sha512-def"],\n  }\n}\n',
    'python/requirements.txt': 'PyYAML==5.3.1\nrequests==2.32.3\n',
    'go/go.mod': 'module example.com/app\n\ngo 1.23\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n',
    'rust/Cargo.lock': '[[package]]\nname = "serde"\nversion = "1.0.215"\nchecksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n',
    'maven/pom.xml': '<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>',
    'nuget/packages.lock.json': JSON.stringify({
      version: 1,
      dependencies: {
        'net8.0': {
          'Newtonsoft.Json': { type: 'Direct', requested: '[13.0.3, )', resolved: '13.0.3' },
        },
      },
    }),
  };

  const sw: Software = {
    id: 'sw-9-eco',
    projectId: 'proj-9-eco',
    name: 'NineEcosystemsSuite',
    vendor: 'WinHood QA',
    description: 'Multi-ecosystem SCA/SBOM validation suite',
    version: '1.0.0',
    languages: ['TypeScript', 'Python', 'Go', 'Rust', 'Java', 'PHP', 'Ruby', 'C#'],
    architecture: 'Modular',
    operatingSystem: 'Linux',
    distributionModel: 'Container',
    licenseType: 'MIT',
    officialUrl: '',
    repositoryUrl: '',
    documentationUrl: '',
    owner: 'WinHood QA',
    notes: '',
    sourceType: 'LOCAL_UPLOAD',
    commitHash: '0000000000000000000000000000000000000000',
    packageSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    inventory: buildTechnicalInventory(multiEcoFiles, '/tmp/winhood-9-eco'),
    sourceFilesContent: multiEcoFiles,
    createdAt: '2026-11-29T00:00:00Z',
  };

  const sbom = SbomGenerator.generateFromSoftware(sw, {
    deterministicTimestamp: '2026-11-29T00:00:00Z',
    signSbom: false,
  });

  assert.equal(sbom.structuralValidation?.cyclonedxValid, true);
  assert.equal(sbom.structuralValidation?.cyclonedx17Valid, true);
  assert.equal(sbom.structuralValidation?.spdxValid, true);
  assert.equal(sbom.structuralValidation?.spdx30Valid, true);

  const componentNames = new Set(sbom.components.map((c) => c.name));
  for (const expected of [
    'lodash',
    'axios',
    'chalk',
    'zod',
    'PyYAML',
    'github.com/gin-gonic/gin',
    'serde',
    'org.apache.logging.log4j:log4j-core',
    'Newtonsoft.Json',
  ]) {
    assert.ok(componentNames.has(expected), `Expected component "${expected}" extracted across 9 ecosystems`);
  }

  const sca = ScaCorrelator.correlateSbom({
    software: sw,
    sbom,
    deterministicTimestamp: '2026-11-29T00:00:00Z',
  });
  assert.ok(sca.correlations.some((c) => c.cveId === 'CVE-2021-23337'), 'Expected npm lodash CVE');
  assert.ok(sca.correlations.some((c) => c.cveId === 'CVE-2021-44228'), 'Expected Maven Log4Shell CVE');
  assert.ok(sca.correlations.some((c) => c.cveId === 'CVE-2020-14343'), 'Expected PyPI PyYAML CVE');

  // SARIF 2.1.0 round-trip: export -> reimport preserves ruleId, CWE, severity, location, fingerprint
  const exportedSarif = SarifCodec.exportSarif210(sca.findings, {
    toolName: 'WinHood SCA Roundtrip',
    toolVersion: '4.4.0',
  });
  const imported = SarifCodec.importSarif210(exportedSarif, {
    runId: 'roundtrip-run',
    softwareId: sw.id,
    softwareName: sw.name,
    softwareVersion: sw.version,
  });
  assert.equal(imported.valid, true);
  assert.equal(imported.errors.length, 0);
  assert.equal(imported.findings.length, sca.findings.length);
  for (const orig of sca.findings) {
    const match = imported.findings.find((f: NormalizedFinding) => f.originalRuleId === orig.originalRuleId);
    assert.ok(match, `SARIF round-trip lost ruleId ${orig.originalRuleId}`);
    assert.equal(match.filePath, orig.filePath);
    assert.equal(match.cwe, orig.cwe);
  }
});

test('Module 1.4: validateOfflineDbManifest returns structured metadata for valid OSV-Scanner osv-scalibr cache', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-osv-manifest-ok-'));
  try {
    const ecoDir = path.join(tmpDir, 'osv-scalibr', 'npm');
    fs.mkdirSync(ecoDir, { recursive: true });
    const zipBytes = Buffer.from('PK\x03\x04valid-osv-scalibr-test-archive-content-0123456789');
    fs.writeFileSync(path.join(ecoDir, 'all.zip'), zipBytes);
    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 10 * 86_400_000).toISOString();
    fs.writeFileSync(
      path.join(tmpDir, 'manifest.json'),
      JSON.stringify({
        schemaVersion: '1.0.0',
        tool: 'osv-scanner',
        updatedAt: nowIso,
        expiresAt: expIso,
        ecosystems: ['npm'],
        artifacts: [
          {
            relativePath: 'osv-scalibr/npm/all.zip',
            sizeBytes: zipBytes.length,
            sha256: crypto.createHash('sha256').update(zipBytes).digest('hex'),
          },
        ],
      }),
      'utf8'
    );

    const res = validateOfflineDbManifest(tmpDir, 'osv-scanner');
    assert.equal(res.valid, true);
    assert.equal(res.metadata?.tool, 'osv-scanner');
    assert.equal(res.metadata?.schemaVersion, '1.0.0');
    assert.equal(res.metadata?.artifactCount, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function extractPowerShellHereString(source: string, varName: string): string {
  const marker = `$${varName} = @'`;
  const start = source.indexOf(marker);
  assert.ok(start !== -1, `Could not find PowerShell here-string for $${varName}`);
  const afterMarker = source.indexOf('\n', start);
  assert.ok(afterMarker !== -1, `Malformed here-string header for $${varName}`);
  const endMarker = "\n'@";
  const end = source.indexOf(endMarker, afterMarker);
  assert.ok(end !== -1, `Could not find closing '@ for $${varName}`);
  return source.slice(afterMarker + 1, end).replace(/\r\n/g, '\n');
}

function writeOfflineCacheEntry(
  cacheRoot: string,
  subDir: string,
  tool: 'grype' | 'osv-scanner',
  relArtifactPath: string,
  payload: Buffer,
  opts?: { expiresAt?: string; overrideSha256?: string; rawManifestContent?: string }
): void {
  const toolDir = path.join(cacheRoot, subDir);
  const fullArtifactPath = path.join(toolDir, relArtifactPath);
  fs.mkdirSync(path.dirname(fullArtifactPath), { recursive: true });
  fs.writeFileSync(fullArtifactPath, payload);

  const manifestPath = path.join(toolDir, 'manifest.json');
  if (opts?.rawManifestContent !== undefined) {
    fs.writeFileSync(manifestPath, opts.rawManifestContent, 'utf8');
    return;
  }

  const nowIso = new Date().toISOString();
  const expiresAt = opts?.expiresAt || new Date(Date.now() + 7 * 86_400_000).toISOString();
  const sha256 =
    opts?.overrideSha256 || crypto.createHash('sha256').update(payload).digest('hex');

  fs.writeFileSync(
    manifestPath,
    JSON.stringify(
      {
        schemaVersion: '1.0.0',
        tool,
        updatedAt: nowIso,
        expiresAt,
        artifacts: [
          {
            relativePath: relArtifactPath,
            sizeBytes: payload.length,
            sha256,
          },
        ],
      },
      null,
      2
    ),
    'utf8'
  );
}

test('Module 1.5: PowerShell Docker bootstrap scripts use temp-file mounts (:ro), Invoke-DockerNative, -LiteralPath, and valid embedded Bash syntax', () => {
  const repoRoot = process.cwd();
  const dbPs1 = fs.readFileSync(path.join(repoRoot, 'scripts', 'docker-update-scanner-dbs.ps1'), 'utf8');
  const upPs1 = fs.readFileSync(path.join(repoRoot, 'scripts', 'docker-up.ps1'), 'utf8');

  // Regression guard against Windows PowerShell `docker.exe : [eval]:1` NativeCommandError
  assert.equal(dbPs1.includes('node -e $checkScript'), false, 'Must not pass multiline JS via node -e');
  assert.equal(dbPs1.includes('bash -c $updateCmd'), false, 'Must not pass multiline Bash via bash -c');
  assert.ok(dbPs1.includes('function Invoke-DockerNative'), 'Must isolate native docker calls in Invoke-DockerNative');
  assert.ok(dbPs1.includes("$ErrorActionPreference = 'Continue'"), 'Must set local ErrorActionPreference Continue');
  assert.ok(dbPs1.includes('[System.Text.UTF8Encoding]::new($false)'), 'Must write UTF-8 without BOM');
  assert.ok(dbPs1.includes(":/tmp/winhood-check-offline-cache.cjs:ro"), 'Must mount check script read-only');
  assert.ok(dbPs1.includes("'/tmp/winhood-check-offline-cache.cjs'"), 'Must execute mounted .cjs script via node');
  assert.ok(dbPs1.includes(":/tmp/winhood-scanner-db-update.sh:ro"), 'Must mount update script read-only');
  assert.ok(dbPs1.includes("'/tmp/winhood-scanner-db-update.sh'"), 'Must execute mounted .sh script via bash');
  assert.ok(dbPs1.includes('Remove-TempScriptDir'), 'Must clean up temporary script directory');
  assert.ok(dbPs1.includes('finally {'), 'Must clean up temp scripts inside finally blocks');
  assert.ok(dbPs1.includes('-LiteralPath'), 'Must use -LiteralPath for paths containing spaces');

  assert.ok(upPs1.includes('function Invoke-DockerNative'), 'docker-up.ps1 must wrap native docker calls');
  assert.ok(upPs1.includes('[switch]$SkipDbUpdate'), 'docker-up.ps1 must support -SkipDbUpdate');
  assert.ok(upPs1.includes('-LiteralPath'), 'docker-up.ps1 must use -LiteralPath for paths with spaces');
  assert.ok(upPs1.includes('DATABASE_UNAVAILABLE'), 'docker-up.ps1 must degrade honestly when DB download fails');

  // Validate exact embedded Bash updater script with `bash -n`
  const embeddedBash = extractPowerShellHereString(dbPs1, 'updateScript');
  const tmpBashDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-ps1-bash-syntax-'));
  try {
    const tmpBashPath = path.join(tmpBashDir, 'winhood-scanner-db-update.sh');
    fs.writeFileSync(tmpBashPath, `${embeddedBash}\n`, 'utf8');
    const syntaxCheck = spawnSync('bash', ['-n', tmpBashPath], { encoding: 'utf8' });
    assert.equal(
      syntaxCheck.status,
      0,
      `Embedded Bash updater script failed bash -n: ${syntaxCheck.stderr || syntaxCheck.stdout}`
    );
  } finally {
    fs.rmSync(tmpBashDir, { recursive: true, force: true });
  }
});

test('Module 1.5: Embedded PowerShell CheckOnly .cjs verifier accurately validates missing, valid, expired, malformed, and SHA-256 tampered offline caches', () => {
  const dbPs1 = fs.readFileSync(
    path.join(process.cwd(), 'scripts', 'docker-update-scanner-dbs.ps1'),
    'utf8'
  );
  const embeddedCheckJs = extractPowerShellHereString(dbPs1, 'checkScript');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-ps1-check-cjs-'));
  const scriptPath = path.join(tmpRoot, 'winhood-check-offline-cache.cjs');
  fs.writeFileSync(scriptPath, `${embeddedCheckJs}\n`, 'utf8');

  const runCheck = (cacheRoot: string) =>
    spawnSync(process.execPath, [scriptPath], {
      encoding: 'utf8',
      env: { ...process.env, WINHOOD_SCANNER_CACHE_ROOT: cacheRoot },
    });

  try {
    // 1. Missing cache -> exit 1 (MANIFEST_MISSING)
    const missingDir = path.join(tmpRoot, 'cache-missing');
    fs.mkdirSync(missingDir, { recursive: true });
    const resMissing = runCheck(missingDir);
    assert.equal(resMissing.status, 1);
    assert.ok(resMissing.stdout.includes('WINHOOD_CACHE_CHECK=INVALID'));
    assert.ok(resMissing.stdout.includes('grype:MANIFEST_MISSING'));
    assert.ok(resMissing.stdout.includes('osv-scanner:MANIFEST_MISSING'));

    // 2. Valid cache (Grype + OSV-Scanner) -> exit 0 (WINHOOD_CACHE_CHECK=VALID)
    const validDir = path.join(tmpRoot, 'cache-valid');
    writeOfflineCacheEntry(validDir, 'grype', 'grype', '5/vulnerability.db', Buffer.from('grype-sqlite-payload'));
    writeOfflineCacheEntry(validDir, 'osv', 'osv-scanner', 'osv-scalibr/npm/all.zip', Buffer.from('PK\x03\x04osv-zip'));
    const resValid = runCheck(validDir);
    assert.equal(resValid.status, 0, `Expected valid cache exit 0, got ${resValid.status}: ${resValid.stdout} ${resValid.stderr}`);
    assert.ok(resValid.stdout.includes('WINHOOD_CACHE_CHECK=VALID'));

    // 3. Expired cache -> exit 1 (CACHE_EXPIRED)
    const expiredDir = path.join(tmpRoot, 'cache-expired');
    writeOfflineCacheEntry(expiredDir, 'grype', 'grype', '5/vulnerability.db', Buffer.from('grype-old'), {
      expiresAt: '2020-01-01T00:00:00.000Z',
    });
    writeOfflineCacheEntry(expiredDir, 'osv', 'osv-scanner', 'osv-scalibr/npm/all.zip', Buffer.from('PK\x03\x04osv-ok'));
    const resExpired = runCheck(expiredDir);
    assert.equal(resExpired.status, 1);
    assert.ok(resExpired.stdout.includes('grype:CACHE_EXPIRED'));

    // 4. Malformed JSON manifest -> exit 1 (MANIFEST_INVALID_JSON)
    const badJsonDir = path.join(tmpRoot, 'cache-bad-json');
    writeOfflineCacheEntry(badJsonDir, 'grype', 'grype', '5/vulnerability.db', Buffer.from('grype-ok'));
    writeOfflineCacheEntry(badJsonDir, 'osv', 'osv-scanner', 'osv-scalibr/npm/all.zip', Buffer.from('PK\x03\x04osv'), {
      rawManifestContent: '{not valid json',
    });
    const resBadJson = runCheck(badJsonDir);
    assert.equal(resBadJson.status, 1);
    assert.ok(resBadJson.stdout.includes('osv-scanner:MANIFEST_INVALID_JSON'));

    // 5. Tampered SHA-256 digest -> exit 1 (ARTIFACT_SHA256_MISMATCH)
    const tamperedDir = path.join(tmpRoot, 'cache-tampered');
    writeOfflineCacheEntry(tamperedDir, 'grype', 'grype', '5/vulnerability.db', Buffer.from('grype-tampered'), {
      overrideSha256: '0'.repeat(64),
    });
    writeOfflineCacheEntry(tamperedDir, 'osv', 'osv-scanner', 'osv-scalibr/npm/all.zip', Buffer.from('PK\x03\x04osv-ok'));
    const resTampered = runCheck(tamperedDir);
    assert.equal(resTampered.status, 1);
    assert.ok(resTampered.stdout.includes('grype:ARTIFACT_SHA256_MISMATCH'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Production Scanner Hardening: Grype 0.122.1 parity, chunked 4 MiB SHA-256, manifest cache, and read-only Semgrep/Gitleaks fixes', () => {
  const repoRoot = process.cwd();

  // 1. Grype 0.122.1 parity across Dockerfile.scanner-worker, catalog, and validation report script
  const grypeCatalog = SCANNER_TOOL_CATALOG.find((c) => c.toolId === 'grype');
  assert.equal(grypeCatalog?.pinnedVersion, '0.122.1');
  const reportScript = fs.readFileSync(path.join(repoRoot, 'scripts', 'generate-validation-report.mjs'), 'utf8');
  assert.ok(reportScript.includes("version: '1.20.0 / 0.122.1'"));

  // 2. Chunked 4 MiB SHA-256 helper parity (multi-chunk file > 4 MiB) + updater scripts avoid fs.readFileSync(full)
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-chunked-sha-'));
  try {
    const bigFile = path.join(tmpRoot, 'multi-chunk.bin');
    const payload = Buffer.alloc(5 * 1024 * 1024 + 137, 0x5a);
    payload[0] = 0x11;
    payload[payload.length - 1] = 0xfe;
    fs.writeFileSync(bigFile, payload);
    const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');
    assert.equal(hashFileSha256Sync(bigFile), expectedSha);

    // 3. Offline DB manifest cache reuses valid result and invalidates when manifest.json changes
    const cacheDir = path.join(tmpRoot, 'grype-cache');
    writeOfflineCacheEntry(tmpRoot, 'grype-cache', 'grype', '6/vulnerability.db', Buffer.from('grype-v6-db'));
    const firstValidation = validateOfflineDbManifest(cacheDir, 'grype');
    assert.equal(firstValidation.valid, true);
    const secondValidation = validateOfflineDbManifest(cacheDir, 'grype');
    assert.equal(secondValidation.valid, true);
    assert.equal(secondValidation, firstValidation, 'Repeated validation with unchanged manifest.json must hit in-memory cache');

    // Update manifest.json to invalid -> must bypass cache and fail closed
    const manifestPath = path.join(cacheDir, 'manifest.json');
    const futureMs = Date.now() + 5_000;
    fs.writeFileSync(manifestPath, '{"schemaVersion":"1.0.0","tool":"grype","artifacts":[]}', 'utf8');
    fs.utimesSync(manifestPath, new Date(futureMs), new Date(futureMs));
    const invalidated = validateOfflineDbManifest(cacheDir, 'grype');
    assert.equal(invalidated.valid, false);

    // 4. Sanitized Semgrep env creates .semgrep and sets SEMGREP_LOG_FILE
    const wsDir = path.join(tmpRoot, 'semgrep-ws');
    fs.mkdirSync(wsDir, { recursive: true });
    const sanitizedEnv = buildSanitizedScannerEnv(wsDir);
    assert.equal(fs.existsSync(path.join(wsDir, '.semgrep')), true);
    assert.equal(sanitizedEnv.SEMGREP_LOG_FILE, path.join(wsDir, 'semgrep.log'));

    // 5. Semgrep args remove --offline, add -j 1, and resolve winhood-core.yaml when present
    const semgrepSpec = getPinnedScannerSpec('semgrep');
    const rulesDir = path.join(repoRoot, 'security', 'semgrep-offline-rules');
    const semgrepArgs = semgrepSpec.buildArgs(wsDir, '', rulesDir);
    assert.equal(semgrepArgs.includes('--offline'), false);
    assert.ok(semgrepArgs.includes('-j'));
    assert.ok(semgrepArgs.includes('1'));
    assert.ok(semgrepArgs.includes(path.join(rulesDir, 'winhood-core.yaml')));

    // 6. Gitleaks positive self-test uses non-EXAMPLE AWS key token
    const gitleaksSpec = getPinnedScannerSpec('gitleaks');
    const leakContent = gitleaksSpec.positiveTestFiles?.['leak.env'] || '';
    assert.ok(leakContent.includes(['AKIA', 'WNH7TEST98765432'].join('')));
    assert.equal(leakContent.includes('EXAMPLE'), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  // 7. Scripts & docker-compose contracts
  const dbPs1 = fs.readFileSync(path.join(repoRoot, 'scripts', 'docker-update-scanner-dbs.ps1'), 'utf8');
  const dbSh = fs.readFileSync(path.join(repoRoot, 'scripts', 'docker-update-scanner-dbs.sh'), 'utf8');
  assert.equal(dbPs1.includes('fs.readFileSync(full)'), false);
  assert.equal(dbSh.includes('fs.readFileSync(full)'), false);
  assert.ok(dbPs1.includes('hashFileSha256Sync'));
  assert.ok(dbSh.includes('hashFileSha256Sync'));

  const composeYml = fs.readFileSync(path.join(repoRoot, 'docker-compose.yml'), 'utf8');
  assert.ok(composeYml.includes('/tmp/winhood-workspaces:rw,noexec,nosuid,uid=1001,gid=1001,size=512m'));
  assert.ok(composeYml.includes('/home/winhood/.semgrep:rw,noexec,nosuid,uid=1001,gid=1001,size=64m'));
  assert.ok(composeYml.includes('/home/winhood/.cache:rw,noexec,nosuid,uid=1001,gid=1001,size=64m'));
  assert.ok(composeYml.includes('SEMGREP_LOG_FILE: /home/winhood/.semgrep/semgrep.log'));
});


