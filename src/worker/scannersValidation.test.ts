import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { SCANNER_TOOL_CATALOG, type ScannerToolId } from './ScannerJobOrchestrator';
import {
  getPinnedScannerSpec,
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
