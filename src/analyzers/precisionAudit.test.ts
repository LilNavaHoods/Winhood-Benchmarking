import test from 'node:test';
import assert from 'node:assert/strict';
import { AnalyzerRegistry } from './AnalyzerRegistry';
import { RuleRegistry } from './RuleRegistry';
import { SbomGenerator } from './sca/SbomGenerator';
import { ScaCorrelator } from './sca/ScaCorrelator';
import type { Software } from '../types/benchmark';

function runNative(filesMap: Record<string, string>) {
  return AnalyzerRegistry.runNativeAstAndTaintPipeline(
    {
      runId: 'precision-audit-run',
      softwareId: 'sw-precision',
      softwareName: 'PrecisionAuditTarget',
      softwareVersion: '1.0.0',
      filesMap,
    },
    { deterministicTimestamp: '2026-12-07T00:00:00.000Z' }
  );
}

function makeScaSoftware(filesMap: Record<string, string>): Software {
  return {
    id: 'sw-sca-precision',
    projectId: 'proj-precision',
    name: 'ScaPrecisionTarget',
    vendor: 'WinHood QA',
    description: 'SCA precision audit fixture',
    version: '1.0.0',
    languages: ['TypeScript'],
    architecture: 'Service',
    operatingSystem: 'Linux',
    distributionModel: 'Source',
    licenseType: 'MIT',
    officialUrl: '',
    repositoryUrl: '',
    documentationUrl: '',
    owner: 'qa',
    notes: '',
    sourceType: 'LOCAL_UPLOAD',
    commitHash: 'PRECISION_HEAD',
    packageSha256: '0'.repeat(64),
    createdAt: '2026-12-07T00:00:00.000Z',
    inventory: {
      totalFiles: Object.keys(filesMap).length,
      eligibleFiles: Object.keys(filesMap).length,
      totalLinesOfCode: 15,
      totalSizeBytes: 512,
      languageBreakdown: { JSON: 15 },
      files: [],
      isolatedStoragePath: '/tmp/sca-precision',
      verifiedIntegrity: true,
    },
    sourceFilesContent: filesMap,
  };
}

test('RuleRegistry catalog completeness audit passes for 100% of built-in rules (unique ID, metadata, CWE, examples, evidence, version)', () => {
  const audit = RuleRegistry.auditCatalogCompleteness();
  assert.equal(audit.passed, true, `Incomplete rules: ${JSON.stringify(audit.issues)}`);
  assert.equal(audit.duplicateRuleIds.length, 0);
  assert.equal(audit.incompleteRules, 0);
  assert.ok(audit.totalRules >= 36, `Expected >= 36 catalog rules, got ${audit.totalRules}`);
  assert.equal(audit.catalogSha256.length, 64);

  assert.ok(RuleRegistry.findRule('taint:S5135'), 'Insecure deserialization rule taint:S5135 must be registered');
  assert.ok(RuleRegistry.findRule('iac:GHA-002'), 'Unpinned GitHub Action rule iac:GHA-002 must be registered');

  for (const rule of RuleRegistry.getAllRules()) {
    assert.ok(rule.description && rule.description.length >= 20, `${rule.ruleId} needs descriptive documentation`);
    assert.ok(rule.positiveExamples && rule.positiveExamples.length >= 1, `${rule.ruleId} needs positiveExamples`);
    assert.ok(rule.negativeExamples && rule.negativeExamples.length >= 1, `${rule.ruleId} needs negativeExamples`);
    assert.ok(rule.evidenceRequirement && rule.evidenceRequirement.length >= 10, `${rule.ruleId} needs evidenceRequirement`);
    const gov = RuleRegistry.getRuleGovernanceMetadata(rule.ruleId);
    assert.ok(gov && gov.ruleVersion === rule.version);
  }
});

test('Precision Audit (Classes 1-4): SQLi, XSS, Command Injection, Path Traversal — TP, TN, Sanitizers, Flows & Evidence', () => {
  // 1. SQL Injection (vulnerable vs parameterized vs wrong sanitizer vs numeric sanitizer)
  const sqliVuln = runNative({
    'src/sqlVuln.ts': [
      'export function findOrder(userQuery: string, db: { query: (q: string, p?: unknown[]) => unknown }) {',
      '  const encoded = encodeURIComponent(userQuery);',
      '  return db.query("SELECT id FROM orders WHERE ref = \'" + encoded + "\'");',
      '}',
    ].join('\n'),
  });
  const sqliHit = sqliVuln.findings.find((f) => f.cwe === 'CWE-89');
  assert.ok(sqliHit, 'Must detect SQLi even when wrong sanitizer (encodeURIComponent) is used');
  assert.ok(sqliHit.filePath === 'src/sqlVuln.ts' && sqliHit.lineNumber >= 1 && sqliHit.snippet.length > 0);
  assert.ok((sqliHit.executionFlows?.length ?? 0) >= 3, 'Must emit Source -> Propagator -> Sink flow');

  const sqliSafe = runNative({
    'src/sqlSafe.ts': [
      'export function findOrderSafe(userQuery: string, db: { query: (q: string, p?: unknown[]) => unknown }) {',
      '  const safeId = parseInt(userQuery, 10);',
      '  return db.query("SELECT id FROM orders WHERE id = ?", [safeId]);',
      '}',
    ].join('\n'),
  });
  assert.equal(sqliSafe.findings.filter((f) => f.cwe === 'CWE-89').length, 0);

  // 2. XSS (vulnerable vs escapeHtml sanitizer)
  const xssVuln = runNative({
    'src/xssVuln.ts': [
      'declare function renderHtml(v: string): string;',
      'export function banner(userTitle: string) {',
      '  const markup = "<h1>" + userTitle + "</h1>";',
      '  return renderHtml(markup);',
      '}',
    ].join('\n'),
  });
  const xssHit = xssVuln.findings.find((f) => f.cwe === 'CWE-79');
  assert.ok(xssHit, 'Must detect XSS CWE-79');
  assert.ok((xssHit.executionFlows?.length ?? 0) >= 3);

  const xssSafe = runNative({
    'src/xssSafe.ts': [
      'declare function escapeHtml(v: string): string;',
      'declare function renderHtml(v: string): string;',
      'export function bannerSafe(userTitle: string) {',
      '  const safe = escapeHtml(userTitle);',
      '  return renderHtml("<h1>" + safe + "</h1>");',
      '}',
    ].join('\n'),
  });
  assert.equal(xssSafe.findings.filter((f) => f.cwe === 'CWE-79').length, 0);

  // 3. Command Injection (vulnerable vs execFileSync shell:false vs RegExp.exec FP resistance)
  const cmdVuln = runNative({
    'src/cmdVuln.ts': [
      'import { execSync } from "node:child_process";',
      'export function archiveDir(targetPath: string) {',
      '  return execSync("tar -czf out.tgz " + targetPath);',
      '}',
    ].join('\n'),
  });
  assert.ok(cmdVuln.findings.some((f) => f.cwe === 'CWE-78'));

  const cmdSafe = runNative({
    'src/cmdSafe.ts': [
      'import { execFileSync } from "node:child_process";',
      'export function archiveSafe(targetPath: string) {',
      '  const re = /^[a-z0-9_-]+$/i;',
      '  const m = re.exec(targetPath);',
      '  if (!m) throw new Error("invalid");',
      '  return execFileSync("tar", ["-czf", "out.tgz", m[0]], { shell: false });',
      '}',
    ].join('\n'),
  });
  assert.equal(cmdSafe.findings.filter((f) => f.cwe === 'CWE-78').length, 0);

  // 4. Path Traversal (vulnerable vs path.basename confinement)
  const pathVuln = runNative({
    'src/pathVuln.ts': [
      'import fs from "node:fs";',
      'export function loadReport(filePath: string) {',
      '  return fs.readFileSync(filePath, "utf8");',
      '}',
    ].join('\n'),
  });
  assert.ok(pathVuln.findings.some((f) => f.cwe === 'CWE-22'));

  const pathSafe = runNative({
    'src/pathSafe.ts': [
      'import fs from "node:fs";',
      'import path from "node:path";',
      'export function loadReportSafe(filePath: string) {',
      '  const safeBase = path.basename(filePath);',
      '  return fs.readFileSync(path.join("/var/reports", safeBase), "utf8");',
      '}',
    ].join('\n'),
  });
  assert.equal(pathSafe.findings.filter((f) => f.cwe === 'CWE-22').length, 0);
});

test('Precision Audit (Classes 5-8): SSRF, Hardcoded Secrets, Insecure Deserialization, Vulnerable Dependencies (SCA)', () => {
  // 5. SSRF (vulnerable vs SsrfGuard)
  const ssrfVuln = runNative({
    'src/ssrfVuln.ts': [
      'export async function proxyWebhook(webhookUrl: string) {',
      '  return fetch(webhookUrl);',
      '}',
    ].join('\n'),
  });
  assert.ok(ssrfVuln.findings.some((f) => f.cwe === 'CWE-918'));

  const ssrfSafe = runNative({
    'src/ssrfSafe.ts': [
      'declare const SsrfGuard: { validateUrl: (u: string) => string };',
      'export async function proxyWebhookSafe(webhookUrl: string) {',
      '  const safeUrl = SsrfGuard.validateUrl(webhookUrl);',
      '  return fetch(safeUrl);',
      '}',
    ].join('\n'),
  });
  assert.equal(ssrfSafe.findings.filter((f) => f.cwe === 'CWE-918').length, 0);

  // 6. Hardcoded Secrets (real secret masked vs env var / placeholder)
  const fakeAws = ['AKIA', 'WXYZ9876543210AB'].join('');
  const secretVuln = runNative({
    'src/secretVuln.ts': `export const awsKey = "${fakeAws}";\n`,
  });
  const secHit = secretVuln.findings.find((f) => f.category === 'SECRETS' || f.cwe === 'CWE-798');
  assert.ok(secHit, 'Must detect hardcoded AWS key');
  assert.ok(!secHit.snippet.includes(fakeAws), 'Raw secret must be masked in finding evidence');

  const secretSafe = runNative({
    'src/secretSafe.ts': [
      'export const awsKey = process.env.AWS_ACCESS_KEY_ID || "";',
      'export const examplePlaceholder = "AKIAIOSFODNN7EXAMPLE";',
    ].join('\n'),
  });
  assert.equal(secretSafe.findings.filter((f) => f.category === 'SECRETS').length, 0);

  // 7. Insecure Deserialization (CWE-502: vulnerable vs JSON.parse safe)
  const deserVuln = runNative({
    'src/deserVuln.ts': [
      'declare function unserialize(raw: string): unknown;',
      'export function restoreSession(payload: string) {',
      '  return unserialize(payload);',
      '}',
    ].join('\n'),
  });
  assert.ok(deserVuln.findings.some((f) => f.cwe === 'CWE-502' && f.originalRuleId === 'taint:S5135'));

  const deserSafe = runNative({
    'src/deserSafe.ts': [
      'export function restoreSessionSafe(payload: string) {',
      '  return JSON.parse(payload) as Record<string, unknown>;',
      '}',
    ].join('\n'),
  });
  assert.equal(deserSafe.findings.filter((f) => f.cwe === 'CWE-502').length, 0);

  // 8. Vulnerable Dependencies (SCA: vulnerable lodash/jsonwebtoken vs patched versions)
  const vulnSw = makeScaSoftware({
    'package.json': JSON.stringify({
      name: 'vuln-deps',
      version: '1.0.0',
      dependencies: { jsonwebtoken: '8.5.1', lodash: '4.17.20' },
    }),
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/jsonwebtoken': { version: '8.5.1', license: 'MIT' },
        'node_modules/lodash': { version: '4.17.20', license: 'MIT' },
      },
    }),
  });
  const vulnSbom = SbomGenerator.generateFromSoftware(vulnSw, { deterministicTimestamp: '2026-12-07T00:00:00.000Z' });
  const vulnSca = ScaCorrelator.correlateSbom({ software: vulnSw, sbom: vulnSbom, runId: 'sca-vuln' });
  assert.ok(vulnSca.correlations.some((c) => c.cveId === 'CVE-2022-23529'));
  assert.ok(vulnSca.correlations.some((c) => c.cveId === 'CVE-2021-23337'));

  const safeSw = makeScaSoftware({
    'package.json': JSON.stringify({
      name: 'safe-deps',
      version: '1.0.0',
      dependencies: { jsonwebtoken: '9.0.2', lodash: '4.17.21' },
    }),
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/jsonwebtoken': { version: '9.0.2', license: 'MIT' },
        'node_modules/lodash': { version: '4.17.21', license: 'MIT' },
      },
    }),
  });
  const safeSbom = SbomGenerator.generateFromSoftware(safeSw, { deterministicTimestamp: '2026-12-07T00:00:00.000Z' });
  const safeSca = ScaCorrelator.correlateSbom({ software: safeSw, sbom: safeSbom, runId: 'sca-safe' });
  assert.equal(safeSca.correlations.length, 0);
});

test('Precision Audit (Classes 9-12): Docker IaC, Kubernetes IaC, Terraform IaC, CI/CD Pipelines — TP & zero FP', () => {
  // 9. Docker IaC (supports Dockerfile.* variants + :latest + missing USER vs hardened)
  const dockerVuln = runNative({
    'Dockerfile.prod': 'FROM node:latest\nWORKDIR /app\nCMD ["node", "server.mjs"]\n',
  });
  assert.ok(dockerVuln.findings.some((f) => f.originalRuleId === 'iac:DOCKER-001'));

  const dockerSafe = runNative({
    'Dockerfile.prod': 'FROM node:22.21.1-bookworm-slim AS runtime\nUSER winhood\nCMD ["node", "server.mjs"]\n',
  });
  assert.equal(dockerSafe.findings.filter((f) => f.category === 'IAC').length, 0);

  // 10. Kubernetes IaC
  const k8sVuln = runNative({
    'k8s/api.yaml': [
      'apiVersion: apps/v1',
      'kind: Deployment',
      'spec:',
      '  template:',
      '    spec:',
      '      containers:',
      '        - name: api',
      '          securityContext:',
      '            privileged: true',
      '            allowPrivilegeEscalation: true',
    ].join('\n'),
  });
  assert.ok(k8sVuln.findings.some((f) => f.originalRuleId === 'iac:K8S-001'));

  const k8sSafe = runNative({
    'k8s/api.yaml': [
      'apiVersion: apps/v1',
      'kind: Deployment',
      'spec:',
      '  template:',
      '    spec:',
      '      containers:',
      '        - name: api',
      '          securityContext:',
      '            privileged: false',
      '            runAsNonRoot: true',
      '            allowPrivilegeEscalation: false',
    ].join('\n'),
  });
  assert.equal(k8sSafe.findings.filter((f) => f.category === 'IAC').length, 0);

  // 11. Terraform IaC (open CIDR + public ACL + disabled encryption vs hardened)
  const tfVuln = runNative({
    'infra/storage.tf': [
      'resource "aws_security_group" "web" {',
      '  ingress { cidr_blocks = ["0.0.0.0/0"] }',
      '}',
      'resource "aws_db_instance" "main" {',
      '  storage_encrypted = false',
      '}',
    ].join('\n'),
  });
  assert.ok(tfVuln.findings.some((f) => f.originalRuleId === 'iac:TF-001'));
  assert.ok(tfVuln.findings.some((f) => f.originalRuleId === 'iac:TF-002'));

  const tfSafe = runNative({
    'infra/storage.tf': [
      'resource "aws_security_group" "web" {',
      '  ingress { cidr_blocks = ["10.0.0.0/16"] }',
      '}',
      'resource "aws_db_instance" "main" {',
      '  storage_encrypted = true',
      '}',
    ].join('\n'),
  });
  assert.equal(tfSafe.findings.filter((f) => f.category === 'IAC').length, 0);

  // 12. CI/CD Pipelines (unpinned action tag, write-all, script injection vs SHA-pinned & env-bound)
  const ghaVuln = runNative({
    '.github/workflows/deploy.yml': [
      'permissions: write-all',
      'jobs:',
      '  build:',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - run: echo "${{ github.event.pull_request.title }}"',
    ].join('\n'),
  });
  assert.ok(ghaVuln.findings.some((f) => f.originalRuleId === 'iac:GHA-001'));
  assert.ok(ghaVuln.findings.some((f) => f.originalRuleId === 'iac:GHA-002'));

  const ghaSafe = runNative({
    '.github/workflows/deploy.yml': [
      'permissions:',
      '  contents: read',
      'jobs:',
      '  build:',
      '    steps:',
      '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
      '      - name: Print PR title safely',
      '        env:',
      '          PR_TITLE: ${{ github.event.pull_request.title }}',
      '        run: printf "%s" "$PR_TITLE"',
    ].join('\n'),
  });
  assert.equal(ghaSafe.findings.filter((f) => f.category === 'IAC').length, 0);
});
