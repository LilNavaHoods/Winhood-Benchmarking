import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditDockerProductionConfig } from './DockerProductionAudit';
import { KeyManagementService, isWeakOrPlaceholderSecret } from './KeyManagementService';
import { createScannerWorkerApp } from '../worker/scannerWorkerServer';

test('auditDockerProductionConfig approves real repository Docker production manifests (11/11 controls)', () => {
  const report = auditDockerProductionConfig(process.cwd());

  assert.equal(report.overallStatus, 'PASSED');
  assert.equal(report.totalControls, 11);
  assert.equal(report.passedControls, 11);
  assert.equal(report.failedControls, 0);
  assert.match(report.reportSha256, /^[0-9a-f]{64}$/);
  assert.equal(report.manifests.length, 4);
  for (const manifest of report.manifests) {
    assert.equal(manifest.exists, true, `Manifest should exist: ${manifest.file}`);
    assert.ok(manifest.bytes > 0);
    assert.match(manifest.sha256 ?? '', /^[0-9a-f]{64}$/);
  }
});

test('auditDockerProductionConfig detects missing manifests and reports FAILED deterministically', () => {
  const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-docker-empty-'));
  try {
    const report = auditDockerProductionConfig(emptyDir);
    assert.equal(report.overallStatus, 'FAILED');
    assert.equal(report.passedControls, 0);
    assert.equal(report.failedControls, 11);
    for (const manifest of report.manifests) {
      assert.equal(manifest.exists, false);
      assert.equal(manifest.sha256, null);
    }
  } finally {
    fs.rmSync(emptyDir, { recursive: true, force: true });
  }
});

test('auditDockerProductionConfig flags insecure Dockerfiles, compose exposures, and hardcoded secrets', () => {
  const insecureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-docker-insecure-'));
  try {
    fs.writeFileSync(
      path.join(insecureDir, 'Dockerfile'),
      [
        'FROM node:latest',
        'RUN echo ok',
        'USER root',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(insecureDir, 'Dockerfile.scanner-worker'),
      [
        'FROM node:22',
        'RUN curl -fsSL https://example.com/tool.tgz -o /tmp/tool.tgz',
        'VOLUME /var/run/docker.sock',
        'USER 0',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(insecureDir, 'docker-compose.yml'),
      [
        'services:',
        '  winhood:',
        '    ports:',
        '      - "0.0.0.0:3000:3000"',
        '    volumes:',
        '      - /var/run/docker.sock:/var/run/docker.sock',
        '    tmpfs:',
        '      - /tmp/winhood-workspaces:rw,size=512m',
        '    environment:',
        '      WINHOOD_KEYSTORE_MASTER_SECRET: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
        '  winhood-scanner-worker:',
        '    ports:',
        '      - "4100:4100"',
        '    networks:',
        '      - winhood_public',
        '    tmpfs:',
        '      - /tmp:rw,size=128m',
        'networks:',
        '  winhood_public:',
        '    driver: bridge',
        '  winhood_scanner_internal:',
        '    driver: bridge',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(insecureDir, '.env.docker.example'),
      [
        'WINHOOD_KEYSTORE_MASTER_SECRET=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        'WINHOOD_SCANNER_WORKER_TOKEN=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      ].join('\n'),
      'utf8',
    );

    const report = auditDockerProductionConfig(insecureDir);
    assert.equal(report.overallStatus, 'FAILED');
    assert.equal(report.failedControls, 11);

    const byId = new Map(report.controls.map((c) => [c.controlId, c]));
    for (const id of [
      'DOCKER-SEC-01', 'DOCKER-SEC-02', 'DOCKER-SEC-03', 'DOCKER-SEC-04',
      'DOCKER-SEC-05', 'DOCKER-SEC-06', 'DOCKER-SEC-07', 'DOCKER-SEC-08',
      'DOCKER-SEC-09', 'DOCKER-SEC-10', 'DOCKER-SEC-11',
    ]) {
      assert.equal(byId.get(id)?.status, 'FAILED', `Expected ${id} to fail on insecure fixture`);
    }
  } finally {
    fs.rmSync(insecureDir, { recursive: true, force: true });
  }
});

test('auditDockerProductionConfig flags compose missing ports and missing worker service', () => {
  const partialDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-docker-partial-'));
  try {
    fs.writeFileSync(path.join(partialDir, 'Dockerfile'), 'RUN echo no-from\n', 'utf8');
    fs.writeFileSync(path.join(partialDir, 'Dockerfile.scanner-worker'), 'RUN echo no-from\n', 'utf8');
    fs.writeFileSync(
      path.join(partialDir, 'docker-compose.yml'),
      'services:\n  winhood:\n    image: test:1.0\n',
      'utf8',
    );
    fs.writeFileSync(path.join(partialDir, '.env.docker.example'), 'NODE_ENV=production\n', 'utf8');

    const report = auditDockerProductionConfig(partialDir);
    assert.equal(report.overallStatus, 'FAILED');
    const byId = new Map(report.controls.map((c) => [c.controlId, c]));
    assert.ok(byId.get('DOCKER-SEC-03')?.findings.some((f) => f.includes('Nenhum mapeamento')));
    assert.ok(byId.get('DOCKER-SEC-04')?.findings.some((f) => f.includes('winhood-scanner-worker não encontrado')));
    assert.ok(byId.get('DOCKER-SEC-09')?.findings.some((f) => f.includes('nenhuma instrução FROM')));
  } finally {
    fs.rmSync(partialDir, { recursive: true, force: true });
  }
});

test('auditDockerProductionConfig executes in O(n) linear time on large adversarial padding inputs (anti-ReDoS)', () => {
  const redosDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-docker-redos-'));
  try {
    const padSpaces = ' '.repeat(12000);
    fs.writeFileSync(
      path.join(redosDir, 'Dockerfile'),
      `${padSpaces}FROM node:22.21.1-bookworm-slim\nRUN chmod${padSpaces}700${padSpaces}/tmp/winhood-workspaces\n${padSpaces}USER winhood\n${padSpaces}HEALTHCHECK CMD true /api/health\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(redosDir, 'Dockerfile.scanner-worker'),
      `${padSpaces}FROM node:22.21.1-bookworm-slim\n${padSpaces}USER winhood\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(redosDir, 'docker-compose.yml'),
      `services:\n  winhood:\n    ports:\n      - "${' '.repeat(4000)}127.0.0.1:3000:3000"\nnetworks:\n  winhood_scanner_internal:\n${'    key: val\n'.repeat(500)}    internal: true\n`,
      'utf8',
    );
    fs.writeFileSync(path.join(redosDir, '.env.docker.example'), 'NODE_ENV=production\n', 'utf8');

    const startedAt = Date.now();
    const report = auditDockerProductionConfig(redosDir);
    const elapsedMs = Date.now() - startedAt;

    assert.equal(report.totalControls, 11);
    assert.ok(elapsedMs < 250, `Expected linear-time O(n) audit (< 250ms), took ${elapsedMs}ms`);
  } finally {
    fs.rmSync(redosDir, { recursive: true, force: true });
  }
});

test('fail-closed secret validation rejects .env.docker.example placeholders in KMS and scanner worker', () => {
  const examplePlaceholder = 'replace-with-64-hex-chars-generated-by-docker-up-script-00000000';
  const lowEntropySecret = '0'.repeat(64);
  const strongSecret = crypto.randomBytes(32).toString('hex');

  assert.equal(isWeakOrPlaceholderSecret(examplePlaceholder), true);
  assert.equal(isWeakOrPlaceholderSecret(lowEntropySecret), true);
  assert.equal(isWeakOrPlaceholderSecret('changeme-production-secret'), true);
  assert.equal(isWeakOrPlaceholderSecret(''), true);
  assert.equal(isWeakOrPlaceholderSecret(strongSecret), false);
  assert.equal(KeyManagementService.isWeakOrPlaceholderSecret(examplePlaceholder), true);

  // 1. KeyManagementService must reject copied .env.docker.example master secret fail-closed
  const prevMaster = process.env.WINHOOD_KEYSTORE_MASTER_SECRET;
  const prevLegacy = process.env.WINHOOD_MASTER_KEY_SECRET;
  try {
    process.env.WINHOOD_KEYSTORE_MASTER_SECRET = examplePlaceholder;
    assert.throws(
      () => KeyManagementService.assertSecretDomainSeparation(),
      /KEYSTORE_WEAK_OR_PLACEHOLDER_SECRET/,
    );

    delete process.env.WINHOOD_KEYSTORE_MASTER_SECRET;
    process.env.WINHOOD_MASTER_KEY_SECRET = lowEntropySecret;
    assert.throws(
      () => KeyManagementService.assertSecretDomainSeparation(),
      /KEYSTORE_WEAK_OR_PLACEHOLDER_SECRET/,
    );

    delete process.env.WINHOOD_MASTER_KEY_SECRET;
    process.env.WINHOOD_KEYSTORE_MASTER_SECRET = strongSecret;
    assert.doesNotThrow(() => KeyManagementService.assertSecretDomainSeparation());
  } finally {
    if (prevMaster === undefined) delete process.env.WINHOOD_KEYSTORE_MASTER_SECRET;
    else process.env.WINHOOD_KEYSTORE_MASTER_SECRET = prevMaster;
    if (prevLegacy === undefined) delete process.env.WINHOOD_MASTER_KEY_SECRET;
    else process.env.WINHOOD_MASTER_KEY_SECRET = prevLegacy;
  }

  // 2. Scanner worker must reject copied .env.docker.example worker token fail-closed
  assert.throws(
    () => createScannerWorkerApp({ workerToken: examplePlaceholder }),
    /SCANNER_WORKER_WEAK_OR_PLACEHOLDER_TOKEN/,
  );
  assert.throws(
    () => createScannerWorkerApp({ workerToken: lowEntropySecret }),
    /SCANNER_WORKER_WEAK_OR_PLACEHOLDER_TOKEN/,
  );
  assert.doesNotThrow(() => createScannerWorkerApp({ workerToken: strongSecret }));
});

test('DOCKER-SEC-08 rejects bare shared temp root or mismatched chmod 700 path and approves dedicated subdirectory', () => {
  const caseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-docker-sec08-'));
  try {
    // Case 1: bare single-level directory must fail
    fs.writeFileSync(
      path.join(caseDir, 'Dockerfile'),
      [
        'FROM node:22.21.1-bookworm-slim',
        'ENV WINHOOD_TEMP_WORKSPACE_DIR=/tmp',
        'RUN chmod 700 /tmp',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(caseDir, 'Dockerfile.scanner-worker'),
      [
        'FROM node:22.21.1-bookworm-slim',
        'ENV WINHOOD_TEMP_WORKSPACE_DIR=/var/lib/winhood/winhood-workspaces \\',
        'RUN chmod 700 /var/lib/winhood/other-dir',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(path.join(caseDir, 'docker-compose.yml'), 'services:\n  winhood:\n    image: test:1\n', 'utf8');
    fs.writeFileSync(path.join(caseDir, '.env.docker.example'), 'NODE_ENV=production\n', 'utf8');

    const failedReport = auditDockerProductionConfig(caseDir);
    const failedSec08 = failedReport.controls.find((c) => c.controlId === 'DOCKER-SEC-08');
    assert.equal(failedSec08?.status, 'FAILED');
    assert.ok(failedSec08?.findings.some((f) => f.includes('subdiretório dedicado')));
    assert.ok(failedSec08?.findings.some((f) => f.includes('chmod 700 ausente para /var/lib/winhood/winhood-workspaces')));

    // Case 2: dedicated subdirectory with matching chmod 700 must pass
    fs.writeFileSync(
      path.join(caseDir, 'Dockerfile'),
      [
        'FROM node:22.21.1-bookworm-slim',
        'ENV WINHOOD_TEMP_WORKSPACE_DIR="/var/lib/winhood/winhood-workspaces"',
        'RUN mkdir -p /var/lib/winhood/winhood-workspaces && chmod 700 /var/lib/winhood/winhood-workspaces',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(caseDir, 'Dockerfile.scanner-worker'),
      [
        'FROM node:22.21.1-bookworm-slim',
        'ENV WINHOOD_TEMP_WORKSPACE_DIR=/run/winhood/winhood-workspaces \\',
        'RUN chmod 700 /run/winhood/winhood-workspaces /data/scanner-cache',
      ].join('\n'),
      'utf8',
    );

    const passedReport = auditDockerProductionConfig(caseDir);
    const passedSec08 = passedReport.controls.find((c) => c.controlId === 'DOCKER-SEC-08');
    assert.equal(passedSec08?.status, 'PASSED');
    assert.equal(passedSec08?.findings.length, 0);
  } finally {
    fs.rmSync(caseDir, { recursive: true, force: true });
  }
});
