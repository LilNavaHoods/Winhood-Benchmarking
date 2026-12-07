import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditDockerProductionConfig } from './DockerProductionAudit';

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
    assert.equal(byId.get('DOCKER-SEC-01')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-02')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-03')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-04')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-05')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-06')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-07')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-08')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-09')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-10')?.status, 'FAILED');
    assert.equal(byId.get('DOCKER-SEC-11')?.status, 'FAILED');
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
