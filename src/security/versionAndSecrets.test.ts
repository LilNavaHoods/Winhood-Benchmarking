import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  detectConcreteSecretsInEnvExample,
  isPlaceholderSecretValue,
  redactSecretsInText,
  validateStartupSecrets,
} from './SecretRedactor';
import { auditDockerProductionConfig } from './DockerProductionAudit';
import { WINHOOD_VERSION_MANIFEST } from '../shared/versionInfo';
import { RULE_CATALOG_VERSION, RULE_ENGINE_VERSION } from '../analyzers/RuleRegistry';
import { WINHOOD_PLATFORM_VERSION } from '../reports/PdfReportGenerator';
import { TreeSitterBridge } from '../analyzers/TreeSitterBridge';

test('P0 Versioning Single Source of Truth: package.json, package-lock.json, RuleRegistry, and PdfReportGenerator stay aligned', () => {
  const rootDir = process.cwd();
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8')) as { version: string };
  const lock = JSON.parse(fs.readFileSync(path.join(rootDir, 'package-lock.json'), 'utf8')) as { version: string };

  assert.equal(WINHOOD_VERSION_MANIFEST.platformVersion, pkg.version);
  assert.equal(lock.version, pkg.version);
  assert.equal(WINHOOD_PLATFORM_VERSION, WINHOOD_VERSION_MANIFEST.platformVersion);
  assert.equal(RULE_ENGINE_VERSION, WINHOOD_VERSION_MANIFEST.engineVersion);
  assert.equal(RULE_CATALOG_VERSION, WINHOOD_VERSION_MANIFEST.ruleCatalogVersion);
});

test('P0 SecretRedactor scrubs API keys, Bearer tokens, and env assignments while validating production startup secrets', () => {
  const sampleLog =
    'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig ' +
    'OPENAI_API_KEY=sk-proj-RealLookingSecretKey1234567890ABCDEF ' +
    'WINHOOD_KEYSTORE_MASTER_SECRET=a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
  const redacted = redactSecretsInText(sampleLog);

  assert.equal(redacted.includes('sk-proj-RealLookingSecretKey'), false);
  assert.equal(redacted.includes('a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4'), false);
  assert.equal(redacted.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'), false);
  assert.ok(redacted.includes('[REDACTED_'));

  assert.equal(isPlaceholderSecretValue('replace-with-64-char-random-hex'), true);
  assert.equal(isPlaceholderSecretValue('a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4'), false);

  // Production without master secret fails closed
  const badProd = validateStartupSecrets({
    NODE_ENV: 'production',
    WINHOOD_KEYSTORE_MASTER_SECRET: 'replace-with-secret',
    WINHOOD_SCANNER_WORKER_URL: 'http://winhood-scanner-worker:4100',
    WINHOOD_SCANNER_WORKER_TOKEN: '',
  });
  assert.equal(badProd.valid, false);
  assert.ok(badProd.issues.some((i) => i.variable === 'WINHOOD_KEYSTORE_MASTER_SECRET' && i.severity === 'ERROR'));
  assert.ok(badProd.issues.some((i) => i.variable === 'WINHOOD_SCANNER_WORKER_TOKEN' && i.severity === 'ERROR'));

  // Production with valid master/worker secrets but NO optional OpenAI/DeepSeek keys passes startup!
  const goodProd = validateStartupSecrets({
    NODE_ENV: 'production',
    WINHOOD_KEYSTORE_MASTER_SECRET: '9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c5b4a3210',
    WINHOOD_SCANNER_WORKER_URL: 'http://winhood-scanner-worker:4100',
    WINHOOD_SCANNER_WORKER_TOKEN: '1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081',
    OPENAI_API_KEY: '',
    DEEPSEEK_API_KEY: '',
  });
  assert.equal(goodProd.valid, true);
});

test('P0 Distribution & Docker Hygiene: zero concrete secrets in env templates, packaging excludes .env/.env.docker, and Docker audit distinguishes static vs runtime', () => {
  const rootDir = process.cwd();
  const envExample = fs.readFileSync(path.join(rootDir, '.env.example'), 'utf8');
  const envDockerExample = fs.readFileSync(path.join(rootDir, '.env.docker.example'), 'utf8');
  const dockerignore = fs.readFileSync(path.join(rootDir, '.dockerignore'), 'utf8');
  const electronBuilder = JSON.parse(fs.readFileSync(path.join(rootDir, 'electron-builder.json'), 'utf8')) as {
    files: string[];
  };

  assert.deepEqual(detectConcreteSecretsInEnvExample(envExample), []);
  assert.deepEqual(detectConcreteSecretsInEnvExample(envDockerExample), []);
  assert.ok(dockerignore.includes('.env.docker'));
  assert.ok(electronBuilder.files.includes('!.env'));
  assert.ok(electronBuilder.files.includes('!**/.env.docker'));

  const audit = auditDockerProductionConfig(rootDir);
  assert.equal(audit.auditScope, 'STATIC_MANIFEST_AUDIT');
  assert.equal(audit.runtimeExecutionStatus, 'NOT_EXECUTED');
  assert.equal(audit.overallStatus, 'PASSED');
  assert.equal(audit.secretHygiene.status, 'PASSED');
  assert.equal(audit.secretHygiene.workerUrlParityWithCompose, true);
  assert.equal(audit.secretHygiene.dockerignoreExcludesEnvSecrets, true);
  assert.equal(audit.supplementaryManifests.length, 2);
  assert.ok(audit.supplementaryManifests.every((m) => m.exists && m.sha256 && m.sha256.length === 64));

  const ollamaService = audit.serviceAudits.find((s) => s.service === 'ollama');
  const workerService = audit.serviceAudits.find((s) => s.service === 'winhood-scanner-worker');
  assert.equal(ollamaService?.status, 'PASSED');
  assert.equal(ollamaService?.hasHealthcheck, true);
  assert.equal(workerService?.status, 'PASSED');
  assert.deepEqual(workerService?.networks, ['winhood_scanner_internal']);
});

test('P2 TreeSitterBridge verifies WASM SHA-256 checksums fail-closed and honestly reports fallback when grammar is missing or tampered', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-ts-wasm-'));
  try {
    // Missing grammar reports MISSING and transparent STRUCTURAL_AST fallback
    const missingCheck = TreeSitterBridge.verifyGrammarChecksum('Go', tmpDir);
    assert.equal(missingCheck.status, 'MISSING');
    const missingOutcome = TreeSitterBridge.tryParseCachedSync('main.go', 'package main\nfunc main() {}', 'Go', tmpDir);
    assert.equal(missingOutcome.available, false);
    assert.equal(missingOutcome.reason, 'WASM_GRAMMAR_NOT_FOUND');
    assert.ok(missingOutcome.limitationMessage?.includes('STRUCTURAL_AST'));

    // Valid pinned checksum passes verification; tampered checksum fails closed in preloadGrammar
    const fakeWasm = Buffer.from('not-a-real-wasm-binary-payload');
    const actualHash = crypto.createHash('sha256').update(fakeWasm).digest('hex');
    fs.writeFileSync(path.join(tmpDir, 'tree-sitter-go.wasm'), fakeWasm);
    fs.writeFileSync(
      path.join(tmpDir, 'grammars-manifest.sha256.json'),
      JSON.stringify({ 'tree-sitter-go.wasm': actualHash }),
      'utf8'
    );
    assert.equal(TreeSitterBridge.verifyGrammarChecksum('Go', tmpDir).status, 'VERIFIED');

    // Tamper manifest -> CHECKSUM_MISMATCH -> preloadGrammar refuses to load
    fs.writeFileSync(
      path.join(tmpDir, 'grammars-manifest.sha256.json'),
      JSON.stringify({ 'tree-sitter-go.wasm': '0'.repeat(64) }),
      'utf8'
    );
    assert.equal(TreeSitterBridge.verifyGrammarChecksum('Go', tmpDir).status, 'CHECKSUM_MISMATCH');
    assert.equal(await TreeSitterBridge.preloadGrammar('Go', tmpDir), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
