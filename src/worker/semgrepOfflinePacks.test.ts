import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  SCANNER_TOOL_CATALOG,
  ScannerJobOrchestrator,
  type ScannerToolJobOutput,
} from './ScannerJobOrchestrator';
import {
  getPinnedScannerSpec,
  SEMGREP_FULL_SCAN_MIN_TIMEOUT_MS,
  SEMGREP_OFFLINE_PACK_FILES,
  SEMGREP_SELFTEST_TIMEOUT_MS,
  hashFileSha256Sync,
  inspectSemgrepOfflineRulesInventory,
  selectSemgrepRuleConfigsForWorkspace,
  validateSemgrepRulesManifest,
} from './scannerWorkerServer';

interface ParsedSemgrepRuleBlock {
  id: string;
  languages: string[];
  severity: string;
  message: string;
  hasPatternClause: boolean;
  metadata: Record<string, string>;
}

const EXPECTED_PACK_COUNTS: Readonly<Record<string, number>> = {
  'js-ts.yaml': 25,
  'python.yaml': 20,
  'java.yaml': 15,
  'go.yaml': 15,
  'csharp.yaml': 10,
  'php-ruby.yaml': 10,
  'c-cpp.yaml': 10,
  'iac-docker-ci.yaml': 10,
  'ai-llm.yaml': 10,
};

const VALID_SEMGREP_LANGUAGES = new Set([
  'javascript',
  'typescript',
  'python',
  'java',
  'go',
  'csharp',
  'php',
  'ruby',
  'c',
  'cpp',
  'dockerfile',
  'yaml',
  'terraform',
]);

function stripQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseSemgrepRulesYamlStrict(filePath: string): ParsedSemgrepRuleBlock[] {
  const raw = fs.readFileSync(filePath, 'utf8');
  assert.equal(raw.includes('\t'), false, `${filePath} must not contain raw tab characters`);
  const lines = raw.split(/\r?\n/);
  assert.equal(lines[0]?.trim(), 'rules:', `${filePath} must begin with top-level "rules:"`);

  // Check for unquoted YAML scalar hazards (colon-space inside unquoted scalar values)
  lines.forEach((line, idx) => {
    const m = line.match(/^(\s*)(?:-\s+)?([a-zA-Z0-9_-]+):\s+(.+)$/);
    if (!m) return;
    const key = m[2];
    const val = m[3].trim();
    if (key === 'languages' || val === '|') return;
    const isQuoted =
      (val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"));
    if (!isQuoted) {
      assert.equal(
        val.includes(': '),
        false,
        `${filePath}:${idx + 1} has unquoted ': ' scalar hazard in ${key}: ${val}`
      );
      assert.equal(
        /^[{[@&*%`?!|>]/.test(val),
        false,
        `${filePath}:${idx + 1} has unquoted leading YAML indicator in ${key}: ${val}`
      );
    }
  });

  // Split into rule blocks starting at `  - id: ...`
  const rules: ParsedSemgrepRuleBlock[] = [];
  let current: ParsedSemgrepRuleBlock | null = null;
  let inMetadata = false;

  for (const line of lines.slice(1)) {
    const idMatch = line.match(/^ {2}- id:\s+([a-z0-9._-]+)\s*$/);
    if (idMatch) {
      if (current) rules.push(current);
      current = {
        id: idMatch[1],
        languages: [],
        severity: '',
        message: '',
        hasPatternClause: false,
        metadata: {},
      };
      inMetadata = false;
      continue;
    }
    if (!current) continue;

    if (/^ {4}metadata:\s*$/.test(line)) {
      inMetadata = true;
      continue;
    }
    if (/^ {4}[a-z-]+:/.test(line)) {
      inMetadata = false;
    }

    if (inMetadata) {
      const metaMatch = line.match(/^ {6}([a-zA-Z0-9_-]+):\s+(.+)$/);
      if (metaMatch) {
        current.metadata[metaMatch[1]] = stripQuotes(metaMatch[2]);
      }
      continue;
    }

    const langMatch = line.match(/^ {4}languages:\s*\[([^\]]+)\]\s*$/);
    if (langMatch) {
      current.languages = langMatch[1]
        .split(',')
        .map((l) => l.trim())
        .filter(Boolean);
      continue;
    }
    const sevMatch = line.match(/^ {4}severity:\s+(ERROR|WARNING|INFO)\s*$/);
    if (sevMatch) {
      current.severity = sevMatch[1];
      continue;
    }
    const msgMatch = line.match(/^ {4}message:\s+(.+)$/);
    if (msgMatch) {
      current.message = stripQuotes(msgMatch[1]);
      continue;
    }
    if (/^ {4}(pattern|pattern-either|patterns|pattern-regex):/.test(line)) {
      current.hasPatternClause = true;
    }
  }
  if (current) rules.push(current);

  return rules;
}

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeWorkspaceFiles(root: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(root, relPath);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
}

test('M4: all 10 offline Semgrep YAML files exist, parse cleanly, contain >= 125 unique rules with full MQR metadata and zero remote refs', () => {
  const rulesDir = path.resolve(process.cwd(), 'security', 'semgrep-offline-rules');
  const coreFile = path.join(rulesDir, 'winhood-core.yaml');
  assert.ok(fs.existsSync(coreFile), 'winhood-core.yaml must exist');

  const coreRules = parseSemgrepRulesYamlStrict(coreFile);
  assert.equal(coreRules.length, 8, 'winhood-core.yaml must remain lean with 8 fast self-test rules');

  const allIds = new Set<string>();
  for (const r of coreRules) {
    assert.equal(allIds.has(r.id), false, `Duplicate rule id: ${r.id}`);
    allIds.add(r.id);
    assert.ok(r.languages.length > 0 && r.severity && r.message && r.hasPatternClause);
  }

  let packRulesTotal = 0;
  for (const packFile of SEMGREP_OFFLINE_PACK_FILES) {
    const fullPath = path.join(rulesDir, 'packs', packFile);
    assert.ok(fs.existsSync(fullPath), `Pack file missing: packs/${packFile}`);

    const raw = fs.readFileSync(fullPath, 'utf8');
    // Strictly offline: zero remote registry refs (p/... or http(s)://)
    assert.equal(/\b(?:p|r)\/[a-z0-9._-]+/i.test(raw), false, `${packFile} must not reference remote Semgrep registry p/ or r/`);
    assert.equal(/https?:\/\//i.test(raw), false, `${packFile} must not contain remote http(s):// URLs`);

    const parsed = parseSemgrepRulesYamlStrict(fullPath);
    assert.equal(
      parsed.length,
      EXPECTED_PACK_COUNTS[packFile],
      `Expected ${EXPECTED_PACK_COUNTS[packFile]} rules in packs/${packFile}, got ${parsed.length}`
    );
    packRulesTotal += parsed.length;

    for (const rule of parsed) {
      assert.equal(allIds.has(rule.id), false, `Duplicate rule id across packs: ${rule.id}`);
      allIds.add(rule.id);
      assert.ok(rule.languages.length > 0, `${rule.id} missing languages`);
      for (const lang of rule.languages) {
        assert.ok(VALID_SEMGREP_LANGUAGES.has(lang), `Unsupported Semgrep language '${lang}' in ${rule.id}`);
      }
      assert.ok(['ERROR', 'WARNING', 'INFO'].includes(rule.severity), `Invalid severity in ${rule.id}`);
      assert.ok(rule.message.length >= 20, `Message too short in ${rule.id}`);
      assert.equal(rule.hasPatternClause, true, `${rule.id} missing pattern clause`);

      // Full MQR & security metadata required on every rule in packs/
      assert.ok(/^CWE-\d+$/.test(rule.metadata.cwe || ''), `${rule.id} missing valid CWE metadata`);
      assert.ok((rule.metadata.owasp || '').length > 5, `${rule.id} missing OWASP metadata`);
      assert.ok((rule.metadata.category || '').length > 0, `${rule.id} missing category metadata`);
      assert.ok(
        (rule.metadata.cleanCodeAttribute || '').length > 0,
        `${rule.id} missing cleanCodeAttribute metadata`
      );
      assert.ok(
        rule.metadata.issueKind === 'ISSUE' || rule.metadata.issueKind === 'SECURITY_HOTSPOT',
        `${rule.id} invalid issueKind: ${rule.metadata.issueKind}`
      );
      assert.ok(
        ['HIGH', 'MEDIUM', 'LOW'].includes(rule.metadata.confidence || ''),
        `${rule.id} invalid confidence: ${rule.metadata.confidence}`
      );
    }
  }

  assert.equal(packRulesTotal, 125, 'All 9 packs must sum to 125 rules');
  assert.ok(allIds.size >= 125, `Total offline rules must be >= 125 (got ${allIds.size})`);
  assert.equal(allIds.size, 133, 'Total offline rules (8 core + 125 packs) must be 133');

  const inventory = inspectSemgrepOfflineRulesInventory(rulesDir);
  assert.equal(inventory.coreRulesCount, 8);
  assert.equal(inventory.packRulesCount, 125);
  assert.equal(inventory.offlineRulesCount, 133);
  assert.equal(inventory.availablePacks.length, 9);
});

test('M4: selectSemgrepRuleConfigsForWorkspace enforces fast winhood-core.yaml in self-test and selective packs per language in full scan', () => {
  const rulesDir = path.resolve(process.cwd(), 'security', 'semgrep-offline-rules');
  const tmpRoot = createTempDir('winhood-m4-packs-');

  try {
    // 1) Self-test mode: even with multi-language files, ONLY winhood-core.yaml is selected
    const wsSelf = path.join(tmpRoot, 'ws-selftest');
    writeWorkspaceFiles(wsSelf, {
      'src/app.ts': 'export const x = 1;\n',
      'scripts/run.py': 'print(1)\n',
      'Dockerfile': 'FROM node:22-alpine\n',
      'infra/main.tf': 'resource "aws_s3_bucket" "b" {}\n',
    });
    const selfConfigs = selectSemgrepRuleConfigsForWorkspace(wsSelf, rulesDir, true);
    assert.deepEqual(selfConfigs, [path.join(rulesDir, 'winhood-core.yaml')]);

    // 2) JS/TS workspace -> winhood-core + js-ts + ai-llm
    const wsJs = path.join(tmpRoot, 'ws-jsts');
    writeWorkspaceFiles(wsJs, {
      'src/server.ts': 'export const port = 3000;\n',
      'src/view.tsx': 'export const View = () => null;\n',
    });
    const jsConfigs = selectSemgrepRuleConfigsForWorkspace(wsJs, rulesDir, false).map((p) =>
      path.relative(rulesDir, p).replaceAll('\\', '/')
    );
    assert.deepEqual(jsConfigs, ['winhood-core.yaml', 'packs/js-ts.yaml', 'packs/ai-llm.yaml']);

    // 3) Python + Terraform workspace -> winhood-core + python + iac-docker-ci + ai-llm
    const wsPyTf = path.join(tmpRoot, 'ws-py-tf');
    writeWorkspaceFiles(wsPyTf, {
      'app/main.py': 'def ok():\n    return True\n',
      'infra/network.tf': 'resource "aws_security_group" "sg" {}\n',
    });
    const pyTfConfigs = selectSemgrepRuleConfigsForWorkspace(wsPyTf, rulesDir, false).map((p) =>
      path.relative(rulesDir, p).replaceAll('\\', '/')
    );
    assert.deepEqual(pyTfConfigs, [
      'winhood-core.yaml',
      'packs/python.yaml',
      'packs/iac-docker-ci.yaml',
      'packs/ai-llm.yaml',
    ]);

    // 4) Multi-language Java + Go + C++ workspace -> winhood-core + java + go + c-cpp (no JS/Python/IaC/AI)
    const wsMulti = path.join(tmpRoot, 'ws-multi');
    writeWorkspaceFiles(wsMulti, {
      'src/Main.java': 'public class Main {}\n',
      'cmd/main.go': 'package main\nfunc main() {}\n',
      'native/engine.cpp': 'int main() { return 0; }\n',
    });
    const multiConfigs = selectSemgrepRuleConfigsForWorkspace(wsMulti, rulesDir, false).map((p) =>
      path.relative(rulesDir, p).replaceAll('\\', '/')
    );
    assert.deepEqual(multiConfigs, [
      'winhood-core.yaml',
      'packs/java.yaml',
      'packs/go.yaml',
      'packs/c-cpp.yaml',
    ]);

    // 5) Go workspace referencing OpenAI SDK -> dynamically includes ai-llm.yaml
    const wsGoAi = path.join(tmpRoot, 'ws-go-ai');
    writeWorkspaceFiles(wsGoAi, {
      'cmd/agent.go': 'package main\n// client uses openai SDK\nfunc main() {}\n',
    });
    const goAiConfigs = selectSemgrepRuleConfigsForWorkspace(wsGoAi, rulesDir, false).map((p) =>
      path.relative(rulesDir, p).replaceAll('\\', '/')
    );
    assert.deepEqual(goAiConfigs, ['winhood-core.yaml', 'packs/go.yaml', 'packs/ai-llm.yaml']);

    // 6) Verify buildArgs emits repeated --config flags and NEVER --offline
    const semgrepSpec = getPinnedScannerSpec('semgrep');
    const fullArgs = semgrepSpec.buildArgs(wsMulti, '', rulesDir, false);
    assert.equal(fullArgs.includes('--offline'), false, 'Semgrep command must never pass --offline');
    const configFlagCount = fullArgs.filter((a) => a === '--config').length;
    assert.equal(configFlagCount, 4, 'Expected 4 --config flags for winhood-core + java + go + c-cpp');
    assert.ok(fullArgs.includes('--quiet'));
    assert.ok(fullArgs.includes('--metrics=off'));
    assert.ok(fullArgs.includes('--disable-version-check'));

    const selfArgs = semgrepSpec.buildArgs(wsMulti, '', rulesDir, true);
    assert.equal(selfArgs.filter((a) => a === '--config').length, 1);
    assert.ok(selfArgs.includes(path.join(rulesDir, 'winhood-core.yaml')));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('M4: validateSemgrepRulesManifest verifies SHA-256 integrity and fails closed on tampering', () => {
  const srcRulesDir = path.resolve(process.cwd(), 'security', 'semgrep-offline-rules');
  const tmpRulesDir = createTempDir('winhood-m4-manifest-');

  try {
    // Copy winhood-core.yaml and packs/*.yaml
    fs.copyFileSync(
      path.join(srcRulesDir, 'winhood-core.yaml'),
      path.join(tmpRulesDir, 'winhood-core.yaml')
    );
    fs.mkdirSync(path.join(tmpRulesDir, 'packs'), { recursive: true });
    const relFiles = ['winhood-core.yaml'];
    for (const packFile of SEMGREP_OFFLINE_PACK_FILES) {
      fs.copyFileSync(
        path.join(srcRulesDir, 'packs', packFile),
        path.join(tmpRulesDir, 'packs', packFile)
      );
      relFiles.push(`packs/${packFile}`);
    }

    // Without manifest -> valid (manifestPresent: false)
    const noManifest = validateSemgrepRulesManifest(tmpRulesDir);
    assert.equal(noManifest.valid, true);
    assert.equal(noManifest.manifestPresent, false);

    // Generate authentic rules-manifest.sha256
    const manifestLines = relFiles
      .sort((a, b) => a.localeCompare(b))
      .map((rel) => `${hashFileSha256Sync(path.join(tmpRulesDir, rel))}  ${rel}`);
    fs.writeFileSync(
      path.join(tmpRulesDir, 'rules-manifest.sha256'),
      `${manifestLines.join('\n')}\n`,
      'utf8'
    );

    const validRes = validateSemgrepRulesManifest(tmpRulesDir);
    assert.equal(validRes.valid, true);
    assert.equal(validRes.manifestPresent, true);
    assert.equal(validRes.verifiedFiles, 10);

    // Tamper with packs/python.yaml -> must fail closed with SHA256_MISMATCH
    fs.appendFileSync(path.join(tmpRulesDir, 'packs', 'python.yaml'), '\n# tampered\n', 'utf8');
    const tamperedRes = validateSemgrepRulesManifest(tmpRulesDir);
    assert.equal(tamperedRes.valid, false);
    assert.equal(tamperedRes.errorCode, 'SHA256_MISMATCH');
  } finally {
    fs.rmSync(tmpRulesDir, { recursive: true, force: true });
  }
});

test('M4: Dockerfile.scanner-worker packages all 9 packs, sets a+rX permissions, generates rules-manifest.sha256, and preserves Grype 0.122.1', () => {
  const dockerfilePath = path.resolve(process.cwd(), 'Dockerfile.scanner-worker');
  const content = fs.readFileSync(dockerfilePath, 'utf8');

  assert.ok(
    content.includes('ARG GRYPE_VERSION=0.122.1'),
    'Dockerfile.scanner-worker must preserve ARG GRYPE_VERSION=0.122.1'
  );
  assert.ok(
    content.includes('COPY --chown=winhood:winhood security/semgrep-offline-rules /opt/winhood-scanner-rules'),
    'Dockerfile.scanner-worker must copy offline Semgrep rules directory including packs/'
  );
  assert.ok(
    content.includes('chmod -R a+rX /opt/winhood-scanner-rules'),
    'Dockerfile.scanner-worker must enforce chmod -R a+rX /opt/winhood-scanner-rules'
  );
  assert.ok(
    content.includes('/opt/winhood-scanner-rules/rules-manifest.sha256'),
    'Dockerfile.scanner-worker must generate and verify rules-manifest.sha256'
  );
  assert.ok(content.includes('USER winhood'), 'Dockerfile.scanner-worker must preserve non-root USER winhood');

  for (const packFile of SEMGREP_OFFLINE_PACK_FILES) {
    assert.ok(
      content.includes(`/opt/winhood-scanner-rules/packs/${packFile}`),
      `Dockerfile.scanner-worker must verify packs/${packFile} during build`
    );
  }
});

test('M4: ScannerJobOrchestrator reports semgrep 90s default timeout and persists offlineRulesCount/activeRulePacks metadata', async () => {
  assert.equal(SEMGREP_FULL_SCAN_MIN_TIMEOUT_MS, 90_000);
  assert.equal(SEMGREP_SELFTEST_TIMEOUT_MS, 30_000);

  const semgrepCatalog = SCANNER_TOOL_CATALOG.find((t) => t.toolId === 'semgrep');
  assert.ok(semgrepCatalog);
  assert.equal(semgrepCatalog.defaultTimeoutMs, 90_000);

  const tmpDataDir = createTempDir('winhood-m4-orch-');
  try {
    const mockOutput: ScannerToolJobOutput = {
      toolId: 'semgrep',
      state: 'COMPLETED',
      version: '1.109.0',
      exitCode: 0,
      durationMs: 420,
      outputFormat: 'JSON',
      outputValidated: true,
      findingsCount: 1,
      rawOutputSha256: 'a'.repeat(64),
      normalizedPayload: { results: [{ check_id: 'winhood.jsts.security.sqli-template-query' }] },
      limitations: [],
      offlineRulesCount: 43,
      activeRulePacks: ['winhood-core.yaml', 'packs/js-ts.yaml', 'packs/ai-llm.yaml'],
    };

    const orchestrator = new ScannerJobOrchestrator({
      dataDir: tmpDataDir,
      remoteExecutor: {
        executeJob: async () => [mockOutput],
        fetchCapabilities: async () => [
          {
            toolId: 'semgrep',
            displayName: 'Semgrep / Opengrep',
            purpose: 'SAST',
            binaryNames: ['semgrep'],
            installed: true,
            version: '1.109.0',
            executionEnvironment: 'DOCKER_SCANNER_WORKER',
            isolationAvailable: true,
            executionPerformed: true,
            outputValidated: true,
            limitations: [],
            finalState: 'OPERATIONAL',
            checkedAt: new Date().toISOString(),
            offlineRulesCount: 133,
            activeRulePacks: [
              'winhood-core.yaml',
              ...SEMGREP_OFFLINE_PACK_FILES.map((p) => `packs/${p}`),
            ],
          },
        ],
      },
    });

    const caps = await orchestrator.getCapabilities();
    const semgrepCap = caps.capabilities.find((c) => c.toolId === 'semgrep');
    assert.ok(semgrepCap);
    assert.equal(semgrepCap.offlineRulesCount, 133);
    assert.equal(semgrepCap.activeRulePacks?.length, 10);

    const job = orchestrator.enqueueJob({
      toolIds: ['semgrep'],
      filesMap: { 'src/app.ts': 'export const ok = true;\n' },
    });
    const completed = await orchestrator.waitForJob(job.jobId, 5_000);
    assert.ok(completed);
    assert.equal(completed.state, 'COMPLETED');
    assert.equal(completed.results[0]?.offlineRulesCount, 43);
    assert.deepEqual(completed.results[0]?.activeRulePacks, [
      'winhood-core.yaml',
      'packs/js-ts.yaml',
      'packs/ai-llm.yaml',
    ]);

    // Verify plaintext scanner_jobs.json preserves metadata without leaking normalizedPayload
    const persistedRaw = fs.readFileSync(
      path.join(tmpDataDir, 'database', 'scanner_jobs.json'),
      'utf8'
    );
    assert.ok(persistedRaw.includes('"offlineRulesCount": 43'));
    assert.ok(persistedRaw.includes('packs/js-ts.yaml'));
    assert.equal(persistedRaw.includes('normalizedPayload'), false);
  } finally {
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
});
