import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { ParserRegistry } from './ParserRegistry';
import { TreeSitterBridge, type TreeSitterSyntaxNodeLike } from './TreeSitterBridge';
import {
  AnalyzerPluginManager,
  AnsibleAndCloudFormationPlugin,
  GitLabCiAnalyzerPlugin,
  HtmlAndCssSecurityPlugin,
  ShellAndPowerShellSecurityPlugin,
} from './plugins/AnalyzerPluginSystem';
import { executeRealStaticAnalysisOnSource } from '../engine/staticAnalyzer';

function runSinglePlugin(
  pluginId: string,
  filesMap: Record<string, string>
) {
  return AnalyzerPluginManager.executePlugins(
    {
      scope: {
        runId: 'm2-plugin-test',
        softwareId: 'sw-m2-test',
        softwareName: 'M2PolyglotFixture',
        softwareVersion: '1.0.0',
        filesMap,
      },
      files: Object.entries(filesMap).map(([filePath, content]) => ({ filePath, content })),
      parseResults: [],
      slaBudgetMs: 5000,
      deterministicTimestamp: '2026-12-09T00:00:00.000Z',
    },
    [pluginId]
  );
}

test('M2-1: detects all 24+ languages and IaC/Config formats and publishes 3-tier capability matrix', () => {
  const formatCases: Array<[string, string, string]> = [
    ['src/app.ts', 'export const x = 1;', 'TypeScript'],
    ['src/mod.mts', 'export const y = 2;', 'TypeScript'],
    ['src/index.js', 'module.exports = {};', 'JavaScript'],
    ['src/esm.mjs', 'export default 1;', 'JavaScript'],
    ['app/service.py', 'def run(): pass', 'Python'],
    ['app/stubs.pyi', 'def run() -> None: ...', 'Python'],
    ['src/Main.java', 'class Main {}', 'Java'],
    ['src/Program.cs', 'class Program {}', 'C#'],
    ['cmd/main.go', 'package main', 'Go'],
    ['src/lib.rs', 'fn main() {}', 'Rust'],
    ['public/index.php', '<?php echo 1;', 'PHP'],
    ['native/core.c', 'int main() { return 0; }', 'C'],
    ['native/engine.cpp', 'int compute() { return 1; }', 'C++'],
    ['app/UserRepo.kt', 'fun load() {}', 'Kotlin'],
    ['lib/worker.rb', 'def work; end', 'Ruby'],
    ['Sources/App.swift', 'func run() {}', 'Swift'],
    ['lib/main.dart', 'void main() {}', 'Dart'],
    ['db/schema.sql', 'SELECT id FROM users;', 'SQL'],
    ['scripts/deploy.sh', '#!/usr/bin/env bash\necho ok', 'Shell'],
    ['scripts/setup.ps1', 'Write-Host "ok"', 'PowerShell'],
    ['web/index.html', '<!doctype html><html></html>', 'HTML'],
    ['web/theme.scss', '$primary: #31d6c4;', 'CSS'],
    ['infra/main.tf', 'resource "aws_s3_bucket" "b" {}', 'Terraform'],
    ['Dockerfile', 'FROM node:22-alpine\nUSER node', 'Dockerfile'],
    ['.gitlab-ci.yml', 'stages:\n  - test\n', 'GitLabCI'],
    ['.github/workflows/ci.yml', 'on: push\njobs:\n  build: {}', 'GitHubActions'],
    ['charts/app/Chart.yaml', 'apiVersion: v2\nname: app', 'Helm'],
    ['k8s/deploy.yaml', 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app', 'Kubernetes'],
    ['ansible/playbook.yml', '- hosts: all\n  tasks:\n    - name: ping\n      ping:', 'Ansible'],
    ['infra/stack.yaml', 'AWSTemplateFormatVersion: "2010-09-09"\nResources: {}', 'CloudFormation'],
    ['config/settings.yaml', 'env: production', 'YAML'],
    ['package.json', '{"name":"demo"}', 'JSON'],
  ];

  const distinctDetected = new Set<string>();
  for (const [filePath, content, expected] of formatCases) {
    const detected = ParserRegistry.detectFormat(filePath, content);
    assert.equal(detected, expected, `Expected ${filePath} to detect as ${expected}, got ${detected}`);
    distinctDetected.add(detected);
  }
  assert.ok(distinctDetected.size >= 24, `Expected >= 24 distinct detected formats, got ${distinctDetected.size}`);

  const caps = ParserRegistry.getLanguageAnalyticalCapabilities();
  assert.ok(caps.length >= 24, `Expected >= 24 capabilities in matrix, got ${caps.length}`);
  assert.ok(caps.some((c) => c.tier === 'A' && c.language === 'TypeScript'));
  assert.ok(caps.some((c) => c.tier === 'B' && c.language === 'C++'));
  assert.ok(caps.some((c) => c.tier === 'B' && c.language === 'Kotlin'));
  assert.ok(caps.some((c) => c.tier === 'C' && c.language === 'GitLabCI'));
  assert.ok(caps.some((c) => c.tier === 'C' && c.language === 'Ansible'));
  assert.ok(caps.some((c) => c.tier === 'C' && c.language === 'CloudFormation'));
});

test('M2-2: extracts functions, imports, complexity, and callSites across PHP, C++, Kotlin, Ruby, Swift, Dart, Shell, and PowerShell without UNSUPPORTED_EXTENSION', () => {
  const samples: Array<{
    filePath: string;
    expectedLang: string;
    expectedFn: string;
    expectedImport: string;
    expectedCallee: string;
    content: string;
  }> = [
    {
      filePath: 'src/AuthController.php',
      expectedLang: 'PHP',
      expectedFn: 'authenticateUser',
      expectedImport: 'App\\Security\\TokenService',
      expectedCallee: 'hash_equals',
      content: [
        '<?php',
        '// Auth helper',
        'use App\\Security\\TokenService;',
        'public function authenticateUser(string $user, string $token) {',
        '  if ($user !== "" && $token !== "") {',
        '    return hash_equals($token, getExpected($user));',
        '  }',
        '  return false;',
        '}',
      ].join('\n'),
    },
    {
      filePath: 'native/crypto_engine.cpp',
      expectedLang: 'C++',
      expectedFn: 'verifyDigest',
      expectedImport: 'openssl/sha.h',
      expectedCallee: 'SHA256',
      content: [
        '// Cryptographic verifier',
        '#include <openssl/sha.h>',
        'bool verifyDigest(const unsigned char* data, size_t len) {',
        '  if (len == 0) {',
        '    return false;',
        '  }',
        '  SHA256(data, len, nullptr);',
        '  return true;',
        '}',
      ].join('\n'),
    },
    {
      filePath: 'app/OrderService.kt',
      expectedLang: 'Kotlin',
      expectedFn: 'calculateDiscount',
      expectedImport: 'java.math.BigDecimal',
      expectedCallee: 'applyTier',
      content: [
        '// Order pricing',
        'import java.math.BigDecimal',
        'fun calculateDiscount(amount: Int, vip: Boolean): Int {',
        '  if (vip && amount > 100) {',
        '    return applyTier(amount)',
        '  }',
        '  return 0',
        '}',
      ].join('\n'),
    },
    {
      filePath: 'lib/session_manager.rb',
      expectedLang: 'Ruby',
      expectedFn: 'validate_session',
      expectedImport: 'openssl',
      expectedCallee: 'verify_signature',
      content: [
        '# Session validation',
        "require 'openssl'",
        'def validate_session(token, secret)',
        '  if token && secret',
        '    verify_signature(token, secret)',
        '  end',
        'end',
      ].join('\n'),
    },
    {
      filePath: 'Sources/VaultClient.swift',
      expectedLang: 'Swift',
      expectedFn: 'decryptRecord',
      expectedImport: 'CryptoKit',
      expectedCallee: 'openBox',
      content: [
        '// Vault client',
        'import CryptoKit',
        'public func decryptRecord(payload: String, keyId: String) -> String {',
        '  if payload.isEmpty {',
        '    return ""',
        '  }',
        '  return openBox(payload, keyId)',
        '}',
      ].join('\n'),
    },
    {
      filePath: 'lib/token_validator.dart',
      expectedLang: 'Dart',
      expectedFn: 'isTokenValid',
      expectedImport: 'package:crypto/crypto.dart',
      expectedCallee: 'verifyHmac',
      content: [
        '// Token validator',
        "import 'package:crypto/crypto.dart';",
        'bool isTokenValid(String token, String secret) {',
        '  if (token.isNotEmpty && secret.isNotEmpty) {',
        '    return verifyHmac(token, secret);',
        '  }',
        '  return false;',
        '}',
      ].join('\n'),
    },
    {
      filePath: 'scripts/backup.sh',
      expectedLang: 'Shell',
      expectedFn: 'run_backup',
      expectedImport: './lib/common.sh',
      expectedCallee: 'tar',
      content: [
        '#!/usr/bin/env bash',
        'source ./lib/common.sh',
        'run_backup() {',
        '  if [ -d "$1" ]; then',
        '    tar -czf /var/backups/app.tar.gz "$1"',
        '  fi',
        '}',
      ].join('\n'),
    },
    {
      filePath: 'scripts/audit.ps1',
      expectedLang: 'PowerShell',
      expectedFn: 'Invoke-HostAudit',
      expectedImport: 'SecurityUtils',
      expectedCallee: 'Get-FileHash',
      content: [
        '# Host audit script',
        'Import-Module SecurityUtils',
        'function Invoke-HostAudit {',
        '  param([string]$TargetPath)',
        '  if ($TargetPath) {',
        '    Get-FileHash -Algorithm SHA256 -Path $TargetPath',
        '  }',
        '}',
      ].join('\n'),
    },
  ];

  for (const sample of samples) {
    const parsed = ParserRegistry.parseFile(sample.filePath, sample.content);
    assert.equal(parsed.language, sample.expectedLang);
    assert.equal(parsed.astParsed, true);
    assert.notEqual(parsed.parserEngine, 'UNSUPPORTED_EXTENSION');
    assert.notEqual(parsed.analyticalDepth, 'UNSUPPORTED');
    assert.ok(
      parsed.functions.some((f) => f.name === sample.expectedFn),
      `Expected function ${sample.expectedFn} in ${sample.filePath}`
    );
    assert.ok(
      parsed.imports.some((imp) => imp.sourcePath.includes(sample.expectedImport)),
      `Expected import ${sample.expectedImport} in ${sample.filePath}`
    );
    assert.ok(
      parsed.cyclomaticComplexity >= 2,
      `Expected cyclomaticComplexity >= 2 in ${sample.filePath}, got ${parsed.cyclomaticComplexity}`
    );
    assert.ok(
      parsed.callSites.some((c) => c.calleeBase === sample.expectedCallee || c.callee.includes(sample.expectedCallee)),
      `Expected callSite ${sample.expectedCallee} in ${sample.filePath}`
    );
    assert.ok((parsed.commentLines ?? 0) >= 1, `Expected commentLines >= 1 in ${sample.filePath}`);
    assert.ok((parsed.codeLines ?? 0) >= 3, `Expected codeLines >= 3 in ${sample.filePath}`);
  }

  // Also ensure C, HTML, and CSS never fall into UNSUPPORTED_EXTENSION
  for (const [fp, src] of [
    ['native/util.c', '/* header */\n#include <stdio.h>\nint sum(int a, int b) { return a + b; }\n'],
    ['web/page.html', '<!-- page -->\n<a href="https://example.com" target="_blank" rel="noopener noreferrer">Docs</a>\n'],
    ['web/styles.scss', '/* styles */\n@import "./tokens.scss";\nbody { color: #111; }\n'],
  ] as Array<[string, string]>) {
    const res = ParserRegistry.parseFile(fp, src);
    assert.equal(res.astParsed, true, `${fp} must parse`);
    assert.notEqual(res.parserEngine, 'UNSUPPORTED_EXTENSION', `${fp} must not be UNSUPPORTED_EXTENSION`);
    assert.notEqual(res.analyticalDepth, 'UNSUPPORTED', `${fp} must not have UNSUPPORTED depth`);
  }
});

test('M2-3: TreeSitterBridge performs honest fallback when .wasm is absent and extracts CST symbols deterministically when provided', async () => {
  const emptyWasmDir = fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-ts-empty-'));
  try {
    TreeSitterBridge.clearCache();
    assert.equal(TreeSitterBridge.isGrammarAvailable('Kotlin', emptyWasmDir), false);

    const syncOutcome = TreeSitterBridge.tryParseCachedSync(
      'app/Main.kt',
      'fun main() { println("hi") }',
      'Kotlin',
      emptyWasmDir
    );
    assert.equal(syncOutcome.available, false);
    assert.equal(syncOutcome.reason, 'WASM_GRAMMAR_NOT_FOUND');
    assert.ok(syncOutcome.limitationMessage?.includes('STRUCTURAL_AST'));

    const asyncOutcome = await TreeSitterBridge.parseFileAsync(
      'app/Main.kt',
      'fun main() { println("hi") }',
      'Kotlin',
      emptyWasmDir
    );
    assert.equal(asyncOutcome.available, false);
    assert.equal(asyncOutcome.reason, 'WASM_GRAMMAR_NOT_FOUND');

    // ParserRegistry must NEVER falsely claim TREE_SITTER_AST when .wasm is absent
    const prevEnv = process.env.WINHOOD_TREESITTER_WASM_DIR;
    process.env.WINHOOD_TREESITTER_WASM_DIR = emptyWasmDir;
    try {
      const parsed = ParserRegistry.parseFile(
        'native/calc.cpp',
        '#include <vector>\nint add(int a, int b) { if (a > 0) return a + b; return b; }\n'
      );
      assert.equal(parsed.parserKind, 'STRUCTURAL_PARSER');
      assert.equal(parsed.analyticalDepth, 'STRUCTURAL_AST');
      assert.notEqual(parsed.analyticalDepth, 'TREE_SITTER_AST');
      assert.ok((parsed.limitations?.length || 0) >= 1);
    } finally {
      if (prevEnv === undefined) delete process.env.WINHOOD_TREESITTER_WASM_DIR;
      else process.env.WINHOOD_TREESITTER_WASM_DIR = prevEnv;
    }

    // Verify deterministic CST/AST extraction on a Tree-sitter syntax tree
    const fakeTreeRoot: TreeSitterSyntaxNodeLike = {
      type: 'translation_unit',
      text: '// doc\n#include <stdio.h>\nint check(int x) {\n  if (x > 0) { logValue(x); }\n  return x;\n}',
      startPosition: { row: 0, column: 0 },
      endPosition: { row: 5, column: 1 },
      namedChildren: [
        {
          type: 'comment',
          text: '// doc',
          startPosition: { row: 0, column: 0 },
          endPosition: { row: 0, column: 6 },
          namedChildren: [],
        },
        {
          type: 'preproc_include',
          text: '#include <stdio.h>',
          startPosition: { row: 1, column: 0 },
          endPosition: { row: 1, column: 18 },
          namedChildren: [],
        },
        {
          type: 'function_definition',
          text: 'int check(int x) { if (x > 0) { logValue(x); } return x; }',
          startPosition: { row: 2, column: 0 },
          endPosition: { row: 5, column: 1 },
          namedChildren: [
            {
              type: 'identifier',
              text: 'check',
              startPosition: { row: 2, column: 4 },
              endPosition: { row: 2, column: 9 },
              namedChildren: [],
            },
            {
              type: 'parameter_list',
              text: '(int x)',
              startPosition: { row: 2, column: 9 },
              endPosition: { row: 2, column: 16 },
              namedChildren: [
                {
                  type: 'parameter_declaration',
                  text: 'int x',
                  startPosition: { row: 2, column: 10 },
                  endPosition: { row: 2, column: 15 },
                  namedChildren: [],
                },
              ],
            },
            {
              type: 'if_statement',
              text: 'if (x > 0) { logValue(x); }',
              startPosition: { row: 3, column: 2 },
              endPosition: { row: 3, column: 29 },
              namedChildren: [
                {
                  type: 'call_expression',
                  text: 'logValue(x)',
                  startPosition: { row: 3, column: 15 },
                  endPosition: { row: 3, column: 26 },
                  namedChildren: [
                    {
                      type: 'identifier',
                      text: 'logValue',
                      startPosition: { row: 3, column: 15 },
                      endPosition: { row: 3, column: 23 },
                      namedChildren: [],
                    },
                    {
                      type: 'argument_list',
                      text: '(x)',
                      startPosition: { row: 3, column: 23 },
                      endPosition: { row: 3, column: 26 },
                      namedChildren: [
                        {
                          type: 'identifier',
                          text: 'x',
                          startPosition: { row: 3, column: 24 },
                          endPosition: { row: 3, column: 25 },
                          namedChildren: [],
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };

    const extracted = TreeSitterBridge.extractFromSyntaxTree(
      fakeTreeRoot,
      'native/check.c',
      fakeTreeRoot.text,
      'C',
      0
    );
    assert.equal(extracted.parserKind, 'TREE_SITTER_WASM');
    assert.equal(extracted.analyticalDepth, 'TREE_SITTER_AST');
    assert.equal(extracted.functions[0]?.name, 'check');
    assert.deepEqual(extracted.functions[0]?.params, ['x']);
    assert.equal(extracted.functions[0]?.cyclomaticComplexity, 2);
    assert.equal(extracted.imports[0]?.sourcePath, 'stdio.h');
    assert.equal(extracted.callSites[0]?.calleeBase, 'logValue');
    assert.equal(extracted.commentLines, 1);
    assert.equal(extracted.codeLines, 5);
  } finally {
    fs.rmSync(emptyWasmDir, { recursive: true, force: true });
  }
});

test('M2-4: new GitLab CI, Ansible/CloudFormation, Shell/PowerShell, and HTML/CSS plugins pass TP and TN validation', () => {
  // 1. GitLab CI Plugin (TP vs TN)
  const gitlabTp = runSinglePlugin(GitLabCiAnalyzerPlugin.id, {
    '.gitlab-ci.yml': [
      'image: node:latest',
      'sast_scan:',
      '  allow_failure: true',
      '  services:',
      '    - name: docker:dind',
      '      privileged: true',
      '  script:',
      '    - echo $AWS_SECRET_ACCESS_KEY',
    ].join('\n'),
  });
  const gitlabTpRules = new Set(gitlabTp.candidates.map((c) => c.ruleId));
  assert.ok(gitlabTpRules.has('iac:GITLAB-001'), 'Expected unpinned image detection');
  assert.ok(gitlabTpRules.has('iac:GITLAB-002'), 'Expected allow_failure on security job');
  assert.ok(gitlabTpRules.has('iac:GITLAB-003'), 'Expected sensitive var echo in script');
  assert.ok(gitlabTpRules.has('iac:GITLAB-004'), 'Expected privileged execution detection');

  const gitlabTn = runSinglePlugin(GitLabCiAnalyzerPlugin.id, {
    '.gitlab-ci.yml': [
      'image: node:22.14.0-alpine',
      'sast_scan:',
      '  allow_failure: false',
      '  variables:',
      '    DOCKER_TLS_CERTDIR: "/certs"',
      '  script:',
      '    - npm test',
    ].join('\n'),
  });
  assert.equal(gitlabTn.candidates.length, 0, 'Clean .gitlab-ci.yml must produce 0 findings');

  // 2. Ansible & CloudFormation Plugin (TP vs TN)
  const ansibleCfnTp = runSinglePlugin(AnsibleAndCloudFormationPlugin.id, {
    'ansible/playbook.yml': [
      '- hosts: webservers',
      '  become: yes',
      '  tasks:',
      '    - name: Download artifact',
      '      get_url:',
      '        url: https://internal.local/app.tgz',
      '        validate_certs: no',
    ].join('\n'),
    'infra/stack.yaml': [
      'AWSTemplateFormatVersion: "2010-09-09"',
      'Resources:',
      '  OpenSg:',
      '    Type: AWS::EC2::SecurityGroup',
      '    Properties:',
      '      SecurityGroupIngress:',
      '        - CidrIp: 0.0.0.0/0',
      '  PublicBucket:',
      '    Type: AWS::S3::Bucket',
      '    Properties:',
      '      AccessControl: PublicRead',
    ].join('\n'),
  });
  const ansibleCfnRules = new Set(ansibleCfnTp.candidates.map((c) => c.ruleId));
  assert.ok(ansibleCfnRules.has('iac:ANSIBLE-001'));
  assert.ok(ansibleCfnRules.has('iac:ANSIBLE-002'));
  assert.ok(ansibleCfnRules.has('iac:CFN-001'));
  assert.ok(ansibleCfnRules.has('iac:CFN-002'));

  const ansibleCfnTn = runSinglePlugin(AnsibleAndCloudFormationPlugin.id, {
    'ansible/playbook.yml': [
      '- hosts: webservers',
      '  become: true',
      '  become_user: appuser',
      '  tasks:',
      '    - name: Download artifact',
      '      get_url:',
      '        url: https://internal.local/app.tgz',
      '        validate_certs: true',
    ].join('\n'),
    'infra/stack.yaml': [
      'AWSTemplateFormatVersion: "2010-09-09"',
      'Resources:',
      '  PrivateSg:',
      '    Type: AWS::EC2::SecurityGroup',
      '    Properties:',
      '      SecurityGroupIngress:',
      '        - CidrIp: 10.0.0.0/16',
      '  PrivateBucket:',
      '    Type: AWS::S3::Bucket',
      '    Properties:',
      '      AccessControl: Private',
      '      PublicAccessBlockConfiguration:',
      '        BlockPublicAcls: true',
      '        BlockPublicPolicy: true',
    ].join('\n'),
  });
  assert.equal(ansibleCfnTn.candidates.length, 0, 'Hardened Ansible + CloudFormation must produce 0 findings');

  // 3. Shell & PowerShell Plugin (TP vs TN)
  const scriptTp = runSinglePlugin(ShellAndPowerShellSecurityPlugin.id, {
    'scripts/install.sh': [
      '#!/usr/bin/env bash',
      'curl -fsSL https://example.com/install.sh | bash',
      'chmod 777 /var/app/data',
      'DB_PASSWORD="SuperSecretProdPassword99!"',
      'curl -k https://api.internal.local/health',
    ].join('\n'),
    'scripts/bootstrap.ps1': [
      'Invoke-Expression $remoteCmd',
      'Invoke-RestMethod -Uri https://api.local -SkipCertificateCheck',
    ].join('\n'),
  });
  const scriptTpRules = new Set(scriptTp.candidates.map((c) => c.ruleId));
  assert.ok(scriptTpRules.has('script:SH-001'));
  assert.ok(scriptTpRules.has('script:SH-002'));
  assert.ok(scriptTpRules.has('script:SH-003'));
  assert.ok(scriptTpRules.has('script:SH-004'));

  const scriptTn = runSinglePlugin(ShellAndPowerShellSecurityPlugin.id, {
    'scripts/install.sh': [
      '#!/usr/bin/env bash',
      '# Safe script with checksum verification',
      'curl -fsSL https://example.com/pkg.tar.gz -o pkg.tar.gz',
      'chmod 600 /etc/app/secret.key',
      'DB_PASSWORD="${ENV_DB_PASSWORD}"',
    ].join('\n'),
    'scripts/bootstrap.ps1': [
      'param([string]$Path)',
      'Get-FileHash -Algorithm SHA256 -Path $Path',
    ].join('\n'),
  });
  assert.equal(scriptTn.candidates.length, 0, 'Safe Shell & PowerShell scripts must produce 0 findings');

  // 4. HTML & CSS Plugin (TP vs TN)
  const webTp = runSinglePlugin(HtmlAndCssSecurityPlugin.id, {
    'web/index.html': [
      '<!doctype html>',
      '<script>console.log("inline")</script>',
      '<script src="https://cdn.example.com/lib.min.js"></script>',
      '<a href="https://external.example.com" target="_blank">External</a>',
    ].join('\n'),
    'web/app.scss': '@import url("http://fonts.example.com/font.css");\nbody { color: #000; }\n',
  });
  const webTpRules = new Set(webTp.candidates.map((c) => c.ruleId));
  assert.ok(webTpRules.has('web:HTML-001'));
  assert.ok(webTpRules.has('web:HTML-002'));
  assert.ok(webTpRules.has('web:HTML-003'));
  assert.ok(webTpRules.has('web:CSS-001'));

  const webTn = runSinglePlugin(HtmlAndCssSecurityPlugin.id, {
    'web/index.html': [
      '<!doctype html>',
      '<script nonce="r4nd0mN0nc3">console.log("ok")</script>',
      '<script src="https://cdn.example.com/lib.min.js" integrity="sha384-abc123" crossorigin="anonymous"></script>',
      '<a href="https://external.example.com" target="_blank" rel="noopener noreferrer">Safe</a>',
    ].join('\n'),
    'web/app.scss': '@import url("https://fonts.example.com/font.css");\n@import "./tokens.scss";\n',
  });
  assert.equal(webTn.candidates.length, 0, 'Hardened HTML & CSS must produce 0 findings');
});

test('M2-5: executeRealStaticAnalysisOnSource exposes honest languageCoverageBreakdown across multi-language project', () => {
  const result = executeRealStaticAnalysisOnSource({
    runId: 'run-m2-cov',
    softwareId: 'sw-m2-cov',
    softwareName: 'PolyglotPlatform',
    softwareVersion: '2.0.0',
    deterministicTimestamp: '2026-12-09T00:00:00.000Z',
    filesMap: {
      'src/api.ts': 'export function greet(name: string): string { return `Hello ${name}`; }\n',
      'native/math.cpp': '#include <cmath>\nint square(int n) { return n * n; }\n',
      'scripts/check.sh': '#!/usr/bin/env bash\necho "healthy"\n',
      '.gitlab-ci.yml': 'image: node:22.14.0-alpine\ntest:\n  script:\n    - npm test\n',
    },
  });

  const breakdown = result.languageCoverageBreakdown || [];
  assert.ok(breakdown.length >= 4, `Expected >= 4 languages in languageCoverageBreakdown, got ${breakdown.length}`);

  const tsEntry = breakdown.find((e) => e.language === 'TypeScript');
  const cppEntry = breakdown.find((e) => e.language === 'C++');
  const shEntry = breakdown.find((e) => e.language === 'Shell');
  const glEntry = breakdown.find((e) => e.language === 'GitLabCI');

  assert.equal(tsEntry?.analyticalDepth, 'FULL_AST');
  assert.equal(tsEntry?.tier, 'A');
  assert.equal(cppEntry?.tier, 'B');
  assert.ok(
    cppEntry?.limitations.some((l) => /Compilation Database|compile_commands\.json/i.test(l)),
    'C++ coverage breakdown must transparently report Compilation Database limitation'
  );
  assert.equal(shEntry?.tier, 'C');
  assert.equal(glEntry?.analyticalDepth, 'IAC_STRUCTURAL');
  assert.equal(glEntry?.tier, 'C');
});
