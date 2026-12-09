import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  CLEAN_CODE_ATTRIBUTE_TO_CATEGORY,
  type RuleDefinition,
  type RulePackMetadata,
} from '../analyzers/types';
import { RuleRegistry } from '../analyzers/RuleRegistry';
import {
  BUILTIN_QUALITY_PROFILES,
  QualityProfileEngine,
} from './QualityProfileEngine';
import {
  DEFAULT_CATEGORY_WEIGHTS,
  calculateDeterministicScoreCard,
  computeSecurityReviewRating,
  enrichLegacyOrExternalFinding,
} from '../engine/scoringEngine';
import {
  SqliteDatabaseAdapter,
  computeCanonicalFindingFingerprint,
} from '../storage/SqliteDatabaseAdapter';
import { createWinHoodApp } from '../../server';
import type { BenchmarkRun, NormalizedFinding, Project, Software } from '../types/benchmark';

const REPO_ROOT = path.resolve(process.cwd());

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function httpJsonRequest(
  baseUrl: string,
  method: string,
  urlPath: string,
  body?: unknown
): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      Origin: baseUrl,
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const json = (await res.json()) as Record<string, unknown>;
  return { status: res.status, json };
}

test('M1.1: .env.docker.example exists with non-secret placeholders and is unignored in .gitignore', () => {
  const envExamplePath = path.join(REPO_ROOT, '.env.docker.example');
  assert.equal(fs.existsSync(envExamplePath), true, '.env.docker.example must exist at repo root');

  const content = fs.readFileSync(envExamplePath, 'utf8');
  const requiredEntries = [
    'NODE_ENV=production',
    'WINHOOD_BIND_HOST=127.0.0.1',
    'WINHOOD_PORT=3000',
    'WINHOOD_ACCESS_MODE=UNRESTRICTED_LOCAL',
    'WINHOOD_MASTER_SECRET=replace-with-',
    'WINHOOD_WORKER_AUTH_TOKEN=replace-with-',
    'WINHOOD_SCANNER_WORKER_URL=https://winhood-scanner-worker:4010',
    'WINHOOD_SEMGREP_RULES_DIR=/opt/winhood-scanner-rules',
    'WINHOOD_ESLINT_CONFIG_PATH=/opt/winhood-scanner-rules/eslint.config.mjs',
    'GRYPE_DB_CACHE_DIR=/data/scanner-cache/grype',
    'WINHOOD_OSV_DB_DIR=/data/scanner-cache/osv',
    'WINHOOD_DB_PATH=/data/winhood/winhood.sqlite',
    'WINHOOD_KEYSTORE_MASTER_SECRET=replace-with-',
    'WINHOOD_SCANNER_WORKER_TOKEN=replace-with-',
  ];
  for (const expected of requiredEntries) {
    assert.ok(content.includes(expected), `.env.docker.example must include "${expected}"`);
  }

  // TN: ensure no real 64-char hex secret is committed in .env.docker.example
  const hex64Matches = content.match(/\b[0-9a-fA-F]{64}\b/g) || [];
  assert.equal(
    hex64Matches.length,
    0,
    '.env.docker.example must not contain any real 64-character hex secrets'
  );

  // Verify every secret/token variable uses explicit replace-with-* placeholder
  const secretLines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#') && /(SECRET|TOKEN)=/.test(line));
  assert.ok(secretLines.length >= 4, 'Expected at least 4 secret/token placeholder entries');
  for (const line of secretLines) {
    const [, value = ''] = line.split('=');
    assert.ok(
      value.startsWith('replace-with-'),
      `Secret variable line "${line}" must use a replace-with-* placeholder`
    );
  }

  const gitignorePath = path.join(REPO_ROOT, '.gitignore');
  const gitignore = fs.readFileSync(gitignorePath, 'utf8');
  assert.ok(
    gitignore.includes('!.env.docker.example'),
    '.gitignore must preserve !.env.docker.example'
  );
});

test('M1.2: RuleRegistry enriches all built-in and modular rulepack rules with MQR metadata, supports composable Rule Packs, SHA-256 and multidimensional filtering', () => {
  RuleRegistry.resetDynamicRulePacks();
  try {
    const builtInRules = RuleRegistry.getAllRules();
    assert.ok(builtInRules.length >= 220, `Must include 36 built-in + 220 modular rulepack rules (got ${builtInRules.length})`);
    assert.ok(builtInRules.some((r) => r.ruleId === 'ts:S3649'), 'Must preserve built-in rule ts:S3649');
    assert.ok(builtInRules.some((r) => r.ruleId === 'common:DuplicatedBlocks'), 'Must preserve built-in rule common:DuplicatedBlocks');

    for (const rule of builtInRules) {
      assert.ok(
        rule.issueKind === 'ISSUE' || rule.issueKind === 'SECURITY_HOTSPOT',
        `Rule ${rule.ruleId} must define issueKind`
      );
      assert.ok(rule.cleanCodeAttribute, `Rule ${rule.ruleId} must define cleanCodeAttribute`);
      assert.equal(
        rule.cleanCodeCategory,
        CLEAN_CODE_ATTRIBUTE_TO_CATEGORY[rule.cleanCodeAttribute],
        `Rule ${rule.ruleId} cleanCodeCategory must match CLEAN_CODE_ATTRIBUTE_TO_CATEGORY`
      );
      assert.ok(
        Array.isArray(rule.impacts) && rule.impacts.length > 0,
        `Rule ${rule.ruleId} must have at least one MQR impact`
      );
    }

    const baseSummary = RuleRegistry.getCatalogSummary();
    assert.equal(baseSummary.totalRules, builtInRules.length);
    assert.ok(baseSummary.byIssueKind.SECURITY_HOTSPOT >= 5);
    assert.ok(baseSummary.byIssueKind.ISSUE >= 200);
    assert.match(baseSummary.catalogSha256, /^[0-9a-f]{64}$/);

    // Register a custom Rule Pack (TP)
    const customRule: RuleDefinition = {
      ruleId: 'ai-llm:M1-PROMPT-INJECTION',
      title: 'Unsanitized user input interpolated into LLM system prompt',
      description:
        'Direct concatenation of untrusted input into LLM system instructions enables prompt injection.',
      category: 'SAST',
      severity: 'HIGH',
      issueKind: 'ISSUE',
      cleanCodeAttribute: 'TRUSTWORTHY',
      cleanCodeCategory: 'RESPONSIBILITY',
      impacts: [
        { softwareQuality: 'SECURITY', severity: 'HIGH' },
        { softwareQuality: 'RELIABILITY', severity: 'MEDIUM' },
      ],
      standards: {
        owasp2025: ['A05:2025'],
        owaspLlm: ['LLM01:2025'],
        cweTop25: true,
      },
      tags: ['ai-code', 'llm', 'prompt-injection'],
      cwe: 'CWE-77',
      owaspTop10: 'A05:2025',
      version: '1.0.0',
      sinceEngineVersion: '5.0.0',
      languages: ['TypeScript', 'Python'],
      requiresAst: true,
      effortMinutes: 45,
      remediation:
        'Separate system instructions from user data using structured message roles and output validation.',
      evidenceRequirement: 'File, line, and prompt concatenation expression.',
      packId: 'winhood-m1-test-llm-pack',
      positiveExamples: ['llm.complete(systemPrompt + req.body.prompt)'],
      negativeExamples: ['llm.chat([{ role: "system", content: SYSTEM_PROMPT }, { role: "user", content: input }])'],
    };

    const customHotspotRule: RuleDefinition = {
      ruleId: 'ai-llm:M1-HOTSPOT-EVAL-OUTPUT',
      title: 'LLM-generated code passed to reviewable execution boundary',
      description: 'Review whether model outputs are sandboxed before execution.',
      category: 'SAST',
      severity: 'MEDIUM',
      issueKind: 'SECURITY_HOTSPOT',
      cleanCodeAttribute: 'COMPLETE',
      cleanCodeCategory: 'INTENTIONALITY',
      impacts: [{ softwareQuality: 'SECURITY', severity: 'MEDIUM' }],
      standards: {
        owaspLlm: ['LLM05:2025'],
      },
      tags: ['ai-code', 'hotspot', 'llm-output'],
      cwe: 'CWE-94',
      owaspTop10: 'A05:2025',
      version: '1.0.0',
      sinceEngineVersion: '5.0.0',
      languages: ['Python'],
      requiresAst: true,
      effortMinutes: 30,
      remediation: 'Validate and sandbox generated code before evaluation.',
      evidenceRequirement: 'File, line, and boundary invocation snippet.',
      packId: 'winhood-m1-test-llm-pack',
      positiveExamples: ['sandbox_runner.run(model_output_code)'],
      negativeExamples: ['ast.literal_eval(safe_literal_str)'],
    };

    const packMeta: RulePackMetadata = {
      packId: 'winhood-m1-test-llm-pack',
      name: 'WinHood M1 Test LLM Pack',
      version: '1.0.0',
      releasedAt: '2026-04-01T00:00:00.000Z',
      rulesCount: 2,
      languages: ['TypeScript', 'Python'],
      checksumSha256: '',
    };

    RuleRegistry.registerRulePack(packMeta, [customRule, customHotspotRule]);

    const dynamicPacks = RuleRegistry.getDynamicRulePacks();
    assert.equal(dynamicPacks.length, 1);
    assert.match(dynamicPacks[0]!.checksumSha256, /^[0-9a-f]{64}$/);
    assert.equal(dynamicPacks[0]!.rulesCount, 2);

    // Deterministic SHA-256 check across reset & re-register
    const firstChecksum = dynamicPacks[0]!.checksumSha256;
    RuleRegistry.resetDynamicRulePacks();
    RuleRegistry.registerRulePack(packMeta, [customRule, customHotspotRule]);
    assert.equal(RuleRegistry.getDynamicRulePacks()[0]!.checksumSha256, firstChecksum);

    // TN: Duplicate ruleId against built-in rule must throw
    assert.throws(() => {
      RuleRegistry.registerRulePack(
        {
          packId: 'duplicate-pack',
          name: 'Duplicate Pack',
          version: '1.0.0',
          releasedAt: '2026-04-01T00:00:00.000Z',
          rulesCount: 1,
          languages: ['TypeScript'],
          checksumSha256: '',
        },
        [{ ...customRule, ruleId: 'ts:S3649', packId: 'duplicate-pack' }]
      );
    }, /DUPLICATE_RULE_ID/);

    // Multidimensional filtering (TP & TN)
    const llmRules = RuleRegistry.getRulesByFilter({
      standard: 'LLM01:2025',
      packId: 'winhood-m1-test-llm-pack',
    });
    assert.equal(llmRules.length, 1);
    assert.equal(llmRules[0]!.ruleId, 'ai-llm:M1-PROMPT-INJECTION');

    const pyHotspots = RuleRegistry.getRulesByFilter({
      language: 'Python',
      issueKind: 'SECURITY_HOTSPOT',
      packId: 'winhood-m1-test-llm-pack',
    });
    assert.equal(pyHotspots.length, 1);
    assert.equal(pyHotspots[0]!.ruleId, 'ai-llm:M1-HOTSPOT-EVAL-OUTPUT');

    const blockerSecurityRules = RuleRegistry.getRulesByFilter({
      softwareQuality: 'SECURITY',
      minSeverity: 'BLOCKER',
    });
    assert.ok(blockerSecurityRules.length >= 4);
    assert.ok(
      blockerSecurityRules.every((r) =>
        (r.impacts || []).some(
          (i) => i.softwareQuality === 'SECURITY' && i.severity === 'BLOCKER'
        )
      )
    );

    const expandedSummary = RuleRegistry.getCatalogSummary();
    assert.equal(expandedSummary.totalRules, baseSummary.totalRules + 2);
    assert.equal(expandedSummary.byIssueKind.SECURITY_HOTSPOT, baseSummary.byIssueKind.SECURITY_HOTSPOT + 1);
    assert.notEqual(expandedSummary.catalogSha256, baseSummary.catalogSha256);
  } finally {
    RuleRegistry.resetDynamicRulePacks();
  }
});

test('M1.3: QualityProfileEngine resolves progressive inheritance across all 4 profiles and validates JSON export/import', () => {
  QualityProfileEngine.resetCustomProfiles();
  RuleRegistry.resetDynamicRulePacks();
  try {
    assert.equal(BUILTIN_QUALITY_PROFILES.length, 4);

    // Synthetic probe rules to verify exact threshold boundaries (TP & TN)
    const probeRules: RuleDefinition[] = [
      ...RuleRegistry.getAllRules(),
      {
        ruleId: 'probe:maint-blocker',
        title: 'Maintainability Blocker Probe',
        description: 'Blocker maintainability rule.',
        category: 'ARCHITECTURE',
        severity: 'BLOCKER',
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'MODULAR',
        cleanCodeCategory: 'ADAPTABILITY',
        impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'BLOCKER' }],
        cwe: 'CWE-1047',
        version: '1.0.0',
        sinceEngineVersion: '5.0.0',
        languages: ['TypeScript'],
        requiresAst: true,
        effortMinutes: 90,
        remediation: 'Refactor architecture.',
        evidenceRequirement: 'Module dependency cycle.',
        packId: 'probe-pack',
        positiveExamples: ['a -> b -> a'],
        negativeExamples: ['a -> iface <- b'],
      },
      {
        ruleId: 'probe:maint-medium',
        title: 'Maintainability Medium Probe',
        description: 'Medium maintainability rule.',
        category: 'CODE_QUALITY',
        severity: 'MEDIUM',
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'CLEAR',
        cleanCodeCategory: 'INTENTIONALITY',
        impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' }],
        cwe: 'CWE-1120',
        version: '1.0.0',
        sinceEngineVersion: '5.0.0',
        languages: ['TypeScript'],
        requiresAst: true,
        effortMinutes: 20,
        remediation: 'Simplify code.',
        evidenceRequirement: 'Function complexity metric.',
        packId: 'probe-pack',
        positiveExamples: ['deeplyNested()'],
        negativeExamples: ['flatGuardClause()'],
      },
      {
        ruleId: 'probe:maint-low',
        title: 'Maintainability Low Probe',
        description: 'Low maintainability rule.',
        category: 'CODE_QUALITY',
        severity: 'LOW',
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'FORMATTED',
        cleanCodeCategory: 'CONSISTENCY',
        impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'LOW' }],
        cwe: 'CWE-1078',
        version: '1.0.0',
        sinceEngineVersion: '5.0.0',
        languages: ['TypeScript'],
        requiresAst: true,
        effortMinutes: 5,
        remediation: 'Format code.',
        evidenceRequirement: 'Style token mismatch.',
        packId: 'probe-pack',
        positiveExamples: ['var x=1'],
        negativeExamples: ['const x = 1;'],
      },
      {
        ruleId: 'probe:rel-low',
        title: 'Reliability Low Probe',
        description: 'Low reliability rule.',
        category: 'CODE_QUALITY',
        severity: 'LOW',
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'LOGICAL',
        cleanCodeCategory: 'INTENTIONALITY',
        impacts: [{ softwareQuality: 'RELIABILITY', severity: 'LOW' }],
        cwe: 'CWE-754',
        version: '1.0.0',
        sinceEngineVersion: '5.0.0',
        languages: ['Python'],
        requiresAst: true,
        effortMinutes: 10,
        remediation: 'Handle edge case.',
        evidenceRequirement: 'Unhandled edge branch.',
        packId: 'probe-pack',
        positiveExamples: ['items[0]'],
        negativeExamples: ['items[0] if items else None'],
      },
      {
        ruleId: 'probe:owasp-llm-hallucination',
        title: 'AI Hallucinated Package / Sink Probe',
        description: 'Detects unverified AI-generated imports/sinks.',
        category: 'CODE_QUALITY',
        severity: 'INFO',
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'INFO' }],
        standards: { owaspLlm: ['LLM09:2025'] },
        tags: ['ai-code', 'hallucination'],
        cwe: 'CWE-1357',
        version: '1.0.0',
        sinceEngineVersion: '5.0.0',
        languages: ['TypeScript'],
        requiresAst: true,
        effortMinutes: 15,
        remediation: 'Verify package existence and sanitize sinks.',
        evidenceRequirement: 'Unresolved import statement.',
        packId: 'probe-pack',
        positiveExamples: ['import nonexistentPkg from "hallucinated-lib";'],
        negativeExamples: ['import crypto from "node:crypto";'],
      },
    ];

    const coreRules = QualityProfileEngine.resolveActiveRules('winhood-core', probeRules);
    const extendedRules = QualityProfileEngine.resolveActiveRules('winhood-extended', probeRules);
    const forensicRules = QualityProfileEngine.resolveActiveRules('winhood-forensic', probeRules);
    const aiCodeRules = QualityProfileEngine.resolveActiveRules('winhood-ai-code', probeRules);

    const coreIds = new Set(coreRules.map((r) => r.ruleId));
    const extendedIds = new Set(extendedRules.map((r) => r.ruleId));
    const forensicIds = new Set(forensicRules.map((r) => r.ruleId));
    const aiCodeIds = new Set(aiCodeRules.map((r) => r.ruleId));

    // winhood-core: Maintainability >= BLOCKER (TP blocker, TN medium/low), Reliability >= MEDIUM (TN rel-low)
    assert.equal(coreIds.has('probe:maint-blocker'), true);
    assert.equal(coreIds.has('probe:maint-medium'), false);
    assert.equal(coreIds.has('probe:maint-low'), false);
    assert.equal(coreIds.has('probe:rel-low'), false);

    // winhood-extended inherits winhood-core + activates Reliability >= LOW & Maintainability >= MEDIUM
    assert.equal(extendedIds.has('probe:maint-blocker'), true);
    assert.equal(extendedIds.has('probe:maint-medium'), true);
    assert.equal(extendedIds.has('probe:rel-low'), true);
    assert.equal(extendedIds.has('probe:maint-low'), false);
    assert.ok(extendedRules.length > coreRules.length);

    // winhood-forensic activates 100% of rules including all Security Hotspots
    assert.equal(forensicRules.length, probeRules.length);
    assert.equal(forensicIds.has('probe:maint-low'), true);
    assert.equal(forensicIds.has('ts:S4790'), true);
    assert.equal(forensicIds.has('ts:S2245'), true);

    // winhood-ai-code activates Security, Reliability, OWASP LLM and AI hallucination/sink tags
    assert.equal(aiCodeIds.has('probe:owasp-llm-hallucination'), true);
    assert.equal(aiCodeIds.has('probe:rel-low'), true);
    assert.equal(aiCodeIds.has('ts:S3649'), true);
    assert.equal(aiCodeIds.has('probe:maint-low'), false);

    // Language filter check
    const extendedPyOnly = QualityProfileEngine.resolveActiveRules(
      'winhood-extended',
      probeRules,
      'Python'
    );
    assert.ok(extendedPyOnly.some((r) => r.ruleId === 'probe:rel-low'));
    assert.equal(
      extendedPyOnly.some((r) => r.ruleId === 'probe:maint-medium'),
      false,
      'TypeScript-only rule must be excluded when filtering for Python'
    );

    // Export / Import JSON round-trip (TP)
    const exportedJson = QualityProfileEngine.exportProfileJson('winhood-extended');
    const parsedExport = JSON.parse(exportedJson) as {
      schemaVersion: string;
      format: string;
      checksumSha256: string;
      profile: { profileId: string; name: string; parentProfileId?: string };
    };
    assert.equal(parsedExport.schemaVersion, '1.0.0');
    assert.equal(parsedExport.format, 'WINHOOD_QUALITY_PROFILE_JSON');
    assert.match(parsedExport.checksumSha256, /^[0-9a-f]{64}$/);

    // Register a custom child profile, export it, reset, and re-import it
    QualityProfileEngine.registerProfile({
      profileId: 'custom-fintech-strict',
      name: 'Custom Fintech Strict',
      description: 'Inherits winhood-extended and excludes one noisy probe.',
      version: '1.0.0',
      parentProfileId: 'winhood-extended',
      qualityThresholds: {},
      includeSecurityHotspots: true,
      excludedRuleIds: ['probe:maint-medium'],
      requiredStandards: ['PCI-DSS', 'OWASP-2025'],
    });
    const customExported = QualityProfileEngine.exportProfileJson('custom-fintech-strict');
    QualityProfileEngine.resetCustomProfiles();
    assert.equal(QualityProfileEngine.getProfile('custom-fintech-strict'), undefined);

    const imported = QualityProfileEngine.importProfileJson(customExported);
    assert.equal(imported.profileId, 'custom-fintech-strict');
    const importedResolved = QualityProfileEngine.resolveActiveRules(
      'custom-fintech-strict',
      probeRules
    );
    assert.equal(
      importedResolved.some((r) => r.ruleId === 'probe:maint-medium'),
      false,
      'excludedRuleIds must exclude rule inherited from parent'
    );
    assert.equal(
      importedResolved.some((r) => r.ruleId === 'probe:maint-blocker'),
      true
    );

    // TN: Tampered checksum rejected
    const tampered = JSON.parse(customExported) as Record<string, unknown>;
    tampered.checksumSha256 = '0'.repeat(64);
    assert.throws(
      () => QualityProfileEngine.importProfileJson(JSON.stringify(tampered)),
      /PROFILE_CHECKSUM_MISMATCH/
    );

    // TN: Invalid schema rejected
    assert.throws(
      () => QualityProfileEngine.importProfileJson({ profile: { profileId: 'bad' } }),
      /INVALID_PROFILE_SCHEMA/
    );
  } finally {
    QualityProfileEngine.resetCustomProfiles();
    RuleRegistry.resetDynamicRulePacks();
  }
});

test('M1.4: securityReviewRating (A-E), SQLite security_hotspot_reviews carry-over and REST endpoints work end-to-end', async () => {
  // 1. Exact threshold verification for computeSecurityReviewRating (TP & boundary checks)
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 0, reviewedHotspots: 0 }), {
    securityReviewPercent: 100,
    securityReviewRating: 'A',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 5, reviewedHotspots: 4 }), {
    securityReviewPercent: 80,
    securityReviewRating: 'A',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 1000, reviewedHotspots: 799 }), {
    securityReviewPercent: 79.9,
    securityReviewRating: 'B',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 10, reviewedHotspots: 7 }), {
    securityReviewPercent: 70,
    securityReviewRating: 'B',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 1000, reviewedHotspots: 699 }), {
    securityReviewPercent: 69.9,
    securityReviewRating: 'C',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 10, reviewedHotspots: 5 }), {
    securityReviewPercent: 50,
    securityReviewRating: 'C',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 1000, reviewedHotspots: 499 }), {
    securityReviewPercent: 49.9,
    securityReviewRating: 'D',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 10, reviewedHotspots: 3 }), {
    securityReviewPercent: 30,
    securityReviewRating: 'D',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 1000, reviewedHotspots: 299 }), {
    securityReviewPercent: 29.9,
    securityReviewRating: 'E',
  });
  assert.deepEqual(computeSecurityReviewRating({ totalHotspots: 5, reviewedHotspots: 0 }), {
    securityReviewPercent: 0,
    securityReviewRating: 'E',
  });

  // 2. ScoringEngine integration with Security Hotspot findings
  const hotspotA: NormalizedFinding = enrichLegacyOrExternalFinding({
    originalRuleId: 'ts:S4790',
    category: 'SAST',
    severity: 'HIGH',
    title: 'Weak hashing algorithm MD5',
    description: 'MD5 used for checksum',
    filePath: 'src/utils/hash.ts',
    lineNumber: 12,
    snippet: "crypto.createHash('md5')",
    hotspotReviewStatus: 'TO_REVIEW',
  });
  const hotspotB: NormalizedFinding = enrichLegacyOrExternalFinding({
    originalRuleId: 'ts:S2245',
    category: 'SAST',
    severity: 'MEDIUM',
    title: 'Math.random used',
    description: 'Non-cryptographic PRNG',
    filePath: 'src/utils/id.ts',
    lineNumber: 7,
    snippet: 'Math.random()',
    hotspotReviewStatus: 'SAFE',
  });

  const baseMetrics = {
    bugs: 0,
    codeSmells: 0,
    vulnerabilities: 0,
    criticalVulns: 0,
    highVulns: 0,
    mediumVulns: 0,
    lowVulns: 0,
    secretsExposed: 0,
    duplicatedLinesPercent: 0,
    deadCodeSymbols: 0,
    avgCyclomaticComplexity: 2,
    avgCognitiveComplexity: 2,
    technicalDebtMinutes: 0,
    testCoveragePercent: 90,
    circularDependencies: 0,
    couplingIndex: 0.1,
    cohesionIndex: 0.9,
    dbSchemaIssues: 0,
    functionalTestsTotal: 10,
    functionalTestsPassed: 10,
    functionalTestsFailed: 0,
    p50LatencyMs: 10,
    p95LatencyMs: 20,
    p99LatencyMs: 30,
    throughputRps: 200,
    memoryMb: 50,
    cpuPercent: 10,
    startupTimeMs: 100,
  };

  const cardHalfReviewed = calculateDeterministicScoreCard(
    {
      softwareId: 'sw-m1',
      softwareName: 'M1 Test App',
      softwareVersion: '1.0.0',
      veracityClassification: 'SUCCESS_VALIDATED',
      coveragePercent: 100,
      essentialFeaturesMissing: 0,
      visualOnlyFeaturesCount: 0,
      metrics: baseMetrics,
      hasEncryptionAtRest: true,
      hasAuditTrail: true,
      hasCleanSandboxUninstall: true,
      hasCompleteDocumentation: true,
      environmentEquivalent: true,
      findings: [hotspotA, hotspotB],
    },
    DEFAULT_CATEGORY_WEIGHTS
  );
  assert.equal(cardHalfReviewed.securityReviewPercent, 50);
  assert.equal(cardHalfReviewed.securityReviewRating, 'C');
  assert.equal(cardHalfReviewed.ratings?.securityReview, 'C');

  // 3. SQLite persistence & carry-over across reopen
  const tmpDir = createTempDir('winhood-m1-hotspots-');
  let server: http.Server | null = null;
  let disposeApp: (() => void) | null = null;
  try {
    const adapter = new SqliteDatabaseAdapter(tmpDir);
    const fpA = computeCanonicalFindingFingerprint(hotspotA);

    // TN: SAFE without comment must throw
    assert.throws(() => {
      adapter.upsertSecurityHotspotReview({
        projectId: 'proj-m1-sqlite',
        fingerprint: fpA,
        ruleId: 'ts:S4790',
        status: 'SAFE',
        comment: '   ',
        reviewer: 'auditor-1',
      });
    }, /HOTSPOT_SAFE_COMMENT_REQUIRED/);

    // TP: Upsert SAFE with justification comment, then update to FIXED (unique constraint prevents duplicates)
    const createdReview = adapter.upsertSecurityHotspotReview({
      projectId: 'proj-m1-sqlite',
      fingerprint: fpA,
      ruleId: 'ts:S4790',
      status: 'SAFE',
      comment: 'MD5 used strictly for non-security cache key deduplication.',
      reviewer: 'auditor-1',
    });
    const updatedReview = adapter.upsertSecurityHotspotReview({
      projectId: 'proj-m1-sqlite',
      fingerprint: fpA,
      ruleId: 'ts:S4790',
      status: 'FIXED',
      comment: 'Replaced MD5 with SHA-256.',
      reviewer: 'auditor-2',
    });
    assert.equal(updatedReview.id, createdReview.id, 'Upsert must preserve row id on conflict');
    assert.equal(adapter.listSecurityHotspotReviewsForProject('proj-m1-sqlite').length, 1);
    adapter.close();
    SqliteDatabaseAdapter.clearInMemoryHotspotReviewCacheForProject('proj-m1-sqlite');

    // Reopen fresh SQLite instance and verify automatic carry-over onto next run findings
    const reopened = new SqliteDatabaseAdapter(tmpDir);
    const nextRunFindings: NormalizedFinding[] = [
      { ...hotspotA, hotspotReviewStatus: undefined },
      { ...hotspotB, hotspotReviewStatus: undefined },
    ];
    const carryOver = reopened.applySecurityHotspotCarryOver('proj-m1-sqlite', nextRunFindings);
    assert.equal(carryOver.carriedOverCount, 1);
    assert.equal(nextRunFindings[0]!.hotspotReviewStatus, 'FIXED');
    assert.equal(nextRunFindings[1]!.hotspotReviewStatus, 'TO_REVIEW');
    reopened.close();

    // 4. REST endpoints GET /api/projects/:projectId/hotspots & POST /api/projects/:projectId/hotspots/:fingerprint/review
    const apiDir = createTempDir('winhood-m1-api-');
    try {
      const created = await createWinHoodApp({ dataDir: apiDir });
      disposeApp = created.dispose;
      const db = created.getDb();

      const project: Project = {
        id: 'proj-m1-rest',
        name: 'M1 Hotspot REST Project',
        objective: 'Validate Security Hotspots REST API',
        description: 'M1 integration test project',
        owner: 'qa-engineer',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        history: [],
      };
      const software: Software = {
        id: 'sw-m1-rest',
        projectId: project.id,
        name: 'Hotspot Target App',
        vendor: 'WinHood QA',
        description: 'Test target',
        version: '1.0.0',
        languages: ['TypeScript'],
        architecture: 'Modular',
        operatingSystem: 'Linux',
        distributionModel: 'Local',
        licenseType: 'MIT',
        officialUrl: '',
        repositoryUrl: '',
        documentationUrl: '',
        owner: 'qa-engineer',
        notes: '',
        sourceType: 'LOCAL_AUTHORIZED',
        commitHash: 'abc1234',
        packageSha256: 'a'.repeat(64),
        createdAt: new Date().toISOString(),
        inventory: {
          totalFiles: 2,
          eligibleFiles: 2,
          totalLinesOfCode: 40,
          totalSizeBytes: 1024,
          languageBreakdown: { TypeScript: 2 },
          files: [],
          isolatedStoragePath: apiDir,
          verifiedIntegrity: true,
        },
      };
      const runFinding1 = enrichLegacyOrExternalFinding({
        softwareId: software.id,
        softwareName: software.name,
        originalRuleId: 'ts:S4790',
        category: 'SAST',
        severity: 'HIGH',
        title: 'MD5 hashing hotspot',
        description: 'Review MD5 usage',
        filePath: 'src/crypto.ts',
        lineNumber: 10,
        snippet: "crypto.createHash('md5')",
      });
      const runFinding2 = enrichLegacyOrExternalFinding({
        softwareId: software.id,
        softwareName: software.name,
        originalRuleId: 'ts:S2245',
        category: 'SAST',
        severity: 'MEDIUM',
        title: 'Weak PRNG hotspot',
        description: 'Review Math.random usage',
        filePath: 'src/token.ts',
        lineNumber: 22,
        snippet: 'Math.random()',
      });

      const run: BenchmarkRun = {
        id: 'run-m1-rest-1',
        projectId: project.id,
        projectName: project.name,
        profileId: 'prof-complete-enterprise',
        profileName: 'Enterprise',
        softwareIds: [software.id],
        status: 'COMPLETED',
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        algorithmVersion: 'WINHOOD-SONAR-MQR-v3.0.0',
        weightsUsed: { ...DEFAULT_CATEGORY_WEIGHTS },
        equivalenceEnvironment: {
          cpuCoresLimit: 4,
          memoryMbLimit: 2048,
          osTarget: 'Linux',
          workloadConcurrency: 1,
        },
        environmentEquivalent: true,
        scoreCards: [cardHalfReviewed],
        toolExecutions: [],
        findings: [runFinding1, runFinding2],
        architectureGraphs: [],
        functionalMatrix: [],
        sandboxDiffs: [],
        evidenceChain: [],
        veracityResults: [],
        winnerSoftwareId: software.id,
        executiveSummary: 'Test run',
        progress: {
          percent: 100,
          stageLabel: 'Done',
          estimatedRemainingSeconds: 0,
          processedFiles: 2,
          totalFiles: 2,
        },
      };

      db.projects.push(project);
      db.softwares.push(software);
      db.runs.push(run);

      server = await new Promise<http.Server>((resolve) => {
        const srv = created.app.listen(0, '127.0.0.1', () => resolve(srv));
      });
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // TN: Unknown project returns 404
      const missingRes = await httpJsonRequest(baseUrl, 'GET', '/api/projects/does-not-exist/hotspots');
      assert.equal(missingRes.status, 404);

      // Initial GET: 2 unreviewed hotspots -> 0% / E
      const initialRes = await httpJsonRequest(baseUrl, 'GET', `/api/projects/${project.id}/hotspots`);
      assert.equal(initialRes.status, 200);
      const initialSummary = initialRes.json.summary as {
        totalHotspots: number;
        reviewedHotspots: number;
        securityReviewPercent: number;
        securityReviewRating: string;
      };
      assert.equal(initialSummary.totalHotspots, 2);
      assert.equal(initialSummary.reviewedHotspots, 0);
      assert.equal(initialSummary.securityReviewPercent, 0);
      assert.equal(initialSummary.securityReviewRating, 'E');

      const fp1 = computeCanonicalFindingFingerprint(runFinding1);
      const fp2 = computeCanonicalFindingFingerprint(runFinding2);

      // TN: POST SAFE without comment returns 400
      const safeNoComment = await httpJsonRequest(
        baseUrl,
        'POST',
        `/api/projects/${project.id}/hotspots/${fp1}/review`,
        { status: 'SAFE', comment: '' }
      );
      assert.equal(safeNoComment.status, 400);
      assert.equal(safeNoComment.json.error, 'HOTSPOT_SAFE_COMMENT_REQUIRED');

      // TN: POST invalid status returns 400
      const badStatus = await httpJsonRequest(
        baseUrl,
        'POST',
        `/api/projects/${project.id}/hotspots/${fp1}/review`,
        { status: 'IGNORED_INVALID', comment: 'nope' }
      );
      assert.equal(badStatus.status, 400);

      // TP: POST SAFE with comment -> 1/2 reviewed -> 50% / C
      const review1 = await httpJsonRequest(
        baseUrl,
        'POST',
        `/api/projects/${project.id}/hotspots/${fp1}/review`,
        {
          status: 'SAFE',
          comment: 'Used only for non-cryptographic ETag generation.',
          reviewer: 'sec-lead',
        }
      );
      assert.equal(review1.status, 200);
      assert.equal(review1.json.ok, true);
      assert.equal(
        (review1.json.summary as { securityReviewRating: string }).securityReviewRating,
        'C'
      );

      // TP: POST ACKNOWLEDGED on second hotspot -> 2/2 reviewed -> 100% / A
      const review2 = await httpJsonRequest(
        baseUrl,
        'POST',
        `/api/projects/${project.id}/hotspots/${fp2}/review`,
        {
          status: 'ACKNOWLEDGED',
          comment: 'Scheduled replacement with crypto.randomBytes.',
          reviewer: 'sec-lead',
        }
      );
      assert.equal(review2.status, 200);
      assert.equal(
        (review2.json.summary as { securityReviewPercent: number }).securityReviewPercent,
        100
      );
      assert.equal(
        (review2.json.summary as { securityReviewRating: string }).securityReviewRating,
        'A'
      );

      // Verify GET reflects persisted reviews and filter by status=SAFE works
      const filteredSafe = await httpJsonRequest(
        baseUrl,
        'GET',
        `/api/projects/${project.id}/hotspots?status=SAFE`
      );
      assert.equal(filteredSafe.status, 200);
      const safeItems = filteredSafe.json.hotspots as Array<{ fingerprint: string; status: string }>;
      assert.equal(safeItems.length, 1);
      assert.equal(safeItems[0]!.fingerprint, fp1);
      assert.equal(safeItems[0]!.status, 'SAFE');

      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
      disposeApp();
      disposeApp = null;
    } finally {
      fs.rmSync(apiDir, { recursive: true, force: true });
    }
  } finally {
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    if (disposeApp) {
      disposeApp();
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
