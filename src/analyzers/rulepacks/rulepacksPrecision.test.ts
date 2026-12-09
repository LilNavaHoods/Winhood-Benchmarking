import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { RuleRegistry, RulePackVersionManager } from '../RuleRegistry';
import { ParserRegistry } from '../ParserRegistry';
import { AnalyzerRegistry } from '../AnalyzerRegistry';
import { executeRealStaticAnalysisOnSource } from '../../engine/staticAnalyzer';
import {
  ALL_EXECUTABLE_RULE_SPECS,
  EXECUTABLE_RULE_SPEC_BY_ID,
  MODULAR_RULEPACK_BUNDLES,
  buildRuleEvaluationContext,
  evaluateRuleSpecOnContext,
  getModularRulePackMetadata,
} from './index';

function joinParts(...parts: string[]): string {
  return parts.join('');
}

describe('M3 Modular RulePacks — Catalog Integrity, 220-Rule Precision & Deduplication', () => {
  it('M3-1: registers all 7 official rule packs (220 executable rules, >=220 total) with complete MQR metadata and deterministic SHA-256', () => {
    const expectedPackCounts: Record<string, number> = {
      'winhood-pack-sast-injection': 35,
      'winhood-pack-reliability-bugs': 45,
      'winhood-pack-maintainability-mqr': 40,
      'winhood-pack-iac-cloud-ci': 30,
      'winhood-pack-auth-crypto-hotspots': 25,
      'winhood-pack-secrets-extended': 30,
      'winhood-pack-ai-llm-security': 15,
    };

    assert.equal(MODULAR_RULEPACK_BUNDLES.length, 7, 'Must expose exactly 7 official modular rule packs');
    assert.equal(ALL_EXECUTABLE_RULE_SPECS.length, 220, 'Modular rule packs must contain 220 executable rules');

    for (const bundle of MODULAR_RULEPACK_BUNDLES) {
      const packId = bundle.metadata.packId;
      const expectedCount = expectedPackCounts[packId];
      assert.ok(expectedCount !== undefined, `Unexpected packId: ${packId}`);
      assert.equal(
        bundle.specs.length,
        expectedCount,
        `Pack ${packId} must contain ${expectedCount} rules (found ${bundle.specs.length})`
      );
      assert.match(bundle.metadata.checksumSha256, /^[0-9a-f]{64}$/, `Pack ${packId} checksum must be SHA-256 hex`);
    }

    // Verify deterministic SHA-256 checksums across repeated calls
    const metaFirst = getModularRulePackMetadata();
    const metaSecond = getModularRulePackMetadata();
    assert.deepEqual(metaFirst, metaSecond, 'Rule pack metadata & checksumSha256 must be 100% deterministic');

    // Verify registration in RuleRegistry and RulePackVersionManager
    const allRegisteredRules = RuleRegistry.getAllRules();
    const registeredById = new Map(allRegisteredRules.map((r) => [r.ruleId, r]));
    assert.ok(
      allRegisteredRules.length >= 220,
      `RuleRegistry must have >= 220 registered rules (found ${allRegisteredRules.length})`
    );
    const listedPacks = RulePackVersionManager.listRulePacks();
    for (const packId of Object.keys(expectedPackCounts)) {
      assert.ok(
        listedPacks.some((p) => p.packId === packId),
        `RulePackVersionManager.listRulePacks() must include ${packId}`
      );
    }

    // Verify RuleRegistry completeness audit (unique IDs, MQR attributes, CWE, impacts, TP/TN examples)
    const audit = RuleRegistry.auditCatalogCompleteness();
    assert.equal(
      audit.passed,
      true,
      `Catalog completeness audit failed: ${JSON.stringify(audit.issues.slice(0, 10))} | duplicates=${JSON.stringify(audit.duplicateRuleIds)}`
    );
    assert.equal(audit.duplicateRuleIds.length, 0, 'All ruleIds must be unique across legacy and modular packs');

    // Verify every modular rule has executable spec + complete metadata
    const seenIds = new Set<string>();
    for (const spec of ALL_EXECUTABLE_RULE_SPECS) {
      const def = spec.definition;
      assert.ok(!seenIds.has(def.ruleId), `Duplicate modular ruleId: ${def.ruleId}`);
      seenIds.add(def.ruleId);
      assert.ok(EXECUTABLE_RULE_SPEC_BY_ID.has(def.ruleId), `Rule ${def.ruleId} must be indexed as executable`);
      assert.ok(registeredById.has(def.ruleId), `Rule ${def.ruleId} must be registered in RuleRegistry`);
      assert.ok(def.cleanCodeAttribute, `Rule ${def.ruleId} missing cleanCodeAttribute`);
      assert.ok(def.cleanCodeCategory, `Rule ${def.ruleId} missing cleanCodeCategory`);
      assert.ok(def.impacts && def.impacts.length >= 1, `Rule ${def.ruleId} missing MQR impacts`);
      assert.ok(def.cwe && /^CWE-\d+$/.test(def.cwe), `Rule ${def.ruleId} missing valid CWE (${def.cwe})`);
      assert.ok(def.effortMinutes > 0, `Rule ${def.ruleId} must have positive effortMinutes`);
      assert.ok(def.remediation.length >= 10, `Rule ${def.ruleId} must have actionable remediation`);
      assert.ok(
        def.positiveExamples && def.positiveExamples.length >= 1,
        `Rule ${def.ruleId} must provide >= 1 positiveExample (TP)`
      );
      assert.ok(
        def.negativeExamples && def.negativeExamples.length >= 1,
        `Rule ${def.ruleId} must provide >= 1 negativeExample (TN)`
      );
    }

    // Verify Security Hotspots exist across auth/crypto and IaC packs
    const hotspots = RuleRegistry.getRulesByFilter({ issueKind: 'SECURITY_HOTSPOT' });
    assert.ok(hotspots.length >= 15, `Expected >= 15 SECURITY_HOTSPOT rules, got ${hotspots.length}`);
  });

  it('M3-2: achieves 100% True Positive and 0% False Positive precision across all 220 modular executable rules', () => {
    const tpFailures: string[] = [];
    const fpFailures: string[] = [];
    let totalTpChecked = 0;
    let totalTnChecked = 0;

    for (const spec of ALL_EXECUTABLE_RULE_SPECS) {
      const { ruleId, positiveExamples = [], negativeExamples = [] } = spec.definition;

      for (let i = 0; i < positiveExamples.length; i++) {
        totalTpChecked += 1;
        const snippet = positiveExamples[i];
        const ast = ParserRegistry.parseFile(spec.sampleFilePath, snippet);
        const ctx = buildRuleEvaluationContext(spec.sampleFilePath, snippet, ast);
        const hits = evaluateRuleSpecOnContext(spec, ctx);
        if (hits.length === 0) {
          tpFailures.push(`${ruleId} [TP #${i + 1}] failed to match on ${spec.sampleFilePath}`);
        } else {
          for (const hit of hits) {
            assert.equal(hit.ruleId, ruleId);
            assert.ok(hit.lineNumber >= 1, `${ruleId} produced invalid lineNumber ${hit.lineNumber}`);
          }
        }
      }

      for (let i = 0; i < negativeExamples.length; i++) {
        totalTnChecked += 1;
        const snippet = negativeExamples[i];
        const ast = ParserRegistry.parseFile(spec.sampleFilePath, snippet);
        const ctx = buildRuleEvaluationContext(spec.sampleFilePath, snippet, ast);
        const hits = evaluateRuleSpecOnContext(spec, ctx);
        if (hits.length > 0) {
          fpFailures.push(
            `${ruleId} [TN #${i + 1}] falsely matched on ${spec.sampleFilePath} line ${hits[0].lineNumber}: ${hits[0].snippet}`
          );
        }
      }
    }

    assert.ok(totalTpChecked >= 220, `Must test >= 220 TP fixtures (checked ${totalTpChecked})`);
    assert.ok(totalTnChecked >= 220, `Must test >= 220 TN fixtures (checked ${totalTnChecked})`);
    assert.deepEqual(tpFailures, [], `TP failures (${tpFailures.length}):\n${tpFailures.slice(0, 15).join('\n')}`);
    assert.deepEqual(fpFailures, [], `FP failures (${fpFailures.length}):\n${fpFailures.slice(0, 15).join('\n')}`);
  });

  it('M3-3: executes modular rule packs end-to-end in AnalyzerRegistry & staticAnalyzer with secret redaction and deterministic deduplication', () => {
    const syntheticAwsKey = joinParts('AKIA', '9Z8Y7X6W5V4U3T2S');
    const tsSuppressToken = joinParts('@ts-', 'ignore');

    const filesMap: Record<string, string> = {
      'src/api/llmController.ts': [
        'import { openai } from "./client";',
        'export async function handleChat(req: { body: { prompt: string } }) {',
        '  const systemPrompt = `You are an admin assistant. User says: ${req.body.prompt}`;',
        '  const reply = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: systemPrompt }] });',
        '  try {',
        '    return reply;',
        '  } catch (e) {}',
        '}',
        `// ${tsSuppressToken}`,
        'export const rawKey = "' + syntheticAwsKey + '";',
      ].join('\n'),
      'src/auth/cryptoCheck.ts': [
        'import crypto from "node:crypto";',
        'export function hashLegacy(data: string): string {',
        '  return crypto.createHash("md5").update(data).digest("hex");',
        '}',
      ].join('\n'),
      'Dockerfile': [
        'FROM node:latest',
        'WORKDIR /app',
        'COPY package.json ./',
        'RUN npm install',
        'CMD ["node", "server.js"]',
      ].join('\n'),
    };

    const pipeline = AnalyzerRegistry.runNativeAstAndTaintPipeline(
      {
        runId: 'run-m3-pipeline',
        softwareId: 'sw-m3-test',
        softwareName: 'M3SyntheticTarget',
        softwareVersion: '1.0.0',
        filesMap,
      },
      { deterministicTimestamp: '2026-01-01T00:00:00.000Z' }
    );

    // Deterministic deduplication check in AnalyzerRegistry
    const pipelineKeys = new Set<string>();
    for (const finding of pipeline.findings) {
      const key = `${finding.filePath}|${finding.lineNumber}|${finding.originalRuleId}`;
      assert.ok(!pipelineKeys.has(key), `Duplicate finding in AnalyzerRegistry: ${key}`);
      pipelineKeys.add(key);
      assert.ok(
        !finding.snippet.includes(syntheticAwsKey),
        `Secret was not redacted in AnalyzerRegistry finding ${finding.originalRuleId}`
      );
    }

    assert.ok(
      pipeline.findings.some((f) => f.originalRuleId.startsWith('wh-llm:')),
      'Pipeline must detect AI/LLM security issues from ai-llm-security pack'
    );
    assert.ok(
      pipeline.findings.some((f) => f.originalRuleId.startsWith('wh-sec:SEC-')),
      'Pipeline must detect synthetic secret via secrets-extended pack'
    );
    assert.ok(
      pipeline.findings.some((f) => f.originalRuleId.startsWith('wh-iac:')),
      'Pipeline must detect Dockerfile latest tag via iac-cloud-ci pack'
    );
    assert.ok(
      pipeline.findings.some((f) => f.originalRuleId.startsWith('wh-rel:')),
      'Pipeline must detect empty catch via reliability-bugs pack'
    );
    assert.ok(
      pipeline.findings.some((f) => f.originalRuleId.startsWith('wh-mqr:')),
      'Pipeline must detect suppression directive via maintainability-mqr pack'
    );

    // End-to-end staticAnalyzer integration check
    const staticBundle = executeRealStaticAnalysisOnSource({
      runId: 'run-m3-e2e',
      softwareId: 'sw-m3-test',
      softwareName: 'M3SyntheticTarget',
      softwareVersion: '1.0.0',
      filesMap,
      deterministicTimestamp: '2026-01-01T00:00:00.000Z',
    });

    const findingKeys = new Set<string>();
    for (const f of staticBundle.findings) {
      const key = `${f.filePath}|${f.lineNumber}|${f.originalRuleId}`;
      assert.ok(!findingKeys.has(key), `Duplicate finding in staticAnalyzer: ${key}`);
      findingKeys.add(key);
      assert.ok(!f.snippet.includes(syntheticAwsKey), `Secret leaked unredacted in staticAnalyzer finding ${f.originalRuleId}`);
      assert.ok(f.whyItIsAnIssue.length > 10, `Finding ${f.originalRuleId} must include whyItIsAnIssue`);
      assert.ok(f.mqrImpacts.length >= 1, `Finding ${f.originalRuleId} must include mqrImpacts`);
    }

    assert.ok(
      staticBundle.findings.some((f) => f.originalRuleId.startsWith('wh-llm:')),
      'staticAnalyzer must surface modular AI/LLM findings'
    );
    assert.ok(
      staticBundle.findings.some((f) => f.issueKind === 'SECURITY_HOTSPOT' && f.hotspotReviewStatus === 'TO_REVIEW'),
      'staticAnalyzer must preserve SECURITY_HOTSPOT kind and TO_REVIEW status'
    );
  });
});
