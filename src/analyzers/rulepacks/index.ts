import type { AstIssueCandidate, AstParseResult, RulePackMetadata } from '../types';
import { AI_LLM_SECURITY_PACK } from './ai-llm-security';
import { AUTH_CRYPTO_HOTSPOTS_PACK } from './auth-crypto-hotspots';
import { IAC_CLOUD_CI_PACK } from './iac-cloud-ci';
import { MAINTAINABILITY_MQR_PACK } from './maintainability-mqr';
import { RELIABILITY_BUGS_PACK } from './reliability-bugs';
import { SAST_INJECTION_PACK } from './sast-injection';
import { SECRETS_EXTENDED_PACK } from './secrets-extended';
import {
  buildRuleEvaluationContext,
  deduplicateCandidatesByLocation,
  evaluateRuleSpecOnContext,
  type ExecutableRuleSpec,
  type RulePackBundle,
} from './rulepackEngine';

export {
  AI_LLM_SECURITY_PACK,
  AUTH_CRYPTO_HOTSPOTS_PACK,
  IAC_CLOUD_CI_PACK,
  MAINTAINABILITY_MQR_PACK,
  RELIABILITY_BUGS_PACK,
  SAST_INJECTION_PACK,
  SECRETS_EXTENDED_PACK,
};

export * from './rulepackEngine';

export const MODULAR_RULEPACK_BUNDLES: RulePackBundle[] = [
  SAST_INJECTION_PACK,
  RELIABILITY_BUGS_PACK,
  MAINTAINABILITY_MQR_PACK,
  IAC_CLOUD_CI_PACK,
  AUTH_CRYPTO_HOTSPOTS_PACK,
  SECRETS_EXTENDED_PACK,
  AI_LLM_SECURITY_PACK,
];

export const ALL_EXECUTABLE_RULE_SPECS: ExecutableRuleSpec[] = MODULAR_RULEPACK_BUNDLES.flatMap(
  (bundle) => bundle.specs
);

export const EXECUTABLE_RULE_SPEC_BY_ID: Map<string, ExecutableRuleSpec> = new Map(
  ALL_EXECUTABLE_RULE_SPECS.map((spec) => [spec.definition.ruleId, spec])
);

export function getModularRulePackMetadata(): RulePackMetadata[] {
  return MODULAR_RULEPACK_BUNDLES.map((bundle) => ({ ...bundle.metadata }));
}

export function evaluateModularRulePacksOnFiles(
  files: Array<{ filePath: string; content: string }>,
  parseResults: AstParseResult[],
  options?: {
    enabledRuleIds?: Set<string>;
    enabledPackIds?: Set<string>;
  }
): AstIssueCandidate[] {
  const parseByPath = new Map<string, AstParseResult>();
  for (const pr of parseResults) {
    parseByPath.set(pr.filePath, pr);
  }

  const activeSpecs = ALL_EXECUTABLE_RULE_SPECS.filter((spec) => {
    if (options?.enabledPackIds && !options.enabledPackIds.has(spec.definition.packId)) {
      return false;
    }
    if (options?.enabledRuleIds && !options.enabledRuleIds.has(spec.definition.ruleId)) {
      return false;
    }
    return true;
  });

  const candidates: AstIssueCandidate[] = [];
  for (const file of files) {
    const parseResult = parseByPath.get(file.filePath);
    if (!parseResult) continue;
    const ctx = buildRuleEvaluationContext(file.filePath, file.content, parseResult);
    for (const spec of activeSpecs) {
      const hits = evaluateRuleSpecOnContext(spec, ctx);
      for (const hit of hits) {
        candidates.push(hit);
      }
    }
  }

  return deduplicateCandidatesByLocation(candidates);
}
