import crypto from 'node:crypto';
import { AnalyzerRegistry } from '../analyzers/AnalyzerRegistry';
import { RULE_CATALOG_VERSION, RULE_ENGINE_VERSION, RuleRegistry } from '../analyzers/RuleRegistry';
import { SbomGenerator } from '../analyzers/sca/SbomGenerator';
import { ScaCorrelator } from '../analyzers/sca/ScaCorrelator';
import { computeGoldenCaseContentSha256 } from '../intelligence/datasets/GoldenDatasetCorpus';
import type { NormalizedFinding, Software, WilsonConfidenceInterval95 } from '../types/benchmark';
import { computeWilson95ConfidenceInterval } from './GoldenDatasetRunner';

export type BenchmarkMetricValue = number | 'NOT_MEASURED';

export type BenchmarkProvenanceClass =
  | 'REAL_EXTERNAL_BENCHMARK'
  | 'REFERENCE_PATTERN_ADAPTED'
  | 'INTERNAL_SYNTHETIC';

export type PrecisionBenchmarkCategory =
  | 'SQL_INJECTION'
  | 'XSS'
  | 'COMMAND_INJECTION'
  | 'PATH_TRAVERSAL'
  | 'SSRF'
  | 'HARDCODED_SECRETS'
  | 'INSECURE_DESERIALIZATION'
  | 'VULNERABLE_DEPENDENCIES'
  | 'IAC_DOCKER'
  | 'IAC_KUBERNETES'
  | 'IAC_TERRAFORM'
  | 'IAC_CICD'
  | 'MULTI_FILE_PROJECT';

export interface PrecisionBenchmarkCase {
  caseId: string;
  title: string;
  category: PrecisionBenchmarkCategory;
  cwe: string;
  expectedVulnerable: boolean;
  expectedRuleIds?: string[];
  analyzerMode: 'NATIVE_SAST_IAC_SECRETS' | 'SCA_SBOM' | 'FULL_PIPELINE';
  provenanceClass: BenchmarkProvenanceClass;
  origin: string;
  referenceStandard: string;
  license: string;
  sanitizationScenario?: 'NONE' | 'CORRECT_SANITIZER' | 'INCORRECT_SANITIZER';
  filesMap: Record<string, string>;
  contentSha256: string;
}

export interface PrecisionConfusionMetrics {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  totalEvaluated: number;
  precision: BenchmarkMetricValue;
  recall: BenchmarkMetricValue;
  f1Score: BenchmarkMetricValue;
  accuracy: BenchmarkMetricValue;
  confidenceIntervals95: {
    precision: WilsonConfidenceInterval95;
    recall: WilsonConfidenceInterval95;
    accuracy: WilsonConfidenceInterval95;
  };
}

export interface BenchmarkFindingEvidence {
  ruleId: string;
  cwe: string | null;
  severity: string;
  category: string;
  filePath: string;
  lineNumber: number;
  snippet: string;
  flowStepsCount: number;
  evidenceSha256: string;
}

export interface PrecisionBenchmarkCaseResult {
  caseId: string;
  title: string;
  category: PrecisionBenchmarkCategory;
  cwe: string;
  provenanceClass: BenchmarkProvenanceClass;
  origin: string;
  referenceStandard: string;
  license: string;
  sanitizationScenario: 'NONE' | 'CORRECT_SANITIZER' | 'INCORRECT_SANITIZER';
  expectedVulnerable: boolean;
  detectedVulnerable: boolean;
  classification: 'TP' | 'FP' | 'TN' | 'FN';
  contentSha256: string;
  contentHashVerified: boolean;
  durationMs: number;
  detectedRuleIds: string[];
  evidence: BenchmarkFindingEvidence[];
}

export interface RulePrecisionBreakdown {
  ruleId: string;
  tpDetections: number;
  fpDetections: number;
  totalDetections: number;
  precision: BenchmarkMetricValue;
  casesMatched: string[];
}

export interface PrecisionBenchmarkReport {
  schemaVersion: '2.0.0';
  reportId: string;
  generatedAt: string;
  engineVersion: string;
  ruleCatalogVersion: string;
  ruleCatalogSha256: string;
  corpusSha256: string;
  corpusIntegrityVerified: boolean;
  integrityErrors: string[];
  summary: PrecisionConfusionMetrics;
  byCategory: Record<string, PrecisionConfusionMetrics>;
  byProvenance: Record<BenchmarkProvenanceClass, PrecisionConfusionMetrics>;
  byRule: RulePrecisionBreakdown[];
  falsePositivesList: Array<{
    caseId: string;
    title: string;
    category: PrecisionBenchmarkCategory;
    provenanceClass: BenchmarkProvenanceClass;
    detectedRuleIds: string[];
    evidence: BenchmarkFindingEvidence[];
  }>;
  falseNegativesList: Array<{
    caseId: string;
    title: string;
    category: PrecisionBenchmarkCategory;
    provenanceClass: BenchmarkProvenanceClass;
    expectedCwe: string;
    expectedRuleIds: string[];
  }>;
  cases: PrecisionBenchmarkCaseResult[];
  realVsSyntheticDisclosure: string;
  limitations: string[];
  reportSha256: string;
}

function round4(v: number): number {
  return Math.round(v * 10000) / 10000;
}

/**
 * Computes TP, FP, TN, FN, Precision, Recall, F1-Score and Accuracy strictly.
 * Whenever a denominator is zero (or total === 0), returns 'NOT_MEASURED' (never fabricated 0% or 100%).
 */
export function computePrecisionBenchmarkMetrics(counts: {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
}): PrecisionConfusionMetrics {
  const { tp, fp, tn, fn } = counts;
  const totalEvaluated = tp + fp + tn + fn;

  const precision: BenchmarkMetricValue =
    tp + fp > 0 ? round4(tp / (tp + fp)) : 'NOT_MEASURED';
  const recall: BenchmarkMetricValue =
    tp + fn > 0 ? round4(tp / (tp + fn)) : 'NOT_MEASURED';
  const f1Score: BenchmarkMetricValue =
    tp + fp > 0 && tp + fn > 0 && 2 * tp + fp + fn > 0
      ? round4((2 * tp) / (2 * tp + fp + fn))
      : 'NOT_MEASURED';
  const accuracy: BenchmarkMetricValue =
    totalEvaluated > 0 ? round4((tp + tn) / totalEvaluated) : 'NOT_MEASURED';

  return {
    tp,
    fp,
    tn,
    fn,
    totalEvaluated,
    precision,
    recall,
    f1Score,
    accuracy,
    confidenceIntervals95: {
      precision: computeWilson95ConfidenceInterval(tp, tp + fp),
      recall: computeWilson95ConfidenceInterval(tp, tp + fn),
      accuracy: computeWilson95ConfidenceInterval(tp + tn, totalEvaluated),
    },
  };
}

function makeCase(
  raw: Omit<PrecisionBenchmarkCase, 'contentSha256'>
): PrecisionBenchmarkCase {
  return {
    ...raw,
    contentSha256: computeGoldenCaseContentSha256(raw.filesMap),
  };
}

const FAKE_AWS_TEST_KEY = ['AKIA', 'WXYZ9876543210AB'].join('');

export const INDEPENDENT_PRECISION_BENCHMARK_CORPUS: PrecisionBenchmarkCase[] = [
  // 1. SQL INJECTION (OWASP Benchmark-style adapted + sanitization pairs)
  makeCase({
    caseId: 'PB-SQLI-01-POS',
    title: 'OWASP-style SQL Injection via string concatenation',
    category: 'SQL_INJECTION',
    cwe: 'CWE-89',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S3649', 'ts:S3649'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from OWASP Benchmark CWE-89 pattern (TypeScript port)',
    referenceStandard: 'OWASP Benchmark v1.2 (CWE-89)',
    license: 'Apache-2.0',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/owasp/sqliPos.ts': [
        'export function lookupAccount(userQuery: string, db: { query: (s: string) => unknown }) {',
        '  const sql = "SELECT id, email FROM accounts WHERE username = \'" + userQuery + "\'";',
        '  return db.query(sql);',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-SQLI-02-WRONG-SAN',
    title: 'SQL Injection with incorrect sanitizer (encodeURIComponent)',
    category: 'SQL_INJECTION',
    cwe: 'CWE-89',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S3649', 'ts:S3649'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood Sanitization Precision Suite',
    referenceStandard: 'CWE-89 Context-Mismatch Sanitizer',
    license: 'MIT',
    sanitizationScenario: 'INCORRECT_SANITIZER',
    filesMap: {
      'src/san/sqliWrongSan.ts': [
        'export function searchWithUrlEncode(userQuery: string, db: { query: (s: string) => unknown }) {',
        '  const wrong = encodeURIComponent(userQuery);',
        '  return db.query("SELECT id FROM items WHERE name = \'" + wrong + "\'");',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-SQLI-03-NEG-PARAM',
    title: 'OWASP-style safe SQL via parameterized Prepared Statement',
    category: 'SQL_INJECTION',
    cwe: 'CWE-89',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from OWASP Benchmark CWE-89 safe baseline (TypeScript port)',
    referenceStandard: 'OWASP Benchmark v1.2 (CWE-89 Safe)',
    license: 'Apache-2.0',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/owasp/sqliNeg.ts': [
        'export function lookupAccountSafe(userQuery: string, db: { query: (s: string, p: unknown[]) => unknown }) {',
        '  return db.query("SELECT id, email FROM accounts WHERE username = ?", [userQuery]);',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-SQLI-04-NEG-NUM',
    title: 'SQL safe after numeric parseInt coercion',
    category: 'SQL_INJECTION',
    cwe: 'CWE-89',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood Sanitization Precision Suite',
    referenceStandard: 'CWE-89 Numeric Coercion Safe',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/san/sqliNumericSafe.ts': [
        'export function lookupByNumericId(userId: string, db: { query: (s: string, p?: unknown[]) => unknown }) {',
        '  const safeNum = parseInt(userId, 10);',
        '  return db.query("SELECT id FROM items WHERE id = ?", [safeNum]);',
        '}',
      ].join('\n'),
    },
  }),

  // 2. XSS (OWASP-style positive + negative)
  makeCase({
    caseId: 'PB-XSS-01-POS',
    title: 'Reflected XSS via unescaped HTML sink',
    category: 'XSS',
    cwe: 'CWE-79',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S5131'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from OWASP Benchmark CWE-79 pattern',
    referenceStandard: 'OWASP Benchmark v1.2 (CWE-79)',
    license: 'Apache-2.0',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/owasp/xssPos.ts': [
        'declare function renderHtml(html: string): string;',
        'export function welcomePage(userTitle: string) {',
        '  const html = "<section><h1>" + userTitle + "</h1></section>";',
        '  return renderHtml(html);',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-XSS-02-NEG-ESCAPED',
    title: 'XSS neutralized via escapeHtml contextual sanitizer',
    category: 'XSS',
    cwe: 'CWE-79',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from OWASP Benchmark CWE-79 safe baseline',
    referenceStandard: 'OWASP Benchmark v1.2 (CWE-79 Safe)',
    license: 'Apache-2.0',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/owasp/xssNeg.ts': [
        'declare function escapeHtml(v: string): string;',
        'declare function renderHtml(html: string): string;',
        'export function welcomePageSafe(userTitle: string) {',
        '  const safeTitle = escapeHtml(userTitle);',
        '  return renderHtml("<section><h1>" + safeTitle + "</h1></section>");',
        '}',
      ].join('\n'),
    },
  }),

  // 3. COMMAND INJECTION
  makeCase({
    caseId: 'PB-CMDI-01-POS',
    title: 'OS Command Injection via execSync shell concatenation',
    category: 'COMMAND_INJECTION',
    cwe: 'CWE-78',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S2076', 'ts:S2076'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from NIST Juliet CWE-78 OS Command Injection pattern',
    referenceStandard: 'NIST Juliet Test Suite (CWE-78)',
    license: 'CC0-1.0',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/juliet/cmdiPos.ts': [
        'import { execSync } from "node:child_process";',
        'export function pingHost(target: string) {',
        '  return execSync("ping -c 1 " + target);',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-CMDI-02-NEG-EXECFILE',
    title: 'Safe process invocation via execFileSync with shell: false & RegExp.exec validation',
    category: 'COMMAND_INJECTION',
    cwe: 'CWE-78',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from NIST Juliet CWE-78 safe baseline',
    referenceStandard: 'NIST Juliet Test Suite (CWE-78 Safe)',
    license: 'CC0-1.0',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/juliet/cmdiNeg.ts': [
        'import { execFileSync } from "node:child_process";',
        'export function pingHostSafe(target: string) {',
        '  const hostRe = /^[a-z0-9.-]+$/i;',
        '  const matched = hostRe.exec(target);',
        '  if (!matched) throw new Error("Invalid host");',
        '  return execFileSync("ping", ["-c", "1", matched[0]], { shell: false });',
        '}',
      ].join('\n'),
    },
  }),

  // 4. PATH TRAVERSAL
  makeCase({
    caseId: 'PB-PATH-01-POS',
    title: 'Path Traversal via unvalidated file path read',
    category: 'PATH_TRAVERSAL',
    cwe: 'CWE-22',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S2083'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from NIST Juliet CWE-22 Relative Path Traversal pattern',
    referenceStandard: 'NIST Juliet Test Suite (CWE-22)',
    license: 'CC0-1.0',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/juliet/pathPos.ts': [
        'import fs from "node:fs";',
        'export function readExport(filePath: string) {',
        '  return fs.readFileSync(filePath, "utf8");',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-PATH-02-NEG-BASENAME',
    title: 'Path Traversal neutralized via path.basename confinement',
    category: 'PATH_TRAVERSAL',
    cwe: 'CWE-22',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from NIST Juliet CWE-22 safe baseline',
    referenceStandard: 'NIST Juliet Test Suite (CWE-22 Safe)',
    license: 'CC0-1.0',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/juliet/pathNeg.ts': [
        'import fs from "node:fs";',
        'import path from "node:path";',
        'export function readExportSafe(filePath: string) {',
        '  const safe = path.basename(filePath);',
        '  return fs.readFileSync(path.join("/srv/exports", safe), "utf8");',
        '}',
      ].join('\n'),
    },
  }),

  // 5. SSRF
  makeCase({
    caseId: 'PB-SSRF-01-POS',
    title: 'SSRF via unvalidated outbound fetch URL',
    category: 'SSRF',
    cwe: 'CWE-918',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S5144'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from OWASP Top 10 A10:2021 SSRF pattern',
    referenceStandard: 'OWASP A10:2021 (CWE-918)',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/ssrf/ssrfPos.ts': [
        'export async function fetchPreview(webhookUrl: string) {',
        '  return fetch(webhookUrl);',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-SSRF-02-NEG-GUARD',
    title: 'SSRF blocked via SsrfGuard validation',
    category: 'SSRF',
    cwe: 'CWE-918',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood SSRF Guard Precision Suite',
    referenceStandard: 'OWASP A10:2021 Safe Baseline',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/ssrf/ssrfNeg.ts': [
        'declare const SsrfGuard: { assertSafeExternalUrl: (u: string) => string };',
        'export async function fetchPreviewSafe(webhookUrl: string) {',
        '  const safe = SsrfGuard.assertSafeExternalUrl(webhookUrl);',
        '  return fetch(safe);',
        '}',
      ].join('\n'),
    },
  }),

  // 6. HARDCODED SECRETS
  makeCase({
    caseId: 'PB-SEC-01-POS-AWS',
    title: 'Hardcoded AWS Access Key literal',
    category: 'HARDCODED_SECRETS',
    cwe: 'CWE-798',
    expectedVulnerable: true,
    expectedRuleIds: ['sec:S6418-AWS', 'ts:S6418'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood Secrets Precision Suite',
    referenceStandard: 'CWE-798 Hardcoded Credentials',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/secrets/awsPos.ts': `export const awsKey = "${FAKE_AWS_TEST_KEY}";\n`,
    },
  }),
  makeCase({
    caseId: 'PB-SEC-02-NEG-ENV',
    title: 'Safe secret resolution via environment variable & documented example',
    category: 'HARDCODED_SECRETS',
    cwe: 'CWE-798',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood Secrets Precision Suite',
    referenceStandard: 'CWE-798 Safe Environment Binding',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/secrets/awsNeg.ts': [
        'export const awsKey = process.env.AWS_ACCESS_KEY_ID || "";',
        'export const docsExample = "AKIAIOSFODNN7EXAMPLE";',
      ].join('\n'),
    },
  }),

  // 7. INSECURE DESERIALIZATION
  makeCase({
    caseId: 'PB-DESER-01-POS',
    title: 'Insecure Deserialization via unserialize() on untrusted payload',
    category: 'INSECURE_DESERIALIZATION',
    cwe: 'CWE-502',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S5135'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Adapted from OWASP A08:2021 CWE-502 pattern',
    referenceStandard: 'OWASP A08:2021 (CWE-502)',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/deser/deserPos.ts': [
        'declare function unserialize(raw: string): unknown;',
        'export function hydrateState(payload: string) {',
        '  return unserialize(payload);',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-DESER-02-NEG-JSON',
    title: 'Safe deserialization via JSON.parse',
    category: 'INSECURE_DESERIALIZATION',
    cwe: 'CWE-502',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood Deserialization Precision Suite',
    referenceStandard: 'CWE-502 Safe JSON Deserialization',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/deser/deserNeg.ts': [
        'export function hydrateStateSafe(payload: string) {',
        '  return JSON.parse(payload) as Record<string, unknown>;',
        '}',
      ].join('\n'),
    },
  }),

  // 8. VULNERABLE DEPENDENCIES (SCA)
  makeCase({
    caseId: 'PB-SCA-01-POS-NPM',
    title: 'Vulnerable npm lockfile (jsonwebtoken 8.5.1 + lodash 4.17.20)',
    category: 'VULNERABLE_DEPENDENCIES',
    cwe: 'CWE-1395',
    expectedVulnerable: true,
    expectedRuleIds: ['CVE-2022-23529', 'CVE-2021-23337'],
    analyzerMode: 'SCA_SBOM',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Published CVE-2022-23529 & CVE-2021-23337 manifest fixture',
    referenceStandard: 'NVD / OSV.dev Advisory Baseline',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'package.json': JSON.stringify({
        name: 'sca-vuln-npm',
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
    },
  }),
  makeCase({
    caseId: 'PB-SCA-02-POS-LOG4J',
    title: 'Vulnerable Maven dependency (Log4Shell CVE-2021-44228 CISA KEV)',
    category: 'VULNERABLE_DEPENDENCIES',
    cwe: 'CWE-502',
    expectedVulnerable: true,
    expectedRuleIds: ['CVE-2021-44228'],
    analyzerMode: 'SCA_SBOM',
    provenanceClass: 'REFERENCE_PATTERN_ADAPTED',
    origin: 'Published CVE-2021-44228 (CISA KEV) pom.xml fixture',
    referenceStandard: 'CISA KEV / NVD CVE-2021-44228',
    license: 'Apache-2.0',
    sanitizationScenario: 'NONE',
    filesMap: {
      'pom.xml':
        '<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>',
    },
  }),
  makeCase({
    caseId: 'PB-SCA-03-NEG-PATCHED',
    title: 'Patched npm lockfile (jsonwebtoken 9.0.2 + lodash 4.17.21)',
    category: 'VULNERABLE_DEPENDENCIES',
    cwe: 'CWE-1395',
    expectedVulnerable: false,
    analyzerMode: 'SCA_SBOM',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood SCA Patched Baseline',
    referenceStandard: 'NVD Fixed Releases',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'package.json': JSON.stringify({
        name: 'sca-safe-npm',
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
    },
  }),

  // 9. IAC — DOCKER
  makeCase({
    caseId: 'PB-IAC-DOCKER-01-POS',
    title: 'Dockerfile with :latest tag and missing non-root USER',
    category: 'IAC_DOCKER',
    cwe: 'CWE-250',
    expectedVulnerable: true,
    expectedRuleIds: ['iac:DOCKER-001'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'CIS Docker Benchmark 4.1 / WinHood IaC Suite',
    referenceStandard: 'CIS Docker Benchmark',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'Dockerfile.insecure': 'FROM node:latest\nWORKDIR /app\nCMD ["node", "index.js"]\n',
    },
  }),
  makeCase({
    caseId: 'PB-IAC-DOCKER-02-NEG',
    title: 'Hardened Dockerfile with pinned version and non-root USER 1001',
    category: 'IAC_DOCKER',
    cwe: 'CWE-250',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'CIS Docker Benchmark 4.1 Safe Baseline',
    referenceStandard: 'CIS Docker Benchmark Safe',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'Dockerfile.hardened': 'FROM node:22.21.1-bookworm-slim AS runtime\nUSER 1001\nCMD ["node", "index.js"]\n',
    },
  }),

  // 10. IAC — KUBERNETES
  makeCase({
    caseId: 'PB-IAC-K8S-01-POS',
    title: 'Kubernetes Deployment with privileged: true and runAsUser: 0',
    category: 'IAC_KUBERNETES',
    cwe: 'CWE-250',
    expectedVulnerable: true,
    expectedRuleIds: ['iac:K8S-001'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'CIS Kubernetes Benchmark 5.2 / WinHood IaC Suite',
    referenceStandard: 'CIS Kubernetes Benchmark',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'k8s/insecure.yaml': [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'spec:',
        '  template:',
        '    spec:',
        '      containers:',
        '        - name: svc',
        '          securityContext:',
        '            privileged: true',
        '            runAsUser: 0',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-IAC-K8S-02-NEG',
    title: 'Hardened Kubernetes Deployment (non-root, no privilege escalation)',
    category: 'IAC_KUBERNETES',
    cwe: 'CWE-250',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'CIS Kubernetes Benchmark 5.2 Safe Baseline',
    referenceStandard: 'CIS Kubernetes Benchmark Safe',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'k8s/hardened.yaml': [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'spec:',
        '  template:',
        '    spec:',
        '      containers:',
        '        - name: svc',
        '          securityContext:',
        '            privileged: false',
        '            runAsNonRoot: true',
        '            allowPrivilegeEscalation: false',
      ].join('\n'),
    },
  }),

  // 11. IAC — TERRAFORM
  makeCase({
    caseId: 'PB-IAC-TF-01-POS',
    title: 'Terraform Security Group open to 0.0.0.0/0 & unencrypted storage',
    category: 'IAC_TERRAFORM',
    cwe: 'CWE-284',
    expectedVulnerable: true,
    expectedRuleIds: ['iac:TF-001', 'iac:TF-002'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'CIS AWS Foundations Benchmark / WinHood IaC Suite',
    referenceStandard: 'CIS AWS Foundations',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'infra/open.tf': [
        'resource "aws_security_group" "api" {',
        '  ingress { cidr_blocks = ["0.0.0.0/0"] }',
        '}',
        'resource "aws_db_instance" "db" {',
        '  storage_encrypted = false',
        '}',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-IAC-TF-02-NEG',
    title: 'Hardened Terraform VPC CIDR & encrypted RDS storage',
    category: 'IAC_TERRAFORM',
    cwe: 'CWE-284',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'CIS AWS Foundations Safe Baseline',
    referenceStandard: 'CIS AWS Foundations Safe',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'infra/hardened.tf': [
        'resource "aws_security_group" "api" {',
        '  ingress { cidr_blocks = ["10.42.0.0/16"] }',
        '}',
        'resource "aws_db_instance" "db" {',
        '  storage_encrypted = true',
        '}',
      ].join('\n'),
    },
  }),

  // 12. IAC — CI/CD PIPELINES
  makeCase({
    caseId: 'PB-IAC-CICD-01-POS',
    title: 'GitHub Actions workflow with write-all, unpinned tag and script injection',
    category: 'IAC_CICD',
    cwe: 'CWE-94',
    expectedVulnerable: true,
    expectedRuleIds: ['iac:GHA-001', 'iac:GHA-002'],
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'OpenSSF Scorecard / WinHood CI/CD Suite',
    referenceStandard: 'OpenSSF Scorecard (Token-Permissions & Pinned-Dependencies)',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      '.github/workflows/insecure.yml': [
        'permissions: write-all',
        'jobs:',
        '  ci:',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - run: echo "${{ github.event.pull_request.title }}"',
      ].join('\n'),
    },
  }),
  makeCase({
    caseId: 'PB-IAC-CICD-02-NEG',
    title: 'Hardened GitHub Actions workflow (contents: read, SHA-pinned, env-bound)',
    category: 'IAC_CICD',
    cwe: 'CWE-94',
    expectedVulnerable: false,
    analyzerMode: 'NATIVE_SAST_IAC_SECRETS',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'OpenSSF Scorecard Safe Baseline',
    referenceStandard: 'OpenSSF Scorecard Safe',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      '.github/workflows/hardened.yml': [
        'permissions:',
        '  contents: read',
        'jobs:',
        '  ci:',
        '    steps:',
        '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
        '      - env:',
        '          PR_TITLE: ${{ github.event.pull_request.title }}',
        '        run: printf "%s" "$PR_TITLE"',
      ].join('\n'),
    },
  }),

  // 13. MULTI-FILE PROJECTS (Clean vs Vulnerable)
  makeCase({
    caseId: 'PB-PROJ-01-CLEAN',
    title: 'Clean multi-file project (zero vulnerabilities across code, deps & IaC)',
    category: 'MULTI_FILE_PROJECT',
    cwe: 'CWE-NONE',
    expectedVulnerable: false,
    analyzerMode: 'FULL_PIPELINE',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood Clean Project Control Suite',
    referenceStandard: 'Zero-FP Multi-Layer Project Control',
    license: 'MIT',
    sanitizationScenario: 'CORRECT_SANITIZER',
    filesMap: {
      'src/service.ts': [
        'export function getUserById(id: string, db: { query: (q: string, p: unknown[]) => unknown }) {',
        '  const numId = parseInt(id, 10);',
        '  return db.query("SELECT id, email FROM users WHERE id = ?", [numId]);',
        '}',
      ].join('\n'),
      'package.json': JSON.stringify({
        name: 'clean-app',
        version: '1.0.0',
        dependencies: { lodash: '4.17.21' },
      }),
      Dockerfile: 'FROM node:22.21.1-bookworm-slim\nUSER 1001\nCMD ["node", "dist/index.js"]\n',
    },
  }),
  makeCase({
    caseId: 'PB-PROJ-02-VULN',
    title: 'Vulnerable multi-file project (cross-file SQLi + vulnerable dep + insecure Dockerfile)',
    category: 'MULTI_FILE_PROJECT',
    cwe: 'CWE-89',
    expectedVulnerable: true,
    expectedRuleIds: ['taint:S3649', 'CVE-2021-23337', 'iac:DOCKER-001'],
    analyzerMode: 'FULL_PIPELINE',
    provenanceClass: 'INTERNAL_SYNTHETIC',
    origin: 'WinHood Multi-File Vulnerable Control Suite',
    referenceStandard: 'Multi-Layer Project Detection Control',
    license: 'MIT',
    sanitizationScenario: 'NONE',
    filesMap: {
      'src/controller.ts': [
        'import { runLookup } from "./repo";',
        'export function handleSearch(userQuery: string, db: { query: (q: string) => unknown }) {',
        '  return runLookup(userQuery, db);',
        '}',
      ].join('\n'),
      'src/repo.ts': [
        'export function runLookup(filter: string, db: { query: (q: string) => unknown }) {',
        '  return db.query("SELECT id FROM items WHERE title = \'" + filter + "\'");',
        '}',
      ].join('\n'),
      'package.json': JSON.stringify({
        name: 'vuln-app',
        version: '1.0.0',
        dependencies: { lodash: '4.17.20' },
      }),
      Dockerfile: 'FROM node:latest\nCMD ["node", "dist/index.js"]\n',
    },
  }),
];

function buildSoftwareFixture(item: PrecisionBenchmarkCase, ts: string): Software {
  return {
    id: `sw-${item.caseId}`,
    projectId: 'proj-precision-bench',
    name: item.title,
    vendor: 'WinHood Precision Benchmark',
    description: item.origin,
    version: '1.0.0',
    languages: ['TypeScript'],
    architecture: 'BenchmarkFixture',
    operatingSystem: 'Linux',
    distributionModel: 'Source',
    licenseType: item.license,
    officialUrl: '',
    repositoryUrl: '',
    documentationUrl: '',
    owner: 'benchmark',
    notes: item.referenceStandard,
    sourceType: 'LOCAL_UPLOAD',
    commitHash: item.contentSha256.slice(0, 12),
    packageSha256: item.contentSha256,
    createdAt: ts,
    inventory: {
      totalFiles: Object.keys(item.filesMap).length,
      eligibleFiles: Object.keys(item.filesMap).length,
      totalLinesOfCode: Object.values(item.filesMap).reduce((a, c) => a + c.split(/\r?\n/).length, 0),
      totalSizeBytes: Object.values(item.filesMap).reduce((a, c) => a + Buffer.byteLength(c, 'utf8'), 0),
      languageBreakdown: { Mixed: Object.keys(item.filesMap).length },
      files: [],
      isolatedStoragePath: '/tmp/winhood-precision-bench',
      verifiedIntegrity: true,
    },
    sourceFilesContent: item.filesMap,
  };
}

function isFindingRelevantForCase(finding: NormalizedFinding, item: PrecisionBenchmarkCase): boolean {
  if (item.category === 'MULTI_FILE_PROJECT') {
    return (
      finding.category === 'SAST' ||
      finding.category === 'SECRETS' ||
      finding.category === 'IAC' ||
      finding.category === 'SCA'
    );
  }
  if (item.category === 'HARDCODED_SECRETS') {
    return finding.category === 'SECRETS' || finding.cwe === 'CWE-798';
  }
  if (item.category === 'VULNERABLE_DEPENDENCIES') {
    return finding.category === 'SCA';
  }
  if (
    item.category === 'IAC_DOCKER' ||
    item.category === 'IAC_KUBERNETES' ||
    item.category === 'IAC_TERRAFORM' ||
    item.category === 'IAC_CICD'
  ) {
    return finding.category === 'IAC';
  }
  return finding.cwe === item.cwe || finding.category === 'SAST';
}

function toFindingEvidence(f: NormalizedFinding): BenchmarkFindingEvidence {
  const snippet = (f.snippet || '').slice(0, 200);
  const evidenceSha256 = crypto
    .createHash('sha256')
    .update(
      JSON.stringify({
        ruleId: f.originalRuleId,
        filePath: f.filePath,
        lineNumber: f.lineNumber,
        cwe: f.cwe || null,
        snippet,
      }),
      'utf8'
    )
    .digest('hex');

  return {
    ruleId: f.originalRuleId,
    cwe: f.cwe || null,
    severity: f.severity,
    category: f.category,
    filePath: f.filePath,
    lineNumber: f.lineNumber,
    snippet,
    flowStepsCount: f.executionFlows?.length ?? 0,
    evidenceSha256,
  };
}

function executeBenchmarkCase(
  item: PrecisionBenchmarkCase,
  ts: string
): { result: PrecisionBenchmarkCaseResult; integrityError: string | null } {
  const t0 = performance.now();
  const computedSha = computeGoldenCaseContentSha256(item.filesMap);
  const contentHashVerified = computedSha === item.contentSha256;
  const integrityError = contentHashVerified
    ? null
    : `Integridade SHA-256 falhou para ${item.caseId}: esperado ${item.contentSha256}, calculado ${computedSha}.`;

  const collectedFindings: NormalizedFinding[] = [];
  if (item.analyzerMode === 'NATIVE_SAST_IAC_SECRETS' || item.analyzerMode === 'FULL_PIPELINE') {
    const nativeRes = AnalyzerRegistry.runNativeAstAndTaintPipeline(
      {
        runId: `pb-${item.caseId}`,
        softwareId: `sw-${item.caseId}`,
        softwareName: item.title,
        softwareVersion: '1.0.0',
        filesMap: item.filesMap,
      },
      { deterministicTimestamp: ts }
    );
    collectedFindings.push(...nativeRes.findings);
  }

  if (item.analyzerMode === 'SCA_SBOM' || item.analyzerMode === 'FULL_PIPELINE') {
    const sw = buildSoftwareFixture(item, ts);
    const sbom = SbomGenerator.generateFromSoftware(sw, { deterministicTimestamp: ts });
    const scaRes = ScaCorrelator.correlateSbom({
      software: sw,
      sbom,
      runId: `pb-sca-${item.caseId}`,
      deterministicTimestamp: ts,
    });
    collectedFindings.push(...scaRes.findings);
  }

  const relevant = collectedFindings.filter((f) => isFindingRelevantForCase(f, item));
  const detectedVulnerable = relevant.length > 0;
  let classification: 'TP' | 'FP' | 'TN' | 'FN';
  if (item.expectedVulnerable && detectedVulnerable) classification = 'TP';
  else if (!item.expectedVulnerable && detectedVulnerable) classification = 'FP';
  else if (!item.expectedVulnerable && !detectedVulnerable) classification = 'TN';
  else classification = 'FN';

  return {
    integrityError,
    result: {
      caseId: item.caseId,
      title: item.title,
      category: item.category,
      cwe: item.cwe,
      provenanceClass: item.provenanceClass,
      origin: item.origin,
      referenceStandard: item.referenceStandard,
      license: item.license,
      sanitizationScenario: item.sanitizationScenario ?? 'NONE',
      expectedVulnerable: item.expectedVulnerable,
      detectedVulnerable,
      classification,
      contentSha256: item.contentSha256,
      contentHashVerified,
      durationMs: Math.max(1, Math.round(performance.now() - t0)),
      detectedRuleIds: Array.from(new Set(relevant.map((f) => f.originalRuleId))).sort((a, b) =>
        a.localeCompare(b)
      ),
      evidence: relevant.map(toFindingEvidence),
    },
  };
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatMetricPct(v: BenchmarkMetricValue): string {
  return v === 'NOT_MEASURED' ? 'NOT_MEASURED' : `${(v * 100).toFixed(2)}%`;
}

export class PrecisionBenchmarkRunner {
  public static run(options?: {
    corpus?: PrecisionBenchmarkCase[];
    deterministicTimestamp?: string;
  }): PrecisionBenchmarkReport {
    const corpus = options?.corpus ?? INDEPENDENT_PRECISION_BENCHMARK_CORPUS;
    const generatedAt = options?.deterministicTimestamp ?? new Date().toISOString();
    const catalogSnapshot = RuleRegistry.getCatalogSnapshot();
    const corpusSha256 = crypto
      .createHash('sha256')
      .update(
        JSON.stringify(
          corpus.map((c) => ({
            caseId: c.caseId,
            cwe: c.cwe,
            expectedVulnerable: c.expectedVulnerable,
            provenanceClass: c.provenanceClass,
            contentSha256: c.contentSha256,
          }))
        ),
        'utf8'
      )
      .digest('hex');

    const totalAcc = { tp: 0, fp: 0, tn: 0, fn: 0 };
    const byCategoryAcc: Record<string, { tp: number; fp: number; tn: number; fn: number }> = {};
    const byProvenanceAcc: Record<
      BenchmarkProvenanceClass,
      { tp: number; fp: number; tn: number; fn: number }
    > = {
      REAL_EXTERNAL_BENCHMARK: { tp: 0, fp: 0, tn: 0, fn: 0 },
      REFERENCE_PATTERN_ADAPTED: { tp: 0, fp: 0, tn: 0, fn: 0 },
      INTERNAL_SYNTHETIC: { tp: 0, fp: 0, tn: 0, fn: 0 },
    };
    const ruleStats = new Map<string, { tp: number; fp: number; cases: Set<string> }>();
    const cases: PrecisionBenchmarkCaseResult[] = [];
    const integrityErrors: string[] = [];
    const falsePositivesList: PrecisionBenchmarkReport['falsePositivesList'] = [];
    const falseNegativesList: PrecisionBenchmarkReport['falseNegativesList'] = [];

    for (const item of corpus) {
      const { result, integrityError } = executeBenchmarkCase(item, generatedAt);
      if (integrityError) integrityErrors.push(integrityError);
      cases.push(result);

      const key = result.classification.toLowerCase() as 'tp' | 'fp' | 'tn' | 'fn';
      totalAcc[key] += 1;

      const catAcc = byCategoryAcc[item.category] ?? { tp: 0, fp: 0, tn: 0, fn: 0 };
      byCategoryAcc[item.category] = catAcc;
      catAcc[key] += 1;
      byProvenanceAcc[item.provenanceClass][key] += 1;

      if (result.classification === 'FP') {
        falsePositivesList.push({
          caseId: item.caseId,
          title: item.title,
          category: item.category,
          provenanceClass: item.provenanceClass,
          detectedRuleIds: result.detectedRuleIds,
          evidence: result.evidence,
        });
      }
      if (result.classification === 'FN') {
        falseNegativesList.push({
          caseId: item.caseId,
          title: item.title,
          category: item.category,
          provenanceClass: item.provenanceClass,
          expectedCwe: item.cwe,
          expectedRuleIds: item.expectedRuleIds ?? [],
        });
      }

      for (const ruleId of result.detectedRuleIds) {
        const entry = ruleStats.get(ruleId) ?? { tp: 0, fp: 0, cases: new Set<string>() };
        if (result.classification === 'TP') entry.tp += 1;
        if (result.classification === 'FP') entry.fp += 1;
        entry.cases.add(item.caseId);
        ruleStats.set(ruleId, entry);
      }
    }

    const byCategory: Record<string, PrecisionConfusionMetrics> = {};
    for (const [cat, acc] of Object.entries(byCategoryAcc)) {
      byCategory[cat] = computePrecisionBenchmarkMetrics(acc);
    }

    const byProvenance: Record<BenchmarkProvenanceClass, PrecisionConfusionMetrics> = {
      REAL_EXTERNAL_BENCHMARK: computePrecisionBenchmarkMetrics(byProvenanceAcc.REAL_EXTERNAL_BENCHMARK),
      REFERENCE_PATTERN_ADAPTED: computePrecisionBenchmarkMetrics(byProvenanceAcc.REFERENCE_PATTERN_ADAPTED),
      INTERNAL_SYNTHETIC: computePrecisionBenchmarkMetrics(byProvenanceAcc.INTERNAL_SYNTHETIC),
    };

    const byRule: RulePrecisionBreakdown[] = Array.from(ruleStats.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([ruleId, st]) => ({
        ruleId,
        tpDetections: st.tp,
        fpDetections: st.fp,
        totalDetections: st.tp + st.fp,
        precision: st.tp + st.fp > 0 ? round4(st.tp / (st.tp + st.fp)) : 'NOT_MEASURED',
        casesMatched: Array.from(st.cases).sort((a, b) => a.localeCompare(b)),
      }));

    const hasRealExternal = byProvenance.REAL_EXTERNAL_BENCHMARK.totalEvaluated > 0;
    const realVsSyntheticDisclosure = hasRealExternal
      ? 'Este relatório contém casos de benchmark externo real (REAL_EXTERNAL_BENCHMARK) separados explicitamente dos padrões adaptados (REFERENCE_PATTERN_ADAPTED) e sintéticos internos (INTERNAL_SYNTHETIC).'
      : 'TRANSPARÊNCIA DE PROVENIÊNCIA: Nenhum repositório externo de terceiros (REAL_EXTERNAL_BENCHMARK) foi executado nesta rodada (totalEvaluated=0, métricas=NOT_MEASURED). As métricas agregadas refletem padrões adaptados de referência (OWASP/Juliet/NVD) e fixtures sintéticos internos controlados.';

    const limitations = [
      'Divisões por zero ou estratos vazios retornam estritamente "NOT_MEASURED" — nunca 0% ou 100% artificiais.',
      'Casos REFERENCE_PATTERN_ADAPTED e INTERNAL_SYNTHETIC validam regressão determinística de precisão, mas não substituem auditoria em repositórios externos de terceiros em larga escala.',
      'Análise SCA offline utiliza a baseline embarcada quando o cache sincronizado OSV/NVD ou o winhood-scanner-worker não estão conectados.',
    ];

    const reportWithoutHash = {
      schemaVersion: '2.0.0' as const,
      reportId: `winhood-precision-${corpusSha256.slice(0, 12)}`,
      generatedAt,
      engineVersion: RULE_ENGINE_VERSION,
      ruleCatalogVersion: RULE_CATALOG_VERSION,
      ruleCatalogSha256: catalogSnapshot.catalogSha256,
      corpusSha256,
      corpusIntegrityVerified: integrityErrors.length === 0,
      integrityErrors,
      summary: computePrecisionBenchmarkMetrics(totalAcc),
      byCategory,
      byProvenance,
      byRule,
      falsePositivesList,
      falseNegativesList,
      cases,
      realVsSyntheticDisclosure,
      limitations,
    };

    const deterministicCases = cases.map(({ durationMs: _durationMs, ...rest }) => rest);
    const deterministicHashPayload = {
      ...reportWithoutHash,
      cases: deterministicCases,
    };

    const reportSha256 = crypto
      .createHash('sha256')
      .update(JSON.stringify(deterministicHashPayload), 'utf8')
      .digest('hex');

    return {
      ...reportWithoutHash,
      reportSha256,
    };
  }

  public static renderHtml(report: PrecisionBenchmarkReport): string {
    const categoryRows = Object.entries(report.byCategory)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(
        ([cat, m]) =>
          `<tr><td>${escapeHtml(cat)}</td><td>${m.tp}</td><td>${m.fp}</td><td>${m.tn}</td><td>${m.fn}</td><td>${escapeHtml(formatMetricPct(m.precision))}</td><td>${escapeHtml(formatMetricPct(m.recall))}</td><td>${escapeHtml(formatMetricPct(m.f1Score))}</td><td>${escapeHtml(formatMetricPct(m.accuracy))}</td></tr>`
      )
      .join('\n');

    const provenanceRows = (
      Object.entries(report.byProvenance) as Array<[BenchmarkProvenanceClass, PrecisionConfusionMetrics]>
    )
      .map(
        ([prov, m]) =>
          `<tr><td><code>${escapeHtml(prov)}</code></td><td>${m.totalEvaluated}</td><td>${m.tp}</td><td>${m.fp}</td><td>${m.tn}</td><td>${m.fn}</td><td>${escapeHtml(formatMetricPct(m.precision))}</td><td>${escapeHtml(formatMetricPct(m.recall))}</td><td>${escapeHtml(formatMetricPct(m.f1Score))}</td><td>${escapeHtml(formatMetricPct(m.accuracy))}</td></tr>`
      )
      .join('\n');

    const ruleRows = report.byRule
      .map(
        (r) =>
          `<tr><td><code>${escapeHtml(r.ruleId)}</code></td><td>${r.tpDetections}</td><td>${r.fpDetections}</td><td>${escapeHtml(formatMetricPct(r.precision))}</td><td>${escapeHtml(r.casesMatched.join(', '))}</td></tr>`
      )
      .join('\n');

    const fpSection =
      report.falsePositivesList.length === 0
        ? '<p class="ok">Nenhum Falso Positivo (FP) detectado nesta execução.</p>'
        : `<ul>${report.falsePositivesList
            .map(
              (fp) =>
                `<li><strong>${escapeHtml(fp.caseId)}</strong> (${escapeHtml(fp.category)}): regras [${escapeHtml(fp.detectedRuleIds.join(', '))}]</li>`
            )
            .join('')}</ul>`;

    const fnSection =
      report.falseNegativesList.length === 0
        ? '<p class="ok">Nenhum Falso Negativo (FN) detectado nesta execução.</p>'
        : `<ul>${report.falseNegativesList
            .map(
              (fn) =>
                `<li><strong>${escapeHtml(fn.caseId)}</strong> (${escapeHtml(fn.category)}): CWE esperada ${escapeHtml(fn.expectedCwe)}</li>`
            )
            .join('')}</ul>`;

    return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>WinHood Independent Precision Benchmark Report — ${escapeHtml(report.reportId)}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1120px; color: #0f172a; background: #f8fafc; line-height: 1.5; }
    h1, h2 { color: #0f172a; }
    .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1.25rem; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 0.75rem; }
    .kpi { background: #f1f5f9; padding: 0.75rem 1rem; border-radius: 6px; }
    .kpi strong { display: block; font-size: 1.25rem; }
    .notice { background: #fffbeb; border-left: 4px solid #d97706; padding: 0.75rem 1rem; margin: 1rem 0; }
    .ok { color: #166534; font-weight: 600; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { border: 1px solid #cbd5e1; padding: 0.5rem 0.65rem; text-align: left; }
    th { background: #e2e8f0; }
    code { background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 4px; font-size: 0.85em; }
  </style>
</head>
<body>
  <h1>WinHood — Relatório Independente de Precisão de Analisadores</h1>
  <div class="card">
    <p><strong>Report ID:</strong> <code>${escapeHtml(report.reportId)}</code> | <strong>Engine:</strong> <code>${escapeHtml(report.engineVersion)}</code> | <strong>Catalog:</strong> <code>${escapeHtml(report.ruleCatalogVersion)}</code></p>
    <p><strong>Gerado em:</strong> ${escapeHtml(report.generatedAt)} | <strong>Integridade do Corpus:</strong> ${report.corpusIntegrityVerified ? 'VERIFIED' : 'TAMPERED'}</p>
    <p><strong>Corpus SHA-256:</strong> <code>${escapeHtml(report.corpusSha256)}</code><br/><strong>Report SHA-256:</strong> <code>${escapeHtml(report.reportSha256)}</code></p>
    <div class="notice">${escapeHtml(report.realVsSyntheticDisclosure)}</div>
    <div class="kpis">
      <div class="kpi"><span>Precision</span><strong>${escapeHtml(formatMetricPct(report.summary.precision))}</strong></div>
      <div class="kpi"><span>Recall</span><strong>${escapeHtml(formatMetricPct(report.summary.recall))}</strong></div>
      <div class="kpi"><span>F1-Score</span><strong>${escapeHtml(formatMetricPct(report.summary.f1Score))}</strong></div>
      <div class="kpi"><span>Accuracy</span><strong>${escapeHtml(formatMetricPct(report.summary.accuracy))}</strong></div>
      <div class="kpi"><span>TP / FP / TN / FN</span><strong>${report.summary.tp} / ${report.summary.fp} / ${report.summary.tn} / ${report.summary.fn}</strong></div>
    </div>
  </div>
  <div class="card">
    <h2>Separação Estrita por Proveniência (Real vs Adaptado vs Sintético)</h2>
    <table>
      <thead><tr><th>Proveniência</th><th>Casos</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Precision</th><th>Recall</th><th>F1</th><th>Accuracy</th></tr></thead>
      <tbody>${provenanceRows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Métricas por Categoria</h2>
    <table>
      <thead><tr><th>Categoria</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Precision</th><th>Recall</th><th>F1</th><th>Accuracy</th></tr></thead>
      <tbody>${categoryRows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Detalhamento por Regra</h2>
    <table>
      <thead><tr><th>Rule ID</th><th>TP</th><th>FP</th><th>Precision</th><th>Casos</th></tr></thead>
      <tbody>${ruleRows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Falsos Positivos (FP) e Falsos Negativos (FN)</h2>
    <h3>Falsos Positivos</h3>${fpSection}
    <h3>Falsos Negativos</h3>${fnSection}
  </div>
  <div class="card">
    <h2>Limitações Conhecidas</h2>
    <ul>${report.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
  </div>
</body>
</html>`;
  }
}
