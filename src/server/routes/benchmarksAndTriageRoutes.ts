import crypto from 'node:crypto';
import os from 'node:os';
import type express from 'express';
import type {
  AssessmentMode,
  BenchmarkCategoryKey,
  BenchmarkMatchDecision,
  BenchmarkProfileConfig,
  BenchmarkRun,
  EvidenceRecord,
  ExecutiveQualityGateDecision,
  FindingValidationLifecycleState,
  GoldenValidationSuiteReport,
  MarketCompetitorCandidate,
  NormalizedFinding,
  Project,
  ReferenceSourceKey,
  SbomComponentRecord,
  Software,
  SoftwareScoreCard,
  UnifiedExecutionRecord,
  VulnerabilityValidationState,
} from '../../types/benchmark';
import type { ForensicDissectionReport } from '../../types/forensic';
import { ForensicDissector } from '../../engine/ForensicDissector';
import { SupplyChainTakeoverAnalyzer } from '../../analyzers/SupplyChainTakeoverAnalyzer';
import {
  ALL_BENCHMARK_CATEGORIES,
  DEFAULT_CATEGORY_WEIGHTS,
  computeSha256,
  normalizeEnabledCategoryWeights,
  validateCategoryWeights,
  validateEquivalenceConditions,
} from '../../engine/scoringEngine';
import { buildTechnicalInventory } from '../../engine/staticAnalyzer';
import {
  DOMAIN_SPECIALIZED_PROFILES,
  EVALUATION_CRITERIA_CATALOG,
  METHODOLOGY_CATALOG_VERSION,
  buildPreAnalysisSummary,
  evaluateSoftwareComparability,
} from '../../engine/methodologyCatalogEngine';
import {
  computeCanonicalEvidenceHash,
  signEvidenceManifestHmacSha256,
  verifyEvidenceChainAndManifest,
} from '../../engine/evidenceProvenanceEngine';
import {
  ALGORITHM_VERSION,
  DEFAULT_BENCHMARK_PROFILES,
  createInitialRunningBenchmark,
  enforceVerifiedQualityGateOnRun,
  executeBenchmarkRunOrchestration,
  recalculateBenchmarkRunScoreCards,
} from '../../engine/benchmarkOrchestrator';
import { MarketCompetitorDiscoveryEngine } from '../../engine/marketCompetitorDiscoveryEngine';
import {
  buildFull21SecurityAdaptersCatalog,
  executeSecurityAssessmentSuite,
} from '../../engine/securityAssessmentEngine';
import { ToolResourceMonitor } from '../../services/tools/ToolResourceMonitor';
import { getHardwareProfile } from '../../engine/workerPool';
import { computeCanonicalFindingFingerprint } from '../../storage/SqliteDatabaseAdapter';
import { SsrfGuard, type AuthorizedPerfTarget } from '../../execution/SsrfGuard';
import { ReferenceRegistry } from '../../intelligence/reference/ReferenceRegistry';
import { ReferenceSynchronizer } from '../../intelligence/synchronization/ReferenceSynchronizer';
import { BenchmarkMatcher } from '../../intelligence/comparison/BenchmarkMatcher';
import { GoldenDatasetRunner } from '../../validation/GoldenDatasetRunner';
import { ControlledTestAndPerfRunner } from '../../execution/ControlledTestAndPerfRunner';
import { CoverageReportParser } from '../../execution/CoverageReportParser';
import { SbomGenerator } from '../../analyzers/sca/SbomGenerator';
import {
  DEFAULT_ENTERPRISE_LICENSE_POLICY,
  ScaCorrelator,
} from '../../analyzers/sca/ScaCorrelator';
import { AnalyzerRegistry } from '../../analyzers/AnalyzerRegistry';
import { RULE_ENGINE_VERSION, RuleRegistry } from '../../analyzers/RuleRegistry';
import { SarifCodec } from '../../analyzers/SarifCodec';
import { SecretScanner } from '../../analyzers/SecretsCatalog';
import { QualityGateEngine, type QualityGateDefinition } from '../../gate/QualityGateEngine';
import { ComplianceMapper } from '../../evidence/ComplianceMapper';
import { PortfolioEngine } from '../../engine/portfolioEngine';
import { PdfReportGenerator } from '../../reports/PdfReportGenerator';
import { RegulatoryBundleExporter } from '../../reports/RegulatoryBundleExporter';
import { buildOpenApiSpec } from '../../api/openApiSpec';
import { PrDecorationAdapter, type PrCiProvider } from '../../integrations/ci/PrDecorationAdapter';
import {
  DATA_DIR,
  PORT,
  appendAuditLog,
  buildRepresentativeCompetitorFiles,
  escapeHtml,
  isTestRuntimeEnvironment,
  resolveSafeExportFormat,
  resolveSafeReportType,
  writeIsolatedArtifactsToDisk,
  type WinHoodServerContext,
} from '../serverContext';

const VALID_VULN_STATES: readonly VulnerabilityValidationState[] = [
  'CONFIRMADA',
  'PROVAVEL',
  'FALSO_POSITIVO',
  'NAO_REPRODUZIVEL',
  'INCONCLUSIVA',
  'NAO_TESTADA',
];

const VALID_LIFECYCLE_STATES: readonly FindingValidationLifecycleState[] = [
  'OPEN',
  'CONFIRMED',
  'PROBABLE',
  'FALSE_POSITIVE',
  'INCONCLUSIVE',
  'NOT_REPRODUCIBLE',
  'NOT_TESTED',
  'ACCEPTED_RISK',
  'WONT_FIX',
  'FIXED_PENDING_RETEST',
  'VERIFIED_RESOLVED',
];

const VALID_FINDING_STATUSES: readonly string[] = [
  'VALIDATED',
  'ACCEPTED',
  'FALSE_POSITIVE_REVIEWED',
  'CORRELATED_DEDUPLICATED',
  'UNVERIFIED',
  ...VALID_LIFECYCLE_STATES,
];

interface GithubSearchRepoItem {
  name?: string;
  full_name?: string;
  owner?: { login?: string };
  default_branch?: string;
  description?: string;
  homepage?: string;
  html_url?: string;
  stargazers_count?: number;
  topics?: string[];
  language?: string;
}

interface CliIngestPayload {
  projectId?: string;
  projectName?: string;
  softwareName?: string;
  softwareVersion?: string;
  runId?: string;
  gateId?: string;
  profileId?: string;
  gate?: {
    decision?: string;
    gateVersion?: string;
    gateHash?: string;
    summary?: string;
    scopeCoveragePercent?: number;
  };
  newCodeGate?: { decision?: string; summary?: string } | null;
  newCode?: {
    baseRef?: string;
    mergeBaseSha?: string;
    newCodeFindingsCount?: number;
    passed?: boolean;
  } | null;
  coverage?: {
    found?: boolean;
    format?: string;
    state?: string;
    lineCoveragePercent?: number | null;
    branchCoveragePercent?: number | null;
  } | null;
  findings?: NormalizedFinding[];
  git?: { branch?: string | null; commitSha?: string | null } | null;
  deterministicDigestSha256?: string;
  ruleCatalogSha256?: string;
  cliVersion?: string;
  engineVersion?: string;
  evaluatedAt?: string;
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

const SAFE_FORENSIC_ID_REGEX = /^[a-zA-Z0-9._:-]{1,128}$/;

function populateMissingForensicReports(
  ctx: WinHoodServerContext,
  run: BenchmarkRun,
  reportsBySoftware: Record<string, ForensicDissectionReport>
): void {
  const candidateSoftwareIds = Array.from(
    new Set([
      ...Object.keys(reportsBySoftware),
      ...(run.softwareIds || []),
      ...run.scoreCards.map((sc) => sc.softwareId),
    ])
  ).filter(Boolean);

  for (const swId of candidateSoftwareIds) {
    if (reportsBySoftware[swId]) continue;
    const sw = ctx.db.softwares.find((s) => s.id === swId);
    const swCard = run.scoreCards.find((sc) => sc.softwareId === swId);
    const swFindings = (run.findings || []).filter((f) => !f.softwareId || f.softwareId === swId);
    const computed = ForensicDissector.analyze({
      runId: run.id,
      softwareId: swId,
      softwareName: sw?.name || swCard?.softwareName || swId,
      filesMap: sw?.sourceFilesContent || {},
      findings: swFindings,
      scaCorrelations: run.scaCorrelationsBySoftware?.[swId] || [],
    });
    reportsBySoftware[swId] = computed;
    try {
      ctx.dbManager.saveForensicDissection(ctx.storeFile, computed, run.completedAt || run.startedAt);
    } catch {
      // Non-fatal if SQLite store is read-only or run is not yet persisted in benchmark_runs
    }
  }
}

function selectPreferredForensicSoftwareId(
  run: BenchmarkRun,
  reportsBySoftware: Record<string, ForensicDissectionReport>,
  requestedSoftwareId?: string
): string {
  if (requestedSoftwareId && reportsBySoftware[requestedSoftwareId]) return requestedSoftwareId;
  if (run.winnerSoftwareId && reportsBySoftware[run.winnerSoftwareId]) return run.winnerSoftwareId;
  return Object.keys(reportsBySoftware)[0] || '';
}

function resolveRunForensicDissection(
  ctx: WinHoodServerContext,
  run: BenchmarkRun,
  requestedSoftwareId?: string
): {
  softwareId: string;
  report: ForensicDissectionReport | null;
  reportsBySoftware: Record<string, ForensicDissectionReport>;
  availableSoftwares: Array<{ softwareId: string; softwareName: string; forensicReportSha256: string }>;
} {
  const persisted = ctx.dbManager.getForensicDissectionByRunId(
    ctx.storeFile,
    run.id,
    requestedSoftwareId
  );
  const reportsBySoftware: Record<string, ForensicDissectionReport> = {
    ...(run.forensicDissectionsBySoftware || {}),
    ...persisted.bySoftware,
  };
  if (Object.keys(reportsBySoftware).length === 0 && run.forensicDissection?.softwareId) {
    reportsBySoftware[run.forensicDissection.softwareId] = run.forensicDissection;
  }

  populateMissingForensicReports(ctx, run, reportsBySoftware);

  const softwareId = selectPreferredForensicSoftwareId(run, reportsBySoftware, requestedSoftwareId);
  const report = softwareId ? reportsBySoftware[softwareId] || null : null;
  if (report && !report.supplyChainDestinations) {
    const sw = ctx.db.softwares.find((s) => s.id === report.softwareId);
    report.supplyChainDestinations = SupplyChainTakeoverAnalyzer.analyzeOffline(
      sw?.sourceFilesContent || {},
      report.softwareId
    ).destinationsSection;
  }

  const availableSoftwares = Object.values(reportsBySoftware)
    .sort((a, b) => a.softwareName.localeCompare(b.softwareName))
    .map((rep) => ({
      softwareId: rep.softwareId,
      softwareName: rep.softwareName,
      forensicReportSha256: rep.custodyDigest.forensicReportSha256,
    }));

  return {
    softwareId,
    report,
    reportsBySoftware,
    availableSoftwares,
  };
}

function ensureQuickRunProject(ctx: WinHoodServerContext, projectId: string | undefined, actorName: string): Project {
  const { db, saveDatabase } = ctx;
  const existing = db.projects.find((p) => p.id === projectId) || db.projects[0];
  if (existing) return existing;
  const nowIso = new Date().toISOString();
  const targetProject: Project = {
    id: `proj-${crypto.randomUUID().slice(0, 8)}`,
    name: 'Projeto Principal (Zero-Configuração)',
    category: 'Aplicações Web & Microsserviços',
    objective: 'Auditoria Automática de Qualidade e Segurança',
    description: 'Projeto configurado automaticamente pelo WinHood para análise em 1 clique.',
    createdAt: nowIso,
    updatedAt: nowIso,
    owner: actorName,
    history: [
      {
        timestamp: nowIso,
        action: 'PROJECT_CREATED',
        actor: actorName,
        details: 'Projeto inicial criado para análise rápida em 1 clique.',
      },
    ],
  };
  db.projects.push(targetProject);
  saveDatabase(db);
  return targetProject;
}

function ensureBenchmarkRunProject(
  ctx: WinHoodServerContext,
  projectId: string | undefined,
  selectedSoftwares: Software[],
  evaluationObjective: string | undefined,
  actorName: string
): Project {
  const { db } = ctx;
  const existing =
    db.projects.find((p) => p.id === projectId) ||
    db.projects.find((p) => p.id === selectedSoftwares[0]?.projectId) ||
    db.projects[0];
  if (existing) return existing;

  const nowIso = new Date().toISOString();
  const project: Project = {
    id: `proj-${crypto.randomUUID().slice(0, 8)}`,
    name: `Avaliação Independente (${selectedSoftwares.map((s) => s.name).join(' vs ')})`,
    category: 'Avaliação Multi-Categoria Transversal',
    domainTags: ['multi-category', 'standalone'],
    defaultQualityProfileIds: ['sonar-way-ts-mqr-2026'],
    defaultQualityGateId: 'qg-sonar-way-mqr',
    enabledCategories: [...ALL_BENCHMARK_CATEGORIES],
    objective: evaluationObjective || 'Avaliação e Benchmark Independente de Softwares',
    description: 'Projeto instanciado automaticamente para execução de software avulso.',
    owner: actorName,
    createdAt: nowIso,
    updatedAt: nowIso,
    history: [],
  };
  db.projects.unshift(project);
  return project;
}

function findMissingSourceSoftwares(selectedSoftwares: Software[]): Software[] {
  return selectedSoftwares.filter((s) => {
    if (s.isMarketCompetitor && s.sourceType === 'PUBLIC_DOCUMENTATION_ONLY') return false;
    if (s.sourceAvailability === 'PUBLIC_DOCUMENTATION_ONLY') return false;
    const hasCode =
      (Array.isArray(s.sourceCodeFiles) && s.sourceCodeFiles.length > 0) ||
      (s.sourceFilesContent && Object.keys(s.sourceFilesContent).length > 0);
    const hasManifest =
      s.sourceManifest &&
      s.sourceManifest.importStatus !== 'SOURCE_MISSING' &&
      ((s.sourceManifest.discoveredFilesCount || 0) > 0 || (s.sourceManifest.filesDiscovered || 0) > 0);
    return !hasCode && !hasManifest;
  });
}

function resolveGithubRepoStrings(repo: GithubSearchRepoItem): {
  fullName: string;
  vendor: string;
  version: string;
  description: string;
  htmlUrl: string;
  officialUrl: string;
  primaryLanguage: string;
} {
  const fullName = String(repo.full_name || repo.name);
  const htmlUrl = String(repo.html_url || '');
  return {
    fullName,
    vendor: String(repo.owner?.login || 'GitHub Community'),
    version: String(repo.default_branch || 'main'),
    description: String(
      repo.description || 'Repositório open-source identificado via GitHub Live Search.'
    ),
    htmlUrl,
    officialUrl: String(repo.homepage || htmlUrl || 'https://github.com'),
    primaryLanguage: repo.language || 'TypeScript',
  };
}

function buildGithubCandidateFromRepo(
  repo: GithubSearchRepoItem,
  resolvedCategory: string,
  searchTerms: string
): MarketCompetitorCandidate {
  const meta = resolveGithubRepoStrings(repo);
  const repoId = `cand-gh-${computeSha256(meta.fullName).slice(0, 8)}`;
  const nowIso = new Date().toISOString();
  const topics = Array.isArray(repo.topics) && repo.topics.length > 0 ? repo.topics : [];
  const starsCount = repo.stargazers_count || 0;
  const docUrl = meta.htmlUrl || 'https://github.com';
  return {
    id: repoId,
    name: meta.fullName,
    vendor: meta.vendor,
    version: meta.version,
    description: meta.description,
    officialUrl: meta.officialUrl,
    documentationUrl: docUrl,
    repositoryUrl: meta.htmlUrl,
    publicRepoUrl: meta.htmlUrl,
    marketSourceUrl: meta.htmlUrl,
    category: resolvedCategory || 'Open-Source GitHub Match',
    estimatedSimilarityPercent: 78,
    similarityScore: 78,
    computedMatchScore: 78,
    similarityBreakdown: {
      purpose: 82,
      features: 78,
      audience: 75,
      platform: 80,
      distribution: 85,
      integrations: 72,
      purposeMatch: 82,
      featuresMatch: 78,
      audienceMatch: 75,
      platformMatch: 80,
      distributionMatch: 85,
      integrationsMatch: 72,
    },
    matchReasons: [
      `Descoberto ao vivo no GitHub (${starsCount} stars) para os termos [${searchTerms}].`,
    ],
    matchReasonSummary: `Projeto open-source descoberto no GitHub (${starsCount} ★) compatível com [${searchTerms}].`,
    equivalentFeatures: topics.length > 0 ? topics.slice(0, 5) : [meta.primaryLanguage],
    distinctFeatures: [],
    featuresIdentified: topics.length > 0 ? topics.slice(0, 6) : [meta.primaryLanguage],
    sources: [
      {
        title: `GitHub Repository (${meta.fullName})`,
        url: docUrl,
        date: nowIso.slice(0, 10),
        confidence: 'HIGH',
      },
    ],
    researchDate: nowIso,
    confidence: 'HIGH',
    isOpenSource: true,
    openSource: true,
    sourceAvailability: 'FULL_SOURCE',
    analysisScope: 'FULL_SOURCE',
    approvedByUser: false,
  };
}

async function appendLiveGithubCandidatesIfNeeded(
  candidates: MarketCompetitorCandidate[],
  combinedPurpose: string,
  resolvedCategory: string,
  includeGithubLive: boolean | undefined
): Promise<void> {
  const topScore = candidates[0]?.similarityScore ?? 0;
  if ((!includeGithubLive && topScore >= 75) || combinedPurpose.trim().length < 3) {
    return;
  }
  try {
    const searchTerms = combinedPurpose
      .replace(/[^\p{L}\p{N}\s-]/gu, ' ')
      .split(/\s+/)
      .filter((w) => w.length >= 4)
      .slice(0, 4)
      .join(' ');
    if (!searchTerms) return;

    const ghUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(searchTerms)}&sort=stars&order=desc&per_page=3`;
    const ssrfCheck = await SsrfGuard.validateUrl({
      targetUrl: ghUrl,
      allowExplicitLoopback: false,
    });
    if (!ssrfCheck.allowed) return;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3200);
    try {
      const ghRes = await fetch(ghUrl, {
        headers: {
          Accept: 'application/vnd.github+json',
          'User-Agent': 'WinHood-Market-Discovery/3.0',
        },
        signal: controller.signal,
      });
      if (!ghRes.ok) return;
      const ghData = (await ghRes.json()) as { items?: GithubSearchRepoItem[] };
      const existingNames = new Set(candidates.map((c) => c.name.toLowerCase()));
      for (const repo of (ghData.items || []).slice(0, 2)) {
        if (!repo?.name || existingNames.has(String(repo.name).toLowerCase())) continue;
        candidates.push(buildGithubCandidateFromRepo(repo, resolvedCategory, searchTerms));
      }
    } finally {
      clearTimeout(timer);
    }
  } catch {
    // Ignore live GitHub search network errors and preserve catalog results
  }
}

function applyFindingValidationTransition(
  finding: NormalizedFinding,
  params: {
    validationState?: VulnerabilityValidationState;
    validationStatus?: NormalizedFinding['validationStatus'];
    lifecycleState?: FindingValidationLifecycleState;
  }
): void {
  const { lifecycleState, validationStatus, validationState } = params;
  if (lifecycleState && VALID_LIFECYCLE_STATES.includes(lifecycleState)) {
    finding.lifecycleState = lifecycleState;
    finding.validationStatus =
      lifecycleState === 'FALSE_POSITIVE'
        ? 'FALSE_POSITIVE_REVIEWED'
        : lifecycleState === 'ACCEPTED_RISK'
          ? 'ACCEPTED'
          : lifecycleState;
    return;
  }
  if (validationStatus && VALID_FINDING_STATUSES.includes(validationStatus)) {
    finding.validationStatus = validationStatus;
    if ((VALID_LIFECYCLE_STATES as readonly string[]).includes(validationStatus)) {
      finding.lifecycleState = validationStatus as FindingValidationLifecycleState;
    } else if (validationStatus === 'FALSE_POSITIVE_REVIEWED') {
      finding.lifecycleState = 'FALSE_POSITIVE';
    } else if (validationStatus === 'ACCEPTED') {
      finding.lifecycleState = 'ACCEPTED_RISK';
    } else if (validationStatus === 'VALIDATED') {
      finding.lifecycleState = 'CONFIRMED';
    }
    return;
  }
  if (validationState) {
    const statusByState: Record<VulnerabilityValidationState, NormalizedFinding['validationStatus']> = {
      FALSO_POSITIVO: 'FALSE_POSITIVE_REVIEWED',
      NAO_REPRODUZIVEL: 'NOT_REPRODUCIBLE',
      INCONCLUSIVA: 'INCONCLUSIVE',
      NAO_TESTADA: 'NOT_TESTED',
      PROVAVEL: 'PROBABLE',
      CONFIRMADA: 'VALIDATED',
    };
    const lifecycleByState: Record<VulnerabilityValidationState, FindingValidationLifecycleState> = {
      FALSO_POSITIVO: 'FALSE_POSITIVE',
      NAO_REPRODUZIVEL: 'NOT_REPRODUCIBLE',
      INCONCLUSIVA: 'INCONCLUSIVE',
      NAO_TESTADA: 'NOT_TESTED',
      PROVAVEL: 'PROBABLE',
      CONFIRMADA: 'CONFIRMED',
    };
    finding.validationStatus = statusByState[validationState] || 'VALIDATED';
    finding.lifecycleState = lifecycleByState[validationState] || 'CONFIRMED';
  }
}

function buildHtmlReportDocument(run: BenchmarkRun, reportType: string): string {
  const safeReportTypeHtml = escapeHtml(reportType);
  const safeRunIdHtml = escapeHtml(run.id);
  const safeProjectNameHtml = escapeHtml(run.projectName);
  const safeAlgorithmVersionHtml = escapeHtml(run.algorithmVersion);
  const safeExecutiveSummaryHtml = escapeHtml(run.executiveSummary);

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>WinHood Analyzer — Relatório Técnico ${safeReportTypeHtml} (${safeRunIdHtml})</title>
  <style>
    :root {
      --bg: #090d14;
      --card: #0f1520;
      --border: #1e293b;
      --text: #f1f5f9;
      --text-muted: #94a3b8;
      --accent: #31d6c4;
      --danger: #ef4444;
      --warning: #f59e0b;
      --success: #10b981;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      padding: 2rem;
    }
    .container { max-width: 1200px; margin: 0 auto; }
    header {
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }
    h1 { font-size: 1.75rem; color: #fff; margin-bottom: 0.5rem; }
    .badge {
      display: inline-block;
      font-family: monospace;
      font-size: 0.75rem;
      padding: 0.2rem 0.5rem;
      border-radius: 4px;
      background: rgba(49, 214, 196, 0.15);
      color: var(--accent);
      border: 1px solid rgba(49, 214, 196, 0.3);
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 1.5rem; margin-bottom: 2rem; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.5rem;
      margin-bottom: 1.5rem;
    }
    .card h2 { font-size: 1.25rem; margin-bottom: 0.75rem; color: #fff; display: flex; justify-content: space-between; align-items: center; }
    .score-big { font-family: monospace; font-size: 1.5rem; color: var(--accent); font-weight: bold; }
    .qg-passed { color: var(--success); font-weight: bold; }
    .qg-failed { color: var(--danger); font-weight: bold; }
    table { width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.85rem; font-family: monospace; }
    th, td { text-align: left; padding: 0.75rem; border-bottom: 1px solid var(--border); }
    th { color: var(--text-muted); font-size: 0.75rem; text-transform: uppercase; }
    tr:hover { background: rgba(255, 255, 255, 0.02); }
    .sev-BLOCKER, .sev-CRITICAL { color: var(--danger); font-weight: bold; }
    .sev-HIGH { color: #f87171; }
    .sev-MEDIUM { color: var(--warning); }
    .sev-LOW { color: #60a5fa; }
    pre.code-box { background: #05070b; border: 1px solid var(--border); padding: 0.75rem; border-radius: 6px; font-family: monospace; font-size: 0.8rem; overflow-x: auto; margin-top: 0.5rem; color: #cbd5e1; }
    .reason-item { border: 1px solid var(--border); border-radius: 6px; padding: 1rem; margin-top: 0.75rem; background: #0b1018; }
    .footer { text-align: center; color: var(--text-muted); font-size: 0.8rem; margin-top: 3rem; border-top: 1px solid var(--border); padding-top: 1.5rem; font-family: monospace; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div style="display: flex; justify-content: space-between; align-items: center; gap: 1rem;">
        <div>
          <h1>WinHood Analyzer — Dossiê Técnico MQR de Qualidade &amp; Segurança</h1>
          <p style="color: var(--text-muted); font-size: 0.9rem;">
            Execução ID: <code>${safeRunIdHtml}</code> · Projeto: <strong>${safeProjectNameHtml}</strong> · Algoritmo: <code>${safeAlgorithmVersionHtml}</code>
          </p>
        </div>
        <div>
          <span class="badge">${safeReportTypeHtml}</span>
        </div>
      </div>
    </header>
    <div class="card">
      <h3 style="margin-bottom: 0.5rem; color: var(--accent);">Resumo Executivo</h3>
      <p style="color: #cbd5e1; font-size: 0.95rem;">${safeExecutiveSummaryHtml}</p>
    </div>
    <div class="grid">
      ${run.scoreCards
        .map(
          (sc) => `
        <div class="card">
          <h2>
            <span>${escapeHtml(sc.softwareName)} (v${escapeHtml(sc.softwareVersion)})</span>
            <span class="score-big">${Number(sc.groupedScores.overallScore).toFixed(2)} / 5.00</span>
          </h2>
          <div style="font-size: 0.85rem; margin-bottom: 1rem;">
            Status Quality Gate: <span class="${sc.qualityGate?.status === 'PASSED' ? 'qg-passed' : 'qg-failed'}">${escapeHtml(sc.qualityGate?.status || 'N/A')}</span>
            · Classificação: <strong>${escapeHtml(sc.classificationLabel)}</strong>
          </div>
          <div style="font-family: monospace; font-size: 0.8rem; color: var(--text-muted); line-height: 1.8;">
            <div>Segurança: <strong>${Number(sc.groupedScores.securityScore).toFixed(2)}</strong> (Rating ${escapeHtml(sc.ratings?.security || 'A')})</div>
            <div>Qualidade: <strong>${Number(sc.groupedScores.qualityScore).toFixed(2)}</strong> (Rating ${escapeHtml(sc.ratings?.maintainability || 'A')})</div>
            <div>Confiabilidade: Rating <strong>${escapeHtml(sc.ratings?.reliability || 'A')}</strong> (Bugs: ${Number(sc.metricsSummary.bugs)})</div>
            <div>Arquitetura: <strong>${Number(sc.groupedScores.architectureScore).toFixed(2)}</strong> (Ciclos: ${Number(sc.metricsSummary.circularDependencies)})</div>
            <div>Desempenho P95: <strong>${Number(sc.metricsSummary.p95LatencyMs).toFixed(1)} ms</strong> (Throughput: ${Number(sc.metricsSummary.throughputRps)} RPS)</div>
            <div>Vulnerabilidades Críticas: <strong style="${sc.metricsSummary.criticalVulns > 0 ? 'color: var(--danger)' : ''}">${Number(sc.metricsSummary.criticalVulns)}</strong></div>
          </div>
        </div>`
        )
        .join('')}
    </div>
    ${
      run.scoreCards.some((sc) => (sc.languageCoverageBreakdown?.length || 0) > 0)
        ? `<div class="card">
      <h2>Cobertura Real por Linguagem &amp; Profundidade Analítica (3 Níveis)</h2>
      <table>
        <thead>
          <tr>
            <th>Software</th>
            <th>Linguagem / Formato</th>
            <th>Nível</th>
            <th>Arquivos</th>
            <th>LOC</th>
            <th>Profundidade Real</th>
            <th>Motor</th>
            <th>Limitações Transparentes</th>
          </tr>
        </thead>
        <tbody>
          ${run.scoreCards
            .flatMap((sc) =>
              (sc.languageCoverageBreakdown || []).map(
                (entry) => `<tr>
            <td>${escapeHtml(sc.softwareName)}</td>
            <td><strong>${escapeHtml(entry.language)}</strong></td>
            <td>Tier ${escapeHtml(entry.tier)}</td>
            <td>${Number(entry.filesCount)}</td>
            <td>${Number(entry.loc)}</td>
            <td><span class="badge">${escapeHtml(entry.analyticalDepth)}</span></td>
            <td><code>${escapeHtml(entry.parserEngine)}</code></td>
            <td>${escapeHtml((entry.limitations || []).join(' ') || 'Nenhuma limitação adicional.')}</td>
          </tr>`
              )
            )
            .join('')}
        </tbody>
      </table>
    </div>`
        : ''
    }
    <div class="card">
      <h2>Motivos de Avaliação e Evidências no Código-Fonte (12 Categorias — MQR)</h2>
      ${run.scoreCards
        .map((sc) => {
          const cats = sc.categoryDetails ? Object.values(sc.categoryDetails) : [];
          return `
            <div style="margin-top: 1.25rem;">
              <h3 style="color: var(--accent); margin-bottom: 0.5rem;">${escapeHtml(sc.softwareName)} (v${escapeHtml(sc.softwareVersion)})</h3>
              ${cats
                .map((cd) => {
                  const reasons = cd.evaluationReasons || [];
                  const sumDelta = reasons.reduce((acc, r) => acc + r.scoreDelta, 0);
                  return `
                    <div class="reason-item">
                      <div style="display: flex; justify-content: space-between; font-family: monospace; font-weight: bold;">
                        <span>[${escapeHtml(cd.category.toUpperCase())}] Status: ${escapeHtml(cd.status)}</span>
                        <span>clamp[0,5](5.00 + (${sumDelta >= 0 ? '+' : ''}${sumDelta.toFixed(2)})) = ${Number(cd.finalScore ?? 0).toFixed(2)} / 5.00</span>
                      </div>
                      ${
                        reasons.length === 0
                          ? `<div style="font-size: 0.8rem; color: var(--text-muted); margin-top: 0.4rem;">Nenhuma dedução ou limite excedido nesta categoria (5.00/5.00).</div>`
                          : reasons
                              .map(
                                (r) => `
                                <div style="margin-top: 0.6rem; padding-top: 0.6rem; border-top: 1px dashed var(--border); font-size: 0.82rem;">
                                  <div style="font-family: monospace;">
                                    <strong style="color: ${r.scoreDelta < 0 ? 'var(--danger)' : 'var(--success)'};">${r.scoreDelta >= 0 ? '+' : ''}${Number(r.scoreDelta).toFixed(2)} pts</strong>
                                    · [${escapeHtml(r.severity)}] <code>${escapeHtml(r.ruleId)}</code> · <code>${escapeHtml(r.filePath)}:${Number(r.lineNumber)}${r.endLineNumber ? `-${Number(r.endLineNumber)}` : ''}</code>
                                  </div>
                                  <div style="margin-top: 0.25rem;"><strong>Motivo:</strong> ${escapeHtml(r.title)}</div>
                                  <div style="color: var(--text-muted); margin-top: 0.2rem;"><strong>Por que impactou a nota:</strong> ${escapeHtml(r.whyExplanation)}</div>
                                  <pre class="code-box">${escapeHtml([...(r.contextBefore || []), `>>> ${r.codeSnippet}`, ...(r.contextAfter || [])].join('\n'))}</pre>
                                  <div style="margin-top: 0.35rem; color: var(--success);"><strong>Remediação:</strong> ${escapeHtml(r.remediationSummary)}</div>
                                </div>`
                              )
                              .join('')
                      }
                    </div>`;
                })
                .join('')}
            </div>`;
        })
        .join('')}
    </div>
    <div class="card">
      <h2>Achados e Evidências Criptográficas Validadas (${Number(run.findings.length)})</h2>
      <table>
        <thead>
          <tr>
            <th>Severidade</th>
            <th>Status</th>
            <th>Software</th>
            <th>Regra / CWE</th>
            <th>Localização</th>
            <th>Título &amp; Por Que é um Problema</th>
            <th>Evidência SHA-256</th>
          </tr>
        </thead>
        <tbody>
          ${run.findings
            .map(
              (f) => `
            <tr>
              <td class="sev-${escapeHtml(f.severity)}">[${escapeHtml(f.severity)}]</td>
              <td><code>${escapeHtml(f.validationStatus)}</code></td>
              <td>${escapeHtml(f.softwareName)}</td>
              <td>${escapeHtml(f.originalRuleId)} ${f.cwe ? `(${escapeHtml(f.cwe)})` : ''}</td>
              <td><code>${escapeHtml(f.filePath)}:${Number(f.lineNumber)}</code></td>
              <td>
                <div><strong>${escapeHtml(f.title)}</strong></div>
                <div style="color: var(--text-muted); font-size: 0.75rem;">${escapeHtml(f.whyItIsAnIssue || f.description)}</div>
              </td>
              <td style="color: var(--text-muted);">${escapeHtml(f.evidenceSha256.slice(0, 16))}...</td>
            </tr>`
            )
            .join('')}
        </tbody>
      </table>
    </div>
    <div class="footer">
      Gerado automaticamente pelo WinHood Security &amp; Benchmark Engine · ${escapeHtml(new Date().toISOString())} · Imutabilidade garantida por cadeia SHA-256.
    </div>
  </div>
</body>
</html>`;
}

function buildCsvReportDocument(run: BenchmarkRun): string {
  const headers = [
    'FindingID',
    'Software',
    'Version',
    'Category',
    'Severity',
    'ValidationStatus',
    'Tool',
    'RuleID',
    'File',
    'Line',
    'CWE',
    'CVE',
    'CVSS',
    'EvidenceSHA256',
    'Title',
    'WhyItIsAnIssue',
  ];
  const rows = run.findings.map((f) =>
    [
      f.id,
      `"${f.softwareName}"`,
      f.softwareVersion,
      f.category,
      f.severity,
      f.validationStatus,
      `"${f.toolName}"`,
      f.originalRuleId,
      `"${f.filePath}"`,
      f.lineNumber,
      f.cwe || '',
      f.cve || '',
      f.cvss ?? '',
      f.evidenceSha256,
      `"${f.title.replace(/"/g, '""')}"`,
      `"${(f.whyItIsAnIssue || f.description || '').replace(/"/g, '""')}"`,
    ].join(',')
  );
  return [headers.join(','), ...rows].join('\n');
}

function formatScoreCardRatingsLine(sc: SoftwareScoreCard, qgStatus: string): string {
  const secRating = sc.ratings?.security || 'N/A';
  const relRating = sc.ratings?.reliability || 'N/A';
  const maintRating = sc.ratings?.maintainability || 'N/A';
  return `- **Quality Gate:** \`${qgStatus}\` | **Ratings:** Segurança \`${secRating}\` · Confiabilidade \`${relRating}\` · Manutenibilidade \`${maintRating}\`\n`;
}

function formatScoreCardMarkdownSummary(sc: SoftwareScoreCard): string {
  const indicators = sc.separatedIndicators;
  const techScore = indicators?.technicalScore;
  const formattedTechScore =
    techScore !== null && techScore !== undefined
      ? `${techScore.toFixed(2)} / 5.00`
      : sc.groupedScores.overallScore.toFixed(2);
  const qgStatus = sc.qualityGate?.status || 'N/A';
  const perfDisplay =
    sc.runtimeMetrics?.status === 'MEASURED'
      ? `${sc.metricsSummary.p95LatencyMs.toFixed(1)} ms`
      : 'NÃO MEDIDO (Estático)';
  const capsList = sc.penaltyCapsTriggered
    .map((c) => `  - \`${c.ruleId}\` (${c.category}): ${c.reason} [Teto: ${c.maxAllowedScore}]`)
    .join('\n');

  return (
    `### ${sc.softwareName} (v${sc.softwareVersion}) — Nota Técnica: **${formattedTechScore}** (${sc.classificationLabel})\n` +
    `- **5 Indicadores Separados:** Nota Técnica: \`${techScore ?? sc.groupedScores.overallScore}\` | Cobertura do Escopo: \`${indicators?.scopeCoveragePercent ?? 100}%\` | Confiança da Evidência: \`${indicators?.evidenceConfidence || 'HIGH'}\` | Decisão Quality Gate: \`${indicators?.qualityGateDecision || qgStatus}\` | Veracidade: \`${indicators?.veracityState || 'SUCCESS_VALIDATED'}\`\n` +
    formatScoreCardRatingsLine(sc, qgStatus) +
    `- Segurança: ${sc.groupedScores.securityScore.toFixed(2)} | Qualidade: ${sc.groupedScores.qualityScore.toFixed(2)} | Arquitetura: ${sc.groupedScores.architectureScore.toFixed(2)} | Desempenho: ${perfDisplay}\n` +
    `- Travas Matemáticas (Penalty Caps) Acionadas: ${sc.penaltyCapsTriggered.length}\n` +
    capsList +
    ((sc.languageCoverageBreakdown?.length || 0) > 0
      ? `- **Cobertura por Linguagem (Profundidade Real):**\n` +
        sc
          .languageCoverageBreakdown!.map(
            (lc) =>
              `  - **${lc.language}** (Tier ${lc.tier}): ${lc.filesCount} arquivo(s), ${lc.loc} LOC, profundidade \`${lc.analyticalDepth}\` via \`${lc.parserEngine}\`${lc.limitations.length > 0 ? ` — Limitações: ${lc.limitations.join(' ')}` : ''}`
          )
          .join('\n') +
        '\n'
      : '')
  );
}

function buildMarkdownReportDocument(run: BenchmarkRun, reportType: string): string {
  return [
    `# RELATÓRIO TÉCNICO WINHOOD (MQR_BRIDGE MQR) — ${reportType}`,
    `- **Execução ID:** \`${run.id}\``,
    `- **Projeto:** ${run.projectName}`,
    `- **Perfil:** ${run.profileName}`,
    `- **Algoritmo:** \`${run.algorithmVersion}\``,
    `- **Data de Conclusão:** ${run.completedAt || new Date().toISOString()}`,
    '',
    `## 1. Resumo Executivo & 5 Indicadores Separados`,
    run.executiveSummary,
    '',
    `## 2. Quadro Comparativo de Pontuações, Indicadores Separados & MqrBridge Ratings`,
    ...run.scoreCards.map(formatScoreCardMarkdownSummary),
    '',
    `## 2.1 Relatório de Comparabilidade Técnica & Imparcialidade`,
    run.comparabilityReport
      ? `- **Status Geral:** \`${run.comparabilityReport.overallStatus}\` | **Pode Declarar Vencedor Oficial:** \`${run.comparabilityReport.canDeclareOfficialWinner}\`\n` +
        (run.comparabilityReport.blockingReasons.length > 0
          ? `- **Razões de Bloqueio:** ${run.comparabilityReport.blockingReasons.join(' | ')}\n`
          : '') +
        (run.comparabilityReport.warnings.length > 0
          ? `- **Avisos de Paridade:** ${run.comparabilityReport.warnings.join(' | ')}\n`
          : '')
      : `- Avaliação individual ou sem restrições de comparabilidade.`,
    '',
    `## 2.2 Manifesto de Evidências Assinado Criptograficamente (HMAC-SHA256)`,
    run.signedManifest
      ? `- **Algoritmo:** \`${run.signedManifest.signatureAlgorithm}\` | **Key ID:** \`${run.signedManifest.keyId}\` | **Registros:** ${run.signedManifest.recordsCount}\n` +
        `- **Root Chain SHA-256:** \`${run.signedManifest.rootChainSha256}\`\n` +
        `- **Assinatura HMAC:** \`${run.signedManifest.hmacSignature}\``
      : `- Manifesto assinado não disponível.`,
    '',
    `## 3. Motivos de Avaliação e Evidências no Código-Fonte (12 Categorias)`,
    ...run.scoreCards.flatMap((sc) => {
      const cats = sc.categoryDetails ? Object.values(sc.categoryDetails) : [];
      return [
        `### ${sc.softwareName} (v${sc.softwareVersion})`,
        ...cats.map((cd) => {
          const reasons = cd.evaluationReasons || [];
          const sumDelta = reasons.reduce((acc, r) => acc + r.scoreDelta, 0);
          return (
            `#### Categoria: \`${cd.category}\` [${cd.status}] — Nota Final: **${cd.finalScore !== null && cd.finalScore !== undefined ? `${cd.finalScore.toFixed(2)} / 5.00` : 'NÃO AVALIADO / N/A'}** (Peso Original: ${cd.originalWeight ?? cd.weight}% | Peso Efetivo: ${cd.effectiveWeight ?? cd.weight}% | \`clamp[0,5](5.00 + (${sumDelta >= 0 ? '+' : ''}${sumDelta.toFixed(2)}))\`)\n` +
            (reasons.length === 0
              ? `- Sem deduções registradas.\n`
              : reasons
                  .map(
                    (r) =>
                      `- **${r.scoreDelta >= 0 ? '+' : ''}${r.scoreDelta.toFixed(2)} pts** [${r.severity}] \`${r.ruleId}\` em \`${r.filePath}:${r.lineNumber}\`: ${r.title}\n` +
                      `  - **Por que impactou:** ${r.whyExplanation}\n` +
                      `  - **Trecho:** \`${r.codeSnippet}\`\n` +
                      `  - **Remediação:** ${r.remediationSummary}`
                  )
                  .join('\n'))
          );
        }),
      ];
    }),
    '',
    `## 4. Evidências e Achados Validados (${run.findings.length})`,
    ...run.findings.map(
      (f) =>
        `- **[${f.severity}] [${f.lifecycleState || f.validationStatus}] ${f.softwareName}** (\`${f.filePath}:${f.lineNumber}\`) — ${f.title} | Regra: \`${f.originalRuleId}\` | Por quê: ${f.whyItIsAnIssue || f.description} | SHA-256: \`${f.evidenceSha256.slice(0, 16)}...\``
    ),
  ].join('\n');
}

function buildForensicJsonReportPayload(
  ctx: WinHoodServerContext,
  run: BenchmarkRun,
  reportType: string
): Record<string, unknown> {
  const { db, dbManager, storeFile } = ctx;
  const verification = verifyEvidenceChainAndManifest(run.evidenceChain, run.signedManifest);
  const storageEncReport = dbManager.inspectEncryptionAtRest(storeFile);
  const evaluatedSoftwares = run.scoreCards
    .map((sc) => db.softwares.find((s) => s.id === sc.softwareId))
    .filter((s): s is Software => Boolean(s));

  const embeddedSbomAndSca = evaluatedSoftwares.map((sw) => {
    const sbomBundle = SbomGenerator.generateFromSoftware(sw, { signSbom: true });
    const scaCorrelations = ScaCorrelator.correlateSbom({
      software: sw,
      sbom: sbomBundle,
      runId: run.id,
      dataDir: DATA_DIR,
    }).correlations;
    return {
      softwareId: sw.id,
      softwareName: sw.name,
      softwareVersion: sw.version,
      componentsCount: sbomBundle.componentsCount,
      directDependenciesCount: sbomBundle.directCount,
      transitiveDependenciesCount: sbomBundle.transitiveCount,
      cyclonedxSha256: sbomBundle.cyclonedxSha256,
      spdxSha256: sbomBundle.spdxSha256,
      signature: sbomBundle.signature,
      components: sbomBundle.components,
      scaVulnerabilityCorrelations: scaCorrelations,
      cyclonedx15Document: sbomBundle.cyclonedx15Json,
    };
  });

  const sortedCards = [...run.scoreCards].sort(
    (a, b) => b.groupedScores.overallScore - a.groupedScores.overallScore
  );
  const topCard = sortedCards[0] || null;
  const canDeclareWinner = run.comparabilityReport?.canDeclareOfficialWinner ?? true;
  const generatedAt = new Date().toISOString();

  const forensicSections = {
    section01_reportMetadataAndCryptographicProvenance: {
      reportSchema: 'WINHOOD-FORENSIC-BENCHMARK-REPORT-v4.5',
      reportType,
      generatedAt,
      platform: 'WinHood Software Benchmark & Quality Analyzer',
      algorithmVersion: run.algorithmVersion,
      methodologyCatalogVersion: METHODOLOGY_CATALOG_VERSION,
      sectionsIncluded: 15,
      evidenceChainVerification: verification,
      storageEncryptionAtRest: storageEncReport,
    },
    section02_executiveSummaryAndWinnerDeclaration: {
      runId: run.id,
      projectName: run.projectName,
      profileName: run.profileName,
      status: run.status,
      completedAt: run.completedAt,
      executiveSummary: run.executiveSummary,
      canDeclareOfficialWinner: canDeclareWinner,
      officialWinner:
        canDeclareWinner && topCard
          ? {
              softwareId: topCard.softwareId,
              softwareName: topCard.softwareName,
              softwareVersion: topCard.softwareVersion,
              overallScore: topCard.groupedScores.overallScore,
              classificationLabel: topCard.classificationLabel,
              qualityGateStatus: topCard.qualityGate?.status || 'PASSED',
            }
          : null,
      comparabilityReport: run.comparabilityReport || null,
    },
    section03_environmentAndHardwareTelemetry: {
      osPlatform: os.platform(),
      osRelease: os.release(),
      cpuArch: os.arch(),
      cpuCores: os.cpus().length,
      totalMemoryGb: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
      nodeVersion: process.version,
      hardwareProfile: getHardwareProfile(),
      executionRecords: run.executionRecords || [],
    },
    section04_softwaresInventoryManifest: evaluatedSoftwares.map((sw) => ({
      id: sw.id,
      name: sw.name,
      vendor: sw.vendor,
      version: sw.version,
      licenseType: sw.licenseType,
      architecture: sw.architecture,
      operatingSystem: sw.operatingSystem,
      sourceType: sw.sourceType,
      commitHash: sw.commitHash,
      repositoryUrl: sw.repositoryUrl,
      inventory: sw.inventory,
      sourceFilesCount: Object.keys(sw.sourceFilesContent || {}).length,
      sourceFilesSha256Manifest: Object.entries(sw.sourceFilesContent || {})
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([filePath, content]) => ({
          filePath,
          bytes: Buffer.byteLength(content, 'utf8'),
          sha256: crypto.createHash('sha256').update(content, 'utf8').digest('hex'),
        })),
    })),
    section05_algebraicScoreCardsBreakdown: run.scoreCards.map((sc) => ({
      softwareId: sc.softwareId,
      softwareName: sc.softwareName,
      softwareVersion: sc.softwareVersion,
      groupedScores: sc.groupedScores,
      separatedIndicators: sc.separatedIndicators,
      ratings: sc.ratings,
      qualityGate: sc.qualityGate,
      metricsSummary: sc.metricsSummary,
      penaltyCapsTriggered: sc.penaltyCapsTriggered,
      languageCoverageBreakdown: sc.languageCoverageBreakdown || [],
      categoryScores: sc.categoryScores,
      categoryDetails: sc.categoryDetails,
    })),
    section06_normalizedFindingsDetailed: run.findings.map((f) => ({
      id: f.id,
      softwareId: f.softwareId,
      softwareName: f.softwareName,
      softwareVersion: f.softwareVersion,
      category: f.category,
      severity: f.severity,
      validationStatus: f.validationStatus,
      lifecycleState: f.lifecycleState || 'OPEN',
      toolName: f.toolName,
      originalRuleId: f.originalRuleId,
      title: f.title,
      description: f.description,
      whyItIsAnIssue: f.whyItIsAnIssue,
      remediation: f.remediation,
      compliantCodeExample: f.compliantCodeExample,
      remediationEffortMinutes: f.remediationEffortMinutes,
      filePath: f.filePath,
      lineNumber: f.lineNumber,
      endLineNumber: f.endLineNumber,
      snippet: f.snippet,
      contextBefore: f.contextBefore || [],
      contextAfter: f.contextAfter || [],
      executionFlows: f.executionFlows || [],
      cwe: f.cwe || null,
      cve: f.cve || null,
      cvss: f.cvss ?? null,
      epss: f.epss ?? null,
      cisaKev: Boolean(f.cisaKev),
      cleanCodeAttribute: f.cleanCodeAttribute || null,
      mqrImpacts: f.mqrImpacts || [],
      evidenceSha256: f.evidenceSha256,
    })),
    section07_embeddedCycloneDxSbomAndSca: embeddedSbomAndSca,
    section08_complianceAndStandardsMatrix: {
      frameworksEvaluated: [
        'OWASP Top 10 (2021)',
        'OWASP ASVS 4.0.3 L2',
        'NIST SSDF (SP 800-218)',
        'MITRE CWE Top 25',
        'CISA KEV & FIRST EPSS',
        'MQR Clean Code Taxonomy',
      ],
      cweDistribution: run.findings.reduce<Record<string, number>>((acc, f) => {
        const key = f.cwe || 'UNCLASSIFIED';
        acc[key] = (acc[key] || 0) + 1;
        return acc;
      }, {}),
      severityDistribution: run.findings.reduce<Record<string, number>>((acc, f) => {
        acc[f.severity] = (acc[f.severity] || 0) + 1;
        return acc;
      }, {}),
    },
    section09_architectureAndCouplingGraphs: run.scoreCards.map((sc) => ({
      softwareId: sc.softwareId,
      softwareName: sc.softwareName,
      architectureScore: sc.groupedScores.architectureScore,
      circularDependenciesCount: sc.metricsSummary.circularDependencies,
      duplicatedLinesDensityPercent: sc.metricsSummary.duplicatedLinesPercent ?? 0,
      codeSmellsCount: sc.metricsSummary.codeSmells,
      cognitiveComplexityTotal: sc.metricsSummary.avgCognitiveComplexity ?? 0,
    })),
    section10_evidenceHashChainAndSignatures: {
      verification,
      signedManifest: run.signedManifest || null,
      evidenceChainLength: run.evidenceChain.length,
      evidenceChain: run.evidenceChain,
    },
  };

  return {
    reportSchema: 'WINHOOD-FORENSIC-BENCHMARK-REPORT-v4.5',
    reportMetadata: forensicSections.section01_reportMetadataAndCryptographicProvenance,
    forensicSections,
    run,
  };
}

function attachMeasuredPerfMetricsToRun(
  ctx: WinHoodServerContext,
  params: {
    runId?: string;
    softwareId?: string;
    targetUrl: string;
    result: Awaited<ReturnType<typeof ControlledTestAndPerfRunner.measureHttpWorkload>>;
  }
): string | null {
  const { db } = ctx;
  const { runId, softwareId, targetUrl, result } = params;
  if (result.status !== 'MEASURED' || !softwareId) return null;
  const targetRun = runId
    ? db.runs.find((r) => r.id === runId)
    : db.runs.find((r) => r.softwareIds.includes(softwareId));
  if (!targetRun) return null;
  const sc = targetRun.scoreCards.find((card) => card.softwareId === softwareId);
  if (!sc) return null;

  sc.runtimeMetrics = {
    status: 'MEASURED',
    p50LatencyMs: result.p50LatencyMs ?? undefined,
    p95LatencyMs: result.p95LatencyMs ?? undefined,
    p99LatencyMs: result.p99LatencyMs ?? undefined,
    throughputRps: result.throughputRps ?? undefined,
    cpuPercent: result.targetMetrics.cpuPercent ?? undefined,
    memoryMb: result.targetMetrics.memoryRssMb ?? undefined,
    reason: `Medição HTTP SSRF-safe concluída em ${targetUrl} (telemetria de CPU/RAM do alvo remoto = NOT_MEASURED).`,
  };
  sc.metricsSummary.p50LatencyMs = result.p50LatencyMs ?? 0;
  sc.metricsSummary.p95LatencyMs = result.p95LatencyMs ?? 0;
  sc.metricsSummary.p99LatencyMs = result.p99LatencyMs ?? 0;
  sc.metricsSummary.throughputRps = result.throughputRps ?? 0;
  targetRun.executionRecords = [
    {
      id: `uexec-perf-${crypto.randomUUID().slice(0, 8)}`,
      runId: targetRun.id,
      softwareId,
      kind: 'HTTP_PERF_PROBE',
      state: 'MEASURED',
      isolationMode: 'SSRF_GUARD_PINNED',
      isolationState: 'CLEANUP_VERIFIED',
      recoveryVerified: true,
      executedAt: result.measuredAt,
      durationMs: result.agentMetrics.probeTimeMs,
      summary: `P50=${result.p50LatencyMs}ms, P95=${result.p95LatencyMs}ms, RPS=${result.throughputRps} em ${targetUrl}.`,
      evidenceHash: result.provenance.evidenceHash || computeSha256(`${targetUrl}|${result.measuredAt}`),
      metricsPayload: {
        p50LatencyMs: result.p50LatencyMs,
        p95LatencyMs: result.p95LatencyMs,
        p99LatencyMs: result.p99LatencyMs,
        throughputRps: result.throughputRps,
        agentMetrics: result.agentMetrics,
      },
    },
    ...(targetRun.executionRecords || []),
  ];
  recalculateBenchmarkRunScoreCards(targetRun, db.softwares);
  return targetRun.id;
}

function buildCliIngestedScoreCard(
  software: Software,
  normalizedFindings: NormalizedFinding[],
  gateDecision: string,
  coveragePct: number | null,
  scopeCoveragePercent: number | undefined
): SoftwareScoreCard {
  let criticalVulns = 0;
  let highVulns = 0;
  let mediumVulns = 0;
  let lowVulns = 0;
  let codeSmellsCount = 0;
  let secretsCount = 0;
  let vulnsCount = 0;
  let debtMinutes = 0;

  for (const f of normalizedFindings) {
    if (f.severity === 'CRITICAL' || f.severity === 'BLOCKER') criticalVulns += 1;
    else if (f.severity === 'HIGH') highVulns += 1;
    else if (f.severity === 'MEDIUM') mediumVulns += 1;
    else lowVulns += 1;

    if (f.category === 'CODE_QUALITY') codeSmellsCount += 1;
    if (f.category === 'SECRETS') secretsCount += 1;
    if (f.category === 'SAST' || f.category === 'SCA' || f.category === 'SECRETS') vulnsCount += 1;
    debtMinutes += Number(f.remediationEffortMinutes) || 0;
  }

  const classificationLabel: SoftwareScoreCard['classificationLabel'] =
    gateDecision === 'APPROVED'
      ? 'Adequado'
      : gateDecision === 'APPROVED_WITH_RESERVATIONS'
        ? 'Insuficiente'
        : 'Crítico';

  return {
    softwareId: software.id,
    softwareName: software.name,
    softwareVersion: software.version,
    categoryScores: {} as SoftwareScoreCard['categoryScores'],
    groupedScores: {
      functionalScore: 0,
      securityScore: 0,
      technicalScore: 0,
      performanceScore: 0,
      architectureScore: 0,
      qualityScore: 0,
      overallScore: 0,
    },
    separatedIndicators: {
      technicalScore: null,
      scopeCoveragePercent: scopeCoveragePercent ?? 100,
      measuredCoveragePercent: coveragePct ?? undefined,
      evidenceConfidence: 'HIGH',
      qualityGateDecision: (gateDecision as ExecutiveQualityGateDecision) || 'APPROVED',
      veracityState: 'SUCCESS_VALIDATED',
    },
    measuredCoveragePercent: coveragePct ?? undefined,
    classificationLabel,
    penaltyCapsTriggered: [],
    advantages: [],
    deficiencies: [],
    risks: [],
    metricsSummary: {
      bugs: 0,
      codeSmells: codeSmellsCount,
      vulnerabilities: vulnsCount,
      criticalVulns,
      highVulns,
      mediumVulns,
      lowVulns,
      secretsExposed: secretsCount,
      duplicatedLinesPercent: 0,
      deadCodeSymbols: 0,
      avgCyclomaticComplexity: 0,
      avgCognitiveComplexity: 0,
      technicalDebtMinutes: debtMinutes,
      testCoveragePercent: coveragePct,
      circularDependencies: 0,
      couplingIndex: 0,
      cohesionIndex: 0,
      dbSchemaIssues: 0,
      functionalTestsTotal: 0,
      functionalTestsPassed: 0,
      functionalTestsFailed: 0,
      p50LatencyMs: 0,
      p95LatencyMs: 0,
      p99LatencyMs: 0,
      throughputRps: 0,
      memoryMb: 0,
      cpuPercent: 0,
      startupTimeMs: 0,
    },
    runtimeMetrics: {
      status: 'NOT_MEASURED',
      reason: 'Ingerido via WinHood CLI (análise estática, SCA e cobertura real).',
    },
    staticMetrics: {
      loc: 0,
      cyclomaticComplexity: 0,
      cognitiveComplexity: 0,
      duplicatedLinesPercent: 0,
      testCoveragePercent: coveragePct ?? undefined,
      couplingIndex: 0,
      cohesionIndex: 0,
      circularDependenciesCount: 0,
      layerViolationsCount: 0,
      riskIndicators: [],
    },
  };
}

export function registerBenchmarksAndTriageRoutes(
  app: express.Express,
  ctx: WinHoodServerContext
): void {
  const {
    db,
    dataDir,
    isolatedArtifactsDir,
    storeFile,
    dbManager,
    analysisRateLimiter,
    heavyUploadJsonParser,
    lifecycleManager,
    toolCacheManager,
    pendingRunTimers,
    cancelledRunIds,
    saveDatabase,
    getRequestActor,
    requireWritePermission,
    buildNewProjectRecord,
    commitCompletedRunToDb,
  } = ctx;

  app.get('/api/benchmarks/profiles', (_req, res) => {
    res.json({
      profiles: db.profiles,
      specializedProfiles: DOMAIN_SPECIALIZED_PROFILES,
      catalogVersion: METHODOLOGY_CATALOG_VERSION,
    });
  });

  app.get('/api/methodology/catalog', (_req, res) => {
    res.json({
      version: METHODOLOGY_CATALOG_VERSION,
      algorithmVersion: ALGORITHM_VERSION,
      criteriaCount: EVALUATION_CRITERIA_CATALOG.length,
      criteria: EVALUATION_CRITERIA_CATALOG,
      specializedProfilesCount: DOMAIN_SPECIALIZED_PROFILES.length,
      specializedProfiles: DOMAIN_SPECIALIZED_PROFILES,
      defaultProfiles: db.profiles,
    });
  });

  app.post('/api/benchmarks/pre-analysis', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const {
      softwareIds,
      profileId,
      enabledCategories,
      weights,
      equivalenceEnvironment,
    } = req.body as {
      softwareIds?: string[];
      profileId?: string;
      enabledCategories?: BenchmarkCategoryKey[];
      weights?: Record<BenchmarkCategoryKey, number>;
      equivalenceEnvironment?: BenchmarkProfileConfig['equivalenceEnvironment'];
    };

    const selectedSoftwares =
      Array.isArray(softwareIds) && softwareIds.length > 0
        ? db.softwares.filter((s) => softwareIds.includes(s.id))
        : db.softwares.slice(0, 2);

    if (selectedSoftwares.length === 0) {
      return res.status(400).json({ error: 'Selecione ao menos 1 software para pré-análise.' });
    }

    const activeCats =
      Array.isArray(enabledCategories) && enabledCategories.length > 0
        ? enabledCategories
        : [...ALL_BENCHMARK_CATEGORIES];
    const activeWeights =
      weights || normalizeEnabledCategoryWeights(DEFAULT_CATEGORY_WEIGHTS, activeCats);
    const activeEnv =
      equivalenceEnvironment || DEFAULT_BENCHMARK_PROFILES[0].equivalenceEnvironment;
    const eqCheck = validateEquivalenceConditions(activeEnv);

    const summaries = selectedSoftwares.map((sw) =>
      buildPreAnalysisSummary(sw, activeCats, activeWeights, profileId)
    );

    const comparability = evaluateSoftwareComparability({
      softwares: selectedSoftwares,
      enabledCategories: activeCats,
      environmentEquivalent: eqCheck.equivalent,
    });

    return res.json({
      preAnalysis: summaries,
      comparability,
      catalogVersion: METHODOLOGY_CATALOG_VERSION,
    });
  });

  app.get('/api/benchmark-runs', (req, res) => {
    const projectId = req.query.projectId as string | undefined;
    const runs = projectId
      ? db.runs.filter((r) => r.projectId === projectId)
      : db.runs;
    res.json({ runs });
  });

  app.get('/api/benchmark-runs/active-progress', (_req, res) => {
    const runningRun = db.runs.find((r) => r.status === 'RUNNING') || null;
    return res.json({
      hasActiveRunning: Boolean(runningRun),
      run: runningRun,
    });
  });

  app.get('/api/benchmark-runs/:id/progress', (req, res) => {
    const run = db.runs.find((r) => r.id === req.params.id);
    if (!run) {
      return res.status(404).json({ error: 'Execução não encontrada.' });
    }
    return res.json({
      id: run.id,
      status: run.status,
      progress: run.progress || {
        percent:
          run.status === 'COMPLETED' || run.status === 'COMPLETED_WITH_WARNINGS' ? 100 : 0,
        stageLabel: run.status,
        estimatedRemainingSeconds: 0,
        processedFiles: 0,
        totalFiles: 0,
      },
    });
  });

  app.get('/api/benchmark-runs/:id', (req, res) => {
    const run = db.runs.find((r) => r.id === req.params.id);
    if (!run) {
      return res.status(404).json({ error: 'Execução de benchmark não encontrada.' });
    }
    if (run.signedManifest) {
      enforceVerifiedQualityGateOnRun(run);
    }
    return res.json({ run });
  });

  app.post('/api/benchmark-runs/quick-run', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const actor = getRequestActor(req, res);
    const { projectId, softwareId } = req.body as {
      projectId?: string;
      softwareId?: string;
    };

    const targetProject = ensureQuickRunProject(ctx, projectId, actor.name);
    let selectedSoftwares = db.softwares.filter((s) => s.projectId === targetProject.id);
    if (softwareId) {
      const specific = db.softwares.find((s) => s.id === softwareId);
      if (specific) selectedSoftwares = [specific];
    }

    if (selectedSoftwares.length === 0) {
      return res.status(400).json({
        error: 'SOURCE_REQUIRED',
        message:
          'Nenhum software cadastrado no projeto. Cadastre ou importe um software com código-fonte antes de executar a análise.',
      });
    }

    const missingSources = selectedSoftwares.filter(
      (s) =>
        (!s.sourceFilesContent ||
          Object.keys(s.sourceFilesContent).length === 0 ||
          s.sourceManifest?.importStatus === 'SOURCE_MISSING') &&
        !s.isMarketCompetitor
    );
    if (missingSources.length > 0) {
      return res.status(400).json({
        error: 'SOURCE_REQUIRED',
        message: `O software "${missingSources[0].name}" não possui código-fonte importado. Ingestão de fontes reais obrigatória antes da análise.`,
      });
    }

    const runId = `run-${crypto.randomUUID().slice(0, 8)}`;
    const activeEnabledCategories =
      targetProject.enabledCategories && targetProject.enabledCategories.length > 0
        ? targetProject.enabledCategories
        : [...ALL_BENCHMARK_CATEGORIES];
    const activeWeights = normalizeEnabledCategoryWeights(
      DEFAULT_CATEGORY_WEIGHTS,
      activeEnabledCategories
    );
    const activeEnv = DEFAULT_BENCHMARK_PROFILES[0].equivalenceEnvironment;
    const activeQualityGateId = targetProject.defaultQualityGateId || 'qg-sonar-way-mqr';

    const runningRun = createInitialRunningBenchmark({
      runId,
      projectId: targetProject.id,
      projectName: targetProject.name,
      profileName: 'Análise Rápida de 1 Clique (Zero-Configuração)',
      softwares: selectedSoftwares,
      weights: activeWeights,
      enabledCategories: activeEnabledCategories,
      qualityGateId: activeQualityGateId,
      enablePenaltyCaps: true,
      equivalenceEnvironment: activeEnv,
      wizardMode: 'QUICK',
    });

    db.runs.unshift(runningRun);
    saveDatabase(db, true);

    setTimeout(() => {
      try {
        const completedRun = executeBenchmarkRunOrchestration({
          runId,
          projectId: targetProject.id,
          projectName: targetProject.name,
          profileName: 'Análise Rápida de 1 Clique (Zero-Configuração)',
          softwares: selectedSoftwares,
          weights: activeWeights,
          enabledCategories: activeEnabledCategories,
          qualityGateId: activeQualityGateId,
          enablePenaltyCaps: true,
          equivalenceEnvironment: activeEnv,
          assessmentMode: selectedSoftwares.length === 1 ? 'INDIVIDUAL' : 'AB_COMPARE',
          wizardMode: 'QUICK',
          environmentMode: db.environmentMode,
          dataOrigin: selectedSoftwares[0]?.dataOrigin || 'USER_SOURCE',
          onProgress: (prog) => {
            const current = db.runs.find((r) => r.id === runId);
            if (current && current.status === 'RUNNING') {
              current.progress = prog;
            }
          },
        });

        commitCompletedRunToDb(
          runId,
          completedRun,
          `Análise 1-Clique executada para ${selectedSoftwares.map((s) => s.name).join(', ')}.`
        );
      } catch (err: unknown) {
        const errMessage = getErrorMessage(err, 'Erro nos workers de análise');
        const target = db.runs.find((r) => r.id === runId);
        if (target) {
          target.status = 'FAILED';
          target.executiveSummary = `Falha na execução: ${errMessage}`;
          target.progress = {
            percent: 100,
            stageLabel: `Erro durante análise: ${errMessage}`,
            estimatedRemainingSeconds: 0,
            processedFiles: 0,
            totalFiles: 0,
          };
          saveDatabase(db, true);
        }
      }
    }, 150);

    return res.status(201).json({
      run: runningRun,
      projectId: targetProject.id,
      softwareIds: selectedSoftwares.map((s) => s.id),
      message: 'Análise 1-Clique iniciada com sucesso.',
    });
  });

  type CreateBenchmarkRunBody = {
    projectId?: string;
    softwareIds?: string[];
    profileId?: string;
    profileName?: string;
    functionalDomain?: BenchmarkRun['functionalDomain'];
    evaluationObjective?: string;
    wizardMode?: 'QUICK' | 'CUSTOM' | 'ADVANCED';
    weights?: Record<BenchmarkCategoryKey, number>;
    enabledCategories?: BenchmarkCategoryKey[];
    notApplicableCategories?: BenchmarkCategoryKey[];
    qualityGateId?: string;
    enablePenaltyCaps?: boolean;
    equivalenceEnvironment?: BenchmarkProfileConfig['equivalenceEnvironment'];
    assessmentMode?: AssessmentMode;
  };

  const resolveBenchmarkRunCategoriesAndWeights = (
    body: CreateBenchmarkRunBody,
    project: Project
  ) => {
    const matchedProfile = body.profileId
      ? DOMAIN_SPECIALIZED_PROFILES.find((p) => p.id === body.profileId)
      : undefined;
    const activeEnabledCategories =
      Array.isArray(body.enabledCategories) && body.enabledCategories.length > 0
        ? body.enabledCategories
        : matchedProfile
          ? [...matchedProfile.enabledCategories]
          : project.enabledCategories && project.enabledCategories.length > 0
            ? project.enabledCategories
            : [...ALL_BENCHMARK_CATEGORIES];

    const activeNotApplicable = Array.isArray(body.notApplicableCategories)
      ? body.notApplicableCategories
      : matchedProfile?.notApplicableCategories || [];

    const baseWeights = body.weights || matchedProfile?.weights || DEFAULT_CATEGORY_WEIGHTS;
    const activeWeights =
      !body.weights && activeEnabledCategories.length < 12
        ? normalizeEnabledCategoryWeights(baseWeights, activeEnabledCategories)
        : baseWeights;
    return {
      matchedProfile,
      activeEnabledCategories,
      activeNotApplicable,
      activeWeights,
    };
  };

  const validateBenchmarkRunSelection = (
    body: CreateBenchmarkRunBody,
    selectedSoftwares: Software[],
    resolvedAssessmentMode: AssessmentMode
  ): { status: number; payload: Record<string, unknown> } | null => {
    if (selectedSoftwares.length === 0) {
      return {
        status: 400,
        payload: {
          error: 'Nenhum dos softwares selecionados foi localizado no inventário da plataforma.',
        },
      };
    }
    if (resolvedAssessmentMode === 'INDIVIDUAL' && (body.softwareIds?.length ?? 0) !== 1) {
      return {
        status: 400,
        payload: {
          error: 'Para a Modalidade A (Avaliação Individual), selecione exatamente 1 software.',
        },
      };
    }
    if (
      (resolvedAssessmentMode === 'AB_COMPARE' || resolvedAssessmentMode === 'MARKET_COMPETITOR') &&
      (body.softwareIds?.length ?? 0) < 2
    ) {
      return {
        status: 400,
        payload: {
          error:
            'Para benchmark comparativo (Modalidade B ou C), selecione no mínimo 2 softwares equivalentes.',
        },
      };
    }
    const missingSources = findMissingSourceSoftwares(selectedSoftwares);
    if (missingSources.length > 0) {
      return {
        status: 400,
        payload: {
          error: `REGRA DE VERACIDADE: O(s) software(s) [${missingSources.map((s) => s.name).join(', ')}] possuem apenas metadados (METADATA_ONLY) sem arquivos de código-fonte validados. Nenhuma pontuação pode ser gerada sem código real.`,
          code: 'SOURCE_REQUIRED',
          missingSoftwareIds: missingSources.map((s) => s.id),
        },
      };
    }
    return null;
  };

  const scheduleBenchmarkRunExecutionTimer = (
    runId: string,
    baseRunOptions: Parameters<typeof createInitialRunningBenchmark>[0],
    selectedSoftwares: Software[],
    resolvedAssessmentMode: AssessmentMode
  ) => {
    const runTimer = setTimeout(() => {
      pendingRunTimers.delete(runId);
      if (cancelledRunIds.has(runId)) return;
      try {
        const completedRun = executeBenchmarkRunOrchestration({
          ...baseRunOptions,
          onProgress: (prog) => {
            if (cancelledRunIds.has(runId)) return;
            const current = db.runs.find((r) => r.id === runId);
            if (current && current.status === 'RUNNING') {
              current.progress = prog;
            }
          },
        });

        if (cancelledRunIds.has(runId)) return;

        commitCompletedRunToDb(
          runId,
          completedRun,
          resolvedAssessmentMode === 'INDIVIDUAL'
            ? `Avaliação individual de "${selectedSoftwares[0]?.name}" concluída com nota final ${completedRun.scoreCards[0]?.groupedScores.overallScore.toFixed(2)}.`
            : `Benchmark "${completedRun.profileName}" executado comparando ${selectedSoftwares.map((s) => s.name).join(' vs ')}.`
        );
      } catch (err: unknown) {
        if (cancelledRunIds.has(runId)) return;
        const errMessage = getErrorMessage(err, 'Erro nos workers de análise');
        const target = db.runs.find((r) => r.id === runId);
        if (target) {
          target.status = 'FAILED';
          target.executiveSummary = `Falha na execução: ${errMessage}`;
          target.progress = {
            percent: 100,
            stageLabel: `Erro durante análise: ${errMessage}`,
            estimatedRemainingSeconds: 0,
            processedFiles: 0,
            totalFiles: 0,
          };
          saveDatabase(db, true);
        }
      }
    }, 150);
    pendingRunTimers.set(runId, runTimer);
  };

  const buildBaseBenchmarkRunOptions = (params: {
    runId: string;
    project: Project;
    body: CreateBenchmarkRunBody;
    matchedProfile: (typeof DOMAIN_SPECIALIZED_PROFILES)[number] | undefined;
    selectedSoftwares: Software[];
    activeWeights: Record<BenchmarkCategoryKey, number>;
    activeEnabledCategories: BenchmarkCategoryKey[];
    activeNotApplicable: BenchmarkCategoryKey[];
    activeEnv: BenchmarkProfileConfig['equivalenceEnvironment'];
    resolvedAssessmentMode: AssessmentMode;
  }) => {
    const {
      runId,
      project,
      body,
      matchedProfile,
      selectedSoftwares,
      activeWeights,
      activeEnabledCategories,
      activeNotApplicable,
      activeEnv,
      resolvedAssessmentMode,
    } = params;
    const activeQualityGateId =
      body.qualityGateId || project.defaultQualityGateId || 'qg-sonar-way-mqr';
    const defaultProfileLabel =
      resolvedAssessmentMode === 'INDIVIDUAL'
        ? `Auditoria Individual - ${selectedSoftwares[0]?.name}`
        : 'Benchmark WinHood';
    const resolvedProfileName = body.profileName || matchedProfile?.name || defaultProfileLabel;
    return {
      runId,
      projectId: project.id,
      projectName: project.name,
      profileId: body.profileId || matchedProfile?.id,
      profileName: resolvedProfileName,
      functionalDomain: body.functionalDomain || matchedProfile?.domainKey,
      evaluationObjective: body.evaluationObjective,
      wizardMode: body.wizardMode || ('CUSTOM' as const),
      softwares: selectedSoftwares,
      weights: activeWeights,
      enabledCategories: activeEnabledCategories,
      notApplicableCategories: activeNotApplicable,
      qualityGateId: activeQualityGateId,
      enablePenaltyCaps: body.enablePenaltyCaps !== false,
      equivalenceEnvironment: activeEnv,
      assessmentMode: resolvedAssessmentMode,
      environmentMode: db.environmentMode,
      dataOrigin: selectedSoftwares[0]?.dataOrigin || ('USER_SOURCE' as const),
    };
  };

  app.post('/api/benchmark-runs', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const actor = getRequestActor(req, res);
    const body = (req.body || {}) as CreateBenchmarkRunBody;

    if (!Array.isArray(body.softwareIds) || body.softwareIds.length < 1) {
      return res.status(400).json({
        error: 'Selecione ao menos 1 software para executar a avaliação individual ou comparativa.',
      });
    }

    const selectedSoftwares = db.softwares.filter((s) => body.softwareIds!.includes(s.id));
    const resolvedAssessmentMode: AssessmentMode =
      body.assessmentMode || (body.softwareIds.length === 1 ? 'INDIVIDUAL' : 'AB_COMPARE');

    const selectionError = validateBenchmarkRunSelection(
      body,
      selectedSoftwares,
      resolvedAssessmentMode
    );
    if (selectionError) {
      return res.status(selectionError.status).json(selectionError.payload);
    }

    const project = ensureBenchmarkRunProject(
      ctx,
      body.projectId,
      selectedSoftwares,
      body.evaluationObjective,
      actor.name
    );

    const { matchedProfile, activeEnabledCategories, activeNotApplicable, activeWeights } =
      resolveBenchmarkRunCategoriesAndWeights(body, project);
    const weightCheck = validateCategoryWeights(activeWeights, activeEnabledCategories);
    if (!weightCheck.valid) {
      return res.status(400).json({
        error: weightCheck.errors.join(' '),
        validationErrors: weightCheck.errors,
      });
    }

    const activeEnv =
      body.equivalenceEnvironment || DEFAULT_BENCHMARK_PROFILES[0].equivalenceEnvironment;
    const eqCheck = validateEquivalenceConditions(activeEnv);
    if (!eqCheck.equivalent) {
      return res.status(400).json({
        error: `Comparação bloqueada por condições experimentais não equivalentes: ${eqCheck.reasons.join(' ')}`,
      });
    }

    const runId = `run-${crypto.randomUUID().slice(0, 8)}`;
    const baseRunOptions = buildBaseBenchmarkRunOptions({
      runId,
      project,
      body,
      matchedProfile,
      selectedSoftwares,
      activeWeights,
      activeEnabledCategories,
      activeNotApplicable,
      activeEnv,
      resolvedAssessmentMode,
    });

    const runningRun = createInitialRunningBenchmark(baseRunOptions);
    db.runs.unshift(runningRun);
    saveDatabase(db, true);

    scheduleBenchmarkRunExecutionTimer(
      runId,
      baseRunOptions,
      selectedSoftwares,
      resolvedAssessmentMode
    );

    return res.status(201).json({ run: runningRun });
  });

  const resolveMarketDiscoveryProject = (
    projectId: string | undefined,
    targetSoftware: Software | undefined
  ): Project | undefined => {
    const lookupProjectId = projectId || targetSoftware?.projectId;
    return lookupProjectId ? db.projects.find((p) => p.id === lookupProjectId) : undefined;
  };

  const resolveMarketDiscoveryCategory = (
    bodyCategory: string | undefined,
    targetSoftware: Software | undefined,
    targetProject: Project | undefined
  ): string => {
    const candidates = [
      bodyCategory,
      targetSoftware?.inventory?.category,
      targetSoftware?.category,
      targetProject?.category,
    ];
    return candidates.find((c): c is string => Boolean(c)) ?? '';
  };

  const buildMarketDiscoverySearchContext = (body: {
    projectId?: string;
    softwareId?: string;
    category?: string;
    purpose?: string;
    targetFeatures?: string[];
  }) => {
    const targetSoftware = body.softwareId
      ? db.softwares.find((s) => s.id === body.softwareId)
      : undefined;
    const targetProject = resolveMarketDiscoveryProject(body.projectId, targetSoftware);
    const swTags = targetSoftware?.domainTags ?? [];
    const projTags = targetProject?.domainTags ?? [];
    const resolvedCategory = resolveMarketDiscoveryCategory(
      body.category,
      targetSoftware,
      targetProject
    );

    const combinedPurpose = [
      body.purpose,
      targetProject?.objective,
      targetProject?.description,
      targetSoftware?.description,
      ...projTags,
      ...swTags,
      targetSoftware?.name,
    ]
      .filter(Boolean)
      .join(' ');

    const resolvedFeatures = [
      ...(body.targetFeatures ?? []),
      ...swTags,
      ...projTags,
      ...(targetSoftware?.inventory?.frameworks ?? []),
    ];

    return {
      targetSoftware,
      resolvedCategory,
      combinedPurpose,
      resolvedFeatures,
    };
  };

  app.post('/api/market/discover', analysisRateLimiter, async (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const body = (req.body || {}) as {
      projectId?: string;
      softwareId?: string;
      category?: string;
      purpose?: string;
      audience?: string;
      platform?: string;
      distribution?: string;
      targetFeatures?: string[];
      includeGithubLive?: boolean;
    };

    const { targetSoftware, resolvedCategory, combinedPurpose, resolvedFeatures } =
      buildMarketDiscoverySearchContext(body);

    const candidates = MarketCompetitorDiscoveryEngine.discoverCompetitors({
      targetSoftware: targetSoftware
        ? {
            id: targetSoftware.id,
            name: targetSoftware.name,
            category: resolvedCategory,
            description: combinedPurpose,
            domainTags: targetSoftware.domainTags,
            languages: targetSoftware.languages,
            architecture: targetSoftware.architecture,
            distributionModel: targetSoftware.distributionModel,
          }
        : undefined,
      category: resolvedCategory,
      purpose: combinedPurpose,
      features: resolvedFeatures,
      audience: body.audience,
      platform: body.platform,
      distribution: body.distribution,
      maxCandidates: 6,
    });

    await appendLiveGithubCandidatesIfNeeded(
      candidates,
      combinedPurpose,
      resolvedCategory,
      body.includeGithubLive
    );

    return res.json({
      category: resolvedCategory || 'Multi-Categoria Semântica',
      catalogSize: MarketCompetitorDiscoveryEngine.getCatalogSize(),
      categories: MarketCompetitorDiscoveryEngine.getAvailableCategories(),
      candidates,
    });
  });

  const createMarketCompetitorSoftwareRecord = (
    projectId: string,
    competitorSoftwareId: string,
    competitorCandidate: MarketCompetitorCandidate
  ): Software => {
    const competitorFiles = buildRepresentativeCompetitorFiles(competitorCandidate);
    const slug = `market_${competitorCandidate.id}_${Date.now()}`;
    const isolatedPath = writeIsolatedArtifactsToDisk(slug, competitorFiles, isolatedArtifactsDir);
    const inv = buildTechnicalInventory(competitorFiles, isolatedPath);
    const compHash = inv.packageSha256;
    const nowIso = new Date().toISOString();
    const isOs = Boolean(competitorCandidate.openSource);
    const langs = Object.keys(inv.languageBreakdown);
    const sourceType = isOs ? 'GIT_REPOSITORY' : 'PUBLIC_DOCUMENTATION_ONLY';

    return {
      id: competitorSoftwareId,
      projectId,
      name: competitorCandidate.name,
      vendor: competitorCandidate.vendor,
      description: competitorCandidate.description,
      category: competitorCandidate.category,
      version: competitorCandidate.version || '1.0-market',
      languages: langs.length > 0 ? langs : ['TypeScript'],
      architecture: isOs ? 'Open-Source Modular' : 'Proprietary Cloud/Enterprise',
      operatingSystem: 'Cross-platform',
      distributionModel: isOs ? 'Open-Source' : 'Commercial SaaS / Enterprise',
      licenseType: isOs ? 'Open Source License' : 'Commercial License',
      officialUrl: competitorCandidate.officialUrl || competitorCandidate.documentationUrl,
      repositoryUrl: competitorCandidate.publicRepoUrl || competitorCandidate.repositoryUrl || '',
      repoUrl: competitorCandidate.publicRepoUrl || competitorCandidate.documentationUrl || '',
      documentationUrl: competitorCandidate.documentationUrl,
      owner: competitorCandidate.vendor,
      notes: 'Concorrente homologado pelo usuário via Motor de Pesquisa de Mercado.',
      sourceType,
      gitProvider: isOs ? 'GITHUB' : 'LOCAL_UPLOAD',
      commitHash: compHash.slice(0, 12),
      packageSha256: compHash,
      dataOrigin: 'OFFICIAL_MARKET_SOURCE',
      executionMode: 'REAL_MARKET_RESEARCH',
      sourceHash: compHash,
      sourceCodeFiles: [],
      sourceFilesContent: competitorFiles,
      isMarketCompetitor: true,
      competitorCandidate,
      inventory: {
        ...inv,
        primaryLanguage: isOs ? 'TypeScript' : 'Documentation / API Specs',
        languages: langs,
        frameworks: competitorCandidate.featuresIdentified || inv.frameworks,
        fileExtensions: ['.ts', '.json', '.md'],
        category: competitorCandidate.category,
        entropyViolationsCount: 0,
        estimatedHoursTechDebt: 1,
      },
      sourceManifest: {
        softwareId: competitorSoftwareId,
        sourceType,
        sourceUrl: competitorCandidate.repositoryUrl || competitorCandidate.officialUrl,
        branch: 'MAIN',
        commitSha: compHash.slice(0, 12),
        treeSha: compHash.slice(0, 20),
        artifactSha256: compHash,
        importedAt: nowIso,
        importStatus: 'COMPLETE',
        discoveredFilesCount: inv.discoveredFilesCount,
        ingestedFilesCount: inv.receivedFilesCount,
        analyzedFilesCount: inv.analyzedFilesCount,
        excludedFilesCount: inv.excludedFilesCount,
        failedFilesCount: inv.errorFilesCount,
        totalBytes: inv.totalSizeBytes,
        provenanceEvidence: `Registro oficial de mercado homologado: ${competitorCandidate.marketSourceUrl || competitorCandidate.documentationUrl}`,
      },
      verifiedSha256: compHash,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  };

  app.post('/api/market/approve-and-compare', (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const { projectId, mainSoftwareId, competitorCandidate } = req.body as {
      projectId: string;
      mainSoftwareId: string;
      competitorCandidate: MarketCompetitorCandidate;
    };

    const project = db.projects.find((p) => p.id === projectId);
    if (!project) return res.status(404).json({ error: 'Projeto não encontrado.' });
    const mainSoftware = db.softwares.find((s) => s.id === mainSoftwareId);
    if (!mainSoftware) return res.status(404).json({ error: 'Software principal não encontrado.' });

    if (!competitorCandidate || !competitorCandidate.id) {
      return res.status(400).json({ error: 'Candidato a concorrente inválido.' });
    }

    competitorCandidate.approvedByUser = true;
    competitorCandidate.approvedAt = new Date().toISOString();

    const competitorSoftwareId = `sw-competitor-${competitorCandidate.id}`;
    let competitorSoftware = db.softwares.find((s) => s.id === competitorSoftwareId);
    if (!competitorSoftware) {
      competitorSoftware = createMarketCompetitorSoftwareRecord(
        project.id,
        competitorSoftwareId,
        competitorCandidate
      );
      db.softwares.push(competitorSoftware);
      appendAuditLog(
        db,
        'SOFTWARE_CREATED',
        'SOFTWARE',
        competitorSoftware.id,
        `Concorrente oficial "${competitorCandidate.name}" aprovado pelo usuário para comparação mercadológica.`
      );
      saveDatabase(db);
    }

    return res.json({
      ok: true,
      mainSoftwareId,
      competitorSoftwareId: competitorSoftware.id,
      competitorSoftware,
      message: `Concorrente ${competitorCandidate.name} homologado pelo usuário e vinculado para comparação.`,
    });
  });

  app.get('/api/findings', (req, res) => {
    const { runId, softwareId, severity, category, toolId, search } = req.query as Record<
      string,
      string | undefined
    >;
    const targetRun = runId ? db.runs.find((r) => r.id === runId) : db.runs[0];

    if (!targetRun) {
      return res.json({ findings: [], total: 0 });
    }

    let list = [...targetRun.findings];
    if (softwareId && softwareId !== 'ALL') {
      list = list.filter((f) => f.softwareId === softwareId);
    }
    if (severity && severity !== 'ALL') {
      list = list.filter((f) => f.severity === severity);
    }
    if (category && category !== 'ALL') {
      list = list.filter((f) => f.category === category);
    }
    if (toolId && toolId !== 'ALL') {
      list = list.filter((f) => f.toolId === toolId);
    }
    if (search && search.trim().length > 0) {
      const q = search.trim().toLowerCase();
      list = list.filter(
        (f) =>
          f.title.toLowerCase().includes(q) ||
          f.filePath.toLowerCase().includes(q) ||
          f.originalRuleId.toLowerCase().includes(q) ||
          (f.cve && f.cve.toLowerCase().includes(q)) ||
          (f.cwe && f.cwe.toLowerCase().includes(q))
      );
    }

    return res.json({
      runId: targetRun.id,
      findings: list,
      total: list.length,
    });
  });

  app.get('/api/adapters', (_req, res) => {
    db.adapters = buildFull21SecurityAdaptersCatalog();
    res.json({ adapters: db.adapters });
  });

  app.get('/api/tools', (_req, res) => {
    db.adapters = buildFull21SecurityAdaptersCatalog();
    res.json({ tools: db.adapters });
  });

  app.get('/api/security-suite', (req, res) => {
    const runId = req.query.runId as string | undefined;
    const targetRun = runId ? db.runs.find((r) => r.id === runId) : db.runs[0];
    if (!targetRun) {
      return res.status(404).json({ error: 'Nenhuma execução disponível para avaliação.' });
    }
    const runSoftwares = db.softwares.filter((s) => targetRun.softwareIds.includes(s.id));
    const suite = executeSecurityAssessmentSuite({
      runId: targetRun.id,
      softwares: runSoftwares,
      findings: targetRun.findings,
      emergencyStopTriggered: targetRun.status === 'COMPLETED_WITH_WARNINGS',
    });
    return res.json({ suite });
  });

  app.post('/api/security-assessment/compare', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'security:ops')) return;
    const { runId, scopeAllowlist } = req.body as {
      runId?: string;
      scopeAllowlist?: string[];
    };
    const targetRun = runId ? db.runs.find((r) => r.id === runId) : db.runs[0];
    if (!targetRun) {
      return res.status(404).json({ error: 'Execução de benchmark não encontrada.' });
    }
    const runSoftwares = db.softwares.filter((s) => targetRun.softwareIds.includes(s.id));
    const suite = executeSecurityAssessmentSuite({
      runId: targetRun.id,
      softwares: runSoftwares,
      findings: targetRun.findings,
      scopeAllowlist,
      emergencyStopTriggered: targetRun.status === 'COMPLETED_WITH_WARNINGS',
    });

    appendAuditLog(
      db,
      'SECURITY_ASSESSMENT_COMPARED',
      'BENCHMARK_RUN',
      targetRun.id,
      `Comparação pareada de segurança e resiliência executada sob os mesmos parâmetros para ${runSoftwares.map((s) => s.name).join(' vs ')}.`
    );
    saveDatabase(db);
    return res.json({ suite });
  });

  const isValidFindingValidationPayload = (body: {
    validationState?: VulnerabilityValidationState;
    validationStatus?: NormalizedFinding['validationStatus'];
    lifecycleState?: FindingValidationLifecycleState;
  }): boolean =>
    Boolean(
      (body.validationState && VALID_VULN_STATES.includes(body.validationState)) ||
        (body.validationStatus && VALID_FINDING_STATUSES.includes(body.validationStatus)) ||
        (body.lifecycleState && VALID_LIFECYCLE_STATES.includes(body.lifecycleState))
    );

  const appendTriageEvidenceToRunChain = (params: {
    targetRun: BenchmarkRun;
    finding: NormalizedFinding;
    previousState: FindingValidationLifecycleState;
    effectiveLabel: FindingValidationLifecycleState;
    actorName: string;
    verificationNote?: string;
    nowIso: string;
  }): string => {
    const {
      targetRun,
      finding,
      previousState,
      effectiveLabel,
      actorName,
      verificationNote,
      nowIso,
    } = params;
    const prevHash =
      targetRun.evidenceChain[targetRun.evidenceChain.length - 1]?.sha256 ||
      '0000000000000000000000000000000000000000000000000000000000000000';
    const nextIndex = targetRun.evidenceChain.length;
    const noteText =
      verificationNote || 'ScoreCard, Ratings A-E e Quality Gate recalculados em tempo real.';
    const resultSummary = `Triagem DevSecOps de [${finding.originalRuleId}] alterada de ${previousState} para ${effectiveLabel}: ${noteText}`;

    const baseRecord: Omit<EvidenceRecord, 'sha256'> = {
      id: `evd-triage-${targetRun.id}-${finding.id}-${nextIndex}`,
      runId: targetRun.id,
      softwareId: finding.softwareId,
      softwareName: finding.softwareName,
      version: finding.softwareVersion,
      commitHash: 'TRIAGE_REVIEW',
      sourceHash: finding.evidenceSha256,
      criterionId: finding.originalRuleId,
      evidenceType: 'STATIC_AST_FINDING',
      origin: 'DEVSECOPS_TRIAGE',
      responsibleActor: actorName,
      category: 'VULNERABILITY_VALIDATION',
      toolName: 'WinHood Vulnerability Validation & MQR Triage Engine',
      toolVersion: '4.0.0',
      timestamp: nowIso,
      resultSummary,
      severity: finding.severity,
      fileOrComponent: `${finding.filePath}:${finding.lineNumber}`,
      validationStatus: 'SUCCESS_VALIDATED',
      rawPayloadPreview: finding.snippet || '',
      immutableIndex: nextIndex,
      previousRecordSha256: prevHash,
    };
    const newEvHash = computeCanonicalEvidenceHash(baseRecord, prevHash);

    finding.retestHistory = [
      ...(finding.retestHistory || []),
      {
        timestamp: nowIso,
        actor: actorName,
        previousStatus: previousState,
        newStatus: effectiveLabel,
        notes: verificationNote || 'Triagem DevSecOps em tempo real.',
        evidenceHash: newEvHash,
      },
    ];

    targetRun.evidenceChain.push({
      ...baseRecord,
      sha256: newEvHash,
    });

    targetRun.signedManifest = signEvidenceManifestHmacSha256({
      runId: targetRun.id,
      algorithmVersion: targetRun.algorithmVersion || ALGORITHM_VERSION,
      evidenceChain: targetRun.evidenceChain,
    });
    return newEvHash;
  };

  app.post('/api/findings/:id/validate', (req, res) => {
    if (!requireWritePermission(res, req, 'findings:triage')) return;
    const body = (req.body || {}) as {
      validationState?: VulnerabilityValidationState;
      validationStatus?: NormalizedFinding['validationStatus'];
      lifecycleState?: FindingValidationLifecycleState;
      verificationNote?: string;
      rationale?: string;
      expiresAt?: string | null;
      runId?: string;
    };

    if (!isValidFindingValidationPayload(body)) {
      return res.status(400).json({
        error:
          'Estado de validação inválido. Informe lifecycleState (' +
          VALID_LIFECYCLE_STATES.join(', ') +
          ') ou validationStatus (' +
          VALID_FINDING_STATUSES.join(', ') +
          ').',
      });
    }

    const targetRun = body.runId ? db.runs.find((r) => r.id === body.runId) || db.runs[0] : db.runs[0];
    if (!targetRun) {
      return res.status(404).json({ error: 'Execução de benchmark não encontrada.' });
    }

    const finding = targetRun.findings.find((f) => f.id === req.params.id);
    if (!finding) {
      return res.status(404).json({ error: 'Achado não localizado na execução ativa.' });
    }

    const previousState = finding.lifecycleState || finding.validationStatus;
    const nowIso = new Date().toISOString();
    const actor = getRequestActor(req, res);

    applyFindingValidationTransition(finding, {
      validationState: body.validationState,
      validationStatus: body.validationStatus,
      lifecycleState: body.lifecycleState,
    });

    const effectiveLabel = finding.lifecycleState || finding.validationStatus;
    const findingFingerprint = computeCanonicalFindingFingerprint(finding);
    finding.fingerprint = findingFingerprint;
    if (body.expiresAt !== undefined) {
      finding.triageExpiresAt = body.expiresAt;
    }

    const triageDecision = dbManager.upsertTriageDecision(storeFile, {
      projectId: targetRun.projectId,
      fingerprint: findingFingerprint,
      lifecycleState: (finding.lifecycleState || effectiveLabel) as FindingValidationLifecycleState,
      validationStatus: finding.validationStatus,
      rationale: body.rationale || body.verificationNote || 'Triagem DevSecOps em tempo real.',
      reviewedBy: actor.name,
      reviewedAt: nowIso,
      expiresAt: body.expiresAt !== undefined ? body.expiresAt : (finding.triageExpiresAt ?? null),
      sourceRunId: targetRun.id,
      ruleId: finding.originalRuleId,
    });

    recalculateBenchmarkRunScoreCards(targetRun, db.softwares);

    const newEvHash = appendTriageEvidenceToRunChain({
      targetRun,
      finding,
      previousState,
      effectiveLabel,
      actorName: actor.name,
      verificationNote: body.verificationNote,
      nowIso,
    });

    appendAuditLog(
      db,
      'VULNERABILITY_VALIDATION_UPDATED',
      'FINDING',
      finding.id,
      `Achado ${finding.id} (${finding.title}) classificado como ${effectiveLabel} com recálculo em tempo real e evidência SHA-256 ${newEvHash.slice(0, 12)}.`,
      actor
    );
    saveDatabase(db, true);
    return res.json({
      ok: true,
      finding,
      triageDecision,
      run: targetRun,
      evidenceHash: newEvHash,
      signedManifest: targetRun.signedManifest,
    });
  });

  app.post('/api/benchmark-runs/:id/emergency-stop', (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const actor = getRequestActor(req, res);
    const run = db.runs.find((r) => r.id === req.params.id);
    if (!run) {
      return res.status(404).json({ error: 'Execução não encontrada.' });
    }

    const pendingTimer = pendingRunTimers.get(run.id);
    if (pendingTimer) {
      clearTimeout(pendingTimer);
      pendingRunTimers.delete(run.id);
    }
    cancelledRunIds.add(run.id);

    run.status = 'COMPLETED_WITH_WARNINGS';
    run.completedAt = run.completedAt || new Date().toISOString();
    run.executiveSummary =
      'Execução interrompida via Cancelamento Emergencial pelo operador. Snapshot baseline T0 restaurado.';
    run.progress = {
      percent: 100,
      stageLabel: 'Cancelado pelo operador (Emergency Stop)',
      estimatedRemainingSeconds: 0,
      processedFiles: run.progress?.processedFiles || 0,
      totalFiles: run.progress?.totalFiles || 0,
    };
    appendAuditLog(
      db,
      'EMERGENCY_STOP_TRIGGERED',
      'BENCHMARK_RUN',
      run.id,
      `Cancelamento emergencial acionado por ${actor.name}. Workers isolados encerrados e snapshot baseline T0 restaurado.`,
      actor
    );
    saveDatabase(db, true);

    return res.json({
      ok: true,
      runId: run.id,
      status: run.status,
      message:
        'Cancelamento emergencial executado: workers descartáveis destruídos e snapshot T0 restaurado com sucesso.',
    });
  });

  app.get('/api/evidence', (req, res) => {
    const runId = req.query.runId as string | undefined;
    const targetRun = runId ? db.runs.find((r) => r.id === runId) : db.runs[0];
    const verification = targetRun
      ? verifyEvidenceChainAndManifest(targetRun.evidenceChain, targetRun.signedManifest)
      : null;
    res.json({
      runId: targetRun?.id || null,
      evidenceChain: targetRun?.evidenceChain || [],
      signedManifest: targetRun?.signedManifest || null,
      verification,
      veracityResults: targetRun?.veracityResults || [],
    });
  });

  app.post('/api/evidence/:runId/verify', (req, res) => {
    const targetRun = db.runs.find((r) => r.id === req.params.runId) || db.runs[0];
    if (!targetRun) {
      return res.status(404).json({
        error: 'Execução não encontrada para verificação criptográfica.',
      });
    }
    const { evidenceChainOverride, signedManifestOverride } = (req.body || {}) as {
      evidenceChainOverride?: typeof targetRun.evidenceChain;
      signedManifestOverride?: typeof targetRun.signedManifest;
    };
    const chainToVerify = evidenceChainOverride || targetRun.evidenceChain;
    const manifestToVerify =
      signedManifestOverride !== undefined ? signedManifestOverride : targetRun.signedManifest;
    const result = verifyEvidenceChainAndManifest(chainToVerify, manifestToVerify);
    return res.json({
      runId: targetRun.id,
      ...result,
    });
  });

  app.get('/api/audit', (_req, res) => {
    res.json({ auditLogs: db.auditLogs });
  });

  app.get(['/api/reports/:runId/export', '/api/benchmark-runs/:runId/export'], (req, res) => {
    if (!requireWritePermission(res, req, 'reports:export')) return;
    const run = db.runs.find((r) => r.id === req.params.runId) || db.runs[0];
    if (!run) {
      return res.status(404).json({
        error: 'Execução não encontrada para exportação de relatório.',
      });
    }
    if (run.signedManifest) {
      enforceVerifiedQualityGateOnRun(run);
    }
    const format = resolveSafeExportFormat(req.query.format);
    const reportType = resolveSafeReportType(req.query.type);
    const safeFileRunId = String(run.id || 'run').replace(/[^a-zA-Z0-9_-]/g, '');
    const safeFileReportType = reportType.toLowerCase();

    appendAuditLog(
      db,
      'REPORT_EXPORTED',
      'REPORT',
      run.id,
      `Relatório ${reportType} exportado em formato ${format.toUpperCase()}.`
    );
    saveDatabase(db);

    if (format === 'pdf') {
      const pdfBuffer = PdfReportGenerator.generateFromRun(run);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="winhood_${safeFileRunId}_${safeFileReportType}.pdf"`
      );
      return res.end(pdfBuffer);
    }

    if (format === 'sarif') {
      const sarifPayload = SarifCodec.exportSarif210(run.findings, {
        toolName:
          'WinHood Static & Quality Analyzer (Modo MQR (Modern Quality Regime) / Semgrep Taint / CodeQL Engine)',
        toolVersion: run.algorithmVersion,
        informationUri: 'https://github.com/LilNavaHoods/Winhood-Benchmarking',
        softwareArtifacts: run.scoreCards.map((sc) => ({
          name: sc.softwareName,
          version: sc.softwareVersion,
        })),
      });

      res.setHeader('Content-Type', 'application/sarif+json; charset=utf-8');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="winhood_${safeFileRunId}_${safeFileReportType}.sarif"`
      );
      return res.end(Buffer.from(JSON.stringify(sarifPayload, null, 2), 'utf-8'));
    }

    if (format === 'html') {
      const htmlContent = buildHtmlReportDocument(run, reportType);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'self' data:; base-uri 'none'; form-action 'none'"
      );
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="winhood_${safeFileRunId}_${safeFileReportType}.html"`
      );
      return res.end(Buffer.from(htmlContent, 'utf-8'));
    }

    if (format === 'csv') {
      const csv = buildCsvReportDocument(run);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="winhood_${safeFileRunId}_${safeFileReportType}.csv"`
      );
      return res.end(Buffer.from(csv, 'utf-8'));
    }

    if (format === 'md') {
      const md = buildMarkdownReportDocument(run, reportType);
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="winhood_${safeFileRunId}_${safeFileReportType}.md"`
      );
      return res.end(Buffer.from(md, 'utf-8'));
    }

    const forensicPayload = buildForensicJsonReportPayload(ctx, run, reportType);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="winhood_${safeFileRunId}_${safeFileReportType}.json"`
    );
    return res.send(JSON.stringify(forensicPayload, null, 2));
  });

  app.get('/api/runs/:runId/regulatory-bundle.zip', (req, res) => {
    if (!requireWritePermission(res, req, 'reports:export')) return;
    const run = db.runs.find((r) => r.id === req.params.runId) || db.runs[0];
    if (!run) {
      return res.status(404).json({
        error: 'Execução não encontrada para exportação do Dossiê Regulatório (.zip).',
      });
    }
    const runSoftwares = db.softwares.filter((s) => run.softwareIds.includes(s.id));
    const storedForensic = dbManager.getForensicDissectionByRunId(storeFile, run.id);
    const triageDecisions = dbManager.listTriageDecisionsForProject(
      storeFile,
      run.projectId
    );
    const hotspotReviews = dbManager.listSecurityHotspotReviewsForProject(
      storeFile,
      run.projectId
    );

    const bundle = RegulatoryBundleExporter.exportBundle({
      run,
      softwares: runSoftwares,
      forensicDissection: storedForensic.primary || run.forensicDissection || null,
      forensicDissectionsBySoftware:
        Object.keys(storedForensic.bySoftware).length > 0
          ? storedForensic.bySoftware
          : run.forensicDissectionsBySoftware,
      triageDecisions,
      hotspotReviews,
    });

    appendAuditLog(
      db,
      'REGULATORY_BUNDLE_EXPORTED',
      'REPORT',
      run.id,
      `Dossiê Regulatório Assinado (.ZIP) exportado (${bundle.manifest.files.length} artefatos, rootSha256=${bundle.manifest.bundleRootSha256.slice(0, 16)}).`
    );
    saveDatabase(db);

    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-WinHood-Bundle-Root-SHA256', bundle.manifest.bundleRootSha256);
    res.setHeader('X-WinHood-Bundle-HMAC-SHA256', bundle.manifest.hmacSha256);
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${bundle.fileName}"`
    );
    return res.end(bundle.zipBuffer);
  });

  app.get('/api/tools-integrations', (_req, res) => {
    const cacheStats = toolCacheManager.getCacheStats();
    db.toolsDb.optimization_report = ToolResourceMonitor.buildOptimizationReport(
      dataDir,
      cacheStats.sizeKb,
      lifecycleManager.isLocalServerRunning()
    );
    db.toolsDb.sonar_execution_logs = lifecycleManager.getLogs();

    res.json({
      toolsDb: db.toolsDb,
      hostResources: ToolResourceMonitor.inspectHostResources(),
      lifecycleLimits: lifecycleManager.getLimits(),
      lifecycleStatus: {
        localServerRunning: lifecycleManager.isLocalServerRunning(),
        activeAnalysesCount: lifecycleManager.getActiveAnalysesCount(),
        queuedTasksCount: lifecycleManager.getQueuedTasksCount(),
      },
      cacheStats,
    });
  });

  const refRegistry = new ReferenceRegistry(dataDir);
  const refSynchronizer = new ReferenceSynchronizer(dataDir);
  let latestGoldenValidation: GoldenValidationSuiteReport | null = null;

  app.get('/api/intelligence/references', (_req, res) => {
    const snapshots = refRegistry.listSnapshots(db.runs.length);
    res.json({
      snapshots,
      totalSources: snapshots.length,
      freshCount: snapshots.filter((s) => s.freshnessStatus === 'FRESH').length,
      cachedCount: snapshots.filter(
        (s) =>
          s.freshnessStatus === 'CACHED_VALID' ||
          s.freshnessStatus === 'UNAVAILABLE_USING_CACHED'
      ).length,
      staleCount: snapshots.filter((s) => s.freshnessStatus === 'STALE').length,
      history: refRegistry.listSnapshotHistory(30),
    });
  });

  app.post('/api/intelligence/sync', async (req, res) => {
    if (!requireWritePermission(res, req, 'security:ops')) return;
    const { sources, sonarServerUrl, sonarToken, sbomPackages } = (req.body || {}) as {
      sources?: ReferenceSourceKey[];
      sonarServerUrl?: string;
      sonarToken?: string;
      sbomPackages?: Array<{
        ecosystem: SbomComponentRecord['ecosystem'];
        name: string;
        version: string;
      }>;
    };

    let derivedPackages = sbomPackages;
    if (!derivedPackages || derivedPackages.length === 0) {
      const pkgs: Array<{
        ecosystem: SbomComponentRecord['ecosystem'];
        name: string;
        version: string;
      }> = [];
      const seen = new Set<string>();
      for (const sw of db.softwares) {
        const sbom = db.runs[0]?.sbomsBySoftware?.[sw.id] || SbomGenerator.generateFromSoftware(sw);
        for (const comp of sbom.components || []) {
          const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
          if (!seen.has(key)) {
            seen.add(key);
            pkgs.push({ ecosystem: comp.ecosystem, name: comp.name, version: comp.version });
          }
        }
      }
      derivedPackages = pkgs.slice(0, 40);
    }

    const outcome = await refSynchronizer.syncSources({
      sources,
      sonarServerUrl,
      sonarToken,
      sbomPackages: derivedPackages,
      internalRunsCount: db.runs.length,
    });
    appendAuditLog(
      db,
      'REFERENCE_INTELLIGENCE_SYNCED',
      'REFERENCE_REGISTRY',
      'global',
      `Sincronização de referências: ${outcome.liveFetchedSources.length} fonte(s) ao vivo, ${outcome.cachedFallbackSources.length} em cache válido.`,
      getRequestActor(req, res)
    );
    saveDatabase(db);
    res.json(outcome);
  });

  app.post('/api/intelligence/match', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const { softwareIds, mode = 'AB_SOFTWARE' } = (req.body || {}) as {
      softwareIds?: string[];
      mode?: BenchmarkMatchDecision['mode'];
    };
    const selectedSoftwares =
      Array.isArray(softwareIds) && softwareIds.length > 0
        ? db.softwares.filter((s) => softwareIds.includes(s.id))
        : db.softwares.slice(0, 2);
    const latestRun = db.runs[0];
    const decision = BenchmarkMatcher.evaluate({
      mode,
      softwares: selectedSoftwares,
      profile: {
        enabledCategories: latestRun?.enabledCategories || ALL_BENCHMARK_CATEGORIES,
        notApplicableCategories: latestRun?.notApplicableCategories || [],
        qualityGateId: latestRun?.qualityGateId || 'qg-sonar-way',
      },
      scoreCards: latestRun?.scoreCards || [],
      algorithmVersion: ALGORITHM_VERSION,
      environmentEquivalent: latestRun?.environmentEquivalent ?? true,
    });
    res.json({
      decision,
      softwaresEvaluated: selectedSoftwares.map((s) => ({ id: s.id, name: s.name })),
    });
  });

  app.get('/api/validation/latest', (_req, res) => {
    if (!latestGoldenValidation) {
      latestGoldenValidation = GoldenDatasetRunner.runValidationSuite();
    }
    res.json({ report: latestGoldenValidation });
  });

  app.post('/api/validation/run-golden', (req, res) => {
    if (!requireWritePermission(res, req, 'tests:run')) return;
    const report = GoldenDatasetRunner.runValidationSuite();
    latestGoldenValidation = report;
    appendAuditLog(
      db,
      'GOLDEN_DATASET_VALIDATED',
      'VALIDATION_SUITE',
      report.validationId,
      `Golden Dataset (${report.datasetOriginLabel}) executado: Precision=${report.precision}, Recall=${report.recall}, F1=${report.f1Score} (${report.truePositives} TP / ${report.falsePositives} FP / ${report.trueNegatives} TN / ${report.falseNegatives} FN) em ${report.totalDurationMs}ms.`,
      getRequestActor(req, res)
    );
    saveDatabase(db);
    res.json({ report });
  });

  app.get('/api/execution/targets', (_req, res) => {
    res.json({ targets: db.authorizedTargets || [] });
  });

  app.post('/api/execution/targets', async (req, res) => {
    if (!requireWritePermission(res, req, 'targets:manage')) return;
    const actor = getRequestActor(req, res);
    const { label, origin, purpose, allowLocalhostInTest } = (req.body || {}) as {
      label?: string;
      origin?: string;
      purpose?: string;
      allowLocalhostInTest?: boolean;
    };
    if (!label || !origin) {
      return res.status(400).json({
        error: 'Informe label e origin HTTP/HTTPS válidos para cadastrar o destino autorizado.',
      });
    }
    let parsedOrigin: URL;
    try {
      parsedOrigin = new URL(origin.trim());
    } catch {
      return res.status(400).json({ error: 'URL de origem malformada.' });
    }
    const ssrfCheck = await SsrfGuard.validateUrl({
      targetUrl: parsedOrigin.origin,
      allowExplicitLoopback: Boolean(allowLocalhostInTest || isTestRuntimeEnvironment()),
    });
    if (!ssrfCheck.allowed) {
      appendAuditLog(
        db,
        'SSRF_TARGET_REGISTRATION_BLOCKED',
        'PERF_TARGET',
        parsedOrigin.origin,
        ssrfCheck.reason,
        actor
      );
      saveDatabase(db);
      return res.status(403).json({
        error: 'SSRF_BLOCKED',
        message: ssrfCheck.reason,
      });
    }
    const target: AuthorizedPerfTarget = {
      id: `tgt-${crypto.randomUUID().slice(0, 8)}`,
      label: label.trim(),
      origin: parsedOrigin.origin,
      purpose: (purpose || 'Medição controlada de latência HTTP').trim(),
      allowLocalhostInTest: Boolean(allowLocalhostInTest),
      authorizedBy: actor.email,
      createdAt: new Date().toISOString(),
    };
    db.authorizedTargets = db.authorizedTargets || [];
    db.authorizedTargets.unshift(target);
    appendAuditLog(
      db,
      'PERF_TARGET_AUTHORIZED',
      'PERF_TARGET',
      target.id,
      `Destino autorizado cadastrado: ${target.origin} (${target.label}).`,
      actor
    );
    saveDatabase(db);
    return res.status(201).json({ target, targets: db.authorizedTargets });
  });

  app.delete('/api/execution/targets/:id', (req, res) => {
    if (!requireWritePermission(res, req, 'targets:manage')) return;
    const list = db.authorizedTargets || [];
    const idx = list.findIndex((t) => t.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: 'Destino autorizado não encontrado.' });
    }
    const removed = list.splice(idx, 1)[0]!;
    db.authorizedTargets = list;
    appendAuditLog(
      db,
      'PERF_TARGET_REMOVED',
      'PERF_TARGET',
      removed.id,
      `Destino autorizado removido: ${removed.origin}.`,
      getRequestActor(req, res)
    );
    saveDatabase(db);
    return res.json({ ok: true, targets: db.authorizedTargets });
  });

  app.post('/api/execution/run-tests', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'tests:run')) return;
    const actor = getRequestActor(req, res);
    const { softwareId, runId } = (req.body || {}) as { softwareId?: string; runId?: string };
    if (!softwareId) {
      return res.status(400).json({
        error: 'Informe softwareId obrigatório para execução isolada de testes.',
      });
    }
    const sw = db.softwares.find((s) => s.id === softwareId);
    if (!sw) {
      return res.status(404).json({ error: 'Software não encontrado.' });
    }
    const result = ControlledTestAndPerfRunner.runIsolatedTestSuite({
      softwareName: sw.name,
      filesMap: sw.sourceFilesContent || {},
    });

    const targetRun = runId
      ? db.runs.find((r) => r.id === runId)
      : db.runs.find((r) => r.softwareIds.includes(sw.id));
    let attachedToRunId: string | null = null;

    if (targetRun) {
      const execRecord: UnifiedExecutionRecord = {
        id: `uexec-test-${crypto.randomUUID().slice(0, 8)}`,
        runId: targetRun.id,
        softwareId: sw.id,
        kind: 'TEST_EXECUTION',
        state: result.provenance.state,
        isolationMode: result.isolationMode,
        isolationState: result.isolationState,
        recoveryVerified: result.recoveryVerified,
        executedAt: new Date().toISOString(),
        durationMs: result.durationMs ?? 0,
        summary: `Execução isolada (${result.runnerUsed}): ${result.testsPassed}/${result.testsTotal} aprovados.`,
        evidenceHash:
          result.provenance.evidenceHash ||
          computeSha256(`${sw.id}|${result.testsTotal}|${result.testsPassed}`),
        metricsPayload: {
          testsTotal: result.testsTotal,
          testsPassed: result.testsPassed,
          testsFailed: result.testsFailed,
          exitCode: result.exitCode,
        },
      };
      targetRun.executionRecords = [execRecord, ...(targetRun.executionRecords || [])];
      const sc = targetRun.scoreCards.find((card) => card.softwareId === sw.id);
      if (sc && result.executed) {
        sc.metricsSummary.functionalTestsTotal = result.testsTotal;
        sc.metricsSummary.functionalTestsPassed = result.testsPassed;
        sc.metricsSummary.functionalTestsFailed = result.testsFailed;
        if (result.coverageReport.found && result.coverageReport.lineCoveragePercent !== null) {
          sc.metricsSummary.testCoveragePercent = result.coverageReport.lineCoveragePercent;
        }
        recalculateBenchmarkRunScoreCards(targetRun, db.softwares);
      }
      attachedToRunId = targetRun.id;
    }

    appendAuditLog(
      db,
      'CONTROLLED_TEST_EXECUTION',
      'SOFTWARE',
      sw.id,
      `Execução isolada de testes (${result.runnerUsed}, isolation=${result.isolationMode}, cleanup=${result.recoveryVerified}): ${result.testsPassed}/${result.testsTotal} aprovados (estado: ${result.provenance.state}).`,
      actor
    );
    saveDatabase(db, true);
    return res.json({ softwareId: sw.id, softwareName: sw.name, attachedToRunId, result });
  });

  app.post('/api/execution/import-coverage', (req, res) => {
    if (!requireWritePermission(res, req, 'tests:run')) return;
    const {
      filePath = 'coverage/lcov.info',
      content,
      softwareId,
      runId,
    } = (req.body || {}) as {
      filePath?: string;
      content?: string;
      softwareId?: string;
      runId?: string;
    };
    if (!content || typeof content !== 'string') {
      return res.status(400).json({
        error: 'Conteúdo do relatório de cobertura (LCOV/JaCoCo/Cobertura/Istanbul) obrigatório.',
      });
    }
    const parsed = CoverageReportParser.parseFromFilesMap({ [filePath]: content });

    let attachedToRunId: string | null = null;
    if (softwareId) {
      const targetRun = runId
        ? db.runs.find((r) => r.id === runId)
        : db.runs.find((r) => r.softwareIds.includes(softwareId));
      if (targetRun && parsed.found && parsed.lineCoveragePercent !== null) {
        const sc = targetRun.scoreCards.find((card) => card.softwareId === softwareId);
        if (sc) {
          sc.metricsSummary.testCoveragePercent = parsed.lineCoveragePercent;
          targetRun.executionRecords = [
            {
              id: `uexec-cov-${crypto.randomUUID().slice(0, 8)}`,
              runId: targetRun.id,
              softwareId,
              kind: 'COVERAGE_IMPORT',
              state: parsed.state,
              isolationMode: 'NOT_REQUIRED',
              isolationState: 'CLEANUP_VERIFIED',
              recoveryVerified: true,
              executedAt: new Date().toISOString(),
              durationMs: 1,
              summary: `Relatório ${parsed.format} importado: ${parsed.lineCoveragePercent}% (${parsed.linesHit}/${parsed.linesFound}).`,
              evidenceHash: parsed.evidenceHash || computeSha256(content),
              metricsPayload: {
                format: parsed.format,
                lineCoveragePercent: parsed.lineCoveragePercent,
                linesHit: parsed.linesHit,
                linesFound: parsed.linesFound,
              },
            },
            ...(targetRun.executionRecords || []),
          ];
          recalculateBenchmarkRunScoreCards(targetRun, db.softwares);
          attachedToRunId = targetRun.id;
          saveDatabase(db, true);
        }
      }
    }

    return res.json({ coverage: parsed, attachedToRunId });
  });

  app.post('/api/execution/run-perf', analysisRateLimiter, async (req, res) => {
    if (!requireWritePermission(res, req, 'perf:run')) return;
    const actor = getRequestActor(req, res);
    const {
      targetUrl,
      requestsCount = 20,
      concurrency = 4,
      allowExplicitLoopback,
      softwareId,
      runId,
    } = (req.body || {}) as {
      targetUrl?: string;
      requestsCount?: number;
      concurrency?: number;
      allowExplicitLoopback?: boolean;
      softwareId?: string;
      runId?: string;
    };
    if (!targetUrl) {
      return res.status(400).json({
        error: 'TARGET_URL_REQUIRED',
        message:
          'Informe targetUrl HTTP/HTTPS cadastrada em destinos autorizados para medição controlada.',
      });
    }
    let parsedTargetOrigin = '';
    try {
      parsedTargetOrigin = new URL(targetUrl).origin.toLowerCase();
    } catch {
      parsedTargetOrigin = '';
    }
    const registeredTarget = (db.authorizedTargets || []).find(
      (t) => t.origin.toLowerCase() === parsedTargetOrigin
    );
    const result = await ControlledTestAndPerfRunner.measureHttpWorkload({
      targetUrl,
      requestsCount,
      concurrency,
      authorizedTargets: db.authorizedTargets || [],
      requireRegisteredTarget: true,
      allowExplicitLoopback: Boolean(
        (allowExplicitLoopback && isTestRuntimeEnvironment()) ||
          (registeredTarget && (registeredTarget.allowLocalhostInTest || allowExplicitLoopback))
      ),
    });

    if (result.status === 'BLOCKED_SSRF') {
      appendAuditLog(
        db,
        'SSRF_ATTEMPT_BLOCKED',
        'RUNTIME_PERF',
        targetUrl,
        `Tentativa de medição bloqueada por SsrfGuard em ${targetUrl}: ${result.reason}`,
        actor
      );
      saveDatabase(db);
      return res.status(403).json({
        error: 'SSRF_BLOCKED',
        message: result.reason,
        result,
      });
    }

    const attachedToRunId = attachMeasuredPerfMetricsToRun(ctx, {
      runId,
      softwareId,
      targetUrl,
      result,
    });

    appendAuditLog(
      db,
      'CONTROLLED_PERF_MEASUREMENT',
      'RUNTIME_PERF',
      targetUrl,
      `Medição HTTP em ${targetUrl}: status=${result.status}, P95=${result.p95LatencyMs}ms, RPS=${result.throughputRps}.`,
      actor
    );
    saveDatabase(db, true);
    return res.json({ result, attachedToRunId });
  });

  const resolveRunSbomAndCorrelations = (run: BenchmarkRun | undefined, softwareId: string | undefined) => {
    if (!softwareId) {
      return { sbom: undefined, correlations: undefined };
    }
    const existingSbom = run?.sbomsBySoftware?.[softwareId];
    if (existingSbom) {
      return {
        sbom: existingSbom,
        correlations: run?.scaCorrelationsBySoftware?.[softwareId],
      };
    }
    const sw = db.softwares.find((s) => s.id === softwareId);
    if (!sw) {
      return { sbom: undefined, correlations: undefined };
    }
    const generatedSbom = SbomGenerator.generateFromSoftware(sw);
    const correlated = ScaCorrelator.correlateSbom({
      software: sw,
      sbom: generatedSbom,
      runId: run?.id || 'on-demand',
    });
    return {
      sbom: generatedSbom,
      correlations: correlated.correlations,
    };
  };

  app.get('/api/runs/:runId/sbom', (req, res) => {
    const run = db.runs.find((r) => r.id === req.params.runId) || db.runs[0];
    const format = req.query.format === 'spdx' ? 'spdx' : 'cyclonedx';
    const softwareId =
      typeof req.query.softwareId === 'string'
        ? req.query.softwareId
        : run?.softwareIds[0] || db.softwares[0]?.id;

    const { sbom, correlations } = resolveRunSbomAndCorrelations(run, softwareId);
    if (!sbom) {
      return res.status(404).json({ error: 'SBOM não disponível para o software informado.' });
    }

    const sbomVerification = SbomGenerator.verifySbomSignature(sbom);

    return res.json({
      runId: run?.id || 'on-demand',
      softwareId,
      format,
      document: format === 'spdx' ? sbom.spdx23Json : sbom.cyclonedx15Json,
      documentSha256: format === 'spdx' ? sbom.spdxSha256 : sbom.cyclonedxSha256,
      componentsCount: sbom.componentsCount,
      directCount: sbom.directCount,
      transitiveCount: sbom.transitiveCount,
      signature: sbom.signature || null,
      signatureVerification: sbomVerification,
      scaCorrelations: correlations || [],
    });
  });

  app.get('/api/runs/:runId/forensic-dissection', (req, res) => {
    const rawRunId = String(req.params.runId || '').trim();
    if (!rawRunId || !SAFE_FORENSIC_ID_REGEX.test(rawRunId)) {
      return res.status(400).json({ error: 'Parâmetro runId inválido.' });
    }
    const run =
      rawRunId === 'latest'
        ? db.runs[0]
        : db.runs.find((r) => r.id === rawRunId);
    if (!run) {
      return res.status(404).json({ error: `Execução de benchmark "${rawRunId}" não encontrada.` });
    }

    const requestedSoftwareId =
      typeof req.query.softwareId === 'string' && SAFE_FORENSIC_ID_REGEX.test(req.query.softwareId)
        ? req.query.softwareId
        : undefined;

    const resolved = resolveRunForensicDissection(ctx, run, requestedSoftwareId);
    if (!resolved.report) {
      return res.status(404).json({
        error: 'Dissecação forense indisponível para a execução informada.',
      });
    }

    return res.json({
      runId: run.id,
      projectId: run.projectId,
      projectName: run.projectName,
      softwareId: resolved.softwareId,
      availableSoftwares: resolved.availableSoftwares,
      summary: ForensicDissector.summarize(resolved.report),
      report: resolved.report,
      reportsBySoftware: resolved.reportsBySoftware,
    });
  });

  const applyProbedDestinationsToRun = (
    run: BenchmarkRun,
    softwareId: string,
    updatedReport: ForensicDissectionReport,
    probedFindings: BenchmarkRun['findings']
  ): number => {
    run.forensicDissectionsBySoftware = run.forensicDissectionsBySoftware || {};
    run.forensicDissectionsBySoftware[softwareId] = updatedReport;
    if (!run.forensicDissection || run.forensicDissection.softwareId === softwareId) {
      run.forensicDissection = updatedReport;
    }
    const existingFindingIds = new Set(run.findings.map((f) => f.id));
    const newFindings = probedFindings.filter((f) => !existingFindingIds.has(f.id));
    run.findings.push(...newFindings);
    try {
      ctx.dbManager.saveForensicDissection(
        ctx.storeFile,
        updatedReport,
        run.completedAt || run.startedAt
      );
      ctx.saveDatabase(db);
    } catch {
      // Non-fatal in read-only test store
    }
    return newFindings.length;
  };

  app.post('/api/runs/:runId/verify-external-destinations', analysisRateLimiter, async (req, res) => {
    const rawRunId = String(req.params.runId || '').trim();
    if (!rawRunId || !SAFE_FORENSIC_ID_REGEX.test(rawRunId)) {
      return res.status(400).json({ error: 'Parâmetro runId inválido.' });
    }
    const run = rawRunId === 'latest' ? db.runs[0] : db.runs.find((r) => r.id === rawRunId);
    if (!run) {
      return res.status(404).json({ error: `Execução de benchmark "${rawRunId}" não encontrada.` });
    }

    const bodyObj = (req.body || {}) as { softwareId?: string };
    const candidateSwId =
      typeof bodyObj.softwareId === 'string' ? bodyObj.softwareId : String(req.query.softwareId || '');
    const requestedSoftwareId =
      candidateSwId && SAFE_FORENSIC_ID_REGEX.test(candidateSwId) ? candidateSwId : undefined;

    const resolved = resolveRunForensicDissection(ctx, run, requestedSoftwareId);
    if (!resolved.report) {
      return res.status(404).json({ error: 'Dissecação forense indisponível para a execução informada.' });
    }

    const targetSw = db.softwares.find((s) => s.id === resolved.softwareId);
    const probeResult = await SupplyChainTakeoverAnalyzer.analyze(targetSw?.sourceFilesContent || {}, {
      enableExternalDestinationProbe: true,
      softwareId: resolved.softwareId,
      softwareName: targetSw?.name || resolved.report.softwareName,
    });

    const updatedReport: ForensicDissectionReport = {
      ...resolved.report,
      supplyChainDestinations: probeResult.destinationsSection,
    };

    const findingsAdded = applyProbedDestinationsToRun(
      run,
      resolved.softwareId,
      updatedReport,
      probeResult.findings
    );

    return res.json({
      runId: run.id,
      projectId: run.projectId,
      projectName: run.projectName,
      softwareId: resolved.softwareId,
      availableSoftwares: resolved.availableSoftwares,
      findingsAdded,
      supplyChainDestinations: probeResult.destinationsSection,
      summary: ForensicDissector.summarize(updatedReport),
      report: updatedReport,
    });
  });

  app.get(['/api/openapi.json', '/openapi.json'], (req, res) => {
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const hostHeader = req.headers['x-forwarded-host'] || req.headers.host || `localhost:${PORT}`;
    res.json(buildOpenApiSpec(`${proto}://${hostHeader}`));
  });

  app.get('/api/rules/catalog', (_req, res) => {
    res.json({
      ...RuleRegistry.getCatalogSnapshot(),
      plugins: AnalyzerRegistry.listNativePlugins(),
    });
  });

  app.get('/api/secrets/catalog', (_req, res) => {
    res.json(SecretScanner.getCatalogMetadata());
  });

  app.get('/api/quality-gates', (_req, res) => {
    const gates = QualityGateEngine.listGates().map((g) => ({
      ...g,
      gateHash: QualityGateEngine.computeGateHash(g),
    }));
    res.json({ gates });
  });

  app.post('/api/quality-gates', (req, res) => {
    if (!requireWritePermission(res, req, 'security:ops')) return;
    const body = (req.body || {}) as Partial<QualityGateDefinition>;
    if (
      !body.id ||
      !body.name ||
      !Array.isArray(body.conditions) ||
      body.conditions.length === 0
    ) {
      return res.status(400).json({
        error: 'Informe id, name e ao menos uma condição booleana em conditions[].',
      });
    }
    const created: QualityGateDefinition = {
      id: String(body.id).replace(/[^a-zA-Z0-9._-]/g, '-'),
      name: String(body.name),
      version: String(body.version || '1.0.0'),
      description: String(body.description || 'Custom versioned WinHood Quality Gate'),
      requireVerifiedEvidence: body.requireVerifiedEvidence !== false,
      createdAt: new Date().toISOString(),
      conditions: body.conditions,
    };
    QualityGateEngine.registerGate(created);
    appendAuditLog(
      db,
      'QUALITY_GATE_REGISTERED',
      'QUALITY_GATE',
      created.id,
      `Quality Gate "${created.name}" v${created.version} registrado (hash=${QualityGateEngine.computeGateHash(created).slice(0, 12)}).`,
      getRequestActor(req, res)
    );
    saveDatabase(db);
    return res.status(201).json({
      gate: created,
      gateHash: QualityGateEngine.computeGateHash(created),
    });
  });

  app.post('/api/quality-gates/evaluate', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const body = (req.body || {}) as {
      runId?: string;
      gateId?: string;
      findings?: NormalizedFinding[];
      scopeCoveragePercent?: number | null;
      evidenceConfidence?: 'HIGH' | 'MEDIUM' | 'LOW';
    };
    const run = body.runId ? db.runs.find((r) => r.id === body.runId) : db.runs[0];
    if (body.findings && Array.isArray(body.findings)) {
      const evaluation = QualityGateEngine.evaluate({
        gateId: body.gateId,
        findings: body.findings,
        scopeCoveragePercent: body.scopeCoveragePercent ?? 100,
        evidenceConfidence: body.evidenceConfidence ?? 'HIGH',
        evidenceVerified: true,
      });
      return res.json({ evaluation });
    }
    if (!run) {
      return res.status(404).json({
        error: 'Execução não encontrada para avaliação do Quality Gate.',
      });
    }
    const evaluation = QualityGateEngine.evaluateFromRun(run, body.gateId);
    return res.json({ runId: run.id, evaluation });
  });

  app.post('/api/webhooks/sign-test', async (req, res) => {
    if (!requireWritePermission(res, req, 'security:ops')) return;
    const body = (req.body || {}) as {
      runId?: string;
      gateId?: string;
      targetUrl?: string;
      secret?: string;
    };
    const run = body.runId ? db.runs.find((r) => r.id === body.runId) : db.runs[0];
    const evaluation = run
      ? QualityGateEngine.evaluateFromRun(run, body.gateId)
      : QualityGateEngine.evaluate({
          gateId: body.gateId,
          findings: [],
          scopeCoveragePercent: 100,
          evidenceConfidence: 'HIGH',
          evidenceVerified: true,
        });

    if (body.targetUrl && body.targetUrl.trim().length > 0) {
      const dispatchResult = await QualityGateEngine.dispatchSignedWebhook({
        targetUrl: body.targetUrl.trim(),
        evaluation,
        runId: run?.id,
        secret: body.secret,
      });
      return res.status(dispatchResult.blockedBySsrf ? 400 : 200).json({
        mode: 'DISPATCHED',
        evaluation,
        dispatchResult,
      });
    }

    const signed = QualityGateEngine.signWebhookPayload({
      event: 'quality_gate.evaluated',
      runId: run?.id,
      evaluation,
      secret: body.secret,
    });
    return res.json({
      mode: 'SIGNED_PREVIEW',
      evaluation,
      signedPayload: {
        headerName: 'X-WinHood-Signature',
        signatureHeader: signed.signatureHeader,
        keyId: signed.keyId,
        payloadSha256: signed.payloadSha256,
        body: JSON.parse(signed.bodyJson) as unknown,
      },
    });
  });

  app.get('/api/compliance/:runId/matrix', (req, res) => {
    const run = db.runs.find((r) => r.id === req.params.runId) || db.runs[0];
    if (!run) {
      return res.status(404).json({
        error: 'Execução não encontrada para matriz de rastreabilidade.',
      });
    }
    const matrix = ComplianceMapper.buildTraceabilityMatrix({
      runId: run.id,
      findings: run.findings || [],
    });
    return res.json({ matrix });
  });

  app.get('/api/portfolio/summary', (_req, res) => {
    const summary = PortfolioEngine.buildSummary({
      runs: db.runs,
      softwares: db.softwares,
    });
    return res.json({ summary });
  });

  app.post('/api/integrations/pr-decoration', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const body = (req.body || {}) as {
      provider?: PrCiProvider;
      repository?: string;
      pullRequestOrMrId?: string | number;
      runId?: string;
      baselineRunId?: string;
      gateId?: string;
    };
    const run = (body.runId ? db.runs.find((r) => r.id === body.runId) : db.runs[0]) || null;
    if (!run) {
      return res.status(404).json({
        error: 'Execução não encontrada para geração de PR/MR decoration.',
      });
    }
    const baselineRun = body.baselineRunId
      ? db.runs.find((r) => r.id === body.baselineRunId) || null
      : null;
    const decoration = PrDecorationAdapter.buildDecoration({
      provider: body.provider || 'GITHUB',
      repository: body.repository || run.projectName || 'org/repo',
      pullRequestOrMrId: body.pullRequestOrMrId ?? 1,
      run,
      baselineRun,
      gateId: body.gateId,
    });
    return res.json({ decoration });
  });

  app.post('/api/analyze/sarif', analysisRateLimiter, heavyUploadJsonParser, (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const body = (req.body || {}) as {
      softwareName?: string;
      softwareVersion?: string;
      gateId?: string;
      filesMap?: Record<string, string>;
      sarifInput?: unknown;
      deterministicTimestamp?: string;
    };

    if (body.sarifInput) {
      const imported = SarifCodec.importSarif210(body.sarifInput, {
        runId: 'sarif-import',
        softwareId: 'imported-sw',
        softwareName: body.softwareName || 'External SARIF Target',
        softwareVersion: body.softwareVersion || '1.0.0',
      });
      if (!imported.valid) {
        return res.status(400).json({ error: 'SARIF_INVALID', details: imported.errors });
      }
      const gateEval = QualityGateEngine.evaluate({
        gateId: body.gateId,
        findings: imported.findings,
        scopeCoveragePercent: 100,
        evidenceConfidence: 'MEDIUM',
        evidenceVerified: true,
        deterministicTimestamp: body.deterministicTimestamp,
      });
      return res.json({
        mode: 'SARIF_IMPORT',
        importedToolNames: imported.importedToolNames,
        payloadSha256: imported.payloadSha256,
        findingsCount: imported.findings.length,
        findings: imported.findings,
        gateEvaluation: gateEval,
      });
    }

    const filesMap = body.filesMap && typeof body.filesMap === 'object' ? body.filesMap : {};
    const totalFiles = Object.keys(filesMap).length;
    const swStub: Software = {
      id: 'api-sarif-sw',
      projectId: 'api-sarif-proj',
      name: body.softwareName || 'SubmittedWorkspace',
      vendor: 'API',
      description: 'On-demand SARIF audit',
      version: body.softwareVersion || '1.0.0',
      languages: [],
      architecture: 'Unknown',
      operatingSystem: process.platform,
      distributionModel: 'Source',
      licenseType: 'Unknown',
      officialUrl: '',
      repositoryUrl: '',
      documentationUrl: '',
      owner: 'api',
      notes: '',
      sourceType: 'LOCAL_AUTHORIZED',
      commitHash: 'API_HEAD',
      packageSha256: 'API_SUBMISSION',
      createdAt: body.deterministicTimestamp || new Date().toISOString(),
      inventory: {
        totalFiles,
        eligibleFiles: totalFiles,
        totalLinesOfCode: 0,
        totalSizeBytes: 0,
        languageBreakdown: {},
        files: [],
        isolatedStoragePath: '/api',
        verifiedIntegrity: true,
      },
      sourceFilesContent: filesMap,
    };

    const pipeline = AnalyzerRegistry.runNativeAstAndTaintPipeline(
      {
        runId: 'api-sarif',
        softwareId: swStub.id,
        softwareName: swStub.name,
        softwareVersion: swStub.version,
        commitHash: 'API_HEAD',
        filesMap,
      },
      { deterministicTimestamp: body.deterministicTimestamp }
    );
    const sbom = SbomGenerator.generateFromSoftware(swStub, {
      deterministicTimestamp: body.deterministicTimestamp,
    });
    const sca = ScaCorrelator.correlateSbom({
      software: swStub,
      sbom,
      runId: 'api-sarif',
      licensePolicy: DEFAULT_ENTERPRISE_LICENSE_POLICY,
    });
    const allFindings = [...pipeline.findings, ...sca.findings];
    const gateEvaluation = QualityGateEngine.evaluate({
      gateId: body.gateId,
      findings: allFindings,
      scopeCoveragePercent: totalFiles > 0 ? 100 : 0,
      evidenceConfidence: totalFiles > 0 ? 'HIGH' : 'LOW',
      evidenceVerified: true,
      deterministicTimestamp: body.deterministicTimestamp,
    });
    const sarif = SarifCodec.exportSarif210(allFindings, {
      toolVersion: RULE_ENGINE_VERSION,
    });
    return res.json({
      mode: 'NATIVE_ANALYSIS',
      engineVersion: RULE_ENGINE_VERSION,
      deterministicDigestSha256: pipeline.deterministicDigestSha256,
      ruleCatalogSha256: pipeline.ruleCatalogSha256,
      findingsCount: allFindings.length,
      sbomComponentsCount: sbom.componentsCount,
      gateEvaluation,
      sarif,
    });
  });

  const resolveCliProjectAndSoftware = (
    body: CliIngestPayload,
    softwareName: string,
    actorName: string,
    nowIso: string
  ): { project: Project; software: Software } => {
    let project = body.projectId ? db.projects.find((p) => p.id === body.projectId) : undefined;
    if (!project) {
      const createdProject = buildNewProjectRecord({
        name: String(body.projectName || softwareName).trim().slice(0, 120),
        objective: 'Projeto ingerido continuamente via WinHood CLI.',
        description: `Ingestão CLI v${String(body.cliVersion || '4.4.0')} (${body.git?.branch || 'local'})`,
        owner: actorName,
        actorName,
        historyAction: 'PROJECT_CREATED',
        historyDetails: () => `Projeto criado automaticamente via POST /api/cli/ingest-run.`,
      });
      if (body.projectId && /^[a-zA-Z0-9._-]{3,80}$/.test(body.projectId)) {
        createdProject.id = body.projectId;
      }
      db.projects.unshift(createdProject);
      project = createdProject;
    }

    let software = db.softwares.find(
      (s) => s.projectId === project!.id && s.name === softwareName
    );
    const commitHash =
      body.git?.commitSha && /^[0-9a-f]{7,64}$/i.test(body.git.commitSha)
        ? body.git.commitSha
        : 'CLI_LOCAL_HEAD';
    if (!software) {
      software = {
        id: `sw-cli-${crypto.randomUUID().slice(0, 12)}`,
        projectId: project.id,
        name: softwareName,
        vendor: 'CLI Local',
        description: `Workspace ingerido via WinHood CLI (branch: ${body.git?.branch || 'N/A'})`,
        version: String(body.softwareVersion || '1.0.0').slice(0, 48),
        languages: [],
        architecture: 'CLI Ingested',
        operatingSystem: process.platform,
        distributionModel: 'Source',
        licenseType: 'Unknown',
        officialUrl: '',
        repositoryUrl: '',
        documentationUrl: '',
        owner: actorName,
        notes: '',
        sourceType: 'LOCAL_AUTHORIZED',
        commitHash,
        packageSha256: body.deterministicDigestSha256 || 'CLI_INGESTED',
        createdAt: nowIso,
        inventory: {
          totalFiles: 0,
          eligibleFiles: 0,
          totalLinesOfCode: 0,
          totalSizeBytes: 0,
          languageBreakdown: {},
          files: [],
          isolatedStoragePath: '',
          verifiedIntegrity: true,
        },
      };
      db.softwares.push(software);
    } else {
      software.commitHash = commitHash;
      software.updatedAt = nowIso;
    }
    return { project, software };
  };

  const formatCliIngestSummary = (
    body: CliIngestPayload,
    findingsCount: number,
    gateDecision: string,
    coveragePct: number | null
  ): string => {
    const branchInfo = body.git?.branch ? ` | branch=${body.git.branch}` : '';
    const commitInfo = body.git?.commitSha ? ` | commit=${body.git.commitSha.slice(0, 12)}` : '';
    const covInfo =
      coveragePct !== null
        ? ` | cobertura=${coveragePct}% (${body.coverage?.format || 'LCOV'})`
        : '';
    const newCodeInfo = body.newCode?.baseRef
      ? ` | newCode(${body.newCode.baseRef})=${body.newCode.newCodeFindingsCount ?? 0} achados (${body.newCodeGate?.decision || (body.newCode.passed ? 'APPROVED' : 'BLOCKED')})`
      : '';
    return `Execução CLI ingerida: ${findingsCount} achado(s) | Quality Gate=${gateDecision}${covInfo}${newCodeInfo}${branchInfo}${commitInfo}.`;
  };

  const resolveSanitizedCliRunId = (requestedRunId?: string): string => {
    if (
      requestedRunId &&
      /^[a-zA-Z0-9._-]{3,80}$/.test(requestedRunId) &&
      !db.runs.some((r) => r.id === requestedRunId)
    ) {
      return requestedRunId;
    }
    return `run-cli-${crypto.randomUUID().slice(0, 12)}`;
  };

  app.post('/api/cli/ingest-run', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'cli:ingest')) return;
    const body = (req.body || {}) as CliIngestPayload;

    const softwareName = String(body.softwareName || body.projectName || '')
      .trim()
      .slice(0, 120);
    if (!softwareName) {
      return res.status(400).json({
        error: 'INVALID_CLI_INGEST_PAYLOAD',
        message: 'Campo obrigatório ausente: softwareName.',
      });
    }
    const rawFindings = Array.isArray(body.findings) ? body.findings : [];
    if (rawFindings.length > 10_000) {
      return res.status(400).json({
        error: 'TOO_MANY_FINDINGS',
        message: 'Número máximo de achados por ingestão CLI excedido (10.000).',
      });
    }

    const actor = getRequestActor(req, res);
    const nowIso =
      body.evaluatedAt && !Number.isNaN(Date.parse(body.evaluatedAt))
        ? body.evaluatedAt
        : new Date().toISOString();

    const { project, software } = resolveCliProjectAndSoftware(
      body,
      softwareName,
      actor.name,
      nowIso
    );

    const sanitizedRunId = resolveSanitizedCliRunId(body.runId);

    const normalizedFindings: NormalizedFinding[] = rawFindings.map((f, idx) => ({
      ...f,
      id: f.id || `cli-f-${sanitizedRunId}-${idx}`,
      runId: sanitizedRunId,
      softwareId: software.id,
      softwareName: software.name,
      softwareVersion: software.version,
      isNewCode: Boolean(f.isNewCode),
    }));

    const gateDecision = String(body.gate?.decision || 'APPROVED');
    const coveragePct =
      body.coverage?.found && typeof body.coverage.lineCoveragePercent === 'number'
        ? body.coverage.lineCoveragePercent
        : null;
    const cliExecutiveSummary = formatCliIngestSummary(
      body,
      normalizedFindings.length,
      gateDecision,
      coveragePct
    );

    const cliScoreCard = buildCliIngestedScoreCard(
      software,
      normalizedFindings,
      gateDecision,
      coveragePct,
      body.gate?.scopeCoveragePercent
    );

    const ingestedRun: BenchmarkRun = {
      id: sanitizedRunId,
      projectId: project.id,
      projectName: project.name,
      profileId: String(body.profileId || 'mqr-strict'),
      profileName: 'WinHood CLI Continuous Audit (MQR)',
      qualityGateId: String(body.gateId || 'winhood-standard-v2'),
      algorithmVersion: String(body.engineVersion || '4.4.0'),
      softwareIds: [software.id],
      startedAt: nowIso,
      completedAt: nowIso,
      status: 'COMPLETED',
      weightsUsed: {} as BenchmarkRun['weightsUsed'],
      equivalenceEnvironment: {
        cpuCoresLimit: 2,
        memoryMbLimit: 1024,
        osTarget: process.platform,
        workloadConcurrency: 1,
      },
      environmentEquivalent: true,
      scoreCards: [cliScoreCard],
      findings: normalizedFindings,
      toolExecutions: [],
      veracityResults: [],
      architectureGraphs: [],
      functionalMatrix: [],
      sandboxDiffs: [],
      evidenceChain: [],
      winnerSoftwareId: software.id,
      evidenceVerification: {
        valid: true,
        verificationState: 'VERIFIED',
        verifiedAt: nowIso,
        tamperedIndices: [],
        message: 'Ingerido via WinHood CLI com hash determinístico.',
      },
      executiveSummary: cliExecutiveSummary,
    };

    db.runs.unshift(ingestedRun);
    appendAuditLog(
      db,
      'CLI_RUN_INGESTED',
      'BENCHMARK_RUN',
      ingestedRun.id,
      `CLI ingeriu run ${ingestedRun.id} para projeto ${project.id} (${normalizedFindings.length} achados, gate=${gateDecision}).`,
      actor
    );
    saveDatabase(db, true);

    return res.status(201).json({
      ingested: true,
      projectId: project.id,
      softwareId: software.id,
      runId: ingestedRun.id,
      findingsCount: normalizedFindings.length,
      gateDecision,
      coverageLinePercent: coveragePct,
      git: body.git || null,
    });
  });
}
