import { RuleRegistry } from '../../analyzers/RuleRegistry';
import { QualityGateEngine } from '../../gate/QualityGateEngine';
import { redactSecretsInText } from '../../security/SecretRedactor';
import type { AIEvidenceReference } from '../../storage/AIConversationStore';
import type { BenchmarkRun, NormalizedFinding, Project, Software } from '../../types/benchmark';
import type { ForensicDissectionReport } from '../../types/forensic';
import { encapsulateUntrustedCodeSnippet } from '../routes/ollamaTranslatorRoutes';
import type { PersistentDatabaseState } from '../serverContext';
import type { AIChatToolDefinition } from './AIProviderTypes';

export interface AIEvaluationScope {
  projectId: string | null;
  softwareId: string | null;
  runId: string | null;
  findingId: string | null;
}

export interface AIToolExecutionOutcome {
  ok: boolean;
  toolName: string;
  summary: string;
  data: Record<string, unknown>;
  references: AIEvidenceReference[];
  truncated: boolean;
}

const MAX_SNIPPET_CHARS = 900;
const MAX_LIST_LIMIT = 25;

export const AI_EVALUATION_TOOL_DEFINITIONS: AIChatToolDefinition[] = [
  {
    name: 'get_evaluation_summary',
    description:
      'Retorna o resumo executivo e técnico da avaliação ativa do WinHood (projeto, softwares analisados, contagens por severidade, MQR, Quality Gate e versão do motor).',
    parameters: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'get_score_breakdown',
    description:
      'Retorna o detalhamento de pontuações (ScoreCards) por categoria, pesos aplicados, penalidades e cobertura medida da avaliação ativa.',
    parameters: {
      type: 'object',
      properties: {
        softwareId: { type: 'string', description: 'Opcional: ID do software dentro da avaliação ativa.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'compare_evaluations',
    description:
      'Compara a avaliação ativa com outra execução (runId) pertencente ao mesmo projeto, ou compara dois softwares da avaliação ativa (A vs B).',
    parameters: {
      type: 'object',
      properties: {
        compareRunId: { type: 'string', description: 'Opcional: ID de outra execução do mesmo projeto para comparar evolução.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'list_findings',
    description:
      'Lista achados (Issues) da avaliação ativa filtrados por severidade, categoria, regra, arquivo ou software.',
    parameters: {
      type: 'object',
      properties: {
        severity: { type: 'string', description: 'Filtro opcional: BLOCKER, CRITICAL, HIGH, MEDIUM, LOW, INFO.' },
        category: { type: 'string', description: 'Filtro opcional: security, code_quality, reliability, database, etc.' },
        ruleId: { type: 'string', description: 'Filtro opcional de regra (ex: ts:S3649, taint:S2076).' },
        fileQuery: { type: 'string', description: 'Substring opcional do caminho do arquivo.' },
        softwareId: { type: 'string', description: 'Filtro opcional de software.' },
        limit: { type: 'number', description: 'Máximo de achados retornados (1 a 25, padrão 12).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_finding_details',
    description:
      'Retorna os detalhes forenses completos de um achado específico da avaliação ativa (evidência, snippet isolado, CWE, OWASP, impacto MQR, remediação e fluxo Taint se houver).',
    parameters: {
      type: 'object',
      properties: {
        findingId: { type: 'string', description: 'ID do achado (ou regra/arquivo parcial se não souber o ID exato).' },
      },
      required: ['findingId'],
      additionalProperties: false,
    },
  },
  {
    name: 'get_rule_explanation',
    description:
      'Consulta o catálogo oficial de regras do WinHood (RuleRegistry) para explicar uma regra específica (CWE, OWASP, MQR, remediação e exemplos TP/TN).',
    parameters: {
      type: 'object',
      properties: {
        ruleId: { type: 'string', description: 'Identificador da regra (ex: ts:S3649, taint:S2083, wh-sct-001).' },
      },
      required: ['ruleId'],
      additionalProperties: false,
    },
  },
  {
    name: 'get_taint_flow',
    description:
      'Retorna fluxos de Taint Analysis (Source -> Propagator -> Sink) e superfície de ataque identificados na avaliação ativa.',
    parameters: {
      type: 'object',
      properties: {
        findingId: { type: 'string', description: 'Opcional: ID de um achado específico para detalhar o fluxo.' },
        limit: { type: 'number', description: 'Máximo de fluxos retornados (1 a 15).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_sca_details',
    description:
      'Retorna vulnerabilidades SCA (CVEs em dependências), reachability determinístico, status das bases offline (Grype/OSV) e CVEs prioritários da avaliação ativa.',
    parameters: {
      type: 'object',
      properties: {
        severity: { type: 'string', description: 'Filtro opcional de severidade.' },
        limit: { type: 'number', description: 'Máximo de itens (1 a 20).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_security_hotspots',
    description:
      'Lista Security Hotspots da avaliação ativa separados de Issues confirmadas, incluindo status de revisão e critérios de triagem.',
    parameters: {
      type: 'object',
      properties: {
        limit: { type: 'number', description: 'Máximo de hotspots (1 a 20).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_quality_gate',
    description:
      'Retorna o veredito oficial determinístico do Quality Gate (PASSED/FAILED/INCONCLUSIVE), condições avaliadas e motivos objetivos.',
    parameters: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'get_code_quality_metrics',
    description:
      'Retorna métricas de qualidade de código, dívida técnica SQALE, clones/duplicação, complexidade, profundidade de análise por linguagem e grafo de dependências.',
    parameters: {
      type: 'object',
      properties: {
        softwareId: { type: 'string', description: 'Opcional: ID do software.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_sbom_summary',
    description:
      'Retorna o resumo do SBOM (componentes detectados, ecossistemas, licenças e status dos scanners Syft/Grype/OSV) da avaliação ativa.',
    parameters: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'get_supply_chain_findings',
    description:
      'Retorna achados de Supply Chain Takeover (imagens Docker sem digest, curl|sh, actions sem SHA, domínios/repositórios suspeitos) da avaliação ativa.',
    parameters: {
      type: 'object',
      properties: {
        limit: { type: 'number', description: 'Máximo de itens (1 a 20).' },
      },
      additionalProperties: false,
    },
  },
];

function clampLimit(raw: unknown, fallback: number, max = MAX_LIST_LIMIT): number {
  const n = typeof raw === 'number' ? Math.floor(raw) : Number.parseInt(String(raw ?? ''), 10);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(max, n);
}

function safeSnippet(raw: string | undefined | null): { text: string; truncated: boolean } {
  const clean = redactSecretsInText(String(raw || '').trim());
  if (!clean) return { text: '', truncated: false };
  const truncated = clean.length > MAX_SNIPPET_CHARS;
  const sliced = truncated ? `${clean.slice(0, MAX_SNIPPET_CHARS)}\n// ... [snippet truncado por segurança]` : clean;
  return {
    text: encapsulateUntrustedCodeSnippet(sliced),
    truncated,
  };
}

function resolveScopedRun(
  db: PersistentDatabaseState,
  scope: AIEvaluationScope,
): { run: BenchmarkRun | null; project: Project | null; softwares: Software[] } {
  const runs = db.runs || [];
  let run: BenchmarkRun | null = null;
  if (scope.runId) {
    run = runs.find((r) => r.id === scope.runId) ?? null;
  } else if (scope.projectId) {
    const projectRuns = runs.filter((r) => r.projectId === scope.projectId);
    run = projectRuns.length > 0 ? projectRuns[projectRuns.length - 1]! : null;
  } else if (runs.length > 0) {
    run = runs[runs.length - 1]!;
  }

  const projectId = run?.projectId ?? scope.projectId ?? null;
  const project = projectId ? (db.projects || []).find((p) => p.id === projectId) ?? null : null;
  const softwareIds = new Set(run?.softwareIds ?? (scope.softwareId ? [scope.softwareId] : []));
  const softwares = (db.softwares || []).filter((s) =>
    softwareIds.size > 0 ? softwareIds.has(s.id) : projectId ? s.projectId === projectId : false
  );

  return { run, project, softwares };
}

function getScopedFindings(run: BenchmarkRun | null, scope: AIEvaluationScope, softwareIdOverride?: string): NormalizedFinding[] {
  if (!run) return [];
  const targetSoftware = softwareIdOverride || scope.softwareId || null;
  const all = run.findings || [];
  if (!targetSoftware) return all;
  return all.filter((f) => f.softwareId === targetSoftware);
}

function getScopedForensicReports(
  run: BenchmarkRun | null,
  scope: AIEvaluationScope,
  softwareIdOverride?: string,
): Array<{ softwareId: string; report: ForensicDissectionReport }> {
  if (!run?.forensicDissectionsBySoftware) return [];
  const targetSoftware = softwareIdOverride || scope.softwareId || null;
  return Object.entries(run.forensicDissectionsBySoftware)
    .filter(([swId]) => (!targetSoftware ? true : swId === targetSoftware))
    .map(([softwareId, report]) => ({ softwareId, report }));
}

function findingToReference(f: NormalizedFinding, runId: string): AIEvidenceReference {
  return {
    kind: f.issueKind === 'SECURITY_HOTSPOT' ? 'hotspot' : 'finding',
    id: f.id,
    label: `${f.originalRuleId} (${f.filePath}:${f.lineNumber ?? 1})`,
    ruleId: f.originalRuleId,
    filePath: f.filePath,
    lineNumber: f.lineNumber ?? 1,
    runId,
    category: f.category,
    severity: f.severity,
  };
}

function isScaFinding(f: NormalizedFinding): boolean {
  const tool = `${f.toolId || ''} ${f.toolName || ''}`.toLowerCase();
  const rule = (f.originalRuleId || '').toLowerCase();
  return (
    f.category === 'SCA' ||
    tool.includes('osv') ||
    tool.includes('grype') ||
    tool.includes('sca') ||
    rule.includes('cve-') ||
    rule.includes('ghsa-') ||
    rule.startsWith('sca:')
  );
}

function isSupplyChainFinding(f: NormalizedFinding): boolean {
  const rule = (f.originalRuleId || '').toLowerCase();
  const title = (f.title || '').toLowerCase();
  return (
    rule.includes('sct') ||
    rule.includes('sc-takeover') ||
    rule.includes('supply') ||
    rule.includes('gha-') ||
    title.includes('supply chain') ||
    title.includes('takeover') ||
    title.includes('unpinned')
  );
}

interface ScopedToolContext {
  db: PersistentDatabaseState;
  scope: AIEvaluationScope;
  run: BenchmarkRun;
  project: Project | null;
  softwares: Software[];
  scopedFindings: NormalizedFinding[];
  rawArgs: Record<string, unknown>;
}

function handleGetRuleExplanation(rawArgs: Record<string, unknown>): AIToolExecutionOutcome {
  const toolName = 'get_rule_explanation';
  const ruleId = String(rawArgs.ruleId || '').trim();
  if (!ruleId) {
    return { ok: false, toolName, summary: 'Parâmetro ruleId obrigatório.', data: { error: 'MISSING_RULE_ID' }, references: [], truncated: false };
  }
  const allRules = RuleRegistry.getAllRules();
  const rule =
    allRules.find((r) => r.ruleId.toLowerCase() === ruleId.toLowerCase()) ??
    allRules.find((r) => r.ruleId.toLowerCase().includes(ruleId.toLowerCase()));
  if (!rule) {
    return {
      ok: true,
      toolName,
      summary: `Regra ${ruleId} não encontrada no catálogo nativo do WinHood.`,
      data: { found: false, ruleId, catalogSize: allRules.length },
      references: [],
      truncated: false,
    };
  }
  return {
    ok: true,
    toolName,
    summary: `Regra ${rule.ruleId}: ${rule.title}`,
    data: {
      found: true,
      ruleId: rule.ruleId,
      title: rule.title,
      description: rule.description,
      category: rule.category,
      severity: rule.severity,
      cwe: rule.cwe,
      owaspTop10: rule.owaspTop10,
      cvssBase: rule.cvssBase,
      languages: rule.languages,
      remediation: rule.remediation,
      effortMinutes: rule.effortMinutes,
      packId: rule.packId,
      positiveExamples: rule.positiveExamples?.slice(0, 2) ?? [],
      negativeExamples: rule.negativeExamples?.slice(0, 2) ?? [],
    },
    references: [{ kind: 'rule', id: rule.ruleId, label: `${rule.ruleId} — ${rule.title}`, ruleId: rule.ruleId, category: rule.category, severity: rule.severity }],
    truncated: false,
  };
}

function handleGetEvaluationSummary(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const severityCounts: Record<string, number> = {};
  let hotspotsCount = 0;
  let issuesCount = 0;
  for (const f of ctx.scopedFindings) {
    severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
    if (f.issueKind === 'SECURITY_HOTSPOT') hotspotsCount += 1;
    else issuesCount += 1;
  }
  const gate = QualityGateEngine.evaluateFromRun(ctx.run);
  return {
    ok: true,
    toolName: 'get_evaluation_summary',
    summary: `Resumo da avaliação ${ctx.run.id}: ${issuesCount} issues, ${hotspotsCount} hotspots, Quality Gate ${gate.decision}.`,
    data: {
      runId: ctx.run.id,
      projectId: ctx.run.projectId,
      projectName: ctx.project?.name || ctx.run.projectName,
      status: ctx.run.status,
      algorithmVersion: ctx.run.algorithmVersion,
      startedAt: ctx.run.startedAt,
      completedAt: ctx.run.completedAt,
      softwares: ctx.softwares.map((s) => ({
        id: s.id,
        name: s.name,
        version: s.version,
        languages: s.languages,
        totalFiles: s.inventory?.totalFiles ?? 0,
        totalLinesOfCode: s.inventory?.totalLinesOfCode ?? 0,
      })),
      totalFindings: ctx.scopedFindings.length,
      issuesCount,
      hotspotsCount,
      severityCounts,
      qualityGate: { decision: gate.decision, gateName: gate.gateName, failedConditions: gate.conditionsFailed },
      scoreCardsSummary: (ctx.run.scoreCards || []).map((sc) => ({
        softwareId: sc.softwareId,
        softwareName: sc.softwareName,
        overallScore: sc.groupedScores?.overallScore ?? null,
        securityRating: sc.ratings?.security ?? sc.sonarNativeResults?.securityRating ?? null,
        reliabilityRating: sc.ratings?.reliability ?? sc.sonarNativeResults?.reliabilityRating ?? null,
        maintainabilityRating: sc.ratings?.maintainability ?? sc.sonarNativeResults?.maintainabilityRating ?? null,
        measuredCoveragePercent: sc.measuredCoveragePercent ?? null,
      })),
    },
    references: [{ kind: 'run', id: ctx.run.id, label: `Avaliação ${ctx.run.id} (${ctx.project?.name || ctx.run.projectName})`, runId: ctx.run.id }],
    truncated: false,
  };
}

function handleGetScoreBreakdown(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const targetSw = typeof ctx.rawArgs.softwareId === 'string' ? ctx.rawArgs.softwareId : ctx.scope.softwareId;
  const cards = (ctx.run.scoreCards || []).filter((sc) => (!targetSw ? true : sc.softwareId === targetSw));
  return {
    ok: true,
    toolName: 'get_score_breakdown',
    summary: `Detalhamento de pontuação para ${cards.length} software(s) na avaliação ${ctx.run.id}.`,
    data: {
      runId: ctx.run.id,
      weightsUsed: ctx.run.weightsUsed,
      scoreCards: cards.map((sc) => ({
        softwareId: sc.softwareId,
        softwareName: sc.softwareName,
        overallScore: sc.groupedScores?.overallScore ?? null,
        groupedScores: sc.groupedScores,
        measuredCoveragePercent: sc.measuredCoveragePercent ?? null,
        penaltyCapsTriggered: sc.penaltyCapsTriggered,
        categoryScores: sc.categoryScores,
        ratings: sc.ratings ?? null,
        sonarNativeResults: sc.sonarNativeResults ?? null,
      })),
    },
    references: [{ kind: 'run', id: ctx.run.id, label: `ScoreCards ${ctx.run.id}`, runId: ctx.run.id }],
    truncated: false,
  };
}

function handleCompareEvaluations(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const compareRunId = typeof ctx.rawArgs.compareRunId === 'string' ? ctx.rawArgs.compareRunId.trim() : '';
  if (compareRunId) {
    const otherRun = (ctx.db.runs || []).find((r) => r.id === compareRunId && r.projectId === ctx.run.projectId);
    if (!otherRun) {
      return {
        ok: false,
        toolName: 'compare_evaluations',
        summary: 'Execução de comparação não encontrada ou fora do projeto autorizado.',
        data: { error: 'COMPARE_RUN_OUT_OF_SCOPE', message: 'Só é permitido comparar execuções pertencentes ao mesmo projeto da conversa ativa.' },
        references: [],
        truncated: false,
      };
    }
    return {
      ok: true,
      toolName: 'compare_evaluations',
      summary: `Comparação entre avaliação ${ctx.run.id} e ${otherRun.id} do projeto ${ctx.run.projectName}.`,
      data: {
        currentRun: {
          runId: ctx.run.id,
          completedAt: ctx.run.completedAt,
          totalFindings: (ctx.run.findings || []).length,
          scores: (ctx.run.scoreCards || []).map((c) => ({ softwareId: c.softwareId, softwareName: c.softwareName, overallScore: c.groupedScores?.overallScore ?? null })),
        },
        comparedRun: {
          runId: otherRun.id,
          completedAt: otherRun.completedAt,
          totalFindings: (otherRun.findings || []).length,
          scores: (otherRun.scoreCards || []).map((c) => ({ softwareId: c.softwareId, softwareName: c.softwareName, overallScore: c.groupedScores?.overallScore ?? null })),
        },
        findingsDelta: (ctx.run.findings || []).length - (otherRun.findings || []).length,
      },
      references: [
        { kind: 'run', id: ctx.run.id, label: `Execução ${ctx.run.id}`, runId: ctx.run.id },
        { kind: 'run', id: otherRun.id, label: `Execução ${otherRun.id}`, runId: otherRun.id },
      ],
      truncated: false,
    };
  }

  const cards = ctx.run.scoreCards || [];
  return {
    ok: true,
    toolName: 'compare_evaluations',
    summary: `Comparação entre ${cards.length} software(s) dentro da avaliação ${ctx.run.id}.`,
    data: {
      runId: ctx.run.id,
      comparabilityReport: ctx.run.comparabilityReport ?? null,
      softwaresComparison: cards.map((sc) => ({
        softwareId: sc.softwareId,
        softwareName: sc.softwareName,
        overallScore: sc.groupedScores?.overallScore ?? null,
        findingsCount: (ctx.run.findings || []).filter((f) => f.softwareId === sc.softwareId).length,
        criticalOrBlockerCount: (ctx.run.findings || []).filter(
          (f) => f.softwareId === sc.softwareId && (f.severity === 'BLOCKER' || f.severity === 'CRITICAL')
        ).length,
        securityRating: sc.ratings?.security ?? sc.sonarNativeResults?.securityRating ?? null,
        maintainabilityRating: sc.ratings?.maintainability ?? sc.sonarNativeResults?.maintainabilityRating ?? null,
      })),
    },
    references: [{ kind: 'run', id: ctx.run.id, label: `Comparativo A/B ${ctx.run.id}`, runId: ctx.run.id }],
    truncated: false,
  };
}

function handleListFindings(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const severityFilter = typeof ctx.rawArgs.severity === 'string' ? ctx.rawArgs.severity.trim().toUpperCase() : '';
  const categoryFilter = typeof ctx.rawArgs.category === 'string' ? ctx.rawArgs.category.trim().toLowerCase() : '';
  const ruleFilter = typeof ctx.rawArgs.ruleId === 'string' ? ctx.rawArgs.ruleId.trim().toLowerCase() : '';
  const fileQuery = typeof ctx.rawArgs.fileQuery === 'string' ? ctx.rawArgs.fileQuery.trim().toLowerCase() : '';
  const limit = clampLimit(ctx.rawArgs.limit, 12);

  const filtered = ctx.scopedFindings.filter((f) => {
    if (severityFilter && f.severity.toUpperCase() !== severityFilter) return false;
    if (categoryFilter && !f.category.toLowerCase().includes(categoryFilter)) return false;
    if (ruleFilter && !f.originalRuleId.toLowerCase().includes(ruleFilter)) return false;
    if (fileQuery && !f.filePath.toLowerCase().includes(fileQuery)) return false;
    return true;
  });

  const severityOrder: Record<string, number> = { BLOCKER: 0, CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4, INFO: 5 };
  const sliced = [...filtered].sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9)).slice(0, limit);

  return {
    ok: true,
    toolName: 'list_findings',
    summary: `${sliced.length} de ${filtered.length} achado(s) listados na avaliação ${ctx.run.id}.`,
    data: {
      runId: ctx.run.id,
      totalMatched: filtered.length,
      returned: sliced.length,
      findings: sliced.map((f) => ({
        id: f.id,
        softwareId: f.softwareId,
        ruleId: f.originalRuleId,
        title: f.title,
        severity: f.severity,
        category: f.category,
        issueKind: f.issueKind || 'ISSUE',
        filePath: f.filePath,
        lineNumber: f.lineNumber ?? 1,
        cwe: f.cwe || null,
        cve: f.cve || null,
        tool: f.toolName || f.toolId,
        confidence: f.confidence ?? null,
      })),
    },
    references: sliced.map((f) => findingToReference(f, ctx.run.id)),
    truncated: filtered.length > sliced.length,
  };
}

function handleGetFindingDetails(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const query = String(ctx.rawArgs.findingId || ctx.scope.findingId || '').trim().toLowerCase();
  const target =
    ctx.scopedFindings.find((f) => f.id.toLowerCase() === query) ??
    ctx.scopedFindings.find(
      (f) => f.originalRuleId.toLowerCase() === query || f.filePath.toLowerCase().includes(query) || f.title.toLowerCase().includes(query)
    );
  if (!target) {
    return {
      ok: true,
      toolName: 'get_finding_details',
      summary: `Achado "${ctx.rawArgs.findingId}" não encontrado na avaliação ativa ${ctx.run.id}.`,
      data: { found: false, runId: ctx.run.id, query: ctx.rawArgs.findingId },
      references: [],
      truncated: false,
    };
  }
  const snippet = safeSnippet(target.snippet || target.codeSnippet);
  return {
    ok: true,
    toolName: 'get_finding_details',
    summary: `Detalhes do achado ${target.id} (${target.originalRuleId} em ${target.filePath}:${target.lineNumber ?? 1}).`,
    data: {
      found: true,
      runId: ctx.run.id,
      id: target.id,
      softwareId: target.softwareId,
      ruleId: target.originalRuleId,
      title: target.title,
      description: redactSecretsInText(target.description || ''),
      severity: target.severity,
      category: target.category,
      issueKind: target.issueKind || 'ISSUE',
      filePath: target.filePath,
      lineNumber: target.lineNumber ?? 1,
      cwe: target.cwe || null,
      cve: target.cve || null,
      tool: target.toolName || target.toolId,
      confidence: target.confidence ?? null,
      remediation: target.remediation || null,
      snippetUntrusted: snippet.text,
      snippetTruncated: snippet.truncated,
      executionFlows: target.executionFlows ?? [],
      mqrImpacts: target.mqrImpacts ?? [],
    },
    references: [findingToReference(target, ctx.run.id)],
    truncated: snippet.truncated,
  };
}

function handleGetTaintFlow(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const limit = clampLimit(ctx.rawArgs.limit, 10, 15);
  const findingId = typeof ctx.rawArgs.findingId === 'string' ? ctx.rawArgs.findingId.trim() : '';
  const taintFindings = ctx.scopedFindings.filter(
    (f) => (!findingId || f.id === findingId) && ((Array.isArray(f.executionFlows) && f.executionFlows.length > 0) || f.originalRuleId.toLowerCase().startsWith('taint:'))
  );
  const attackFlows = getScopedForensicReports(ctx.run, ctx.scope).flatMap(({ softwareId, report }) =>
    (report.attackSurface?.confirmedPaths || []).map((tf) => ({ softwareId, ...tf }))
  );
  const slicedFindings = taintFindings.slice(0, limit);
  return {
    ok: true,
    toolName: 'get_taint_flow',
    summary: `${slicedFindings.length} fluxo(s) Taint em achados e ${attackFlows.length} fluxo(s) no Raio-X Forense.`,
    data: {
      runId: ctx.run.id,
      taintFindings: slicedFindings.map((f) => ({
        id: f.id,
        ruleId: f.originalRuleId,
        title: f.title,
        severity: f.severity,
        filePath: f.filePath,
        lineNumber: f.lineNumber ?? 1,
        cwe: f.cwe || null,
        steps: f.executionFlows ?? [],
      })),
      forensicAttackSurfaceFlows: attackFlows.slice(0, limit),
    },
    references: slicedFindings.map((f) => ({ ...findingToReference(f, ctx.run.id), kind: 'taint_flow' as const })),
    truncated: taintFindings.length > limit || attackFlows.length > limit,
  };
}

function handleGetScaDetails(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const limit = clampLimit(ctx.rawArgs.limit, 15, 20);
  const sev = typeof ctx.rawArgs.severity === 'string' ? ctx.rawArgs.severity.trim().toUpperCase() : '';
  const scaFindings = ctx.scopedFindings.filter((f) => isScaFinding(f) && (!sev || f.severity.toUpperCase() === sev));
  const reachability = getScopedForensicReports(ctx.run, ctx.scope).flatMap(({ softwareId, report }) =>
    (report.scaReachability?.items || []).map((item) => ({ softwareId, ...item }))
  );
  const scaTools = (ctx.run.toolExecutions || []).filter((t) => /osv|grype|syft|sca/i.test(`${t.toolId} ${t.toolName}`));
  const sliced = scaFindings.slice(0, limit);
  return {
    ok: true,
    toolName: 'get_sca_details',
    summary: `${scaFindings.length} achado(s) SCA e ${reachability.length} item(ns) de reachability na avaliação ${ctx.run.id}.`,
    data: {
      runId: ctx.run.id,
      totalScaFindings: scaFindings.length,
      scaFindings: sliced.map((f) => ({
        id: f.id,
        ruleId: f.originalRuleId,
        title: f.title,
        severity: f.severity,
        filePath: f.filePath,
        tool: f.toolName || f.toolId,
        cwe: f.cwe || null,
        cve: f.cve || null,
      })),
      cveReachability: reachability.slice(0, limit),
      scaToolExecutions: scaTools.map((t) => ({
        toolId: t.toolId,
        toolName: t.toolName,
        veracityStatus: t.veracityStatus,
        executionStatus: t.executionStatus ?? null,
        reason: t.unavailableReason ?? null,
      })),
    },
    references: sliced.map((f) => ({ ...findingToReference(f, ctx.run.id), kind: 'sca' as const })),
    truncated: scaFindings.length > limit,
  };
}

function handleGetSecurityHotspots(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const limit = clampLimit(ctx.rawArgs.limit, 15, 20);
  const hotspots = ctx.scopedFindings.filter((f) => f.issueKind === 'SECURITY_HOTSPOT');
  const sliced = hotspots.slice(0, limit);
  return {
    ok: true,
    toolName: 'get_security_hotspots',
    summary: `${hotspots.length} Security Hotspot(s) identificados na avaliação ${ctx.run.id}.`,
    data: {
      runId: ctx.run.id,
      totalHotspots: hotspots.length,
      hotspots: sliced.map((h) => ({
        id: h.id,
        ruleId: h.originalRuleId,
        title: h.title,
        severity: h.severity,
        filePath: h.filePath,
        lineNumber: h.lineNumber ?? 1,
        cwe: h.cwe || null,
        hotspotReviewStatus: h.hotspotReviewStatus || 'TO_REVIEW',
        remediation: h.remediation || null,
      })),
    },
    references: sliced.map((h) => ({ ...findingToReference(h, ctx.run.id), kind: 'hotspot' as const })),
    truncated: hotspots.length > limit,
  };
}

function handleGetQualityGate(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const gate = QualityGateEngine.evaluateFromRun(ctx.run);
  return {
    ok: true,
    toolName: 'get_quality_gate',
    summary: `Quality Gate oficial (${gate.gateName}): ${gate.decision}.`,
    data: {
      runId: ctx.run.id,
      gateId: gate.gateId,
      gateName: gate.gateName,
      decision: gate.decision,
      gateHash: gate.gateHash,
      conditionsMet: gate.conditionsMet,
      conditionsFailed: gate.conditionsFailed,
      conditions: gate.conditions,
      nonNormativeReminder: 'O WinHood AI Assistant é somente leitura e nunca pode alterar o Quality Gate.',
    },
    references: [{ kind: 'quality_gate', id: gate.gateId, label: `Quality Gate ${gate.gateName}: ${gate.decision}`, runId: ctx.run.id }],
    truncated: false,
  };
}

function handleGetCodeQualityMetrics(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const targetSw = typeof ctx.rawArgs.softwareId === 'string' ? ctx.rawArgs.softwareId : ctx.scope.softwareId ?? undefined;
  const forensicReports = getScopedForensicReports(ctx.run, ctx.scope, targetSw);
  const cards = (ctx.run.scoreCards || []).filter((c) => (!targetSw ? true : c.softwareId === targetSw));
  return {
    ok: true,
    toolName: 'get_code_quality_metrics',
    summary: `Métricas de qualidade de código e dissecação estrutural de ${cards.length} software(s).`,
    data: {
      runId: ctx.run.id,
      codeQualityCards: cards.map((c) => ({
        softwareId: c.softwareId,
        softwareName: c.softwareName,
        codeQualityScore: c.categoryScores?.code_quality ?? null,
        maintainabilityRating: c.ratings?.maintainability ?? c.sonarNativeResults?.maintainabilityRating ?? null,
        reliabilityRating: c.ratings?.reliability ?? c.sonarNativeResults?.reliabilityRating ?? null,
        technicalDebtMinutes: c.metricsSummary?.technicalDebtMinutes ?? null,
        duplicationPercent: c.metricsSummary?.duplicatedLinesPercent ?? null,
        avgCyclomaticComplexity: c.metricsSummary?.avgCyclomaticComplexity ?? null,
        avgCognitiveComplexity: c.metricsSummary?.avgCognitiveComplexity ?? null,
      })),
      forensicDissections: forensicReports.map(({ softwareId, report }) => ({
        softwareId,
        duplicatedBlocksCount: report.duplicationAndDebt?.duplicatedBlocksCount ?? 0,
        duplicatedLinesDensity: report.duplicationAndDebt?.duplicatedLinesDensity ?? 0,
        dependencyCycles: report.architectureGraph?.circularDependencies?.length ?? 0,
        godFilesCount: report.architectureGraph?.godFiles?.length ?? 0,
        sqaleDebtMinutes: report.duplicationAndDebt?.sqaleDebtMinutes ?? null,
        sqaleRating: report.duplicationAndDebt?.sqaleRating ?? null,
      })),
    },
    references: [{ kind: 'run', id: ctx.run.id, label: `Métricas de Qualidade ${ctx.run.id}`, runId: ctx.run.id }],
    truncated: false,
  };
}

function handleGetSbomSummary(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const sbomTools = (ctx.run.toolExecutions || []).filter((t) => /syft|sbom|osv|grype/i.test(`${t.toolId} ${t.toolName}`));
  const forensicReports = getScopedForensicReports(ctx.run, ctx.scope);
  return {
    ok: true,
    toolName: 'get_sbom_summary',
    summary: `Resumo de SBOM e dependências na avaliação ${ctx.run.id}.`,
    data: {
      runId: ctx.run.id,
      sbomTools: sbomTools.map((t) => ({
        toolId: t.toolId,
        toolName: t.toolName,
        veracityStatus: t.veracityStatus,
        executionStatus: t.executionStatus ?? null,
        reason: t.unavailableReason ?? null,
      })),
      inventoryBySoftware: ctx.softwares.map((s) => ({
        softwareId: s.id,
        name: s.name,
        languages: s.languages,
        totalFiles: s.inventory?.totalFiles ?? 0,
      })),
      dependencySummaries: forensicReports.map(({ softwareId, report }) => ({
        softwareId,
        totalNodes: report.architectureGraph?.nodes?.length ?? 0,
        totalEdges: report.architectureGraph?.edges?.length ?? 0,
        externalCves: report.scaReachability?.summary?.totalCves ?? 0,
      })),
    },
    references: [{ kind: 'sbom', id: `sbom-${ctx.run.id}`, label: `Resumo SBOM ${ctx.run.id}`, runId: ctx.run.id }],
    truncated: false,
  };
}

function handleGetSupplyChainFindings(ctx: ScopedToolContext): AIToolExecutionOutcome {
  const limit = clampLimit(ctx.rawArgs.limit, 15, 20);
  const sctFindings = ctx.scopedFindings.filter(isSupplyChainFinding);
  const sliced = sctFindings.slice(0, limit);
  return {
    ok: true,
    toolName: 'get_supply_chain_findings',
    summary: `${sctFindings.length} achado(s) de Supply Chain na avaliação ${ctx.run.id}.`,
    data: {
      runId: ctx.run.id,
      totalSupplyChainFindings: sctFindings.length,
      findings: sliced.map((f) => ({
        id: f.id,
        ruleId: f.originalRuleId,
        title: f.title,
        severity: f.severity,
        filePath: f.filePath,
        lineNumber: f.lineNumber ?? 1,
        cwe: f.cwe || null,
        remediation: f.remediation || null,
      })),
    },
    references: sliced.map((f) => ({ ...findingToReference(f, ctx.run.id), kind: 'supply_chain' as const })),
    truncated: sctFindings.length > limit,
  };
}

const SCOPED_TOOL_HANDLERS: Record<string, (ctx: ScopedToolContext) => AIToolExecutionOutcome> = {
  get_evaluation_summary: handleGetEvaluationSummary,
  get_score_breakdown: handleGetScoreBreakdown,
  compare_evaluations: handleCompareEvaluations,
  list_findings: handleListFindings,
  get_finding_details: handleGetFindingDetails,
  get_taint_flow: handleGetTaintFlow,
  get_sca_details: handleGetScaDetails,
  get_security_hotspots: handleGetSecurityHotspots,
  get_quality_gate: handleGetQualityGate,
  get_code_quality_metrics: handleGetCodeQualityMetrics,
  get_sbom_summary: handleGetSbomSummary,
  get_supply_chain_findings: handleGetSupplyChainFindings,
};

export function executeReadOnlyEvaluationTool(
  db: PersistentDatabaseState,
  scope: AIEvaluationScope,
  toolName: string,
  rawArgs: Record<string, unknown> = {},
): AIToolExecutionOutcome {
  if (toolName === 'get_rule_explanation') {
    return handleGetRuleExplanation(rawArgs);
  }

  const { run, project, softwares } = resolveScopedRun(db, scope);
  if (!run) {
    return {
      ok: true,
      toolName,
      summary: 'Nenhuma execução de avaliação encontrada no escopo atual do WinHood.',
      data: {
        hasEvaluation: false,
        scope,
        message: 'Execute um benchmark ou selecione uma avaliação ativa para consultar evidências.',
      },
      references: [],
      truncated: false,
    };
  }

  const handler = SCOPED_TOOL_HANDLERS[toolName];
  if (!handler) {
    return {
      ok: false,
      toolName,
      summary: `Ferramenta somente leitura não reconhecida: ${toolName}`,
      data: { error: 'UNKNOWN_READONLY_TOOL', toolName },
      references: [],
      truncated: false,
    };
  }

  const scopedFindings = getScopedFindings(
    run,
    scope,
    typeof rawArgs.softwareId === 'string' ? rawArgs.softwareId : undefined,
  );
  return handler({ db, scope, run, project, softwares, scopedFindings, rawArgs });
}

/**
 * Automatic contextual retrieval fallback for models/turns where native tool calling
 * is unavailable or not invoked, ensuring the assistant still answers grounded on real evaluation data.
 */
export function buildFallbackContextualEvidence(
  db: PersistentDatabaseState,
  scope: AIEvaluationScope,
  userQuestion: string,
): { contextBlock: string; references: AIEvidenceReference[]; truncated: boolean } {
  const q = userQuestion.toLowerCase();
  const calls: Array<{ name: string; args: Record<string, unknown> }> = [
    { name: 'get_evaluation_summary', args: {} },
  ];

  if (/score|nota|pontua|peso|penalid/i.test(q)) {
    calls.push({ name: 'get_score_breakdown', args: {} });
  }
  if (/compar|diferen|anterior|evolu|vs|versus/i.test(q)) {
    calls.push({ name: 'compare_evaluations', args: {} });
  }
  if (/quality\s*gate|aprov|reprov|gate|bloque/i.test(q)) {
    calls.push({ name: 'get_quality_gate', args: {} });
  }
  if (/hotspot|triag|revis/i.test(q)) {
    calls.push({ name: 'get_security_hotspots', args: { limit: 8 } });
  }
  if (/taint|fluxo|source|sink|propag/i.test(q)) {
    calls.push({ name: 'get_taint_flow', args: { limit: 6 } });
  }
  if (/sca|cve|depend|grype|osv|bibliotec/i.test(q)) {
    calls.push({ name: 'get_sca_details', args: { limit: 8 } });
  }
  if (/sbom|cyclonedx|spdx|licen/i.test(q)) {
    calls.push({ name: 'get_sbom_summary', args: {} });
  }
  if (/supply\s*chain|takeover|docker|curl|action|sha/i.test(q)) {
    calls.push({ name: 'get_supply_chain_findings', args: { limit: 8 } });
  }
  if (/qualidade|d[ií]vida|sqale|clone|duplica|complex/i.test(q)) {
    calls.push({ name: 'get_code_quality_metrics', args: {} });
  }
  if (scope.findingId) {
    calls.push({ name: 'get_finding_details', args: { findingId: scope.findingId } });
  }
  if (calls.length === 1 || /achad|vulnerab|issue|falha|erro|corrig|remedia|prioriz|cr[ií]tic/i.test(q)) {
    calls.push({ name: 'list_findings', args: { limit: 10 } });
  }

  const sections: string[] = [];
  const references: AIEvidenceReference[] = [];
  let truncated = false;

  for (const call of calls) {
    const res = executeReadOnlyEvaluationTool(db, scope, call.name, call.args);
    if (res.truncated) truncated = true;
    for (const ref of res.references) {
      if (!references.some((r) => r.kind === ref.kind && r.id === ref.id)) {
        references.push(ref);
      }
    }
    sections.push(`### [${call.name}]\n${JSON.stringify(res.data, null, 2)}`);
  }

  return {
    contextBlock: sections.join('\n\n'),
    references: references.slice(0, 20),
    truncated,
  };
}
