import crypto from 'node:crypto';
import type { CodeExecutionFlowStep, NormalizedFinding, SeverityLevel } from '../types/benchmark';
import { enrichLegacyOrExternalFinding } from '../engine/scoringEngine';
import type { AnalysisScope } from './types';
import { RULE_ENGINE_VERSION, RuleRegistry } from './RuleRegistry';

export interface SarifExportOptions {
  toolName?: string;
  toolVersion?: string;
  informationUri?: string;
  softwareArtifacts?: Array<{ name: string; version: string }>;
}

export interface SarifImportOptions {
  originType?: NormalizedFinding['originType'];
  fallbackToolName?: string;
}

function severityToSarifLevel(sev: SeverityLevel): 'error' | 'warning' | 'note' {
  if (sev === 'BLOCKER' || sev === 'CRITICAL' || sev === 'HIGH') return 'error';
  if (sev === 'MEDIUM') return 'warning';
  return 'note';
}

function parseFiniteCvss(...candidates: unknown[]): number | undefined {
  for (const raw of candidates) {
    if (raw === null || raw === undefined || raw === '') continue;
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 0 && n <= 10) {
      return Number(n.toFixed(1));
    }
  }
  return undefined;
}

type SarifPropertyBag = Record<string, unknown>;

function sarifLevelToSeverity(
  level: unknown,
  resultProps?: SarifPropertyBag,
  ruleProps?: SarifPropertyBag
): SeverityLevel {
  const rank = parseFiniteCvss(
    resultProps?.['security-severity'],
    ruleProps?.['security-severity'],
    resultProps?.cvss,
    ruleProps?.cvss
  );
  if (rank !== undefined) {
    if (rank >= 9.0) return 'CRITICAL';
    if (rank >= 7.0) return 'HIGH';
    if (rank >= 4.0) return 'MEDIUM';
    return 'LOW';
  }
  const norm = String(level ?? '').trim().toLowerCase();
  if (norm === 'error') return 'HIGH';
  if (norm === 'warning') return 'MEDIUM';
  if (norm === 'note' || norm === 'none') return 'LOW';
  // Unrecognized or omitted SARIF level defaults conservatively to MEDIUM without crashing
  return 'MEDIUM';
}

function extractCweFromSarif(
  resultProps?: SarifPropertyBag,
  ruleProps?: SarifPropertyBag
): string | undefined {
  const directLists = [resultProps?.cwe, ruleProps?.cwe];
  for (const candidate of directLists) {
    if (typeof candidate === 'string' && candidate.trim()) {
      const m = candidate.match(/CWE-\d+/i);
      return m ? m[0].toUpperCase() : candidate.trim();
    }
    if (Array.isArray(candidate) && candidate[0]) {
      const m = String(candidate[0]).match(/CWE-\d+/i);
      return m ? m[0].toUpperCase() : String(candidate[0]).trim();
    }
  }
  const tags = [
    ...(Array.isArray(resultProps?.tags) ? resultProps.tags : []),
    ...(Array.isArray(ruleProps?.tags) ? ruleProps.tags : []),
  ];
  for (const tag of tags) {
    const m = String(tag || '').match(/cwe[-_/]?(\d+)/i);
    if (m?.[1]) {
      return `CWE-${m[1]}`;
    }
  }
  return undefined;
}

function resolveConfidenceFromSarif(
  hasPhysicalLocation: boolean,
  hasRuleMeta: boolean,
  resultProps?: SarifPropertyBag,
  ruleProps?: SarifPropertyBag
): 'HIGH' | 'MEDIUM' | 'LOW' {
  const precision = String(
    resultProps?.precision || ruleProps?.precision || resultProps?.confidence || ''
  )
    .trim()
    .toLowerCase();
  if (!hasPhysicalLocation) return 'LOW';
  if (precision === 'very-high' || precision === 'high') return 'HIGH';
  if (precision === 'low') return 'LOW';
  return hasRuleMeta ? 'MEDIUM' : 'LOW';
}

export class SarifCodec {
  /**
   * Exports NormalizedFindings into canonical SARIF 2.1.0 with data-flow codeFlows,
   * CWE/OWASP tags, and independent open-standard positioning.
   */
  private static ensureSarifRuleEntry(
    f: NormalizedFinding,
    rulesMap: Map<string, Record<string, unknown>>
  ): void {
    if (rulesMap.has(f.originalRuleId)) return;
    const ruleMeta = RuleRegistry.findRule(f.originalRuleId);
    const cvssVal = f.cvss ?? ruleMeta?.cvssBase ?? null;
    rulesMap.set(f.originalRuleId, {
      id: f.originalRuleId,
      name: f.originalRuleId.replace(/[^a-zA-Z0-9]/g, '_'),
      shortDescription: { text: f.title },
      fullDescription: { text: f.whyItIsAnIssue || f.description || f.title },
      defaultConfiguration: { level: severityToSarifLevel(f.severity) },
      properties: {
        version: ruleMeta?.version || '1.0.0',
        cwe: f.cwe ? [f.cwe] : [],
        owaspTop10: ruleMeta?.owaspTop10 || null,
        cvss: cvssVal,
        'security-severity': String(cvssVal ?? (f.severity === 'BLOCKER' ? 9.5 : 5.0)),
        category: f.category,
        cleanCodeAttribute: f.cleanCodeAttribute,
        mqrImpacts: f.mqrImpacts || [],
      },
    });
  }

  private static buildSarifCodeFlowsForFinding(f: NormalizedFinding) {
    if (!f.executionFlows || f.executionFlows.length === 0) return undefined;
    return [
      {
        threadFlows: [
          {
            locations: f.executionFlows.map((step) => ({
              location: {
                physicalLocation: {
                  artifactLocation: {
                    uri: step.filePath.replace(/\\/g, '/'),
                    uriBaseId: '%SRCROOT%',
                  },
                  region: {
                    startLine: step.lineNumber > 0 ? step.lineNumber : 1,
                    snippet: { text: step.codeSnippet || step.snippet || '' },
                  },
                },
                message: { text: `[${step.nodeType}] ${step.explanation}` },
              },
            })),
          },
        ],
      },
    ];
  }

  private static buildSarifPhysicalLocationForFinding(f: NormalizedFinding) {
    const startLine = f.lineNumber > 0 ? f.lineNumber : 1;
    const endLine = f.endLineNumber && f.endLineNumber > 0 ? f.endLineNumber : startLine;
    const hasContext = Boolean(f.contextBefore?.length || f.contextAfter?.length);
    return {
      artifactLocation: {
        uri: f.filePath.replace(/\\/g, '/'),
        uriBaseId: '%SRCROOT%',
      },
      region: {
        startLine,
        endLine,
        startColumn: f.columnStart ?? 1,
        endColumn: f.columnEnd ?? 80,
        snippet: { text: f.snippet || '' },
      },
      ...(hasContext
        ? {
            contextRegion: {
              snippet: {
                text: [
                  ...(f.contextBefore || []),
                  `>>> ${f.snippet || ''}`,
                  ...(f.contextAfter || []),
                ].join('\n'),
              },
            },
          }
        : {}),
    };
  }

  private static buildSarifResultFromFinding(
    f: NormalizedFinding,
    rulesMap: Map<string, Record<string, unknown>>
  ): Record<string, unknown> {
    SarifCodec.ensureSarifRuleEntry(f, rulesMap);
    const codeFlows = SarifCodec.buildSarifCodeFlowsForFinding(f);

    return {
      ruleId: f.originalRuleId,
      level: severityToSarifLevel(f.severity),
      message: { text: `[${f.softwareName}] ${f.title} — ${f.whyItIsAnIssue || f.description}` },
      locations: [{ physicalLocation: SarifCodec.buildSarifPhysicalLocationForFinding(f) }],
      ...(codeFlows ? { codeFlows } : {}),
      properties: {
        softwareId: f.softwareId,
        softwareName: f.softwareName,
        softwareVersion: f.softwareVersion,
        validationStatus: f.validationStatus,
        cwe: f.cwe,
        cvss: f.cvss,
        evidenceSha256: f.evidenceSha256,
        whyItIsAnIssue: f.whyItIsAnIssue,
        remediation: f.remediation,
        compliantCodeExample: f.compliantCodeExample,
        remediationEffortMinutes: f.remediationEffortMinutes,
        mqrImpacts: f.mqrImpacts,
      },
    };
  }

  public static exportSarif210(
    findings: NormalizedFinding[],
    options: SarifExportOptions = {}
  ): Record<string, unknown> {
    const rulesMap = new Map<string, Record<string, unknown>>();
    const results = findings.map((f) => SarifCodec.buildSarifResultFromFinding(f, rulesMap));

    return {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Sarif-2.1.0/rc2/Schemas/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: options.toolName || 'WinHood Independent Audit & Benchmarking Engine',
              version: options.toolVersion || RULE_ENGINE_VERSION,
              informationUri: options.informationUri || 'https://github.com/LilNavaHoods/Winhood-Benchmarking',
              rules: Array.from(rulesMap.values()),
            },
          },
          artifacts: (options.softwareArtifacts || []).map((a) => ({
            location: { uri: `package:${a.name}@${a.version}` },
          })),
          results,
        },
      ],
    };
  }

  private static parseSarifPhysicalLocation(
    rawLoc:
      | {
          physicalLocation?: {
            artifactLocation?: { uri?: string };
            region?: {
              startLine?: number;
              endLine?: number;
              startColumn?: number;
              endColumn?: number;
              snippet?: { text?: string };
            };
          };
        }
      | undefined
  ) {
    const physicalLoc = rawLoc?.physicalLocation;
    const hasPhysicalLocation = Boolean(
      physicalLoc && typeof physicalLoc === 'object' && physicalLoc.artifactLocation?.uri
    );
    const filePath = hasPhysicalLocation
      ? String(physicalLoc!.artifactLocation!.uri).replace(/^file:\/\//, '').replace(/\\/g, '/')
      : 'unknown';
    const region = physicalLoc?.region && typeof physicalLoc.region === 'object' ? physicalLoc.region : {};
    const parsedStartLine = Number(region.startLine);
    const startLine = Number.isFinite(parsedStartLine) && parsedStartLine > 0 ? Math.floor(parsedStartLine) : 1;
    const parsedEndLine = Number(region.endLine);
    const endLine =
      Number.isFinite(parsedEndLine) && parsedEndLine >= startLine ? Math.floor(parsedEndLine) : startLine;
    const parsedStartCol = Number(region.startColumn);
    const columnStart =
      Number.isFinite(parsedStartCol) && parsedStartCol > 0 ? Math.floor(parsedStartCol) : undefined;
    const parsedEndCol = Number(region.endColumn);
    const columnEnd =
      Number.isFinite(parsedEndCol) && parsedEndCol > 0 ? Math.floor(parsedEndCol) : undefined;
    return {
      hasPhysicalLocation,
      filePath,
      startLine,
      endLine,
      columnStart,
      columnEnd,
      snippet: String(region.snippet?.text || ''),
    };
  }

  private static resolveSarifCategory(
    resProps?: Record<string, unknown>,
    ruleProps?: Record<string, unknown>
  ): NormalizedFinding['category'] {
    const allowed = new Set<NormalizedFinding['category']>([
      'SECRETS',
      'SCA',
      'IAC',
      'DATABASE',
      'CODE_QUALITY',
      'ARCHITECTURE',
    ]);
    const raw = String(resProps?.category || ruleProps?.category || '').toUpperCase() as NormalizedFinding['category'];
    return allowed.has(raw) ? raw : 'SAST';
  }

  private static mapSarifCodeFlowSteps(
    threadFlowLocs:
      | Array<{
          location?: {
            physicalLocation?: {
              artifactLocation?: { uri?: string };
              region?: { startLine?: number; snippet?: { text?: string } };
            };
            message?: { text?: string };
          };
        }>
      | undefined,
    fallbackFilePath: string,
    fallbackStartLine: number,
    ruleId: string
  ): CodeExecutionFlowStep[] | undefined {
    if (!Array.isArray(threadFlowLocs)) return undefined;
    return threadFlowLocs.map((tl, sIdx) => {
      const phys = tl.location?.physicalLocation;
      const snippetText = String(phys?.region?.snippet?.text || '');
      return {
        stepOrder: sIdx + 1,
        nodeType: sIdx === 0 ? 'SOURCE' : sIdx === threadFlowLocs.length - 1 ? 'SINK' : 'PROPAGATOR',
        filePath: String(phys?.artifactLocation?.uri || fallbackFilePath)
          .replace(/^file:\/\//, '')
          .replace(/\\/g, '/'),
        lineNumber: Math.max(1, Number(phys?.region?.startLine || fallbackStartLine)),
        symbolName: ruleId,
        codeSnippet: snippetText,
        snippet: snippetText,
        explanation: String(tl.location?.message?.text || 'Imported SARIF flow step'),
      };
    });
  }

  private static pickFirstText(...values: Array<string | undefined>): string {
    for (const v of values) {
      if (typeof v === 'string' && v.trim().length > 0) return v.trim();
    }
    return '';
  }

  private static resolveSarifRuleAndLevel(
    res: {
      ruleId?: string;
      ruleIndex?: number;
      level?: string;
    },
    driverRules: Array<{
      id?: string;
      defaultConfiguration?: { level?: string };
      fullDescription?: { text?: string };
      shortDescription?: { text?: string };
      help?: { text?: string };
      properties?: Record<string, unknown>;
    }>,
    rulesById: Map<
      string,
      {
        id?: string;
        defaultConfiguration?: { level?: string };
        fullDescription?: { text?: string };
        shortDescription?: { text?: string };
        help?: { text?: string };
        properties?: Record<string, unknown>;
      }
    >,
    warnings: string[]
  ) {
    const indexedRuleId = typeof res.ruleIndex === 'number' ? driverRules[res.ruleIndex]?.id : undefined;
    const ruleId = SarifCodec.pickFirstText(res.ruleId, indexedRuleId, 'external-sarif-rule');
    const ruleMeta = rulesById.get(ruleId);
    const rawLevel = res.level !== undefined ? res.level : ruleMeta?.defaultConfiguration?.level;
    const normalizedLevel = String(rawLevel ?? '').trim().toLowerCase();
    if (rawLevel !== undefined && !['error', 'warning', 'note', 'none'].includes(normalizedLevel)) {
      warnings.push(
        `Severidade SARIF não reconhecida "${String(rawLevel)}" para regra ${ruleId}; aplicada severidade conservadora.`
      );
    }
    return { ruleId, ruleMeta, rawLevel };
  }

  private static resolveSarifResultMetadata(params: {
    res: {
      ruleId?: string;
      ruleIndex?: number;
      level?: string;
      message?: { text?: string; markdown?: string };
      properties?: Record<string, unknown>;
      suppressions?: unknown[];
    };
    driverRules: Array<{
      id?: string;
      defaultConfiguration?: { level?: string };
      fullDescription?: { text?: string };
      shortDescription?: { text?: string };
      help?: { text?: string };
      properties?: Record<string, unknown>;
    }>;
    rulesById: Map<
      string,
      {
        id?: string;
        defaultConfiguration?: { level?: string };
        fullDescription?: { text?: string };
        shortDescription?: { text?: string };
        help?: { text?: string };
        properties?: Record<string, unknown>;
      }
    >;
    warnings: string[];
  }) {
    const { res, driverRules, rulesById, warnings } = params;
    const { ruleId, ruleMeta, rawLevel } = SarifCodec.resolveSarifRuleAndLevel(
      res,
      driverRules,
      rulesById,
      warnings
    );

    const messageText = SarifCodec.pickFirstText(
      res.message?.text,
      res.message?.markdown,
      ruleMeta?.fullDescription?.text,
      ruleMeta?.shortDescription?.text,
      ruleId
    );

    const isSuppressed = Array.isArray(res.suppressions) && res.suppressions.length > 0;
    const validationStatus: NormalizedFinding['validationStatus'] = isSuppressed
      ? 'ACCEPTED_RISK'
      : 'UNVERIFIED';

    const title = SarifCodec.pickFirstText(ruleMeta?.shortDescription?.text, messageText, ruleId).slice(0, 180);
    const propRem = typeof res.properties?.remediation === 'string' ? res.properties.remediation : undefined;
    const remediation = SarifCodec.pickFirstText(
      propRem,
      ruleMeta?.help?.text,
      'Revisar achado externo importado via padrão SARIF 2.1.0 (pendente de verificação independente no WinHood).'
    );
    const remediationEffortMinutes = Number(res.properties?.remediationEffortMinutes || 20);

    return {
      ruleId,
      ruleMeta,
      rawLevel,
      messageText,
      validationStatus,
      title,
      remediation,
      remediationEffortMinutes,
    };
  }

  private static importSingleSarifResult(params: {
    res: {
      ruleId?: string;
      ruleIndex?: number;
      level?: string;
      message?: { text?: string; markdown?: string };
      locations?: Parameters<typeof SarifCodec.parseSarifPhysicalLocation>[0][];
      codeFlows?: Array<{
        threadFlows?: Array<{
          locations?: Parameters<typeof SarifCodec.mapSarifCodeFlowSteps>[0];
        }>;
      }>;
      properties?: Record<string, unknown>;
      suppressions?: unknown[];
    };
    driverRules: Array<{
      id?: string;
      defaultConfiguration?: { level?: string };
      fullDescription?: { text?: string };
      shortDescription?: { text?: string };
      help?: { text?: string };
      properties?: Record<string, unknown>;
    }>;
    rulesById: Map<
      string,
      {
        id?: string;
        defaultConfiguration?: { level?: string };
        fullDescription?: { text?: string };
        shortDescription?: { text?: string };
        help?: { text?: string };
        properties?: Record<string, unknown>;
      }
    >;
    rIdx: number;
    idx: number;
    toolName: string;
    toolVersion: string;
    originType: NormalizedFinding['originType'];
    scope: Pick<AnalysisScope, 'runId' | 'softwareId' | 'softwareName' | 'softwareVersion'>;
    nowIso: string;
    seenDedupKeys: Set<string>;
    warnings: string[];
  }): { finding: NormalizedFinding | null; deduplicated: boolean } {
    const {
      res,
      driverRules,
      rulesById,
      rIdx,
      idx,
      toolName,
      toolVersion,
      originType,
      scope,
      nowIso,
      seenDedupKeys,
      warnings,
    } = params;

    const meta = SarifCodec.resolveSarifResultMetadata({ res, driverRules, rulesById, warnings });
    const loc = SarifCodec.parseSarifPhysicalLocation(
      Array.isArray(res.locations) ? res.locations[0] : undefined
    );

    if (!loc.hasPhysicalLocation) {
      warnings.push(
        `SARIF result ${meta.ruleId} em runs[${rIdx}].results[${idx}] sem physicalLocation; atribuído filePath="unknown".`
      );
    }

    const colStart = loc.columnStart ?? 0;
    const dedupKey = `${toolName.toLowerCase()}|${meta.ruleId}|${loc.filePath}|${loc.startLine}|${colStart}|${meta.messageText.slice(0, 120)}`;
    if (seenDedupKeys.has(dedupKey)) {
      return { finding: null, deduplicated: true };
    }
    seenDedupKeys.add(dedupKey);

    const idHash = crypto
      .createHash('sha256')
      .update(`${toolName}:${meta.ruleId}:${loc.filePath}:${loc.startLine}:${colStart}`)
      .digest('hex')
      .slice(0, 8);

    const finding = enrichLegacyOrExternalFinding({
      id: `sarif-imp-${scope.runId}-${rIdx}-${idx}-${idHash}`,
      runId: scope.runId,
      softwareId: scope.softwareId,
      softwareName: scope.softwareName,
      softwareVersion: scope.softwareVersion,
      toolName,
      toolVersion,
      originType,
      detectionMethod: 'EXTERNAL_SARIF_IMPORT',
      originalRuleId: meta.ruleId,
      category: SarifCodec.resolveSarifCategory(res.properties, meta.ruleMeta?.properties),
      cwe: extractCweFromSarif(res.properties, meta.ruleMeta?.properties),
      cvss: parseFiniteCvss(
        res.properties?.cvss,
        meta.ruleMeta?.properties?.cvss,
        res.properties?.['security-severity'],
        meta.ruleMeta?.properties?.['security-severity']
      ),
      severity: sarifLevelToSeverity(meta.rawLevel, res.properties, meta.ruleMeta?.properties),
      confidence: resolveConfidenceFromSarif(
        loc.hasPhysicalLocation,
        Boolean(meta.ruleMeta),
        res.properties,
        meta.ruleMeta?.properties
      ),
      validationStatus: meta.validationStatus,
      lifecycleState: meta.validationStatus,
      title: meta.title,
      description: meta.messageText,
      filePath: loc.filePath,
      lineNumber: loc.startLine,
      endLineNumber: loc.endLine,
      columnStart: loc.columnStart,
      columnEnd: loc.columnEnd,
      snippet: loc.snippet,
      remediation: meta.remediation,
      remediationEffortMinutes: meta.remediationEffortMinutes,
      executionFlows: SarifCodec.mapSarifCodeFlowSteps(
        res.codeFlows?.[0]?.threadFlows?.[0]?.locations,
        loc.filePath,
        loc.startLine,
        meta.ruleId
      ),
      collectedAt: nowIso,
    });
    return { finding, deduplicated: false };
  }

  private static extractSarifRunDriverAndRules<
    TRule extends { id?: string },
    TDriver extends { name?: string; version?: string; semanticVersion?: string; rules?: TRule[] },
  >(
    typedRun: { tool?: { driver?: TDriver; extensions?: Array<{ rules?: TRule[] }> } },
    rIdx: number,
    fallbackToolName?: string
  ): {
    toolName: string;
    toolVersion: string;
    driverRules: TRule[];
    rulesById: Map<string, TRule>;
  } {
    const rawDriver = typedRun.tool?.driver;
    const driver = rawDriver && typeof rawDriver === 'object' ? rawDriver : ({} as TDriver);
    const toolName = SarifCodec.pickFirstText(
      driver.name,
      fallbackToolName,
      `External SARIF Tool #${rIdx + 1}`
    );
    const toolVersion = SarifCodec.pickFirstText(driver.version, driver.semanticVersion, 'unknown');
    const driverRules = Array.isArray(driver.rules) ? driver.rules : [];
    const extList = Array.isArray(typedRun.tool?.extensions) ? typedRun.tool.extensions : [];
    const extRules = extList.flatMap((ext) => (Array.isArray(ext?.rules) ? ext.rules : []));
    const rulesById = new Map<string, TRule>();
    for (const rule of [...driverRules, ...extRules]) {
      if (rule?.id) rulesById.set(String(rule.id), rule);
    }
    return { toolName, toolVersion, driverRules, rulesById };
  }

  private static importSingleSarifRun(params: {
    run: unknown;
    rIdx: number;
    options: SarifImportOptions;
    originType: NormalizedFinding['originType'];
    scope: Pick<AnalysisScope, 'runId' | 'softwareId' | 'softwareName' | 'softwareVersion'>;
    nowIso: string;
    seenDedupKeys: Set<string>;
    errors: string[];
    warnings: string[];
    importedToolNames: string[];
    findings: NormalizedFinding[];
  }): number {
    type RawRule = Parameters<typeof SarifCodec.importSingleSarifResult>[0]['driverRules'][number];
    type RawResult = Parameters<typeof SarifCodec.importSingleSarifResult>[0]['res'];
    interface RawSarifRun {
      tool?: {
        driver?: {
          name?: string;
          version?: string;
          semanticVersion?: string;
          rules?: RawRule[];
        };
        extensions?: Array<{ rules?: RawRule[] }>;
      };
      results?: RawResult[];
    }

    const { run, rIdx, options, originType, scope, nowIso, seenDedupKeys, errors, warnings, importedToolNames, findings } = params;
    if (!run || typeof run !== 'object' || Array.isArray(run)) {
      errors.push(`Entrada runs[${rIdx}] inválida: esperado objeto SARIF run.`);
      return 0;
    }

    const typedRun = run as RawSarifRun;
    const { toolName, toolVersion, driverRules, rulesById } = SarifCodec.extractSarifRunDriverAndRules(
      typedRun,
      rIdx,
      options.fallbackToolName
    );
    importedToolNames.push(toolName);

    let deduplicatedCount = 0;
    const results = Array.isArray(typedRun.results) ? typedRun.results : [];
    for (let idx = 0; idx < results.length; idx++) {
      const res = results[idx];
      if (!res || typeof res !== 'object') {
        warnings.push(`runs[${rIdx}].results[${idx}] ignorado por não ser objeto.`);
        continue;
      }
      const outcome = SarifCodec.importSingleSarifResult({
        res,
        driverRules,
        rulesById,
        rIdx,
        idx,
        toolName,
        toolVersion,
        originType,
        scope,
        nowIso,
        seenDedupKeys,
        warnings,
      });
      if (outcome.deduplicated) deduplicatedCount += 1;
      else if (outcome.finding) findings.push(outcome.finding);
    }
    return deduplicatedCount;
  }

  /**
   * Validates and imports external SARIF 2.1.0 documents without runtime coupling.
   * External SARIF findings are NEVER automatically marked as independently verified by WinHood;
   * they preserve UNVERIFIED (or ACCEPTED_RISK when explicitly suppressed in SARIF) provenance.
   */
  public static importSarif210(
    rawPayload: unknown,
    scope: Pick<AnalysisScope, 'runId' | 'softwareId' | 'softwareName' | 'softwareVersion'>,
    options: SarifImportOptions = {}
  ): {
    valid: boolean;
    errors: string[];
    warnings: string[];
    importedToolNames: string[];
    findings: NormalizedFinding[];
    deduplicatedCount: number;
    payloadSha256: string;
  } {
    const errors: string[] = [];
    const warnings: string[] = [];
    if (!rawPayload || typeof rawPayload !== 'object' || Array.isArray(rawPayload)) {
      return {
        valid: false,
        errors: ['SARIF payload deve ser um objeto JSON válido.'],
        warnings,
        importedToolNames: [],
        findings: [],
        deduplicatedCount: 0,
        payloadSha256: '',
      };
    }

    const doc = rawPayload as { version?: unknown; runs?: unknown[] };
    if (doc.version !== '2.1.0') {
      errors.push(`Versão SARIF esperada "2.1.0", recebida "${String(doc.version)}".`);
    }
    if (!Array.isArray(doc.runs)) {
      errors.push('Campo obrigatório "runs" ausente ou não é array.');
    }

    if (errors.length > 0) {
      return {
        valid: false,
        errors,
        warnings,
        importedToolNames: [],
        findings: [],
        deduplicatedCount: 0,
        payloadSha256: '',
      };
    }

    const findings: NormalizedFinding[] = [];
    const importedToolNames: string[] = [];
    const seenDedupKeys = new Set<string>();
    let deduplicatedCount = 0;
    const nowIso = new Date().toISOString();
    const originType: NormalizedFinding['originType'] = options.originType || 'IMPORTED_REPORT';

    for (let rIdx = 0; rIdx < doc.runs!.length; rIdx++) {
      deduplicatedCount += SarifCodec.importSingleSarifRun({
        run: doc.runs![rIdx],
        rIdx,
        options,
        originType,
        scope,
        nowIso,
        seenDedupKeys,
        errors,
        warnings,
        importedToolNames,
        findings,
      });
    }

    if (errors.length > 0) {
      return {
        valid: false,
        errors,
        warnings,
        importedToolNames: Array.from(new Set(importedToolNames)),
        findings: [],
        deduplicatedCount,
        payloadSha256: '',
      };
    }

    const payloadSha256 = crypto
      .createHash('sha256')
      .update(JSON.stringify(doc))
      .digest('hex');

    return {
      valid: true,
      errors: [],
      warnings,
      importedToolNames: Array.from(new Set(importedToolNames)),
      findings,
      deduplicatedCount,
      payloadSha256,
    };
  }
}
