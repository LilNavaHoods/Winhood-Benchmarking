import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type express from 'express';
import type {
  BenchmarkRun,
  GitProviderType,
  SavedSonarProjectProfile,
  SonarInstallationMode,
} from '../../types/benchmark';
import { computeSha256 } from '../../engine/scoringEngine';
import {
  SONAR_DOCKER_RUN_COMMAND,
  buildSonarScannerCommands,
  type SonarEcosystem,
} from '../../shared/sonarCommands';
import {
  ALGORITHM_VERSION,
  recalculateBenchmarkRunScoreCards,
} from '../../engine/benchmarkOrchestrator';
import { MqrBridgeConnection } from '../../integrations/mqr-bridge/SonarConnection';
import { MqrBridgeVersionManager } from '../../integrations/mqr-bridge/SonarVersionManager';
import { MqrBridgeInstallationManager } from '../../integrations/mqr-bridge/SonarInstallationManager';
import { GitarInstallationHealth } from '../../integrations/gitar/GitarInstallationHealth';
import { SonarResultParser } from '../../integrations/mqr-bridge/SonarResultParser';
import {
  ExternalReportImportWorker,
  type SarifExternalReportPayload,
} from '../../workers/ExternalReportImportWorker';
import { SsrfGuard } from '../../execution/SsrfGuard';
import { SandboxExecutor } from '../../execution/SandboxExecutor';
import { SonarMetricsMapper } from '../../integrations/mqr-bridge/SonarMetricsMapper';
import { SonarQualityGateMapper } from '../../integrations/mqr-bridge/SonarQualityGateMapper';
import {
  DEFAULT_SONAR_METRIC_KEYS,
  type RawSonarHotspotApiItem,
  type RawSonarIssueApiItem,
} from '../../integrations/mqr-bridge/SonarApiClient';
import { EncryptedArtifactStore } from '../../storage/EncryptedArtifactStore';
import {
  SCANNER_TOOL_CATALOG,
  type ScannerToolId,
} from '../../worker/ScannerJobOrchestrator';
import {
  SAFE_SONAR_KEY_REGEX,
  SAFE_SONAR_ORG_REGEX,
  SONAR_FULL_METRIC_KEYS,
  appendAuditLog,
  computeSonarTokenVerification,
  fetchWithTimeoutAndNoRedirect,
  isTestRuntimeEnvironment,
  sanitizeSavedSonarProjectForClient,
  validateSonarServerOrigin,
  validateSonarServerOriginSafe,
  type WinHoodServerContext,
} from '../serverContext';

const execFileAsync = promisify(execFile);

const DEFAULT_PINNED_SONAR_DOCKER_IMAGE = 'sonarqube:25.1.0.102122-community';

interface SonarMeasureApiEntry {
  metric: string;
  value?: string;
  period?: { value?: string };
  periods?: Array<{ value?: string }>;
}

interface SonarSearchIssueRecord {
  key?: string;
  rule?: string;
  severity?: string;
  component?: string;
  project?: string;
  line?: number;
  message?: string;
  effort?: string;
  type?: string;
  status?: string;
  externalRuleEngine?: string;
  impacts?: Array<{ softwareQuality?: string; severity?: string }>;
  [key: string]: unknown;
}

interface SonarSearchHotspotRecord {
  key?: string;
  component?: string;
  project?: string;
  securityCategory?: string;
  vulnerabilityProbability?: string;
  status?: string;
  resolution?: string;
  line?: number;
  message?: string;
  ruleKey?: string;
  [key: string]: unknown;
}

interface SonarQualityProfileItem {
  key?: string;
  name?: string;
  language?: string;
  isBuiltIn?: boolean;
  isDefault?: boolean;
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function resolveDockerBinaryPath(): string {
  if (process.platform === 'win32') {
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
    const candidate = path.win32.join(
      programFiles,
      'Docker',
      'Docker',
      'resources',
      'bin',
      'docker.exe'
    );
    return fs.existsSync(candidate) ? candidate : 'docker';
  }
  for (const candidate of ['/usr/bin/docker', '/usr/local/bin/docker', '/bin/docker']) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return 'docker';
}

function runDockerCli(args: string[], timeoutMs: number) {
  const controlledEnv: NodeJS.ProcessEnv = {
    PATH: SandboxExecutor.getControlledSafePath(),
  };
  if (process.platform === 'win32' && process.env.SystemRoot) {
    controlledEnv.SystemRoot = process.env.SystemRoot;
  }
  return execFileAsync(resolveDockerBinaryPath(), args, {
    timeout: timeoutMs,
    shell: false,
    env: controlledEnv,
  });
}

async function checkDockerCliAvailable(): Promise<boolean> {
  try {
    const { stdout } = await runDockerCli(['--version'], 2500);
    return stdout.toLowerCase().includes('docker');
  } catch {
    return false;
  }
}

function resolveSonarDockerImage(): string {
  const configured = (process.env.WINHOOD_SONAR_DOCKER_IMAGE || '').trim();
  if (configured && !configured.endsWith(':latest')) {
    return configured;
  }
  return DEFAULT_PINNED_SONAR_DOCKER_IMAGE;
}

function isRunningInsideDockerContainer(): boolean {
  return (
    process.env.WINHOOD_RUNTIME_ENV === 'DOCKER_LOCAL_WEB' || fs.existsSync('/.dockerenv')
  );
}

function normalizeTokenPolicy(
  raw: unknown
): SavedSonarProjectProfile['tokenValidityDaysPolicy'] {
  if (
    raw === 30 ||
    raw === 60 ||
    raw === 90 ||
    raw === 'NO_EXPIRATION' ||
    raw === 'CUSTOM'
  ) {
    return raw;
  }
  return 90;
}

function computeTokenExpiresAtFromPolicy(
  policy: SavedSonarProjectProfile['tokenValidityDaysPolicy'],
  customTokenExpiresAt?: string | null
): string | null {
  if (policy === 30 || policy === 60 || policy === 90) {
    return new Date(Date.now() + policy * 24 * 60 * 60 * 1000).toISOString();
  }
  if (policy === 'CUSTOM' && customTokenExpiresAt) {
    const parsedDate = new Date(customTokenExpiresAt);
    if (!Number.isNaN(parsedDate.getTime())) {
      return parsedDate.toISOString();
    }
  }
  return null;
}

async function verifyTokenAgainstSonarApi(
  safeOrigin: string,
  cleanToken: string
): Promise<'VALID' | 'INVALID' | 'UNCHECKED'> {
  try {
    const authUrl = new URL('/api/authentication/validate', safeOrigin);
    const authRes = await fetchWithTimeoutAndNoRedirect(
      authUrl.toString(),
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${cleanToken}`,
          'User-Agent': 'WinHood-SonarExporter/2.0',
        },
      },
      5000
    );
    if (authRes.ok) {
      const authJson = await authRes.json<{ valid?: boolean }>();
      return authJson.valid ? 'VALID' : 'INVALID';
    }
    if (authRes.status === 401 || authRes.status === 403) {
      return 'INVALID';
    }
    return 'UNCHECKED';
  } catch {
    return 'UNCHECKED';
  }
}

async function tryRefreshSonarTokenExpirationDate(
  safeOrigin: string,
  plainToken: string,
  proj: SavedSonarProjectProfile
): Promise<void> {
  try {
    const tokensUrl = new URL('/api/user_tokens/search', safeOrigin);
    const tokensRes = await fetchWithTimeoutAndNoRedirect(
      tokensUrl.toString(),
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${plainToken}`,
          'User-Agent': 'WinHood-SonarExporter/2.0',
        },
      },
      6000
    );
    if (!tokensRes.ok) return;
    const tokensJson = await tokensRes.json<{
      userTokens?: Array<{
        name?: string;
        createdAt?: string;
        expirationDate?: string;
        isExpired?: boolean;
      }>;
    }>();
    const tokenWithExp = (tokensJson.userTokens || []).find((t) => Boolean(t.expirationDate));
    if (tokenWithExp?.expirationDate) {
      proj.tokenExpiresAt = new Date(tokenWithExp.expirationDate).toISOString();
    }
  } catch {
    // Endpoint opcional, mantém tokenExpiresAt da política cadastrada
  }
}

function normalizeSonarMeasureEntryValue(m: SonarMeasureApiEntry): string | number {
  const rawVal =
    m.value ??
    m.period?.value ??
    (Array.isArray(m.periods) ? m.periods[0]?.value : undefined) ??
    '';
  const numVal = Number(rawVal);
  return rawVal !== '' && !Number.isNaN(numVal) && String(numVal) === String(rawVal).trim()
    ? numVal
    : String(rawVal);
}

async function fetchOptionalSonarJsonEndpoint<T>(
  safeOrigin: string,
  pathName: string,
  params: Record<string, string>,
  reqHeaders: Record<string, string>
): Promise<T | null> {
  try {
    const url = new URL(pathName, safeOrigin);
    for (const [k, v] of Object.entries(params)) {
      url.searchParams.set(k, v);
    }
    if (url.origin !== safeOrigin) return null;
    const res = await fetchWithTimeoutAndNoRedirect(
      url.toString(),
      { method: 'GET', headers: reqHeaders },
      8000
    );
    if (!res.ok) return null;
    return await res.json<T>();
  } catch {
    return null;
  }
}

async function fetchSonarComponentAndQualityGate(
  safeOrigin: string,
  projectKey: string,
  reqHeaders: Record<string, string>
): Promise<{
  componentMetadata: Record<string, unknown> | null;
  componentAncestors: unknown[];
  qualityGateStatusObj: Record<string, unknown> | null;
  rawMeasures: SonarMeasureApiEntry[];
  measuresMap: Record<string, string | number>;
}> {
  const compData = await fetchOptionalSonarJsonEndpoint<{
    component?: Record<string, unknown>;
    ancestors?: unknown[];
  }>(safeOrigin, '/api/components/show', { component: projectKey }, reqHeaders);

  const componentMetadata = compData?.component || null;
  const componentAncestors = Array.isArray(compData?.ancestors) ? compData.ancestors : [];

  const qgData = await fetchOptionalSonarJsonEndpoint<{
    projectStatus?: Record<string, unknown>;
  }>(safeOrigin, '/api/qualitygates/project_status', { projectKey }, reqHeaders);

  const qualityGateStatusObj = qgData
    ? qgData.projectStatus || (qgData as unknown as Record<string, unknown>)
    : null;

  const mData = await fetchOptionalSonarJsonEndpoint<{
    component?: { measures?: SonarMeasureApiEntry[] };
  }>(
    safeOrigin,
    '/api/measures/component',
    { component: projectKey, metricKeys: SONAR_FULL_METRIC_KEYS },
    reqHeaders
  );

  const rawMeasures = Array.isArray(mData?.component?.measures) ? mData.component.measures : [];
  const measuresMap: Record<string, string | number> = {};
  for (const m of rawMeasures) {
    measuresMap[m.metric] = normalizeSonarMeasureEntryValue(m);
  }

  return {
    componentMetadata,
    componentAncestors,
    qualityGateStatusObj,
    rawMeasures,
    measuresMap,
  };
}

function accumulateSonarPageLookupMaps(
  pageData: {
    components?: Array<Record<string, unknown>>;
    rules?: Array<Record<string, unknown>>;
    users?: Array<Record<string, unknown>>;
  },
  componentsByKey: Map<string, Record<string, unknown>>,
  rulesByKey: Map<string, Record<string, unknown>>,
  usersByLogin: Map<string, Record<string, unknown>>
): void {
  for (const comp of pageData.components || []) {
    if (comp && typeof comp.key === 'string') componentsByKey.set(comp.key, comp);
  }
  for (const rule of pageData.rules || []) {
    if (rule && typeof rule.key === 'string') rulesByKey.set(rule.key, rule);
  }
  for (const usr of pageData.users || []) {
    if (usr && typeof usr.login === 'string') usersByLogin.set(usr.login, usr);
  }
}

async function fetchPaginatedSonarIssuesForExport(params: {
  safeOrigin: string;
  projectKey: string;
  organization: string;
  hasValidOrg: boolean;
  reqHeaders: Record<string, string>;
}): Promise<
  | {
      ok: true;
      allIssues: SonarSearchIssueRecord[];
      totalIssuesReported: number;
      effortTotal: number;
      debtTotal: number;
      components: Array<Record<string, unknown>>;
      rules: Array<Record<string, unknown>>;
      users: Array<Record<string, unknown>>;
      facetsList: unknown[];
    }
  | { ok: false; status: number; authFailed: boolean; error: string }
> {
  const { safeOrigin, projectKey, organization, hasValidOrg, reqHeaders } = params;
  const pageSize = 500;
  let page = 1;
  let totalIssuesReported: number;
  let effortTotal = 0;
  let debtTotal = 0;
  const allIssues: SonarSearchIssueRecord[] = [];
  const componentsByKey = new Map<string, Record<string, unknown>>();
  const rulesByKey = new Map<string, Record<string, unknown>>();
  const usersByLogin = new Map<string, Record<string, unknown>>();
  let facetsList: unknown[] = [];

  do {
    const searchUrl = new URL('/api/issues/search', safeOrigin);
    searchUrl.searchParams.set('componentKeys', projectKey);
    if (hasValidOrg) {
      searchUrl.searchParams.set('organization', organization);
    }
    searchUrl.searchParams.set('ps', String(pageSize));
    searchUrl.searchParams.set('p', String(page));
    searchUrl.searchParams.set('additionalFields', '_all');
    searchUrl.searchParams.set(
      'facets',
      'severities,types,rules,statuses,resolutions,cleanCodeAttributeCategories,impactSoftwareQualities,impactSeverities'
    );

    if (searchUrl.origin !== safeOrigin) {
      return {
        ok: false,
        status: 400,
        authFailed: false,
        error: 'Origem da URL de busca inválida.',
      };
    }

    const response = await fetchWithTimeoutAndNoRedirect(
      searchUrl.toString(),
      { method: 'GET', headers: reqHeaders },
      10_000
    );

    if (response.status === 401 || response.status === 403) {
      return {
        ok: false,
        status: 401,
        authFailed: true,
        error: `Falha de autenticação HTTP ${response.status} no Sonar (${safeOrigin}). Verifique se o token Bearer está ativo e possui permissão Browse no projeto "${projectKey}".`,
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        authFailed: false,
        error: `A API do Sonar retornou status HTTP ${response.status} ao buscar issues de "${projectKey}".`,
      };
    }

    const pageData = await response.json<{
      total?: number;
      effortTotal?: number;
      debtTotal?: number;
      paging?: { total?: number; pageIndex?: number; pageSize?: number };
      issues?: SonarSearchIssueRecord[];
      components?: Array<Record<string, unknown>>;
      rules?: Array<Record<string, unknown>>;
      users?: Array<Record<string, unknown>>;
      facets?: unknown[];
    }>();

    const issuesBatch = Array.isArray(pageData.issues) ? pageData.issues : [];
    totalIssuesReported = Number(
      pageData.total ?? pageData.paging?.total ?? issuesBatch.length
    );
    if (typeof pageData.effortTotal === 'number') effortTotal = pageData.effortTotal;
    if (typeof pageData.debtTotal === 'number') debtTotal = pageData.debtTotal;

    allIssues.push(...issuesBatch);
    accumulateSonarPageLookupMaps(pageData, componentsByKey, rulesByKey, usersByLogin);
    if (page === 1 && Array.isArray(pageData.facets)) {
      facetsList = pageData.facets;
    }

    if (issuesBatch.length === 0) break;
    page += 1;
  } while (allIssues.length < totalIssuesReported && (page - 1) * pageSize < 10000);

  return {
    ok: true,
    allIssues,
    totalIssuesReported,
    effortTotal,
    debtTotal,
    components: Array.from(componentsByKey.values()),
    rules: Array.from(rulesByKey.values()),
    users: Array.from(usersByLogin.values()),
    facetsList,
  };
}

async function fetchPaginatedSonarHotspotsAndHistory(params: {
  safeOrigin: string;
  projectKey: string;
  reqHeaders: Record<string, string>;
}): Promise<{
  allHotspots: SonarSearchHotspotRecord[];
  hotspotComponents: Array<Record<string, unknown>>;
  projectBranches: unknown[];
  projectAnalyses: unknown[];
}> {
  const { safeOrigin, projectKey, reqHeaders } = params;
  const pageSize = 500;
  const allHotspots: SonarSearchHotspotRecord[] = [];
  const hotspotComponentsByKey = new Map<string, Record<string, unknown>>();
  try {
    let hsPage = 1;
    let hsTotal = 0;
    do {
      const hsData = await fetchOptionalSonarJsonEndpoint<{
        paging?: { total?: number };
        hotspots?: SonarSearchHotspotRecord[];
        components?: Array<Record<string, unknown>>;
      }>(
        safeOrigin,
        '/api/hotspots/search',
        { projectKey, ps: String(pageSize), p: String(hsPage) },
        reqHeaders
      );
      if (!hsData) break;

      const hsBatch = Array.isArray(hsData.hotspots) ? hsData.hotspots : [];
      hsTotal = Number(hsData.paging?.total ?? hsBatch.length);
      allHotspots.push(...hsBatch);

      for (const c of hsData.components || []) {
        if (c && typeof c.key === 'string') hotspotComponentsByKey.set(c.key, c);
      }

      if (hsBatch.length === 0) break;
      hsPage += 1;
    } while (allHotspots.length < hsTotal && (hsPage - 1) * pageSize < 10000);
  } catch {
    // Opcional
  }

  const brData = await fetchOptionalSonarJsonEndpoint<{ branches?: unknown[] }>(
    safeOrigin,
    '/api/project_branches/list',
    { project: projectKey },
    reqHeaders
  );
  const projectBranches = Array.isArray(brData?.branches) ? brData.branches : [];

  const anData = await fetchOptionalSonarJsonEndpoint<{ analyses?: unknown[] }>(
    safeOrigin,
    '/api/project_analyses/search',
    { project: projectKey, ps: '50', p: '1' },
    reqHeaders
  );
  const projectAnalyses = Array.isArray(anData?.analyses) ? anData.analyses : [];

  return {
    allHotspots,
    hotspotComponents: Array.from(hotspotComponentsByKey.values()),
    projectBranches,
    projectAnalyses,
  };
}

function summarizeSonarExportIssues(
  allIssues: SonarSearchIssueRecord[],
  allHotspots: SonarSearchHotspotRecord[]
) {
  const bySeverity: Record<string, number> = {
    BLOCKER: 0,
    CRITICAL: 0,
    MAJOR: 0,
    MINOR: 0,
    INFO: 0,
  };
  const byType: Record<string, number> = {
    VULNERABILITY: 0,
    BUG: 0,
    CODE_SMELL: 0,
    SECURITY_HOTSPOT: allHotspots.length,
  };
  const byStatus: Record<string, number> = {};
  const byMqrImpactSoftwareQuality: Record<string, number> = {
    SECURITY: 0,
    RELIABILITY: 0,
    MAINTAINABILITY: 0,
  };
  let openIssuesCount = 0;
  let closedIssuesCount = 0;

  for (const iss of allIssues) {
    const sev = String(iss.severity || 'MAJOR').toUpperCase();
    bySeverity[sev] = (bySeverity[sev] || 0) + 1;

    const typ = String(iss.type || 'CODE_SMELL').toUpperCase();
    byType[typ] = (byType[typ] || 0) + 1;

    const st = String(iss.status || 'OPEN').toUpperCase();
    byStatus[st] = (byStatus[st] || 0) + 1;
    if (st === 'CLOSED' || st === 'RESOLVED') {
      closedIssuesCount += 1;
    } else {
      openIssuesCount += 1;
    }

    if (Array.isArray(iss.impacts)) {
      for (const imp of iss.impacts) {
        const sq = String(imp?.softwareQuality || '').toUpperCase();
        if (sq) {
          byMqrImpactSoftwareQuality[sq] = (byMqrImpactSoftwareQuality[sq] || 0) + 1;
        }
      }
    }
  }

  const toReviewHotspotsCount = allHotspots.filter(
    (h) => String(h.status || '').toUpperCase() === 'TO_REVIEW'
  ).length;
  const reviewedHotspotsCount = allHotspots.length - toReviewHotspotsCount;

  return {
    bySeverity,
    byType,
    byStatus,
    byMqrImpactSoftwareQuality,
    openIssuesCount,
    closedIssuesCount,
    toReviewHotspotsCount,
    reviewedHotspotsCount,
  };
}

function syncExportedIssuesIntoActiveRun(
  ctx: WinHoodServerContext,
  params: {
    analysisId: string;
    projectKey: string;
    projectName: string;
    allIssues: Array<{
      key?: string;
      rule?: string;
      severity?: string;
      component?: string;
      project?: string;
      line?: number;
      message?: string;
      effort?: string;
      type?: string;
      externalRuleEngine?: string;
    }>;
    allHotspots: Array<{
      key?: string;
      component?: string;
      project?: string;
      securityCategory?: string;
      vulnerabilityProbability?: string;
      status?: string;
      resolution?: string;
      line?: number;
      message?: string;
      ruleKey?: string;
    }>;
  }
): { syncedFindingsCount: number; parsedRecords: ReturnType<typeof SonarResultParser.parseIssuesAndHotspots> } {
  const { db, saveDatabase } = ctx;
  const targetRun = db.runs[0];
  const swId = targetRun?.softwareIds[0] || 'sw-sonarcloud-imported';
  const swName = targetRun?.scoreCards[0]?.softwareName || params.projectName || params.projectKey;

  const toSonarSeverity = (
    raw?: string
  ): 'BLOCKER' | 'CRITICAL' | 'MAJOR' | 'MINOR' | 'INFO' => {
    if (
      raw === 'BLOCKER' ||
      raw === 'CRITICAL' ||
      raw === 'MAJOR' ||
      raw === 'MINOR' ||
      raw === 'INFO'
    ) {
      return raw;
    }
    return 'MAJOR';
  };
  const toSonarType = (raw?: string): 'BUG' | 'VULNERABILITY' | 'CODE_SMELL' => {
    if (raw === 'BUG' || raw === 'VULNERABILITY' || raw === 'CODE_SMELL') {
      return raw;
    }
    return 'CODE_SMELL';
  };
  const toHotspotProbability = (raw?: string): 'HIGH' | 'MEDIUM' | 'LOW' => {
    if (raw === 'HIGH' || raw === 'MEDIUM' || raw === 'LOW') return raw;
    return 'MEDIUM';
  };
  const toHotspotStatus = (raw?: string): 'TO_REVIEW' | 'REVIEWED' => {
    if (raw === 'REVIEWED') return 'REVIEWED';
    return 'TO_REVIEW';
  };
  const toHotspotResolution = (
    raw?: string
  ): 'FIXED' | 'SAFE' | 'ACKNOWLEDGED' | 'VULNERABLE' | undefined => {
    if (
      raw === 'FIXED' ||
      raw === 'SAFE' ||
      raw === 'ACKNOWLEDGED' ||
      raw === 'VULNERABLE'
    ) {
      return raw;
    }
    return undefined;
  };

  const parsedRecords = SonarResultParser.parseIssuesAndHotspots({
    analysisId: params.analysisId,
    projectKey: params.projectKey,
    softwareId: swId,
    softwareName: swName,
    rawIssues: params.allIssues.map((iss) => ({
      key: String(iss.key || ''),
      rule: String(iss.rule || ''),
      severity: toSonarSeverity(iss.severity),
      component: iss.component || '',
      project: iss.project || params.projectKey,
      line: iss.line,
      message: iss.message || '',
      effort: iss.effort,
      type: toSonarType(iss.type),
      externalRuleEngine: iss.externalRuleEngine,
    })),
    rawHotspots: params.allHotspots.map((hs) => ({
      key: String(hs.key || ''),
      component: hs.component || '',
      project: hs.project || params.projectKey,
      securityCategory: hs.securityCategory || 'OTHERS',
      vulnerabilityProbability: toHotspotProbability(hs.vulnerabilityProbability),
      status: toHotspotStatus(hs.status),
      resolution: toHotspotResolution(hs.resolution),
      line: hs.line,
      message: hs.message || '',
      ruleKey: hs.ruleKey,
    })),
  });

  if (params.allIssues.length === 0 || !targetRun) {
    return { syncedFindingsCount: 0, parsedRecords };
  }

  const normalizedNewFindings = SonarResultParser.mapSonarIssuesToNormalizedFindings(
    parsedRecords,
    swId,
    swName
  );
  const existingIds = new Set(targetRun.findings.map((f) => f.id));
  const toAdd = normalizedNewFindings.filter((f) => !existingIds.has(f.id));
  targetRun.findings = [...toAdd, ...targetRun.findings];
  recalculateBenchmarkRunScoreCards(targetRun, db.softwares);
  saveDatabase(db);
  return { syncedFindingsCount: toAdd.length, parsedRecords };
}

async function collectSilentFullSonarIssuesLoop(
  safeOrigin: string,
  effectiveKey: string,
  orgParam: string,
  reqHeaders: Record<string, string>
): Promise<{
  allIssues: RawSonarIssueApiItem[];
  totalIssues: number;
  page: number;
  issuesFailed: boolean;
}> {
  const allIssues: RawSonarIssueApiItem[] = [];
  let page = 1;
  let totalIssues = 0;
  let issuesFailed = false;
  do {
    const issRes = await fetchWithTimeoutAndNoRedirect(
      `${safeOrigin}/api/issues/search?componentKeys=${encodeURIComponent(effectiveKey)}${orgParam}&ps=500&p=${page}&additionalFields=_all&facets=severities,types,rules,statuses`,
      { headers: reqHeaders },
      10_000
    );
    if (!issRes.ok) {
      issuesFailed = true;
      break;
    }
    const issJson = await issRes.json<{
      total?: number;
      issues?: RawSonarIssueApiItem[];
    }>();
    const batch = issJson.issues || [];
    totalIssues = Number(issJson.total ?? batch.length);
    allIssues.push(...batch);
    if (batch.length === 0) break;
    page++;
  } while (allIssues.length < totalIssues && page <= 20);
  return { allIssues, totalIssues, page, issuesFailed };
}

function buildSilentSonarMeasuresMap(measures: SonarMeasureApiEntry[]): Record<string, string | number> {
  const measuresMap: Record<string, string | number> = {};
  for (const m of measures) {
    const periodVal = Array.isArray(m.periods) ? m.periods[0]?.value : '';
    measuresMap[m.metric] = m.value ?? m.period?.value ?? periodVal ?? '';
  }
  return measuresMap;
}

async function collectSilentFullSonarReportData(params: {
  safeOrigin: string;
  effectiveKey: string;
  effectiveOrg: string;
  reqHeaders: Record<string, string>;
}): Promise<{
  qualityGate: Record<string, unknown> | null;
  measures: SonarMeasureApiEntry[];
  measuresMap: Record<string, string | number>;
  hotspots: RawSonarHotspotApiItem[];
  allIssues: RawSonarIssueApiItem[];
  totalIssues: number;
  page: number;
  issuesFailed: boolean;
  realProfiles: SonarQualityProfileItem[];
  verifiedGateName: string | undefined;
}> {
  const { safeOrigin, effectiveKey, effectiveOrg, reqHeaders } = params;
  const orgParam = effectiveOrg ? `&organization=${encodeURIComponent(effectiveOrg)}` : '';

  const qgJson = await fetchOptionalSonarJsonEndpoint<{
    projectStatus?: Record<string, unknown>;
  }>(safeOrigin, '/api/qualitygates/project_status', { projectKey: effectiveKey }, reqHeaders);
  const qualityGate = qgJson
    ? qgJson.projectStatus || (qgJson as unknown as Record<string, unknown>)
    : null;

  const mJson = await fetchOptionalSonarJsonEndpoint<{
    component?: { measures?: SonarMeasureApiEntry[] };
  }>(
    safeOrigin,
    '/api/measures/component',
    { component: effectiveKey, metricKeys: DEFAULT_SONAR_METRIC_KEYS.join(',') },
    reqHeaders
  );
  const measures = mJson?.component?.measures || [];
  const measuresMap = buildSilentSonarMeasuresMap(measures);

  const hsJson = await fetchOptionalSonarJsonEndpoint<{ hotspots?: RawSonarHotspotApiItem[] }>(
    safeOrigin,
    '/api/hotspots/search',
    { projectKey: effectiveKey, ps: '500' },
    reqHeaders
  );
  const hotspots = hsJson?.hotspots || [];

  const { allIssues, totalIssues, page, issuesFailed } = await collectSilentFullSonarIssuesLoop(
    safeOrigin,
    effectiveKey,
    orgParam,
    reqHeaders
  );

  const qpParams: Record<string, string> = effectiveOrg
    ? { project: effectiveKey, organization: effectiveOrg }
    : { project: effectiveKey };
  const qpJson = await fetchOptionalSonarJsonEndpoint<{ profiles?: SonarQualityProfileItem[] }>(
    safeOrigin,
    '/api/qualityprofiles/search',
    qpParams,
    reqHeaders
  );
  const realProfiles = Array.isArray(qpJson?.profiles) ? qpJson.profiles : [];

  const qgNameJson = await fetchOptionalSonarJsonEndpoint<{ qualityGate?: { name?: string } }>(
    safeOrigin,
    '/api/qualitygates/get_by_project',
    qpParams,
    reqHeaders
  );
  const verifiedGateName = qgNameJson?.qualityGate?.name
    ? String(qgNameJson.qualityGate.name)
    : undefined;

  return {
    qualityGate,
    measures,
    measuresMap,
    hotspots,
    allIssues,
    totalIssues,
    page,
    issuesFailed,
    realProfiles,
    verifiedGateName,
  };
}

function buildCompleteSonarPs1Script(params: {
  platform: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER';
  serverUrl: string;
  projectKey: string;
  organization: string;
  plainToken?: string | null;
}): { filename: string; content: string } {
  const safeFileProjectKey = (params.projectKey || 'sonar_project').replace(
    /[^a-zA-Z0-9._-]/g,
    '_'
  );
  const safeProjectKey = (params.projectKey || '').replace(/[^a-zA-Z0-9._:-]/g, '');
  const safeOrg = (params.organization || '').replace(/[^a-zA-Z0-9._-]/g, '');
  let safeOrigin: string;
  try {
    safeOrigin = validateSonarServerOrigin(params.serverUrl, params.platform);
  } catch {
    safeOrigin =
      params.platform === 'MQR_BRIDGE_SERVER'
        ? 'http://localhost:9000'
        : 'https://sonarcloud.io';
  }

  const sanitizedSavedToken = (params.plainToken || '').replace(/["`$]/g, '');

  const ps1Lines = [
    `# ==============================================================================`,
    `# WinHood Analyzer — Exportador Completo de Análise SonarCloud / MqrBridge (.PS1)`,
    `# Coleta Integral: Componente, Quality Gate, Métricas MQR, Issues, Rules,`,
    `#                  Components, Facets, Security Hotspots, Branches e Análises`,
    `# Projeto: ${safeProjectKey || 'N/A'} | Organização: ${safeOrg || 'N/A'}`,
    `# ==============================================================================`,
    `$ErrorActionPreference = "Stop"`,
    `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`,
    ``,
    `$configuredToken = "${sanitizedSavedToken}"`,
    `$sonarToken      = if (-not [string]::IsNullOrWhiteSpace($env:SONAR_TOKEN)) { $env:SONAR_TOKEN } elseif (-not [string]::IsNullOrWhiteSpace($configuredToken)) { $configuredToken } else { "" }`,
    `$projectKey      = "${safeProjectKey}"`,
    `$organization    = "${safeOrg}"`,
    `$serverUrl       = "${safeOrigin}".TrimEnd('/')`,
    `$platform        = "${params.platform}"`,
    ``,
    `if ([string]::IsNullOrWhiteSpace($projectKey)) {`,
    `    $projectKey = (Read-Host "Informe o Project Key (sonar.projectKey)").Trim()`,
    `}`,
    `if ($platform -eq "SONARCLOUD" -and [string]::IsNullOrWhiteSpace($organization)) {`,
    `    $organization = (Read-Host "Informe a Organization do SonarCloud (sonar.organization)").Trim()`,
    `}`,
    `if ([string]::IsNullOrWhiteSpace($sonarToken)) {`,
    `    $sonarToken = (Read-Host "Informe seu Bearer Token do SonarCloud/MqrBridge (SONAR_TOKEN)").Trim()`,
    `}`,
    `if ([string]::IsNullOrWhiteSpace($sonarToken) -or [string]::IsNullOrWhiteSpace($projectKey)) {`,
    `    Write-Error "Project Key e SONAR_TOKEN sao obrigatorios para exportar a analise completa."`,
    `    exit 1`,
    `}`,
    ``,
    `$safeFileKey = ($projectKey -replace '[^a-zA-Z0-9._-]', '_')`,
    `$outputFile  = Join-Path -Path (Get-Location).Path -ChildPath ("sonarcloud-report-{0}.json" -f $safeFileKey)`,
    ``,
    `$headers = @{`,
    `    Authorization = "Bearer $sonarToken"`,
    `    Accept        = "application/json"`,
    `    "User-Agent"  = "WinHood-SonarExporter-PS1/2.0"`,
    `}`,
    ``,
    `function Invoke-SonarEndpointSafe {`,
    `    param([string]$FullUrl, [bool]$Critical = $false)`,
    `    try {`,
    `        return Invoke-RestMethod -Uri $FullUrl -Headers $headers -Method Get`,
    `    } catch {`,
    `        if ($Critical) { throw $_ }`,
    `        Write-Host ("  [Aviso] Endpoint opcional indisponivel: {0}" -f $FullUrl) -ForegroundColor DarkYellow`,
    `        return $null`,
    `    }`,
    `}`,
    ``,
    `$escapedKey = [uri]::EscapeDataString($projectKey)`,
    `$orgParam   = if ([string]::IsNullOrWhiteSpace($organization)) { "" } else { "&organization=$([uri]::EscapeDataString($organization))" }`,
    ``,
    `Write-Host "========================================================================" -ForegroundColor Cyan`,
    `Write-Host " Iniciando Exportacao Completa do Sonar ($platform) para '$projectKey' " -ForegroundColor Cyan`,
    `Write-Host "========================================================================" -ForegroundColor Cyan`,
    ``,
    `Write-Host "[1/6] Coletando metadados do projeto (/api/components/show)..." -ForegroundColor Cyan`,
    `$compResp = Invoke-SonarEndpointSafe -FullUrl "$serverUrl/api/components/show?component=$escapedKey"`,
    `$componentData = if ($null -ne $compResp -and $null -ne $compResp.component) { $compResp.component } else { $null }`,
    `$ancestorsData = if ($null -ne $compResp -and $null -ne $compResp.ancestors) { @($compResp.ancestors) } else { @() }`,
    ``,
    `Write-Host "[2/6] Coletando Quality Gate (/api/qualitygates/project_status)..." -ForegroundColor Cyan`,
    `$qgResp = Invoke-SonarEndpointSafe -FullUrl "$serverUrl/api/qualitygates/project_status?projectKey=$escapedKey"`,
    `$qualityGateData = if ($null -ne $qgResp -and $null -ne $qgResp.projectStatus) { $qgResp.projectStatus } else { $qgResp }`,
    ``,
    `Write-Host "[3/6] Coletando 39 metricas estaticas e MQR (/api/measures/component)..." -ForegroundColor Cyan`,
    `$metricKeys = "${SONAR_FULL_METRIC_KEYS}"`,
    `$measuresResp = Invoke-SonarEndpointSafe -FullUrl "$serverUrl/api/measures/component?component=$escapedKey&metricKeys=$metricKeys"`,
    `$measuresList = New-Object 'System.Collections.Generic.List[object]'`,
    `$measuresMap  = [ordered]@{}`,
    `if ($null -ne $measuresResp -and $null -ne $measuresResp.component -and $null -ne $measuresResp.component.measures) {`,
    `    foreach ($m in $measuresResp.component.measures) {`,
    `        [void]$measuresList.Add($m)`,
    `        $val = if ($null -ne $m.value) { $m.value } elseif ($null -ne $m.period -and $null -ne $m.period.value) { $m.period.value } elseif ($null -ne $m.periods -and $m.periods.Count -gt 0) { $m.periods[0].value } else { "" }`,
    `        $measuresMap[$m.metric] = $val`,
    `    }`,
    `}`,
    ``,
    `Write-Host "[4/6] Coletando todas as paginas de Issues com fluxos, regras e impactos MQR..." -ForegroundColor Cyan`,
    `$pageSize        = 500`,
    `$page            = 1`,
    `$totalIssues     = 0`,
    `$effortTotal     = 0`,
    `$debtTotal       = 0`,
    `$allIssues       = New-Object 'System.Collections.Generic.List[object]'`,
    `$allComponents   = New-Object 'System.Collections.Generic.List[object]'`,
    `$seenComponents  = @{}`,
    `$allRules        = New-Object 'System.Collections.Generic.List[object]'`,
    `$seenRules       = @{}`,
    `$allUsers        = New-Object 'System.Collections.Generic.List[object]'`,
    `$seenUsers       = @{}`,
    `$facetsData      = @()`,
    ``,
    `do {`,
    `    $facetsParam = "severities,types,rules,statuses,resolutions,cleanCodeAttributeCategories,impactSoftwareQualities,impactSeverities"`,
    `    $issuesUrl = "$serverUrl/api/issues/search?componentKeys=$escapedKey$orgParam&ps=$pageSize&p=$page&additionalFields=_all&facets=$facetsParam"`,
    `    $response = Invoke-SonarEndpointSafe -FullUrl $issuesUrl -Critical $true`,
    `    if ($null -eq $response) { break }`,
    `    $batchCount = 0`,
    `    if ($null -ne $response.issues) { foreach ($iss in $response.issues) { [void]$allIssues.Add($iss); $batchCount++ } }`,
    `    if ($null -ne $response.components) { foreach ($comp in $response.components) { if ($null -ne $comp.key -and -not $seenComponents.ContainsKey($comp.key)) { $seenComponents[$comp.key] = $true; [void]$allComponents.Add($comp) } } }`,
    `    if ($null -ne $response.rules) { foreach ($rule in $response.rules) { if ($null -ne $rule.key -and -not $seenRules.ContainsKey($rule.key)) { $seenRules[$rule.key] = $true; [void]$allRules.Add($rule) } } }`,
    `    if ($null -ne $response.users) { foreach ($usr in $response.users) { if ($null -ne $usr.login -and -not $seenUsers.ContainsKey($usr.login)) { $seenUsers[$usr.login] = $true; [void]$allUsers.Add($usr) } } }`,
    `    if ($page -eq 1 -and $null -ne $response.facets) { $facetsData = @($response.facets) }`,
    `    if ($null -ne $response.effortTotal) { $effortTotal = [int]$response.effortTotal }`,
    `    if ($null -ne $response.debtTotal)   { $debtTotal   = [int]$response.debtTotal }`,
    `    $totalIssues = if ($null -ne $response.total) { [int]$response.total } elseif ($null -ne $response.paging -and $null -ne $response.paging.total) { [int]$response.paging.total } else { $allIssues.Count }`,
    `    if ($batchCount -eq 0) { break }`,
    `    $page++`,
    `} while ($allIssues.Count -lt $totalIssues -and (($page - 1) * $pageSize) -lt 10000)`,
    ``,
    `Write-Host "[5/6] Coletando Security Hotspots (/api/hotspots/search)..." -ForegroundColor Cyan`,
    `$hsPage      = 1`,
    `$hsTotal     = 0`,
    `$allHotspots = New-Object 'System.Collections.Generic.List[object]'`,
    `do {`,
    `    $hsUrl  = "$serverUrl/api/hotspots/search?projectKey=$escapedKey&ps=$pageSize&p=$hsPage"`,
    `    $hsResp = Invoke-SonarEndpointSafe -FullUrl $hsUrl`,
    `    if ($null -eq $hsResp -or $null -eq $hsResp.hotspots) { break }`,
    `    $hsBatchCount = 0`,
    `    foreach ($hs in $hsResp.hotspots) { [void]$allHotspots.Add($hs); $hsBatchCount++ }`,
    `    $hsTotal = if ($null -ne $hsResp.paging -and $null -ne $hsResp.paging.total) { [int]$hsResp.paging.total } else { $allHotspots.Count }`,
    `    if ($hsBatchCount -eq 0) { break }`,
    `    $hsPage++`,
    `} while ($allHotspots.Count -lt $hsTotal -and (($hsPage - 1) * $pageSize) -lt 10000)`,
    ``,
    `Write-Host "[6/6] Coletando branches e historico de analises..." -ForegroundColor Cyan`,
    `$branchesResp = Invoke-SonarEndpointSafe -FullUrl "$serverUrl/api/project_branches/list?project=$escapedKey"`,
    `$branchesData = if ($null -ne $branchesResp -and $null -ne $branchesResp.branches) { @($branchesResp.branches) } else { @() }`,
    `$analysesResp = Invoke-SonarEndpointSafe -FullUrl "$serverUrl/api/project_analyses/search?project=$escapedKey&ps=50&p=1"`,
    `$analysesData = if ($null -ne $analysesResp -and $null -ne $analysesResp.analyses) { @($analysesResp.analyses) } else { @() }`,
    ``,
    `$bySeverity = [ordered]@{ BLOCKER = 0; CRITICAL = 0; MAJOR = 0; MINOR = 0; INFO = 0 }`,
    `$byType     = [ordered]@{ VULNERABILITY = 0; BUG = 0; CODE_SMELL = 0; SECURITY_HOTSPOT = $allHotspots.Count }`,
    `$byStatus   = [ordered]@{}`,
    `$openCount  = 0`,
    `$closedCount = 0`,
    `foreach ($iss in $allIssues) {`,
    `    $sev = if ($null -ne $iss.severity) { [string]$iss.severity } else { "MAJOR" }`,
    `    if (-not $bySeverity.Contains($sev)) { $bySeverity[$sev] = 0 }`,
    `    $bySeverity[$sev] = [int]$bySeverity[$sev] + 1`,
    `    $typ = if ($null -ne $iss.type) { [string]$iss.type } else { "CODE_SMELL" }`,
    `    if (-not $byType.Contains($typ)) { $byType[$typ] = 0 }`,
    `    $byType[$typ] = [int]$byType[$typ] + 1`,
    `    $st = if ($null -ne $iss.status) { [string]$iss.status } else { "OPEN" }`,
    `    if (-not $byStatus.Contains($st)) { $byStatus[$st] = 0 }`,
    `    $byStatus[$st] = [int]$byStatus[$st] + 1`,
    `    if ($st -eq "CLOSED" -or $st -eq "RESOLVED") { $closedCount++ } else { $openCount++ }`,
    `}`,
    ``,
    `$qgStatusText = if ($null -ne $qualityGateData -and $null -ne $qualityGateData.status) { [string]$qualityGateData.status } elseif ($measuresMap.Contains("alert_status")) { [string]$measuresMap["alert_status"] } else { "UNKNOWN" }`,
    ``,
    `$finalReport = [PSCustomObject]@{`,
    `    platform      = $platform`,
    `    serverUrl     = $serverUrl`,
    `    projectKey    = $projectKey`,
    `    organization  = $organization`,
    `    generatedAt   = (Get-Date).ToString("o")`,
    `    total         = $allIssues.Count`,
    `    p             = 1`,
    `    ps            = $allIssues.Count`,
    `    paging        = [PSCustomObject]@{ pageIndex = 1; pageSize = $allIssues.Count; total = $totalIssues }`,
    `    effortTotal   = $effortTotal`,
    `    debtTotal     = $debtTotal`,
    `    totalIssues   = $allIssues.Count`,
    `    totalHotspots = $allHotspots.Count`,
    `    summary       = [PSCustomObject]@{`,
    `        qualityGateStatus  = $qgStatusText`,
    `        totalIssues        = $allIssues.Count`,
    `        openIssuesCount    = $openCount`,
    `        closedIssuesCount  = $closedCount`,
    `        totalHotspots      = $allHotspots.Count`,
    `        effortTotalMinutes = $effortTotal`,
    `        bySeverity         = $bySeverity`,
    `        byType             = $byType`,
    `        byStatus           = $byStatus`,
    `    }`,
    `    component     = $componentData`,
    `    ancestors     = $ancestorsData`,
    `    qualityGate   = $qualityGateData`,
    `    measuresMap   = $measuresMap`,
    `    measures      = $measuresList.ToArray()`,
    `    branches      = $branchesData`,
    `    analyses      = $analysesData`,
    `    issues        = $allIssues.ToArray()`,
    `    hotspots      = $allHotspots.ToArray()`,
    `    components    = $allComponents.ToArray()`,
    `    rules         = $allRules.ToArray()`,
    `    users         = $allUsers.ToArray()`,
    `    facets        = $facetsData`,
    `}`,
    ``,
    `$jsonContent = ConvertTo-Json -InputObject $finalReport -Depth 100`,
    `$utf8NoBom   = New-Object System.Text.UTF8Encoding($false)`,
    `[System.IO.File]::WriteAllText($outputFile, $jsonContent, $utf8NoBom)`,
    `Write-Host (" Relatorio Completo salvo em: {0}" -f $outputFile) -ForegroundColor Green`,
  ];

  return {
    filename: `sonarcloud-${safeFileProjectKey}.ps1`,
    content: ps1Lines.join('\r\n'),
  };
}

export function registerScannerWorkerAndSonarRoutes(
  app: express.Express,
  ctx: WinHoodServerContext
): void {
  const {
    db,
    analysisRateLimiter,
    lifecycleManager,
    sonarService,
    gitarAdapter,
    sonarWorker,
    gitarWorker,
    scannerJobOrchestrator,
    saveDatabase,
    getRequestActor,
    requireWritePermission,
  } = ctx;

  app.get('/api/sonar/docker-status', async (_req, res) => {
    const runningInContainer = isRunningInsideDockerContainer();
    const sonarDockerImage = resolveSonarDockerImage();
    const isDockerInstalled = runningInContainer ? false : await checkDockerCliAvailable();
    const probeRes = await MqrBridgeConnection.probeMqrBridge({
      serverUrl: 'http://localhost:9000',
      mode: 'DOCKER',
      timeoutMs: 2000,
    });
    res.json({
      isDockerInstalled,
      runningInContainer,
      dockerContainerSuggestedCommand: runningInContainer
        ? 'docker compose --profile sonar up -d'
        : `docker run -d --name mqr-bridge -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 127.0.0.1:9000:9000 ${sonarDockerImage}`,
      serverUrl: 'http://localhost:9000',
      isReachable: probeRes.httpReachable,
      connectionState: probeRes.connectionState,
      systemStatus: probeRes.systemStatus,
      version: probeRes.version,
      latencyMs: probeRes.latencyMs,
      errorMessage: probeRes.errorMessage,
    });
  });

  app.post('/api/sonar/docker-auto-start', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    if (isRunningInsideDockerContainer()) {
      return res.json({
        ok: false,
        available: false,
        runningInContainer: true,
        fallbackToNative: true,
        suggestedCommand: 'docker compose --profile sonar up -d',
        message:
          'WinHood está em execução dentro de container Docker (DOCKER_LOCAL_WEB). Para iniciar o serviço auxiliar SonarQube no host com isolamento loopback, execute: docker compose --profile sonar up -d. O Motor Nativo Multi-Core permanece ativo sem erro.',
      });
    }
    const sonarDockerImage = resolveSonarDockerImage();
    try {
      const isDockerInstalled = await checkDockerCliAvailable();
      if (!isDockerInstalled) {
        return res.json({
          ok: false,
          available: false,
          fallbackToNative: true,
          message:
            'Docker não detectado na máquina host. O Motor Nativo Multi-Core WinHood foi ativado automaticamente com suporte completo a Ratings A–E e SARIF 2.1.0.',
        });
      }

      try {
        const { stdout: psOut } = await runDockerCli(
          ['ps', '-a', '--filter', 'name=mqr-bridge', '--format', '{{.Status}}'],
          4000
        );
        const statusText = psOut.trim();

        if (statusText.toLowerCase().includes('up')) {
          return res.json({
            ok: true,
            available: true,
            status: 'RUNNING',
            alreadyRunning: true,
            message:
              'O container oficial do MqrBridge já está ativo e pronto em http://127.0.0.1:9000.',
          });
        }

        if (statusText) {
          await runDockerCli(['start', 'mqr-bridge'], 6000);
          return res.json({
            ok: true,
            available: true,
            status: 'STARTING',
            message:
              'Container MqrBridge iniciado com sucesso pelo backend! O serviço estará pronto em instantes em http://127.0.0.1:9000.',
          });
        }
      } catch {
        // If query failed, try running container
      }

      await runDockerCli(
        [
          'run',
          '-d',
          '--name',
          'mqr-bridge',
          '-e',
          'SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true',
          '-p',
          '127.0.0.1:9000:9000',
          sonarDockerImage,
        ],
        8000
      );

      return res.json({
        ok: true,
        available: true,
        status: 'CREATED_AND_STARTING',
        image: sonarDockerImage,
        bindAddress: '127.0.0.1:9000',
        message: `Container ${sonarDockerImage} criado e iniciado estritamente em 127.0.0.1:9000 sem exposição LAN.`,
      });
    } catch (err: unknown) {
      const errMsg = getErrorMessage(err, 'Host indisponível');
      return res.json({
        ok: false,
        available: false,
        fallbackToNative: true,
        message: `Falha ao acionar Docker (${errMsg}). O Motor Nativo Multi-Core assumiu a análise de forma transparente.`,
      });
    }
  });

  app.post('/api/sonar/docker-stop', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    try {
      const isDockerInstalled = await checkDockerCliAvailable();
      if (!isDockerInstalled) {
        return res.json({
          ok: false,
          message: 'Docker não disponível no sistema operacional.',
        });
      }
      await runDockerCli(['stop', 'mqr-bridge'], 6000);
      return res.json({ ok: true, message: 'Container MqrBridge pausado com sucesso.' });
    } catch (err: unknown) {
      return res.status(500).json({
        ok: false,
        error: getErrorMessage(err, 'Falha ao pausar container.'),
      });
    }
  });

  app.post('/api/sonar/test-connection', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const {
      serverUrl = 'http://localhost:9000',
      token,
      mode = 'DOCKER',
    } = req.body as {
      serverUrl?: string;
      token?: string;
      mode?: SonarInstallationMode;
    };
    const probeRes = await MqrBridgeConnection.probeMqrBridge({
      serverUrl,
      token,
      mode,
      timeoutMs: 3000,
    });
    res.json(probeRes);
  });

  app.post('/api/sonar/test-cloud', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const { organizationKey, token } = req.body as {
      organizationKey?: string;
      token?: string;
    };
    const probeRes = await MqrBridgeConnection.probeMqrBridge({
      serverUrl: 'https://sonarcloud.io',
      token,
      mode: 'CLOUD',
      organizationKey,
      timeoutMs: 4000,
    });
    res.json(probeRes);
  });

  app.post('/api/sonar/generate-command', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const {
      projectKey = 'MEU_PROJETO',
      hostUrl = 'http://localhost:9000',
      token = 'SEU_TOKEN',
      ecosystem = 'nodejs',
    } = req.body as {
      projectKey?: string;
      hostUrl?: string;
      token?: string;
      ecosystem?: SonarEcosystem;
    };

    const { cleanKey, cleanHost, cleanToken, commands } = buildSonarScannerCommands({
      projectKey,
      hostUrl,
      token,
    });

    res.json({
      ecosystem,
      projectKey: cleanKey,
      hostUrl: cleanHost,
      token: cleanToken,
      dockerRunCommand: SONAR_DOCKER_RUN_COMMAND,
      command: commands[ecosystem] || commands.nodejs,
      allCommands: commands,
    });
  });

  app.get('/api/sonar/saved-projects', (_req, res) => {
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    const projects = db.savedSonarProjects.map((proj) => ({
      ...sanitizeSavedSonarProjectForClient(proj),
      tokenVerification: computeSonarTokenVerification(proj),
    }));
    res.json({ projects });
  });

  const upsertSavedSonarProjectEntry = (params: {
    id?: string;
    name?: string;
    resolvedPlatform: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER';
    safeOrigin: string;
    cleanOrg: string;
    cleanProjectKey: string;
    policy: 30 | 60 | 90 | 'NO_EXPIRATION' | 'CUSTOM';
    computedExpiresAt: string | null;
    nowIso: string;
  }): SavedSonarProjectProfile => {
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    let existing = db.savedSonarProjects.find(
      (p) => (params.id && p.id === params.id) || p.projectKey === params.cleanProjectKey
    );
    if (!existing) {
      existing = {
        id: params.id || `sonar-proj-${crypto.randomUUID().slice(0, 8)}`,
        name: (params.name || params.cleanProjectKey).trim(),
        platform: params.resolvedPlatform,
        serverUrl: params.safeOrigin,
        organization: params.cleanOrg,
        projectKey: params.cleanProjectKey,
        maskedToken: 'Não configurado',
        hasToken: false,
        tokenCreatedAt: params.nowIso,
        tokenExpiresAt: params.computedExpiresAt,
        tokenValidityDaysPolicy: params.policy,
        lastVerifiedAt: null,
        lastVerificationStatus: 'UNCHECKED',
        lastExportedAt: null,
        lastExportedIssuesCount: null,
      };
      db.savedSonarProjects.unshift(existing);
      return existing;
    }

    existing.name = (params.name || existing.name || params.cleanProjectKey).trim();
    existing.platform = params.resolvedPlatform;
    existing.serverUrl = params.safeOrigin;
    existing.organization = params.cleanOrg;
    existing.projectKey = params.cleanProjectKey;
    existing.tokenValidityDaysPolicy = params.policy;
    if (params.computedExpiresAt !== null || params.policy === 'NO_EXPIRATION') {
      existing.tokenExpiresAt = params.computedExpiresAt;
    }
    return existing;
  };

  app.post('/api/sonar/saved-projects', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const body = (req.body || {}) as {
      id?: string;
      name?: string;
      platform?: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER';
      serverUrl?: string;
      organization?: string;
      projectKey?: string;
      token?: string;
      tokenValidityDaysPolicy?: 30 | 60 | 90 | 'NO_EXPIRATION' | 'CUSTOM';
      customTokenExpiresAt?: string | null;
    };

    const resolvedPlatform: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER' =
      body.platform === 'MQR_BRIDGE_SERVER' ? 'MQR_BRIDGE_SERVER' : 'SONARCLOUD';
    const cleanProjectKey = (body.projectKey || '').trim();
    const cleanOrg = (body.organization || '').trim();

    if (!cleanProjectKey || !SAFE_SONAR_KEY_REGEX.test(cleanProjectKey)) {
      return res.status(400).json({
        error:
          'Project Key inválido. Informe apenas caracteres alfanuméricos, pontos, hifens, dois-pontos ou sublinhados.',
      });
    }
    if (
      resolvedPlatform === 'SONARCLOUD' &&
      (!cleanOrg || !SAFE_SONAR_ORG_REGEX.test(cleanOrg))
    ) {
      return res.status(400).json({
        error:
          'Organization inválida para o SonarCloud. Informe o identificador da organização.',
      });
    }

    let safeOrigin: string;
    try {
      const defaultUrl =
        resolvedPlatform === 'SONARCLOUD' ? 'https://sonarcloud.io' : 'http://localhost:9000';
      safeOrigin = await validateSonarServerOriginSafe(body.serverUrl || defaultUrl, resolvedPlatform);
    } catch (err: unknown) {
      return res.status(400).json({
        error: getErrorMessage(err, 'URL do servidor Sonar inválida.'),
      });
    }

    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }

    const nowIso = new Date().toISOString();
    const policy = normalizeTokenPolicy(body.tokenValidityDaysPolicy);
    const computedExpiresAt = computeTokenExpiresAtFromPolicy(policy, body.customTokenExpiresAt);

    const existing = upsertSavedSonarProjectEntry({
      id: body.id,
      name: body.name,
      resolvedPlatform,
      safeOrigin,
      cleanOrg,
      cleanProjectKey,
      policy,
      computedExpiresAt,
      nowIso,
    });

    if (body.token && body.token.trim().length > 0) {
      const cleanToken = body.token.trim();
      existing.encryptedToken = MqrBridgeConnection.encryptToken(cleanToken);
      existing.maskedToken = MqrBridgeConnection.maskToken(cleanToken);
      existing.hasToken = true;
      existing.tokenCreatedAt = nowIso;
      if (computedExpiresAt !== null || policy === 'NO_EXPIRATION') {
        existing.tokenExpiresAt = computedExpiresAt;
      }

      const verifyOutcome = await verifyTokenAgainstSonarApi(safeOrigin, cleanToken);
      if (verifyOutcome !== 'UNCHECKED') {
        existing.lastVerifiedAt = nowIso;
        existing.lastVerificationStatus = verifyOutcome;
      }
    }

    appendAuditLog(
      db,
      'SONAR_PROJECT_PROFILE_SAVED',
      'SONAR_PROJECT_PROFILE',
      existing.id,
      `Perfil de projeto Sonar "${existing.name}" (${existing.projectKey}) salvo com política de token ${existing.tokenValidityDaysPolicy}.`
    );
    saveDatabase(db);

    return res.json({
      project: {
        ...sanitizeSavedSonarProjectForClient(existing),
        tokenVerification: computeSonarTokenVerification(existing),
      },
      projects: db.savedSonarProjects.map((p) => ({
        ...sanitizeSavedSonarProjectForClient(p),
        tokenVerification: computeSonarTokenVerification(p),
      })),
    });
  });

  app.delete('/api/sonar/saved-projects/:id', (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    const idx = db.savedSonarProjects.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: 'Perfil de projeto Sonar não encontrado.' });
    }
    const removed = db.savedSonarProjects.splice(idx, 1)[0];
    appendAuditLog(
      db,
      'SONAR_PROJECT_PROFILE_DELETED',
      'SONAR_PROJECT_PROFILE',
      removed.id,
      `Perfil de projeto Sonar "${removed.projectKey}" removido.`
    );
    saveDatabase(db);
    return res.json({
      ok: true,
      projects: db.savedSonarProjects.map((p) => ({
        ...sanitizeSavedSonarProjectForClient(p),
        tokenVerification: computeSonarTokenVerification(p),
      })),
    });
  });

  app.post('/api/sonar/saved-projects/:id/verify-token', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    const proj = db.savedSonarProjects.find((p) => p.id === req.params.id);
    if (!proj) {
      return res.status(404).json({ error: 'Perfil de projeto Sonar não encontrado.' });
    }

    const { token: inlineToken } = (req.body || {}) as { token?: string };
    if (inlineToken && inlineToken.trim().length > 0) {
      proj.encryptedToken = MqrBridgeConnection.encryptToken(inlineToken.trim());
      proj.maskedToken = MqrBridgeConnection.maskToken(inlineToken.trim());
      proj.hasToken = true;
    }

    const plainToken = proj.encryptedToken
      ? MqrBridgeConnection.decryptToken(proj.encryptedToken)
      : null;

    if (!plainToken) {
      const verification = computeSonarTokenVerification(
        proj,
        false,
        'Nenhum token Bearer configurado neste projeto. Edite ou insira o token para validar.'
      );
      return res.json({
        project: {
          ...sanitizeSavedSonarProjectForClient(proj),
          tokenVerification: verification,
        },
        verification,
      });
    }

    let safeOrigin: string;
    try {
      safeOrigin = await validateSonarServerOriginSafe(proj.serverUrl, proj.platform);
    } catch (err: unknown) {
      return res.status(400).json({
        error: getErrorMessage(err, 'URL do servidor Sonar inválida.'),
      });
    }

    const nowIso = new Date().toISOString();
    try {
      const validateUrl = new URL('/api/authentication/validate', safeOrigin);
      const authRes = await fetchWithTimeoutAndNoRedirect(
        validateUrl.toString(),
        {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            Authorization: `Bearer ${plainToken}`,
            'User-Agent': 'WinHood-SonarExporter/2.0',
          },
        },
        6000
      );

      if (authRes.status === 401 || authRes.status === 403) {
        proj.lastVerifiedAt = nowIso;
        proj.lastVerificationStatus = 'INVALID';
        saveDatabase(db);
        const verification = computeSonarTokenVerification(
          proj,
          false,
          `Autenticação recusada (HTTP ${authRes.status}): token inválido ou expirado no servidor.`
        );
        return res.json({
          project: {
            ...sanitizeSavedSonarProjectForClient(proj),
            tokenVerification: verification,
          },
          verification,
        });
      }

      const authData = await authRes.json<{ valid?: boolean }>();
      const isValid = Boolean(authData.valid);

      if (isValid) {
        await tryRefreshSonarTokenExpirationDate(safeOrigin, plainToken, proj);
      }

      proj.lastVerifiedAt = nowIso;
      proj.lastVerificationStatus = isValid ? 'VALID' : 'INVALID';
      saveDatabase(db);

      const verification = computeSonarTokenVerification(
        proj,
        isValid,
        isValid
          ? undefined
          : 'O endpoint /api/authentication/validate retornou valid: false para este token.'
      );

      return res.json({
        project: {
          ...sanitizeSavedSonarProjectForClient(proj),
          tokenVerification: verification,
        },
        verification,
      });
    } catch (err: unknown) {
      const errMsg = getErrorMessage(err, 'Erro de rede');
      const verification = computeSonarTokenVerification(
        proj,
        undefined,
        `Não foi possível contatar ${safeOrigin} (${errMsg}). Exibindo cálculo baseado na validade cadastrada.`
      );
      return res.json({
        project: {
          ...sanitizeSavedSonarProjectForClient(proj),
          tokenVerification: verification,
        },
        verification,
      });
    }
  });

  app.get('/api/sonar/saved-projects/:id/export-json', async (req, res) => {
    if (!requireWritePermission(res, req, 'reports:export')) return;
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    const proj = db.savedSonarProjects.find((p) => p.id === req.params.id);
    if (!proj) {
      return res.status(404).json({ error: 'Perfil de projeto Sonar não encontrado.' });
    }

    const plainToken = proj.encryptedToken
      ? MqrBridgeConnection.decryptToken(proj.encryptedToken)
      : null;

    if (!plainToken) {
      return res.status(400).json({
        error:
          'Token Bearer não configurado para este projeto. Insira e salve seu token do SonarCloud/MqrBridge antes de baixar o relatório JSON.',
      });
    }

    let safeOrigin: string;
    try {
      safeOrigin = await validateSonarServerOriginSafe(proj.serverUrl, proj.platform);
    } catch (err: unknown) {
      return res.status(400).json({
        error: getErrorMessage(err, 'URL do servidor Sonar inválida.'),
      });
    }

    if (!SAFE_SONAR_KEY_REGEX.test(proj.projectKey)) {
      return res.status(400).json({ error: 'Project Key inválido.' });
    }

    const reqHeaders = {
      Accept: 'application/json',
      Authorization: `Bearer ${plainToken}`,
      'User-Agent': 'WinHood-SonarExporter/2.0',
    };

    const hasValidOrg =
      proj.platform === 'SONARCLOUD' &&
      Boolean(proj.organization) &&
      SAFE_SONAR_ORG_REGEX.test(proj.organization);

    try {
      const {
        componentMetadata,
        componentAncestors,
        qualityGateStatusObj,
        rawMeasures,
        measuresMap,
      } = await fetchSonarComponentAndQualityGate(safeOrigin, proj.projectKey, reqHeaders);

      const issuesOutcome = await fetchPaginatedSonarIssuesForExport({
        safeOrigin,
        projectKey: proj.projectKey,
        organization: proj.organization,
        hasValidOrg,
        reqHeaders,
      });

      if (!issuesOutcome.ok) {
        if (issuesOutcome.authFailed) {
          proj.lastVerificationStatus = 'INVALID';
          proj.lastVerifiedAt = new Date().toISOString();
          saveDatabase(db);
        }
        return res.status(issuesOutcome.status).json({ error: issuesOutcome.error });
      }

      const { allHotspots, hotspotComponents, projectBranches, projectAnalyses } =
        await fetchPaginatedSonarHotspotsAndHistory({
          safeOrigin,
          projectKey: proj.projectKey,
          reqHeaders,
        });

      const {
        allIssues,
        totalIssuesReported,
        effortTotal,
        debtTotal,
        components,
        rules,
        users,
        facetsList,
      } = issuesOutcome;

      const summaryCounts = summarizeSonarExportIssues(allIssues, allHotspots);
      const nowIso = new Date().toISOString();
      proj.lastExportedAt = nowIso;
      proj.lastExportedIssuesCount = allIssues.length;
      proj.lastVerifiedAt = nowIso;
      proj.lastVerificationStatus = 'VALID';

      appendAuditLog(
        db,
        'SONAR_JSON_REPORT_EXPORTED',
        'SONAR_PROJECT_PROFILE',
        proj.id,
        `Análise completa exportada de ${safeOrigin} para "${proj.projectKey}" (${allIssues.length} issues, ${allHotspots.length} hotspots, ${rawMeasures.length} métricas).`
      );
      saveDatabase(db);

      const safeFileProjectKey = proj.projectKey.replace(/[^a-zA-Z0-9._-]/g, '_');
      const reportPayload = {
        platform: proj.platform,
        serverUrl: safeOrigin,
        projectKey: proj.projectKey,
        organization: proj.organization,
        generatedAt: nowIso,
        total: allIssues.length,
        p: 1,
        ps: allIssues.length,
        paging: {
          pageIndex: 1,
          pageSize: allIssues.length,
          total: totalIssuesReported || allIssues.length,
        },
        effortTotal,
        debtTotal,
        totalIssues: allIssues.length,
        totalHotspots: allHotspots.length,
        summary: {
          qualityGateStatus:
            (qualityGateStatusObj?.status as string) ||
            (measuresMap.alert_status as string) ||
            'UNKNOWN',
          totalIssues: allIssues.length,
          openIssuesCount: summaryCounts.openIssuesCount,
          closedIssuesCount: summaryCounts.closedIssuesCount,
          totalHotspots: allHotspots.length,
          toReviewHotspotsCount: summaryCounts.toReviewHotspotsCount,
          reviewedHotspotsCount: summaryCounts.reviewedHotspotsCount,
          effortTotalMinutes: effortTotal,
          bySeverity: summaryCounts.bySeverity,
          byType: summaryCounts.byType,
          byStatus: summaryCounts.byStatus,
          byMqrImpactSoftwareQuality: summaryCounts.byMqrImpactSoftwareQuality,
        },
        component: componentMetadata,
        ancestors: componentAncestors,
        qualityGate: qualityGateStatusObj,
        measuresMap,
        measures: rawMeasures,
        branches: projectBranches,
        analyses: projectAnalyses,
        issues: allIssues,
        hotspots: allHotspots,
        components,
        hotspotComponents,
        rules,
        users,
        facets: facetsList,
      };

      syncExportedIssuesIntoActiveRun(ctx, {
        analysisId: `sonar-sync-${Date.now()}`,
        projectKey: proj.projectKey,
        projectName: proj.name || proj.projectKey,
        allIssues,
        allHotspots,
      });

      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sonarcloud-report-${safeFileProjectKey}.json"`
      );
      return res.end(Buffer.from(JSON.stringify(reportPayload, null, 2), 'utf-8'));
    } catch (err: unknown) {
      const errMsg = getErrorMessage(err, 'Erro de conexão');
      return res.status(502).json({
        error: `Falha de comunicação ao exportar análise completa de ${safeOrigin}: ${errMsg}.`,
      });
    }
  });

  const formatSonarVaultStatusResponse = (defaultProj: SavedSonarProjectProfile | null) => {
    if (!defaultProj) {
      return {
        configured: false,
        id: null,
        name: null,
        organization: '',
        projectKey: '',
        serverUrl: 'https://sonarcloud.io',
        platform: 'SONARCLOUD' as const,
        hasToken: false,
        maskedToken: null,
        lastVerifiedAt: null,
        lastVerificationStatus: 'NOT_CONFIGURED' as const,
        lastExportedAt: null,
      };
    }
    const hasToken = Boolean(defaultProj.hasToken && defaultProj.encryptedToken);
    return {
      configured: true,
      id: defaultProj.id,
      name: defaultProj.name,
      organization: defaultProj.organization,
      projectKey: defaultProj.projectKey,
      serverUrl: defaultProj.serverUrl || 'https://sonarcloud.io',
      platform: defaultProj.platform,
      hasToken,
      maskedToken: hasToken ? '••••••••' : null,
      lastVerifiedAt: defaultProj.lastVerifiedAt,
      lastVerificationStatus: defaultProj.lastVerificationStatus,
      lastExportedAt: defaultProj.lastExportedAt,
    };
  };

  app.get('/api/sonar/vault-status', (_req, res) => {
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    res.json(formatSonarVaultStatusResponse(db.savedSonarProjects[0] || null));
  });

  const persistSonarCloudSilentProfileUpdate = (params: {
    effectiveKey: string;
    effectiveOrg: string;
    effectiveToken: string;
    rawTokenProvided?: string;
    safeOrigin: string;
    nowIso: string;
    issuesCount: number;
  }) => {
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    const existingProfile = db.savedSonarProjects.find(
      (p) => p.projectKey === params.effectiveKey
    );
    if (!existingProfile) {
      db.savedSonarProjects.unshift({
        id: `sonar-proj-${crypto.randomUUID().slice(0, 8)}`,
        name: params.effectiveKey,
        platform: 'SONARCLOUD',
        serverUrl: params.safeOrigin,
        organization: params.effectiveOrg,
        projectKey: params.effectiveKey,
        encryptedToken: MqrBridgeConnection.encryptToken(params.effectiveToken),
        maskedToken: MqrBridgeConnection.maskToken(params.effectiveToken),
        hasToken: true,
        tokenCreatedAt: params.nowIso,
        tokenValidityDaysPolicy: 90,
        tokenExpiresAt: null,
        lastVerifiedAt: params.nowIso,
        lastVerificationStatus: 'VALID',
        lastExportedAt: params.nowIso,
        lastExportedIssuesCount: params.issuesCount,
      });
      return;
    }

    if (params.rawTokenProvided) {
      existingProfile.encryptedToken = MqrBridgeConnection.encryptToken(params.rawTokenProvided);
      existingProfile.maskedToken = MqrBridgeConnection.maskToken(params.rawTokenProvided);
      existingProfile.hasToken = true;
    }
    existingProfile.lastVerifiedAt = params.nowIso;
    existingProfile.lastVerificationStatus = 'VALID';
    existingProfile.lastExportedAt = params.nowIso;
    existingProfile.lastExportedIssuesCount = params.issuesCount;
  };

  const resolveQualityProfileVerification = (primaryProfile: SonarQualityProfileItem | undefined) => {
    const profileVerificationState = primaryProfile
      ? primaryProfile.isBuiltIn &&
        String(primaryProfile.name || '').toLowerCase().includes('sonar way')
        ? ('VERIFIED_SONAR_WAY' as const)
        : ('VERIFIED_CUSTOM' as const)
      : ('NOT_VERIFIED' as const);
    return {
      profileVerificationState,
      qualityProfileVerification: {
        profileName: primaryProfile?.name || 'NOT_VERIFIED',
        profileKey: primaryProfile?.key || 'NOT_VERIFIED',
        language: primaryProfile?.language || 'MULTI',
        isBuiltIn: Boolean(primaryProfile?.isBuiltIn),
        isDefault: Boolean(primaryProfile?.isDefault),
        verificationState: profileVerificationState,
      },
    };
  };

  const recordSilentSonarExtractionInToolsDb = (params: {
    analysisId: string;
    targetRunId: string;
    effectiveKey: string;
    swId: string;
    swName: string;
    nowIso: string;
    rawResponseHash: string;
    collected: Awaited<ReturnType<typeof collectSilentFullSonarReportData>>;
    normalizedMeasures: ReturnType<typeof SonarMetricsMapper.mapMeasuresPayload>;
    normalizedQualityGate: ReturnType<typeof SonarQualityGateMapper.mapProjectStatusPayload>;
    hotspotsBreakdown: ReturnType<typeof SonarResultParser.computeHotspotsBreakdown>;
    parsedRecords: ReturnType<typeof SonarResultParser.parseIssuesAndHotspots>;
  }) => {
    const {
      analysisId,
      targetRunId,
      effectiveKey,
      swId,
      swName,
      nowIso,
      rawResponseHash,
      collected,
      normalizedMeasures,
      normalizedQualityGate,
      hotspotsBreakdown,
      parsedRecords,
    } = params;

    db.toolsDb.sonar_measures = [normalizedMeasures, ...(db.toolsDb.sonar_measures || [])];
    db.toolsDb.sonar_quality_gates = [
      normalizedQualityGate,
      ...(db.toolsDb.sonar_quality_gates || []),
    ];
    const primaryProfile = collected.realProfiles[0];
    const { profileVerificationState, qualityProfileVerification } =
      resolveQualityProfileVerification(primaryProfile);
    const paginationState =
      collected.issuesFailed && collected.allIssues.length === 0
        ? ('FAILED' as const)
        : collected.issuesFailed
          ? ('PARTIAL' as const)
          : ('COMPLETE' as const);
    const totalExpectedIssues = collected.totalIssues || collected.allIssues.length;

    db.toolsDb.sonar_analyses = [
      {
        id: analysisId,
        runId: targetRunId,
        instanceId: 'sonar-cloud-saas',
        projectId: effectiveKey,
        projectKey: effectiveKey,
        softwareId: swId,
        softwareName: swName,
        softwareVersion: '1.0.0',
        commitHash: 'HEAD',
        scannerUsed: 'SONAR_SCANNER_CLI',
        scannerVersion: '8.4.0.16527',
        sonarVersion: '26.11.0.134175',
        qualityProfileName: primaryProfile?.name || 'NOT_VERIFIED',
        qualityProfileVerificationState: profileVerificationState,
        qualityProfileVerification,
        qualityModelMode: normalizedMeasures.qualityModel || 'STANDARD_EXPERIENCE',
        qualityGateStatus: normalizedQualityGate.status,
        startedAt: nowIso,
        completedAt: nowIso,
        status: 'COMPLETED',
        sonarExecutionState: 'RESULTS_IMPORTED',
        cacheHit: false,
        cacheKeySha256: computeSha256(`${effectiveKey}|${nowIso}`),
        measuresId: normalizedMeasures.id,
        qualityGateId: normalizedQualityGate.id,
        issuesCount: collected.allIssues.length,
        externalIssuesImportedCount: parsedRecords.filter((r) => r.isExternalImportedRule).length,
        hotspotsBreakdown,
        issuesPagination: {
          endpoint: '/api/issues/search',
          totalExpected: totalExpectedIssues,
          totalReceived: collected.allIssues.length,
          pendingCount: Math.max(0, totalExpectedIssues - collected.allIssues.length),
          totalReported: totalExpectedIssues,
          fetchedRecords: collected.allIssues.length,
          pagesFetched: collected.page,
          pageSize: 500,
          hitSonarSearchLimit10k: collected.allIssues.length >= 10000,
          status: paginationState,
          completeness: paginationState,
          state: paginationState,
        },
        evidenceSha256: rawResponseHash,
      },
      ...(db.toolsDb.sonar_analyses || []),
    ];
  };

  const resolveExportFullReportCredentials = (body: {
    organization?: string;
    projectKey?: string;
    token?: string;
  }) => {
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    const defaultProj = db.savedSonarProjects[0] || null;
    const effectiveOrg = (body.organization || defaultProj?.organization || '').trim();
    const effectiveKey = (body.projectKey || defaultProj?.projectKey || '').trim();
    const decryptedVaultToken = defaultProj?.encryptedToken
      ? MqrBridgeConnection.decryptToken(defaultProj.encryptedToken) || ''
      : '';
    const effectiveToken = (body.token || '').trim() || decryptedVaultToken;
    return {
      defaultProj,
      effectiveOrg,
      effectiveKey,
      effectiveToken,
    };
  };

  const buildSilentExportReportResult = (params: {
    effectiveKey: string;
    effectiveOrg: string;
    effectiveToken: string;
    rawTokenProvided?: string;
    safeOrigin: string;
    collected: Awaited<ReturnType<typeof collectSilentFullSonarReportData>>;
  }) => {
    const { effectiveKey, effectiveOrg, effectiveToken, rawTokenProvided, safeOrigin, collected } =
      params;
    const nowIso = new Date().toISOString();
    const analysisId = `sonarcloud-live-${Date.now()}`;
    const targetRun = db.runs[0];
    const swId = targetRun?.softwareIds[0] || 'sw-sonarcloud-imported';
    const swName = targetRun?.scoreCards[0]?.softwareName || effectiveKey;
    const rawResponseHash = computeSha256(
      JSON.stringify({ qualityGate: collected.qualityGate, measures: collected.measures })
    );

    const normalizedMeasures = SonarMetricsMapper.mapMeasuresPayload({
      analysisId,
      projectKey: effectiveKey,
      softwareId: swId,
      softwareName: swName,
      commitHash: 'HEAD',
      rawMeasures: collected.measures,
      rawApiResponseHash: rawResponseHash,
    });
    const normalizedQualityGate = SonarQualityGateMapper.mapProjectStatusPayload({
      analysisId,
      projectKey: effectiveKey,
      softwareId: swId,
      softwareName: swName,
      gateName: collected.verifiedGateName,
      newLinesCount: normalizedMeasures.newCode?.newLines ?? null,
      newLinesToCoverCount: normalizedMeasures.newCode?.newLinesToCover ?? null,
      projectStatus: collected.qualityGate,
    });
    const hotspotsBreakdown = SonarResultParser.computeHotspotsBreakdown(collected.hotspots);

    const reportPayload = {
      schemaVersion: '2.0.0',
      extractedAt: nowIso,
      platform: 'SONARCLOUD',
      serverUrl: safeOrigin,
      organization: effectiveOrg,
      projectKey: effectiveKey,
      qualityGate: collected.qualityGate,
      normalizedQualityGate,
      measures: collected.measures,
      measuresMap: collected.measuresMap,
      normalizedMeasures,
      hotspots: collected.hotspots,
      hotspotsBreakdown,
      qualityProfiles: collected.realProfiles,
      totalIssues: collected.allIssues.length,
      totalHotspots: collected.hotspots.length,
      issues: collected.allIssues,
    };

    persistSonarCloudSilentProfileUpdate({
      effectiveKey,
      effectiveOrg,
      effectiveToken,
      rawTokenProvided,
      safeOrigin,
      nowIso,
      issuesCount: collected.allIssues.length,
    });

    const { syncedFindingsCount, parsedRecords } = syncExportedIssuesIntoActiveRun(ctx, {
      analysisId,
      projectKey: effectiveKey,
      projectName: swName,
      allIssues: collected.allIssues,
      allHotspots: collected.hotspots,
    });

    recordSilentSonarExtractionInToolsDb({
      analysisId,
      targetRunId: targetRun?.id || 'live-extraction',
      effectiveKey,
      swId,
      swName,
      nowIso,
      rawResponseHash,
      collected,
      normalizedMeasures,
      normalizedQualityGate,
      hotspotsBreakdown,
      parsedRecords,
    });

    appendAuditLog(
      db,
      'SONARCLOUD_SILENT_FULL_EXTRACTION',
      'SONAR_PROJECT_PROFILE',
      effectiveKey,
      `Extração 1-Clique do SonarCloud concluída: ${collected.allIssues.length} issues, ${collected.hotspots.length} hotspots, ${collected.measures.length} métricas. Sincronizados ${syncedFindingsCount} novos achados.`
    );
    saveDatabase(db);

    return { reportPayload, syncedFindingsCount };
  };

  app.post('/api/sonar/export-full-report', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const body = (req.body || {}) as {
      organization?: string;
      projectKey?: string;
      token?: string;
    };

    const { defaultProj, effectiveOrg, effectiveKey, effectiveToken } =
      resolveExportFullReportCredentials(body);

    if (!effectiveKey) {
      return res.status(400).json({ error: 'Project Key não informado.' });
    }
    if (!effectiveToken) {
      return res.status(400).json({
        error:
          'Token do SonarCloud não configurado. Forneça o token ou salve-o com segurança no cofre.',
      });
    }

    const safeOrigin = await validateSonarServerOriginSafe(
      defaultProj?.serverUrl || 'https://sonarcloud.io',
      defaultProj?.platform || 'SONARCLOUD'
    );
    const reqHeaders = {
      Accept: 'application/json',
      Authorization: `Bearer ${effectiveToken}`,
      'User-Agent': 'WinHood-SonarCloudSilentExtractor/2.0',
    };

    try {
      const collected = await collectSilentFullSonarReportData({
        safeOrigin,
        effectiveKey,
        effectiveOrg,
        reqHeaders,
      });

      const { reportPayload, syncedFindingsCount } = buildSilentExportReportResult({
        effectiveKey,
        effectiveOrg,
        effectiveToken,
        rawTokenProvided: body.token,
        safeOrigin,
        collected,
      });

      return res.json({
        ok: true,
        report: reportPayload,
        syncedFindingsCount,
        latestRun: db.runs[0] || null,
        message: `Relatório do SonarCloud (${effectiveKey}) extraído com sucesso! ${collected.allIssues.length} issues coletadas e sincronizadas.`,
      });
    } catch (err: unknown) {
      const errMsg = getErrorMessage(err, 'Erro interno');
      return res.status(500).json({
        error: `Falha na extração de dados do SonarCloud: ${errMsg}.`,
      });
    }
  });

  const buildDefaultPaginationSummaryEntry = (endpoint: string, total: number) => ({
    endpoint,
    totalExpected: total,
    totalReceived: total,
    pendingCount: 0,
    totalReported: total,
    fetchedRecords: total,
    pagesFetched: total > 0 ? 1 : 0,
    pageSize: 500,
    hitSonarSearchLimit10k: false,
    status: 'COMPLETE' as const,
    completeness: 'COMPLETE' as const,
    state: 'COMPLETE' as const,
  });

  const resolveLatestSonarMeasuresAndQg = (
    latestAnalysis: NonNullable<WinHoodServerContext['db']['toolsDb']['sonar_analyses']>[number] | null,
    defaultProjectKey: string
  ) => {
    const matchedMeasure = latestAnalysis
      ? db.toolsDb?.sonar_measures?.find((m) => m.analysisId === latestAnalysis.id)
      : undefined;
    const latestMeasures =
      matchedMeasure ||
      db.toolsDb?.sonar_measures?.[0] ||
      SonarMetricsMapper.mapMeasuresPayload({
        analysisId: 'unmeasured',
        projectKey: defaultProjectKey,
        softwareId: 'unmeasured',
        softwareName: defaultProjectKey,
        commitHash: 'NONE',
        rawMeasures: [],
        rawApiResponseHash: computeSha256('unmeasured'),
      });

    const matchedQg = latestAnalysis
      ? db.toolsDb?.sonar_quality_gates?.find((g) => g.analysisId === latestAnalysis.id)
      : undefined;
    const latestQg =
      matchedQg ||
      db.toolsDb?.sonar_quality_gates?.[0] ||
      SonarQualityGateMapper.mapProjectStatusPayload({
        analysisId: 'unmeasured',
        projectKey: defaultProjectKey,
        softwareId: 'unmeasured',
        softwareName: defaultProjectKey,
        projectStatus: null,
        apiError: false,
      });

    return { latestMeasures, latestQg };
  };

  const buildMethodologyScoreSeparation = (
    latestMeasures: ReturnType<typeof SonarMetricsMapper.mapMeasuresPayload>,
    latestQg: ReturnType<typeof SonarQualityGateMapper.mapProjectStatusPayload>,
    latestRun: BenchmarkRun | null
  ) => {
    const primaryCard = latestRun?.scoreCards?.[0] || null;
    const nativeSonarComposite = SonarMetricsMapper.computeNativeSonarScoreFromRatings(
      latestMeasures.metrics
    );
    return {
      nativeSonarMetrics: {
        source:
          latestMeasures.measurementState === 'MEASURED'
            ? 'SONARCLOUD_OFFICIAL_API'
            : 'NOT_MEASURED',
        reliabilityRating: latestMeasures.metrics.reliabilityRating ?? 'NOT_MEASURED',
        securityRating: latestMeasures.metrics.securityRating ?? 'NOT_MEASURED',
        maintainabilityRating:
          latestMeasures.metrics.maintainabilityRating ?? 'NOT_MEASURED',
        securityReviewRating:
          latestMeasures.metrics.securityReviewRating ?? 'NOT_MEASURED',
        qualityGateStatus: latestQg.status,
        nativeSonarCompositeReference: nativeSonarComposite,
      },
      winhoodCalculatedScore: {
        source: 'WINHOOD_CALCULATED',
        overallScore: primaryCard?.groupedScores?.overallScore ?? null,
        securityScore: primaryCard?.groupedScores?.securityScore ?? null,
        qualityScore: primaryCard?.groupedScores?.qualityScore ?? null,
        algorithmVersion: latestRun?.algorithmVersion || ALGORITHM_VERSION,
        note: 'Pontuação calculada pelo motor determinístico WinHood — nunca apresentada como métrica oficial nativa do SonarCloud.',
      },
    };
  };

  const resolveMethodologyQualityProfileVerification = (
    latestAnalysis: NonNullable<WinHoodServerContext['db']['toolsDb']['sonar_analyses']>[number] | null
  ) =>
    latestAnalysis?.qualityProfileVerification || {
      profileName: latestAnalysis?.qualityProfileName || 'NOT_VERIFIED',
      profileKey: 'NOT_VERIFIED',
      language: 'ts',
      isBuiltIn: false,
      isDefault: false,
      verificationState: latestAnalysis?.qualityProfileVerificationState || 'NOT_VERIFIED',
    };

  const resolveMethodologyHotspots = (
    latestAnalysis: NonNullable<WinHoodServerContext['db']['toolsDb']['sonar_analyses']>[number] | null,
    measurementState: string
  ) =>
    latestAnalysis?.hotspotsBreakdown ||
    SonarResultParser.computeHotspotsBreakdown(measurementState === 'MEASURED' ? [] : null);

  const buildMethodologyPaginationSummary = (
    latestAnalysis: NonNullable<WinHoodServerContext['db']['toolsDb']['sonar_analyses']>[number] | null,
    issuesTotal: number,
    hotspotsTotal: number
  ) => ({
    issuesPagination:
      latestAnalysis?.issuesPagination ||
      buildDefaultPaginationSummaryEntry('/api/issues/search', issuesTotal),
    hotspotsPagination:
      latestAnalysis?.hotspotsPagination ||
      buildDefaultPaginationSummaryEntry('/api/hotspots/search', hotspotsTotal),
  });

  const buildMethodologySummaryPayload = () => {
    const latestAnalysis = db.toolsDb?.sonar_analyses?.[0] || null;
    const savedFirst = db.savedSonarProjects?.[0] || null;
    const defaultProjectKey =
      latestAnalysis?.projectKey || savedFirst?.projectKey || 'NOT_CONFIGURED';
    const { latestMeasures, latestQg } = resolveLatestSonarMeasuresAndQg(
      latestAnalysis,
      defaultProjectKey
    );
    const latestHotspotsBreakdown = resolveMethodologyHotspots(
      latestAnalysis,
      latestMeasures.measurementState || 'NOT_MEASURED'
    );
    const issuesTotal = (db.toolsDb?.sonar_issues || []).length;
    const hotspotsTotal = latestHotspotsBreakdown.totalIdentified ?? 0;

    return {
      projectKey: defaultProjectKey,
      organization: savedFirst?.organization || '',
      qualityModelMode: latestMeasures.qualityModel || 'STANDARD_EXPERIENCE',
      qualityProfileVerification: resolveMethodologyQualityProfileVerification(latestAnalysis),
      qualityGate: latestQg,
      measures: latestMeasures,
      hotspotsBreakdown: latestHotspotsBreakdown,
      paginationSummary: buildMethodologyPaginationSummary(
        latestAnalysis,
        issuesTotal,
        hotspotsTotal
      ),
      scoreSeparation: buildMethodologyScoreSeparation(latestMeasures, latestQg, db.runs[0] || null),
    };
  };

  app.get('/api/sonar/methodology-summary', (_req, res) => {
    return res.json(buildMethodologySummaryPayload());
  });

  app.get('/api/sonar/saved-projects/:id/export-ps1', (req, res) => {
    if (!Array.isArray(db.savedSonarProjects)) {
      db.savedSonarProjects = [];
    }
    const proj = db.savedSonarProjects.find((p) => p.id === req.params.id);
    if (!proj) {
      return res.status(404).json({ error: 'Perfil de projeto Sonar não encontrado.' });
    }

    const plainToken = proj.encryptedToken
      ? MqrBridgeConnection.decryptToken(proj.encryptedToken)
      : null;

    const generated = buildCompleteSonarPs1Script({
      platform: proj.platform,
      serverUrl: proj.serverUrl,
      projectKey: proj.projectKey,
      organization: proj.organization,
      plainToken,
    });

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${generated.filename}"`
    );
    return res.end(Buffer.from(generated.content, 'utf-8'));
  });

  app.post('/api/sonar/export-ps1-direct', (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const { platform, serverUrl, projectKey, organization, token } = (req.body || {}) as {
      platform?: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER';
      serverUrl?: string;
      projectKey?: string;
      organization?: string;
      token?: string;
    };

    const resolvedPlatform: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER' =
      platform === 'MQR_BRIDGE_SERVER' ? 'MQR_BRIDGE_SERVER' : 'SONARCLOUD';

    const generated = buildCompleteSonarPs1Script({
      platform: resolvedPlatform,
      serverUrl:
        serverUrl ||
        (resolvedPlatform === 'SONARCLOUD'
          ? 'https://sonarcloud.io'
          : 'http://localhost:9000'),
      projectKey: (projectKey || '').trim(),
      organization: (organization || '').trim(),
      plainToken: (token || '').trim() || null,
    });

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${generated.filename}"`
    );
    return res.end(Buffer.from(generated.content, 'utf-8'));
  });

  const resolveOrCreateMqrBridgeInstance = (body: {
    instanceId?: string;
    serverUrl?: string;
    port?: number;
    token?: string;
    mode?: SonarInstallationMode;
    organizationKey?: string;
    name?: string;
  }) => {
    let inst = db.toolsDb.sonar_instances.find((i) => i.id === body.instanceId);
    if (!inst) {
      inst = {
        id: body.instanceId || `sonar-${Date.now()}`,
        name: body.name || 'Instância MqrBridge Customizada',
        mode: body.mode || 'REMOTE',
        serverUrl: body.serverUrl || '',
        port: body.port || 9000,
        organizationKey: body.organizationKey || '',
        hasTokenConfigured: false,
        maskedToken: 'Não configurado',
        tokenExpiresAt: null,
        connectionState: 'NOT_CONFIGURED',
        version: null,
        edition: null,
        apiCompatibility: 'UNKNOWN',
        lastVerifiedAt: null,
        lastErrorMessage: null,
        permissionsVerified: {
          browse: false,
          executeAnalysis: false,
          administerQualityGates: false,
          provisioning: false,
        },
      };
      db.toolsDb.sonar_instances.push(inst);
    }

    if (body.serverUrl !== undefined) inst.serverUrl = body.serverUrl.trim();
    if (body.port !== undefined) inst.port = Number(body.port) || 9000;
    if (body.mode !== undefined) inst.mode = body.mode;
    if (body.organizationKey !== undefined) inst.organizationKey = body.organizationKey.trim();
    if (body.name !== undefined && body.name.trim()) inst.name = body.name.trim();

    if (body.token !== undefined && body.token.trim().length > 0) {
      sonarService.storeEncryptedToken(inst.id, body.token.trim());
      inst.hasTokenConfigured = true;
      inst.maskedToken = MqrBridgeConnection.maskToken(body.token.trim());
    }
    return inst;
  };

  app.post('/api/mqr-bridge/probe', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const body = (req.body || {}) as {
      instanceId?: string;
      serverUrl?: string;
      port?: number;
      token?: string;
      mode?: SonarInstallationMode;
      organizationKey?: string;
      name?: string;
    };

    const inst = resolveOrCreateMqrBridgeInstance(body);
    const effectiveToken = sonarService.getDecryptedToken(inst.id);
    const probeRes = await MqrBridgeConnection.probeMqrBridge({
      serverUrl: inst.serverUrl,
      token: effectiveToken,
      mode: inst.mode,
      organizationKey: inst.organizationKey,
    });

    inst.connectionState = probeRes.connectionState;
    inst.version = probeRes.version;
    inst.edition = probeRes.edition;
    inst.apiCompatibility = probeRes.apiCompatibility;
    inst.permissionsVerified = probeRes.permissions;
    inst.tokenExpiresAt = probeRes.tokenExpiresAt;
    inst.lastVerifiedAt = new Date().toISOString();
    inst.lastErrorMessage = probeRes.errorMessage;

    lifecycleManager.appendLog(
      inst.mode === 'CLOUD' ? 'SONAR_CLOUD' : 'SONAR_WEB_API',
      probeRes.connectionState === 'READY' || probeRes.connectionState === 'CONNECTED'
        ? 'INFO'
        : 'WARN',
      'MQR_BRIDGE_PROBED',
      `probeMqrBridge(${inst.serverUrl}) -> Estado: ${probeRes.connectionState} (${probeRes.errorMessage || `v${probeRes.version} em ${probeRes.latencyMs}ms`}).`
    );

    appendAuditLog(
      db,
      'MQR_BRIDGE_INSTANCE_PROBED',
      'SONAR_INSTANCE',
      inst.id,
      `Verificação probeMqrBridge executada para "${inst.name}" (${inst.serverUrl}): estado=${inst.connectionState}.`
    );
    saveDatabase(db);

    return res.json({ instance: inst, probeResult: probeRes });
  });

  app.post('/api/mqr-bridge/disconnect', (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const { instanceId } = req.body as { instanceId?: string };
    const inst = db.toolsDb.sonar_instances.find((i) => i.id === instanceId);
    if (!inst) {
      return res.status(404).json({ error: 'Instância MqrBridge não encontrada.' });
    }
    sonarService.storeEncryptedToken(inst.id, '');
    inst.hasTokenConfigured = false;
    inst.maskedToken = 'Não configurado';
    inst.connectionState = inst.mode === 'LOCAL' ? 'NOT_INSTALLED' : 'NOT_CONFIGURED';
    inst.lastErrorMessage = 'Instância desconectada manualmente pelo usuário.';
    inst.permissionsVerified = {
      browse: false,
      executeAnalysis: false,
      administerQualityGates: false,
      provisioning: false,
    };
    lifecycleManager.appendLog(
      'SONAR_SERVER',
      'INFO',
      'INSTANCE_DISCONNECTED',
      `Instância "${inst.name}" desconectada e credenciais em memória limpas.`
    );
    saveDatabase(db);
    return res.json({ instance: inst });
  });

  app.post('/api/mqr-bridge/lifecycle', (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const { action, mode, limits } = req.body as {
      action?: 'START_LOCAL' | 'STOP_LOCAL' | 'UPDATE_LIMITS';
      mode?: SonarInstallationMode;
      limits?: Record<string, number>;
    };

    if (action === 'UPDATE_LIMITS' && limits) {
      const updated = lifecycleManager.updateLimits(limits);
      return res.json({ ok: true, limits: updated });
    }

    if (action === 'STOP_LOCAL') {
      const stopRes = lifecycleManager.stopLocalInstance('COMANDO_MANUAL_DO_USUARIO');
      return res.json({
        ok: stopRes.stopped,
        message: stopRes.message,
        localServerRunning: lifecycleManager.isLocalServerRunning(),
      });
    }

    const startRes = lifecycleManager.requestOnDemandStart(mode || 'LOCAL');
    return res.json({
      ok: startRes.started,
      state: startRes.state,
      hostCheck: startRes.hostCheck,
      message: startRes.message,
      localServerRunning: lifecycleManager.isLocalServerRunning(),
    });
  });

  app.post('/api/mqr-bridge/refresh-versions', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const versions = await MqrBridgeVersionManager.discoverLatestOfficialVersions();
    const distCheck =
      await MqrBridgeInstallationManager.verifyOfficialDistributionOnline();
    db.toolsDb.sonar_versions = versions;
    db.toolsDb.sonar_installations = [
      MqrBridgeInstallationManager.buildInstallationRecord(versions[0]),
    ];

    lifecycleManager.appendLog(
      'SONAR_SERVER',
      'INFO',
      'OFFICIAL_VERSIONS_REFRESHED',
      distCheck.message
    );
    saveDatabase(db);

    return res.json({
      versions,
      distributionCheck: distCheck,
      installations: db.toolsDb.sonar_installations,
    });
  });

  app.post('/api/mqr-bridge/compare-ab', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const { softwareAId, softwareBId } = req.body as {
      softwareAId?: string;
      softwareBId?: string;
    };

    const swA = db.softwares.find((s) => s.id === softwareAId) || db.softwares[0];
    const swB = db.softwares.find((s) => s.id === softwareBId) || db.softwares[1];

    if (!swA || !swB) {
      return res.status(400).json({
        error:
          'É necessário ter no mínimo Software A e Software B cadastrados para executar a comparação padronizada A/B com MqrBridge.',
      });
    }

    const latestRun = db.runs[0];
    const scoreA =
      latestRun?.scoreCards.find((sc) => sc.softwareId === swA.id)?.groupedScores
        .overallScore ?? 3.1;
    const scoreB =
      latestRun?.scoreCards.find((sc) => sc.softwareId === swB.id)?.groupedScores
        .overallScore ?? 4.78;

    try {
      const comparison = await sonarWorker.enqueueABComparisonJob({
        softwareA: swA,
        softwareB: swB,
        runId: latestRun?.id || `run-${Date.now()}`,
        toolsDb: db.toolsDb,
        compositeScoreA: scoreA,
        compositeScoreB: scoreB,
      });

      appendAuditLog(
        db,
        'MQR_BRIDGE_AB_COMPARISON_EXECUTED',
        'SONAR_COMPARISON',
        comparison.comparisonId,
        `Comparação sequencial A/B com MqrBridge v${comparison.sharedConditions.sonarVersion} concluída: ${swA.name} (QG: ${comparison.softwareA.qualityGate.displayLabel}) vs ${swB.name} (QG: ${comparison.softwareB.qualityGate.displayLabel}).`
      );
      saveDatabase(db);
      return res.json({ comparison, toolsDb: db.toolsDb });
    } catch (err: unknown) {
      const msg = getErrorMessage(
        err,
        'Erro durante a execução da comparação A/B do MqrBridge.'
      );
      const isNotConnected = msg.includes('MQR_BRIDGE_NOT_CONNECTED');
      return res.status(isNotConnected ? 400 : 500).json({
        error: isNotConnected ? 'MQR_BRIDGE_NOT_CONNECTED' : 'MQR_BRIDGE_AB_ERROR',
        message: msg,
      });
    }
  });

  app.post('/api/mqr-bridge/import-sarif', (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const { toolId, softwareId, customSarifFindings } = req.body as {
      toolId?: SarifExternalReportPayload['toolId'];
      softwareId?: string;
      customSarifFindings?: SarifExternalReportPayload['sarifFindings'];
    };

    const targetSw = db.softwares.find((s) => s.id === softwareId) || db.softwares[0];
    if (!targetSw) {
      return res.status(400).json({ error: 'Software não encontrado para importação SARIF.' });
    }

    const latestRun = db.runs[0];
    const effectiveToolId = toolId || 'semgrep';
    const toolMeta = db.toolsDb.sonar_integrations.externalToolsSupported.find(
      (t) => t.toolId === effectiveToolId
    ) || {
      toolId: 'semgrep' as const,
      toolName: 'Semgrep / Opengrep SAST',
      sarifSupported: true,
      sonarPropertyKey: 'sonar.sarifReportPaths',
      importedIssuesCount: 0,
    };

    const matchingFindings = (latestRun?.findings || []).filter(
      (f) => f.softwareId === targetSw.id
    );

    const sarifFindings =
      Array.isArray(customSarifFindings) && customSarifFindings.length > 0
        ? customSarifFindings
        : matchingFindings.map((f) => ({
            ruleId: f.originalRuleId,
            message: f.title,
            severity: f.severity,
            confidence: f.confidence,
            filePath: f.filePath,
            lineNumber: f.lineNumber,
            snippet: f.snippet,
          }));

    if (sarifFindings.length === 0) {
      return res.status(400).json({
        error: 'SARIF_NO_FINDINGS',
        message: `Nenhum achado real existente para ${targetSw.name} e nenhum payload SARIF fornecido para importação.`,
      });
    }

    const importResult = ExternalReportImportWorker.importExternalSarifFindings({
      payload: {
        toolId: effectiveToolId,
        toolName: toolMeta.toolName,
        toolVersion: 'SARIF 2.1.0',
        softwareId: targetSw.id,
        softwareName: targetSw.name,
        projectKey: `winhood-sarif-${targetSw.id}`,
        sarifFindings,
      },
      analysisId: `anl-sarif-${Date.now()}`,
      toolsDb: db.toolsDb,
      existingNormalizedFindings: latestRun?.findings || [],
    });

    lifecycleManager.appendLog(
      'SONAR_SCANNER',
      'INFO',
      'EXTERNAL_SARIF_IMPORTED',
      importResult.message
    );
    saveDatabase(db);

    return res.json({
      ok: true,
      ...importResult,
      externalToolsSupported: db.toolsDb.sonar_integrations.externalToolsSupported,
    });
  });

  app.post('/api/mqr-bridge/vscode-config', (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const { bindingMode, serverUrl, projectKey, developerConsent } = req.body as {
      bindingMode?: 'COMMUNITY_BUILD' | 'SERVER' | 'CLOUD' | 'NOT_BOUND';
      serverUrl?: string;
      projectKey?: string;
      developerConsent?: boolean;
    };

    if (!developerConsent) {
      return res.status(400).json({
        error:
          'Consentimento explícito do desenvolvedor é obrigatório. A plataforma nunca instala ou altera extensões VS Code automaticamente sem autorização.',
      });
    }

    const mode = bindingMode || 'COMMUNITY_BUILD';
    const url = serverUrl || 'http://localhost:9000';
    const pKey = projectKey || 'winhood-software-a-vaultcore-internal';

    const generatedSettings =
      mode === 'CLOUD'
        ? {
            'sonarlint.connectedMode.connections.sonarcloud': [
              {
                connectionId: 'winhood-sonarcloud-org',
                organizationKey: 'winhood-enterprise-sec',
              },
            ],
            'sonarlint.connectedMode.project': {
              connectionId: 'winhood-sonarcloud-org',
              projectKey: pKey,
            },
          }
        : {
            'sonarlint.connectedMode.connections.mqr-bridge': [
              {
                connectionId: 'winhood-mqr-bridge-cb',
                serverUrl: url,
              },
            ],
            'sonarlint.connectedMode.project': {
              connectionId: 'winhood-mqr-bridge-cb',
              projectKey: pKey,
            },
          };

    db.toolsDb.sonar_integrations.vscodeConnectedMode = {
      configured: mode !== 'NOT_BOUND',
      extensionDetected: false,
      bindingMode: mode,
      sharedQualityProfileKey: 'sonar-way-ts-26-11',
      generatedSettingsJson: JSON.stringify(generatedSettings, null, 2),
    };

    saveDatabase(db);
    return res.json({
      vscodeConnectedMode: db.toolsDb.sonar_integrations.vscodeConnectedMode,
    });
  });

  app.post('/api/gitar/configure', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const {
      gitProvider,
      apiBaseUrl,
      apiToken,
      explicitExternalCodeConsent,
      authorizedRepositories,
      disconnect,
    } = req.body as {
      gitProvider?: GitProviderType;
      apiBaseUrl?: string;
      apiToken?: string;
      explicitExternalCodeConsent?: boolean;
      authorizedRepositories?: string[];
      disconnect?: boolean;
    };

    const g = db.toolsDb.gitar_integration;

    if (disconnect) {
      gitarAdapter.getConnection().setToken('');
      g.connectionState = 'NOT_CONFIGURED';
      g.hasApiToken = false;
      g.maskedToken = 'Não configurado';
      g.explicitExternalCodeConsent = false;
      g.lastErrorMessage =
        'Conta Gitar AI desconectada (NOT_CONFIGURED). Nenhuma revisão de IA é simulada.';
      saveDatabase(db);
      return res.json({ gitarIntegration: g });
    }

    if (apiBaseUrl && apiBaseUrl.trim().length > 0) {
      const candidateBaseUrl = apiBaseUrl.trim();
      const ssrfCheck = await SsrfGuard.validateUrl({
        targetUrl: candidateBaseUrl,
        allowExplicitLoopback: SsrfGuard.isExplicitLoopbackUrl(candidateBaseUrl),
      });
      if (!ssrfCheck.allowed) {
        const blockedMessage = `SSRF_BLOCKED: ${ssrfCheck.reason}`;
        lifecycleManager.appendLog('GITAR_AI', 'WARN', 'GITAR_SSRF_BLOCKED', blockedMessage);
        return res.status(400).json({
          error: 'SSRF_BLOCKED',
          message: blockedMessage,
          health: {
            healthy: false,
            state: 'PROVIDER_UNAVAILABLE',
            provider: gitProvider || g.gitProvider,
            apiBaseUrl: candidateBaseUrl,
            checkedAt: new Date().toISOString(),
            latencyMs: 0,
            message: blockedMessage,
          },
        });
      }
      g.apiBaseUrl = candidateBaseUrl;
    }

    if (gitProvider) g.gitProvider = gitProvider;
    if (explicitExternalCodeConsent !== undefined) {
      g.explicitExternalCodeConsent = Boolean(explicitExternalCodeConsent);
    }
    if (Array.isArray(authorizedRepositories)) {
      g.authorizedRepositories = authorizedRepositories;
    }

    if (apiToken && apiToken.trim().length > 0) {
      gitarAdapter.getConnection().setToken(apiToken.trim());
      g.hasApiToken = true;
      g.maskedToken = MqrBridgeConnection.maskToken(apiToken.trim());
    }

    const tokenToTest = gitarAdapter.getConnection().getToken();
    const health = await GitarInstallationHealth.checkInstallationHealth({
      apiBaseUrl: g.apiBaseUrl,
      token: tokenToTest,
      provider: g.gitProvider,
      explicitConsent: g.explicitExternalCodeConsent,
    });

    g.connectionState = health.state;
    g.lastHealthCheckAt = health.checkedAt;
    g.lastErrorMessage = health.healthy ? null : health.message;

    lifecycleManager.appendLog(
      'GITAR_AI',
      health.healthy ? 'INFO' : 'WARN',
      'GITAR_HEALTH_CHECK',
      health.message
    );
    saveDatabase(db);

    return res.json({ gitarIntegration: g, health });
  });

  app.post('/api/gitar/validate-suite', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const actor = getRequestActor(req, res);
    const swA = db.softwares[0];
    const swB = db.softwares[1];
    if (!swA || !swB) {
      return res.status(400).json({
        error:
          'Cadastre os softwares A e B antes de executar a validação de contrato do Gitar AI.',
      });
    }

    const result = await gitarWorker.executeAuthorizedValidationJob({
      softwareA: swA,
      softwareB: swB,
      actorName: actor.name,
      toolsDb: db.toolsDb,
    });

    appendAuditLog(
      db,
      'GITAR_CONTRACT_VALIDATION_EXECUTED',
      'GITAR_AI',
      db.toolsDb.gitar_integration.id,
      `Validação autorizada Gitar AI executada: ${result.reviewsImported} revisões de PR em branch isolada e ${result.ciFailuresImported} falhas de CI correlacionadas (arquivos originais intocados).`,
      actor
    );
    saveDatabase(db);

    return res.json({
      ok: true,
      ...result,
      gitarReviews: db.toolsDb.gitar_reviews,
      gitarCiFailures: db.toolsDb.gitar_ci_failures,
    });
  });

  app.post('/api/gitar/reviews/:id/decision', (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    const actor = getRequestActor(req, res);
    const { decision } = req.body as { decision?: 'APPROVE' | 'REJECT' };
    if (!decision || !['APPROVE', 'REJECT'].includes(decision)) {
      return res.status(400).json({ error: 'Decisão inválida. Informe APPROVE ou REJECT.' });
    }

    const outcome = gitarAdapter.reviewAndValidateProposedFix({
      reviewId: req.params.id,
      decision,
      actorName: actor.name,
      toolsDb: db.toolsDb,
    });

    if (!outcome.ok) {
      return res.status(404).json({ error: outcome.message });
    }

    appendAuditLog(
      db,
      `GITAR_REMEDIATION_${decision}`,
      'GITAR_REVIEW',
      req.params.id,
      outcome.message,
      actor
    );
    saveDatabase(db);
    return res.json(outcome);
  });

  app.post('/api/mqr-bridge/run-integration-tests', async (req, res) => {
    if (!requireWritePermission(res, req, 'sonar:config')) return;
    if (!isTestRuntimeEnvironment()) {
      return res.status(403).json({
        error: 'CONTRACT_TEST_ONLY_IN_TEST_MODE',
        message:
          'A suíte efêmera de testes de contrato MqrBridge Web API só é permitida quando NODE_ENV=test ou WINHOOD_TEST_MODE=1.',
      });
    }
    const swA = db.softwares[0];
    const swB = db.softwares[1];
    if (!swA || !swB) {
      return res.status(400).json({
        error:
          'É necessário ter Software A e Software B carregados para executar os 27 testes reais de integração.',
      });
    }

    const latestRun = db.runs[0];
    const scoreA =
      latestRun?.scoreCards.find((sc) => sc.softwareId === swA.id)?.groupedScores
        .overallScore ?? 3.1;
    const scoreB =
      latestRun?.scoreCards.find((sc) => sc.softwareId === swB.id)?.groupedScores
        .overallScore ?? 4.78;

    const testResults = await sonarService.executeFullIntegrationTestSuite({
      softwareA: swA,
      softwareB: swB,
      runId: latestRun?.id || `run-${Date.now()}`,
      toolsDb: db.toolsDb,
      compositeScoreA: scoreA,
      compositeScoreB: scoreB,
    });

    appendAuditLog(
      db,
      'MQR_BRIDGE_INTEGRATION_TESTS_EXECUTED',
      'SONAR_TEST_SUITE',
      'suite-27-steps',
      `Suíte de contrato MqrBridge concluída (${testResults.length} etapas executadas).`,
      getRequestActor(req, res)
    );
    saveDatabase(db);

    return res.json({
      testResults,
      abComparison: db.toolsDb.ab_comparisons[0] || null,
      toolsDb: db.toolsDb,
    });
  });

  const allowedScannerTools = new Set<string>(SCANNER_TOOL_CATALOG.map((c) => c.toolId));

  app.get('/api/scanner-worker/capabilities', async (_req, res) => {
    const snapshot = await scannerJobOrchestrator.getCapabilities();
    return res.json(snapshot);
  });

  app.get('/api/scanner-worker/jobs', (_req, res) => {
    return res.json({ jobs: scannerJobOrchestrator.listJobs() });
  });

  app.post('/api/scanner-worker/jobs', analysisRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'scanner-worker:enqueue')) return;
    const body = (req.body || {}) as {
      projectId?: string;
      softwareId?: string;
      toolIds?: string[];
      filesMap?: Record<string, string>;
      timeoutMs?: number;
      maxRetries?: number;
    };
    const requestedTools = Array.isArray(body.toolIds)
      ? body.toolIds.filter(
          (t): t is ScannerToolId => typeof t === 'string' && allowedScannerTools.has(t)
        )
      : [];
    if (requestedTools.length === 0) {
      return res.status(400).json({
        error: 'INVALID_SCANNER_TOOLS',
        message: 'Informe ao menos uma ferramenta suportada em toolIds.',
        supportedTools: Array.from(allowedScannerTools),
      });
    }
    let resolvedFilesMap: Record<string, string> | null =
      body.filesMap && typeof body.filesMap === 'object' ? body.filesMap : null;
    if (!resolvedFilesMap && body.softwareId) {
      const sw = db.softwares.find((s) => s.id === body.softwareId);
      if (sw && sw.sourceFilesContent && Object.keys(sw.sourceFilesContent).length > 0) {
        resolvedFilesMap = sw.sourceFilesContent;
      } else if (sw?.inventory?.isolatedStoragePath) {
        try {
          resolvedFilesMap = EncryptedArtifactStore.readEncryptedBundle(
            sw.inventory.isolatedStoragePath
          );
        } catch {
          resolvedFilesMap = null;
        }
      }
    }
    if (!resolvedFilesMap || Object.keys(resolvedFilesMap).length === 0) {
      return res.status(400).json({
        error: 'EMPTY_SOURCE_FILES',
        message: 'Informe filesMap não vazio ou um softwareId existente com arquivos fonte.',
      });
    }
    const job = scannerJobOrchestrator.enqueueJob({
      projectId: body.projectId,
      softwareId: body.softwareId,
      toolIds: requestedTools,
      filesMap: resolvedFilesMap,
      timeoutMs: body.timeoutMs,
      maxRetries: body.maxRetries,
    });
    return res.status(202).json({ job });
  });

  app.get('/api/scanner-worker/jobs/:jobId', (req, res) => {
    const job = scannerJobOrchestrator.getJob(req.params.jobId);
    if (!job) {
      return res.status(404).json({ error: 'SCANNER_JOB_NOT_FOUND' });
    }
    return res.json({ job });
  });

  app.post('/api/scanner-worker/jobs/:jobId/cancel', async (req, res) => {
    if (!requireWritePermission(res, req, 'scanner-worker:cancel')) return;
    const outcome = await scannerJobOrchestrator.cancelJobConfirmed(req.params.jobId);
    if (!outcome.job) {
      return res.status(404).json({ error: 'SCANNER_JOB_NOT_FOUND' });
    }
    return res.json(outcome);
  });

  app.post('/api/scanner-worker/analyze', analysisRateLimiter, async (req, res) => {
    if (!requireWritePermission(res, req, 'scanner-worker:enqueue')) return;
    const body = (req.body || {}) as {
      projectId?: string;
      softwareId?: string;
      toolIds?: string[];
      filesMap?: Record<string, string>;
      timeoutMs?: number;
    };
    const requestedTools = Array.isArray(body.toolIds)
      ? body.toolIds.filter(
          (t): t is ScannerToolId => typeof t === 'string' && allowedScannerTools.has(t)
        )
      : [];
    if (requestedTools.length === 0) {
      return res.status(400).json({
        error: 'INVALID_SCANNER_TOOLS',
        message: 'Informe ao menos uma ferramenta suportada em toolIds.',
        supportedTools: Array.from(allowedScannerTools),
      });
    }
    if (
      !body.filesMap ||
      typeof body.filesMap !== 'object' ||
      Object.keys(body.filesMap).length === 0
    ) {
      return res.status(400).json({
        error: 'EMPTY_SOURCE_FILES',
        message: 'Informe filesMap não vazio para análise no scanner worker.',
      });
    }
    const timeoutMs = Math.max(5_000, Math.min(180_000, Number(body.timeoutMs) || 60_000));
    const job = scannerJobOrchestrator.enqueueJob({
      projectId: body.projectId,
      softwareId: body.softwareId,
      toolIds: requestedTools,
      filesMap: body.filesMap,
      timeoutMs,
    });

    const deadline = Date.now() + timeoutMs + 5_000;
    let settledJob = scannerJobOrchestrator.getJob(job.jobId) || job;
    while (
      (settledJob.state === 'QUEUED' ||
        settledJob.state === 'RUNNING' ||
        settledJob.state === 'CANCELLING') &&
      Date.now() < deadline
    ) {
      await new Promise((r) => setTimeout(r, 100));
      settledJob = scannerJobOrchestrator.getJob(job.jobId) || settledJob;
    }

    return res.status(200).json({
      jobId: settledJob.jobId,
      state: settledJob.state,
      analysisVerdict: settledJob.analysisVerdict,
      results: settledJob.results,
      job: settledJob,
    });
  });
}
