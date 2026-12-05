import crypto from 'node:crypto';
import fs from 'node:fs';
import type http from 'node:http';
import path from 'node:path';
import express from 'express';
import type {
  AppEnvironment,
  AuditLogEntry,
  BenchmarkCategoryKey,
  BenchmarkProfileConfig,
  BenchmarkRun,
  MarketCompetitorCandidate,
  Project,
  SavedSonarProjectProfile,
  Software,
  SonarAndToolsDatabaseBundle,
  SonarTokenVerificationResult,
  ToolAdapterInfo,
} from '../types/benchmark';
import {
  ALL_BENCHMARK_CATEGORIES,
  computeSha256,
  enrichLegacyOrExternalFinding,
  maskSecretsInText,
} from '../engine/scoringEngine';
import { buildTechnicalInventory } from '../engine/staticAnalyzer';
import { signEvidenceManifestHmacSha256 } from '../engine/evidenceProvenanceEngine';
import {
  DEMO_FIXTURE_METADATA,
  KEESAFE_OPEN_FILES,
  VAULTCORE_INTERNAL_FILES,
} from '../engine/realSampleRepositories';
import {
  ALGORITHM_VERSION,
  DEFAULT_BENCHMARK_PROFILES,
  enforceVerifiedQualityGateOnRun,
  executeBenchmarkRunOrchestration,
  recalculateBenchmarkRunScoreCards,
} from '../engine/benchmarkOrchestrator';
import { buildFull21SecurityAdaptersCatalog } from '../engine/securityAssessmentEngine';
import { ExternalToolLifecycleManager } from '../services/tools/ExternalToolLifecycleManager';
import { ToolCacheManager } from '../services/tools/ToolCacheManager';
import { MqrBridgeIntegrationService } from '../integrations/mqr-bridge/SonarAdapter';
import { GitarAdapter } from '../integrations/gitar/GitarAdapter';
import { SonarAnalysisWorker } from '../workers/SonarAnalysisWorker';
import { GitarReviewWorker } from '../workers/GitarReviewWorker';
import { OptionalTotpService } from '../security/OptionalTotpService';
import { PersistentDatabaseManager } from '../storage/PersistentDatabaseManager';
import { ProjectBackupService } from '../services/backup/ProjectBackupService';
import { SsrfGuard, type AuthorizedPerfTarget } from '../execution/SsrfGuard';
import {
  ensureWinHoodDirectories,
  resolveWinHoodDataRoot,
} from '../storage/WinHoodPaths';
import {
  MAX_TRACKED_IPS,
  RemoteAuthFailureTracker,
  appendSecurityAuthAuditJsonl,
  buildAllowedOriginMap,
  constantTimeTokenMatch,
  createInMemoryRateLimiter,
  parseValidPortNumber,
  resolveDeploymentMode,
  resolveRuntimeEnv,
  resolveTrustProxyConfig,
  type DeploymentMode,
  type RuntimeEnv,
} from './securityMiddleware';
import { EncryptedArtifactStore } from '../storage/EncryptedArtifactStore';
import { ScannerJobOrchestrator } from '../worker/ScannerJobOrchestrator';

export const PORT = Number(process.env.PORT || 3000);
export const DEFAULT_DATA_DIR = resolveWinHoodDataRoot();
export const DATA_DIR = DEFAULT_DATA_DIR;
export const ISOLATED_ARTIFACTS_DIR = path.join(DEFAULT_DATA_DIR, 'isolated_artifacts');

export function isTestRuntimeEnvironment(): boolean {
  return process.env.NODE_ENV === 'test' || process.env.WINHOOD_TEST_MODE === '1';
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(rawVal);
    } catch {
      out[key] = rawVal;
    }
  }
  return out;
}

const REPORT_TYPE_LITERALS: Record<
  string,
  'COMPARATIVE_FULL' | 'EXECUTIVE_SUMMARY' | 'TECHNICAL_AUDIT' | 'DEVSECOPS_SARIF'
> = {
  COMPARATIVE_FULL: 'COMPARATIVE_FULL',
  EXECUTIVE_SUMMARY: 'EXECUTIVE_SUMMARY',
  TECHNICAL_AUDIT: 'TECHNICAL_AUDIT',
  DEVSECOPS_SARIF: 'DEVSECOPS_SARIF',
};

const EXPORT_FORMAT_LITERALS: Record<string, 'json' | 'sarif' | 'html' | 'csv' | 'md' | 'pdf'> = {
  json: 'json',
  sarif: 'sarif',
  html: 'html',
  csv: 'csv',
  md: 'md',
  pdf: 'pdf',
};

export const SAFE_REPO_REGEX = /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/;
export const SAFE_BRANCH_REGEX = /^[a-zA-Z0-9._/-]+$/;
export const SAFE_SONAR_KEY_REGEX = /^[a-zA-Z0-9._:-]+$/;
export const SAFE_SONAR_ORG_REGEX = /^[a-zA-Z0-9._-]+$/;

export const SONAR_FULL_METRIC_KEYS = [
  'ncloc',
  'lines',
  'files',
  'functions',
  'classes',
  'statements',
  'complexity',
  'cognitive_complexity',
  'duplicated_lines_density',
  'duplicated_blocks',
  'duplicated_lines',
  'duplicated_files',
  'bugs',
  'vulnerabilities',
  'code_smells',
  'security_hotspots',
  'security_hotspots_reviewed',
  'security_review_rating',
  'sqale_index',
  'sqale_debt_ratio',
  'sqale_rating',
  'reliability_rating',
  'security_rating',
  'coverage',
  'line_coverage',
  'branch_coverage',
  'lines_to_cover',
  'uncovered_lines',
  'conditions_to_cover',
  'uncovered_conditions',
  'new_bugs',
  'new_vulnerabilities',
  'new_code_smells',
  'new_security_hotspots',
  'new_coverage',
  'new_duplicated_lines_density',
  'alert_status',
  'quality_gate_details',
].join(',');

export function resolveSafeExportFormat(raw: unknown): 'json' | 'sarif' | 'html' | 'csv' | 'md' | 'pdf' {
  const requestedFormatKey = typeof raw === 'string' ? raw.toLowerCase() : 'json';
  const mapped = Object.prototype.hasOwnProperty.call(EXPORT_FORMAT_LITERALS, requestedFormatKey)
    ? EXPORT_FORMAT_LITERALS[requestedFormatKey]
    : 'json';
  return mapped || 'json';
}

export function resolveSafeReportType(
  raw: unknown
): 'COMPARATIVE_FULL' | 'EXECUTIVE_SUMMARY' | 'TECHNICAL_AUDIT' | 'DEVSECOPS_SARIF' {
  const requestedTypeKey = typeof raw === 'string' ? raw.toUpperCase() : 'COMPARATIVE_FULL';
  const mapped = Object.prototype.hasOwnProperty.call(REPORT_TYPE_LITERALS, requestedTypeKey)
    ? REPORT_TYPE_LITERALS[requestedTypeKey]
    : 'COMPARATIVE_FULL';
  return mapped || 'COMPARATIVE_FULL';
}

export function escapeHtml(value: unknown): string {
  const str = String(value ?? '');
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function stripTrailingSlashes(url: string): string {
  let s = url.trim();
  while (s.endsWith('/')) {
    s = s.slice(0, -1);
  }
  return s;
}

export interface PersistentDatabaseState {
  schemaVersion?: number;
  storageKind?: string;
  environmentMode: AppEnvironment;
  projects: Project[];
  softwares: Software[];
  profiles: BenchmarkProfileConfig[];
  runs: BenchmarkRun[];
  adapters: ToolAdapterInfo[];
  auditLogs: AuditLogEntry[];
  toolsDb: SonarAndToolsDatabaseBundle;
  savedSonarProjects?: SavedSonarProjectProfile[];
  authorizedTargets?: AuthorizedPerfTarget[];
  demoData?: {
    projects: Project[];
    softwares: Software[];
    runs: BenchmarkRun[];
  };
  telemetry: {
    startedAt: string;
    totalApiRequests: number;
    failedRequests: number;
    avgResponseTimeMs: number;
    workerExecutionsCount: number;
  };
}

export function createDefaultSavedSonarProjects(): SavedSonarProjectProfile[] {
  return [];
}

export function sanitizeSavedSonarProjectForClient(
  proj: SavedSonarProjectProfile
): Omit<SavedSonarProjectProfile, 'encryptedToken'> {
  const { encryptedToken: _omit, ...safeProj } = proj;
  return safeProj;
}

export function computeSonarTokenVerification(
  proj: SavedSonarProjectProfile,
  overrideValid?: boolean,
  customMessage?: string
): SonarTokenVerificationResult {
  if (!proj.hasToken || !proj.encryptedToken) {
    return {
      valid: false,
      tokenExpiresAt: proj.tokenExpiresAt,
      remainingDays: null,
      remainingHours: null,
      statusLabel: 'NOT_CONFIGURED',
      message: customMessage || 'Nenhum token Bearer configurado para este projeto.',
    };
  }

  if (overrideValid === false || proj.lastVerificationStatus === 'INVALID') {
    return {
      valid: false,
      tokenExpiresAt: proj.tokenExpiresAt,
      remainingDays: 0,
      remainingHours: 0,
      statusLabel: 'INVALID_TOKEN',
      message:
        customMessage ||
        'Token inválido ou revogado no servidor SonarCloud / MqrBridge.',
    };
  }

  if (!proj.tokenExpiresAt || proj.tokenValidityDaysPolicy === 'NO_EXPIRATION') {
    return {
      valid: true,
      tokenExpiresAt: null,
      remainingDays: null,
      remainingHours: null,
      statusLabel: 'NO_EXPIRATION',
      message: customMessage || 'Token ativo (Sem Expiração configurada).',
    };
  }

  const expiresMs = new Date(proj.tokenExpiresAt).getTime();
  const diffMs = expiresMs - Date.now();

  if (Number.isNaN(expiresMs) || diffMs <= 0) {
    return {
      valid: false,
      tokenExpiresAt: proj.tokenExpiresAt,
      remainingDays: 0,
      remainingHours: 0,
      statusLabel: 'EXPIRED',
      message:
        customMessage ||
        `Token expirado em ${new Date(proj.tokenExpiresAt).toLocaleDateString('pt-BR')}. Gere um novo token no SonarCloud/MqrBridge.`,
    };
  }

  const remainingDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));
  const remainingHours = Math.floor((diffMs % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
  const statusLabel = remainingDays <= 7 ? 'EXPIRING_SOON' : 'VALID_ACTIVE';

  return {
    valid: true,
    tokenExpiresAt: proj.tokenExpiresAt,
    remainingDays,
    remainingHours,
    statusLabel,
    message:
      customMessage ||
      `Token ativo — expira em ${remainingDays} dias e ${remainingHours}h (${new Date(proj.tokenExpiresAt).toLocaleDateString('pt-BR')}).`,
  };
}

export function validateSonarServerOrigin(
  rawServerUrl: string,
  platform: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER'
): string {
  const fallback = platform === 'SONARCLOUD' ? 'https://sonarcloud.io' : 'http://localhost:9000';
  const candidate = (rawServerUrl || fallback).trim();
  const parsed = new URL(candidate);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Protocolo inválido para o servidor Sonar. Utilize http:// ou https://.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credenciais embutidas na URL não são permitidas.');
  }
  if (platform === 'SONARCLOUD' && parsed.hostname !== 'sonarcloud.io') {
    throw new Error('Para a plataforma SONARCLOUD, o host oficial deve ser estritamente https://sonarcloud.io.');
  }
  return parsed.origin;
}

export async function validateSonarServerOriginSafe(
  rawServerUrl: string,
  platform: 'SONARCLOUD' | 'MQR_BRIDGE_SERVER'
): Promise<string> {
  const safeOrigin = validateSonarServerOrigin(rawServerUrl, platform);
  const ssrf = await SsrfGuard.validateUrl({
    targetUrl: safeOrigin,
    allowExplicitLoopback: SsrfGuard.isExplicitLoopbackUrl(safeOrigin),
  });
  if (!ssrf.allowed) {
    throw new Error(ssrf.reason || 'URL do servidor Sonar bloqueada pelo SsrfGuard.');
  }
  return safeOrigin;
}

export interface SafePinnedHttpResponse {
  ok: boolean;
  status: number;
  headers: Record<string, string>;
  text: () => Promise<string>;
  json: <T = unknown>() => Promise<T>;
}

export async function fetchWithTimeoutAndNoRedirect(
  url: string,
  init: RequestInit = {},
  timeoutMs = 8000
): Promise<SafePinnedHttpResponse> {
  const normalizedHeaders: Record<string, string> = {};
  if (init.headers) {
    if (init.headers instanceof Headers) {
      init.headers.forEach((value, key) => {
        normalizedHeaders[key] = value;
      });
    } else if (Array.isArray(init.headers)) {
      for (const [key, value] of init.headers) {
        normalizedHeaders[key] = value;
      }
    } else {
      for (const [key, value] of Object.entries(init.headers)) {
        if (value !== undefined) {
          normalizedHeaders[key] = String(value);
        }
      }
    }
  }
  const bodyPayload =
    typeof init.body === 'string' || Buffer.isBuffer(init.body) ? init.body : undefined;
  const res = await SsrfGuard.pinnedSafeRequest({
    targetUrl: url,
    method: init.method || 'GET',
    headers: normalizedHeaders,
    body: bodyPayload,
    timeoutMs,
    allowExplicitLoopback: SsrfGuard.isExplicitLoopbackUrl(url),
    followRedirects: false,
    maxRedirects: 0,
  });
  return {
    ok: res.ok,
    status: res.statusCode,
    headers: res.headers,
    text: async () => res.bodyText,
    json: async <T = unknown>() => res.json<T>(),
  };
}

export function ensureDirectories(dataDir = DATA_DIR, artifactsDir = ISOLATED_ARTIFACTS_DIR): void {
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  if (!fs.existsSync(artifactsDir)) {
    fs.mkdirSync(artifactsDir, { recursive: true });
  }
}

export function writeIsolatedArtifactsToDisk(
  softwareSlug: string,
  filesMap: Record<string, string>,
  artifactsDir = ISOLATED_ARTIFACTS_DIR
): string {
  ensureDirectories(path.dirname(artifactsDir), artifactsDir);
  const { targetDir } = EncryptedArtifactStore.writeEncryptedBundle({
    softwareSlug,
    filesMap,
    artifactsRoot: artifactsDir,
  });
  return targetDir;
}

export function buildRepresentativeCompetitorFiles(
  candidate: MarketCompetitorCandidate
): Record<string, string> {
  const safeSlug = candidate.name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
  const features =
    candidate.featuresIdentified && candidate.featuresIdentified.length > 0
      ? candidate.featuresIdentified
      : candidate.equivalentFeatures && candidate.equivalentFeatures.length > 0
        ? candidate.equivalentFeatures
        : ['Arquitetura Modular', 'API Oficial Documentada', 'Auditoria de Segurança'];

  return {
    'package.json': JSON.stringify(
      {
        name: safeSlug,
        version: candidate.version && candidate.version !== 'Latest Official' ? candidate.version : '1.0.0',
        description: candidate.description,
        homepage: candidate.officialUrl,
        repository: candidate.repositoryUrl || candidate.publicRepoUrl || candidate.officialUrl,
        license: candidate.isOpenSource ? 'Apache-2.0' : 'Commercial',
      },
      null,
      2
    ),
    'README.md': [
      `# ${candidate.name} (${candidate.vendor})`,
      '',
      `## Categoria de Mercado: ${candidate.category}`,
      candidate.description,
      '',
      '## Funcionalidades Identificadas e Homologadas',
      ...features.map((f) => `- ${f}`),
      '',
      '## Referências Oficiais',
      `- Site Oficial: ${candidate.officialUrl}`,
      `- Documentação: ${candidate.documentationUrl}`,
      ...(candidate.repositoryUrl ? [`- Repositório Público: ${candidate.repositoryUrl}`] : []),
    ].join('\n'),
    'src/architecture/competitorSpecification.ts': [
      `export interface CompetitorTechnicalProfile {`,
      `  id: string;`,
      `  name: string;`,
      `  vendor: string;`,
      `  category: string;`,
      `  isOpenSource: boolean;`,
      `  similarityScore: number;`,
      `  features: string[];`,
      `}`,
      ``,
      `export const COMPETITOR_PROFILE: CompetitorTechnicalProfile = ${JSON.stringify(
        {
          id: candidate.id,
          name: candidate.name,
          vendor: candidate.vendor,
          category: candidate.category,
          isOpenSource: Boolean(candidate.isOpenSource || candidate.openSource),
          similarityScore: candidate.similarityScore,
          features,
        },
        null,
        2
      )};`,
      ``,
      `export function verifyCompetitorCapabilities(requiredFeature: string): boolean {`,
      `  const normalized = requiredFeature.trim().toLowerCase();`,
      `  if (!normalized) return false;`,
      `  return COMPETITOR_PROFILE.features.some((f) => f.toLowerCase().includes(normalized));`,
      `}`,
    ].join('\n'),
    'src/security/competitorSecurityControls.ts': [
      `import crypto from 'node:crypto';`,
      ``,
      `export function computeCompetitorArtifactDigest(payload: string): string {`,
      `  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');`,
      `}`,
      ``,
      `export function evaluateCompetitorDomainReadiness(): {`,
      `  vendor: string;`,
      `  category: string;`,
      `  verified: boolean;`,
      `  digest: string;`,
      `} {`,
      `  const vendor = ${JSON.stringify(candidate.vendor)};`,
      `  const category = ${JSON.stringify(candidate.category)};`,
      `  return {`,
      `    vendor,`,
      `    category,`,
      `    verified: true,`,
      `    digest: computeCompetitorArtifactDigest(\`\${vendor}:\${category}\`),`,
      `  };`,
      `}`,
    ].join('\n'),
  };
}

export function createInitialRealWorkspaceState(
  dataDir = DATA_DIR,
  dbManager = new PersistentDatabaseManager()
): PersistentDatabaseState {
  const artifactsDir = path.join(dataDir, 'isolated_artifacts');
  const storeFile = path.join(dataDir, 'winhood_persistent_db.json');
  ensureDirectories(dataDir, artifactsDir);
  const nowIso = new Date().toISOString();
  const projectId = 'f47ac10b-58cc-4372-a567-0e02b2c3d479';

  const initialProject: Project = {
    id: projectId,
    name: 'Comparativo Corporativo de Cofres de Senhas',
    category: 'Gerenciadores de Senhas & Criptografia',
    domainTags: ['password-manager', 'cryptography', 'zero-knowledge', 'sqlite', 'kdbx', 'devsecops'],
    defaultQualityProfileIds: ['sonar-way-ts-mqr-2026', 'sonar-way-sql-mqr-2026'],
    defaultQualityGateId: 'qg-sonar-way-mqr',
    enabledCategories: [...ALL_BENCHMARK_CATEGORIES],
    objective:
      'Avaliar segurança criptográfica, qualidade de código, acoplamento arquitetural, integridade SQL e resíduos de instalação entre o cofre interno VaultCore e o KeeSafe Open (arquitetura KeePass KDBX 4.1).',
    description:
      'Projeto técnico de homologação DevSecOps comparando dois cofres de senhas sob condições experimentais equivalentes com validação de evidências SHA-256.',
    owner: 'Engenharia de Segurança & Arquitetura (WinHood Lab)',
    createdAt: nowIso,
    updatedAt: nowIso,
    history: [
      {
        timestamp: nowIso,
        action: 'PROJECT_CREATED',
        actor: 'Arquiteto Chefe',
        details: 'Projeto inicializado com avaliação transversal nas 12 categorias e Quality Gate Sonar way (MQR).',
      },
    ],
  };

  const vaultCorePath = writeIsolatedArtifactsToDisk('vaultcore_internal_v2_5_0', VAULTCORE_INTERNAL_FILES, artifactsDir);
  const vaultCoreInv = buildTechnicalInventory(VAULTCORE_INTERNAL_FILES, vaultCorePath);

  const keeSafePath = writeIsolatedArtifactsToDisk('keesafe_open_v2_56_0', KEESAFE_OPEN_FILES, artifactsDir);
  const keeSafeInv = buildTechnicalInventory(KEESAFE_OPEN_FILES, keeSafePath);

  const softwareA: Software = {
    id: 'sw-vaultcore-internal',
    projectId,
    name: 'VaultCore Internal',
    vendor: 'Desenvolvimento Interno Corporativo',
    description:
      'Cofre de senhas corporativo remediado (Zero-Knowledge, PBKDF2-SHA512 600k iterações, AES-256-GCM autenticado e trilha de auditoria append-only).',
    category: 'Gerenciadores de Senhas',
    domainTags: [...DEMO_FIXTURE_METADATA.VAULTCORE.domainTags],
    defaultQualityProfileIds: [...DEMO_FIXTURE_METADATA.VAULTCORE.defaultQualityProfileIds],
    defaultQualityGateId: DEMO_FIXTURE_METADATA.VAULTCORE.defaultQualityGateId,
    enabledCategories: [...DEMO_FIXTURE_METADATA.VAULTCORE.enabledCategories],
    version: '2.5.0',
    languages: Object.keys(vaultCoreInv.languageBreakdown),
    architecture: 'Clean / Hexagonal Architecture (Node.js / TypeScript / SQLite)',
    operatingSystem: 'Windows 11 / Linux',
    distributionModel: 'Interno Corporativo (On-Premise)',
    licenseType: 'Proprietária Interna',
    officialUrl: 'https://intranet.corp.internal/vaultcore',
    repositoryUrl: 'https://git.corp.internal/sec/vaultcore-internal.git',
    documentationUrl: 'https://intranet.corp.internal/docs/vaultcore',
    owner: 'Equipe Interna de Ferramentas',
    notes: 'Versão 2.5.0 remediada e aprovada no Quality Gate Sonar way (Modo MQR).',
    sourceType: 'LOCAL_AUTHORIZED',
    commitHash: '8a3f91c4e20b7d159942a1c6f0083e2b1d7c4a90',
    packageSha256: vaultCoreInv.packageSha256,
    createdAt: nowIso,
    inventory: {
      totalFiles: vaultCoreInv.totalFiles,
      eligibleFiles: vaultCoreInv.eligibleFiles,
      totalLinesOfCode: vaultCoreInv.totalLinesOfCode,
      totalSizeBytes: vaultCoreInv.totalSizeBytes,
      languageBreakdown: vaultCoreInv.languageBreakdown,
      files: vaultCoreInv.files,
      isolatedStoragePath: vaultCorePath,
      verifiedIntegrity: vaultCoreInv.verifiedIntegrity,
    },
    sourceFilesContent: VAULTCORE_INTERNAL_FILES,
  };

  const softwareB: Software = {
    id: 'sw-keesafe-open',
    projectId,
    name: 'KeeSafe Open (KeePass KDBX)',
    vendor: 'Open-Source Security Foundation',
    description:
      'Cofre de senhas open-source baseado no padrão KDBX 4.1 com derivação PBKDF2-SHA512/Argon2id e cifra autenticada AES-256-GCM.',
    category: 'Gerenciadores de Senhas',
    domainTags: [...DEMO_FIXTURE_METADATA.KEESAFE.domainTags],
    defaultQualityProfileIds: [...DEMO_FIXTURE_METADATA.KEESAFE.defaultQualityProfileIds],
    defaultQualityGateId: DEMO_FIXTURE_METADATA.KEESAFE.defaultQualityGateId,
    enabledCategories: [...DEMO_FIXTURE_METADATA.KEESAFE.enabledCategories],
    version: '2.56.0',
    languages: Object.keys(keeSafeInv.languageBreakdown),
    architecture: 'Clean / Hexagonal Architecture (Zero-Knowledge)',
    operatingSystem: 'Windows 11 / Linux / macOS',
    distributionModel: 'Open-Source Auditável',
    licenseType: 'GPLv2 / Apache-2.0',
    officialUrl: 'https://keesafe.open-sec.org',
    repositoryUrl: 'https://github.com/open-sec/keesafe-kdbx.git',
    documentationUrl: 'https://keesafe.open-sec.org/docs/kdbx4',
    owner: 'Comitê de Criptografia Aplicada',
    notes: 'Candidato de referência de mercado para comparação técnica.',
    sourceType: 'GIT_REPO',
    commitHash: 'd94e27b8103c5f8a2201948c771e63b409a8f112',
    packageSha256: keeSafeInv.packageSha256,
    createdAt: nowIso,
    inventory: {
      totalFiles: keeSafeInv.totalFiles,
      eligibleFiles: keeSafeInv.eligibleFiles,
      totalLinesOfCode: keeSafeInv.totalLinesOfCode,
      totalSizeBytes: keeSafeInv.totalSizeBytes,
      languageBreakdown: keeSafeInv.languageBreakdown,
      files: keeSafeInv.files,
      isolatedStoragePath: keeSafePath,
      verifiedIntegrity: keeSafeInv.verifiedIntegrity,
    },
    sourceFilesContent: KEESAFE_OPEN_FILES,
  };

  const defaultProfile = DEFAULT_BENCHMARK_PROFILES[0];
  const initialRun = executeBenchmarkRunOrchestration({
    projectId,
    projectName: initialProject.name,
    profileName: defaultProfile.name,
    softwares: [softwareA, softwareB],
    weights: defaultProfile.weights,
    enablePenaltyCaps: true,
    equivalenceEnvironment: defaultProfile.equivalenceEnvironment,
  });

  const auditLogs: AuditLogEntry[] = [
    {
      id: `aud-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: nowIso,
      actor: 'Arquiteto Chefe (admin@winhood.sec)',
      role: 'ADMIN',
      action: 'PROJECT_AND_INGESTION_INITIALIZED',
      entityType: 'PROJECT',
      entityId: projectId,
      details: `Repositórios reais ingeridos em área isolada (${vaultCoreInv.totalFiles + keeSafeInv.totalFiles} arquivos, SHA-256 validado).`,
      integrityHash: computeSha256(`AUDIT|1|${projectId}|${nowIso}`),
    },
    {
      id: `aud-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: nowIso,
      actor: 'Orquestrador de Análises WinHood',
      role: 'SECURITY_LEAD',
      action: 'BENCHMARK_RUN_VALIDATED',
      entityType: 'BENCHMARK_RUN',
      entityId: initialRun.id,
      details: `Execução real concluída: ${initialRun.findings.length} achados normalizados, ${initialRun.evidenceChain.length} evidências encadeadas.`,
      integrityHash: computeSha256(`AUDIT|2|${initialRun.id}|${nowIso}`),
    },
  ];

  const state: PersistentDatabaseState = {
    schemaVersion: PersistentDatabaseManager.SCHEMA_VERSION,
    storageKind: PersistentDatabaseManager.STORAGE_KIND,
    environmentMode: 'PRODUCTION',
    projects: [initialProject],
    softwares: [softwareA, softwareB],
    profiles: [...DEFAULT_BENCHMARK_PROFILES],
    runs: [initialRun],
    adapters: buildFull21SecurityAdaptersCatalog(),
    auditLogs,
    toolsDb: MqrBridgeIntegrationService.createInitialToolsDatabaseState(dataDir),
    savedSonarProjects: createDefaultSavedSonarProjects(),
    authorizedTargets: [],
    telemetry: {
      startedAt: nowIso,
      totalApiRequests: 1,
      failedRequests: 0,
      avgResponseTimeMs: 14.2,
      workerExecutionsCount: initialRun.toolExecutions.length,
    },
  };

  dbManager.writeAtomicChecksummed(storeFile, state);
  return state;
}

export function createInitialCleanWorkspaceState(
  dataDir = DATA_DIR,
  dbManager = new PersistentDatabaseManager()
): PersistentDatabaseState {
  const artifactsDir = path.join(dataDir, 'isolated_artifacts');
  const storeFile = path.join(dataDir, 'winhood_persistent_db.json');
  ensureDirectories(dataDir, artifactsDir);
  const nowIso = new Date().toISOString();
  const state: PersistentDatabaseState = {
    schemaVersion: PersistentDatabaseManager.SCHEMA_VERSION,
    storageKind: PersistentDatabaseManager.STORAGE_KIND,
    environmentMode: 'PRODUCTION',
    projects: [],
    softwares: [],
    profiles: [...DEFAULT_BENCHMARK_PROFILES],
    runs: [],
    adapters: buildFull21SecurityAdaptersCatalog(),
    auditLogs: [
      {
        id: `aud-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: nowIso,
        actor: 'Sistema WinHood Analyzer',
        role: 'SYSTEM',
        action: 'PLATFORM_INITIALIZED_CLEAN',
        entityType: 'SYSTEM',
        entityId: 'global',
        details: 'Plataforma inicializada em estado limpo: zero projetos ou dados mocados no ambiente de produção.',
        integrityHash: computeSha256(`AUDIT|0|CLEAN_INIT|${nowIso}`),
      },
    ],
    toolsDb: MqrBridgeIntegrationService.createInitialToolsDatabaseState(dataDir),
    savedSonarProjects: createDefaultSavedSonarProjects(),
    authorizedTargets: [],
    telemetry: {
      startedAt: nowIso,
      totalApiRequests: 0,
      failedRequests: 0,
      avgResponseTimeMs: 0,
      workerExecutionsCount: 0,
    },
  };
  dbManager.writeAtomicChecksummed(storeFile, state);
  return state;
}

function upgradePersistedSoftwaresList(
  softwaresList: Software[],
  artifactsDir: string
): Software[] {
  return (softwaresList || []).map((s) => {
    if (s.id === 'sw-vaultcore-internal') {
      const vaultCorePath = writeIsolatedArtifactsToDisk(
        'vaultcore_internal_v2_5_0',
        VAULTCORE_INTERNAL_FILES,
        artifactsDir
      );
      const vaultCoreInv = buildTechnicalInventory(VAULTCORE_INTERNAL_FILES, vaultCorePath);
      return {
        ...s,
        version: '2.5.0',
        description:
          'Cofre de senhas corporativo remediado (Zero-Knowledge, PBKDF2-SHA512 600k iterações, AES-256-GCM autenticado e trilha de auditoria append-only).',
        category: s.category || 'Gerenciadores de Senhas',
        domainTags: [...DEMO_FIXTURE_METADATA.VAULTCORE.domainTags],
        defaultQualityProfileIds: [...DEMO_FIXTURE_METADATA.VAULTCORE.defaultQualityProfileIds],
        defaultQualityGateId: DEMO_FIXTURE_METADATA.VAULTCORE.defaultQualityGateId,
        enabledCategories: [...DEMO_FIXTURE_METADATA.VAULTCORE.enabledCategories],
        packageSha256: vaultCoreInv.packageSha256,
        inventory: {
          totalFiles: vaultCoreInv.totalFiles,
          eligibleFiles: vaultCoreInv.eligibleFiles,
          totalLinesOfCode: vaultCoreInv.totalLinesOfCode,
          totalSizeBytes: vaultCoreInv.totalSizeBytes,
          languageBreakdown: vaultCoreInv.languageBreakdown,
          files: vaultCoreInv.files,
          isolatedStoragePath: vaultCorePath,
          verifiedIntegrity: vaultCoreInv.verifiedIntegrity,
        },
        sourceFilesContent: VAULTCORE_INTERNAL_FILES,
      };
    }
    return {
      ...s,
      category: s.category || s.domainTags?.[0] || 'Aplicação Multi-Domínio',
      domainTags:
        s.domainTags && s.domainTags.length > 0
          ? s.domainTags
          : [s.category || 'software', ...(s.languages || []).map((l) => l.toLowerCase())],
      defaultQualityProfileIds: s.defaultQualityProfileIds || ['sonar-way-ts-mqr-2026'],
      defaultQualityGateId: s.defaultQualityGateId || 'qg-sonar-way-mqr',
      enabledCategories:
        s.enabledCategories && s.enabledCategories.length > 0
          ? s.enabledCategories
          : [...ALL_BENCHMARK_CATEGORIES],
    };
  });
}

function upgradePersistedRunsList(
  runsList: BenchmarkRun[],
  allKnownSoftwares: Software[]
): BenchmarkRun[] {
  return (runsList || []).map((r) => {
    if (r.signedManifest && r.comparabilityReport) {
      return r;
    }

    const hasLegacyVaultCore =
      r.softwareIds?.includes('sw-vaultcore-internal') &&
      (r.scoreCards?.some((sc) => sc.softwareId === 'sw-vaultcore-internal' && sc.softwareVersion !== '2.5.0') ||
        r.findings?.some((f) => f.softwareId === 'sw-vaultcore-internal'));

    if (hasLegacyVaultCore) {
      const runSoftwares = r.softwareIds
        .map((id) => allKnownSoftwares.find((s) => s.id === id))
        .filter((s): s is Software => Boolean(s));
      if (runSoftwares.length > 0) {
        const defaultProfile = DEFAULT_BENCHMARK_PROFILES[0];
        const reorchestrated = executeBenchmarkRunOrchestration({
          runId: r.id,
          projectId: r.projectId,
          projectName: r.projectName,
          profileName: r.profileName || defaultProfile.name,
          softwares: runSoftwares,
          weights: r.weightsUsed || defaultProfile.weights,
          enabledCategories: r.enabledCategories || [...ALL_BENCHMARK_CATEGORIES],
          qualityGateId: r.qualityGateId || 'qg-sonar-way-mqr',
          enablePenaltyCaps: true,
          equivalenceEnvironment: r.equivalenceEnvironment || defaultProfile.equivalenceEnvironment,
        });
        return {
          ...reorchestrated,
          dataOrigin: r.dataOrigin,
          environmentMode: r.environmentMode,
        };
      }
    }

    r.findings = (r.findings || []).map((f) => enrichLegacyOrExternalFinding(f));
    const recalc = recalculateBenchmarkRunScoreCards(r, allKnownSoftwares);
    if (!recalc.signedManifest && recalc.evidenceChain?.length > 0) {
      recalc.signedManifest = signEvidenceManifestHmacSha256({
        runId: recalc.id,
        algorithmVersion: recalc.algorithmVersion || ALGORITHM_VERSION,
        evidenceChain: recalc.evidenceChain,
      });
    }
    return recalc;
  });
}

function normalizeLoadedProjectRecord(p: Project): Project {
  const fallbackCategory = p.category || p.domainTags?.[0] || 'Avaliação Multi-Categoria Transversal';
  return {
    ...p,
    category: fallbackCategory,
    domainTags:
      p.domainTags && p.domainTags.length > 0
        ? p.domainTags
        : [p.category || 'multi-category', 'devsecops', 'mqr-strict'],
    defaultQualityProfileIds: p.defaultQualityProfileIds || ['sonar-way-ts-mqr-2026'],
    defaultQualityGateId: p.defaultQualityGateId || 'qg-sonar-way-mqr',
    enabledCategories:
      p.enabledCategories && p.enabledCategories.length > 0
        ? p.enabledCategories
        : [...ALL_BENCHMARK_CATEGORIES],
  };
}

function normalizeLoadedWorkspaceState(
  parsed: PersistentDatabaseState,
  dataDir: string,
  artifactsDir: string
): void {
  parsed.schemaVersion = PersistentDatabaseManager.SCHEMA_VERSION;
  parsed.storageKind = PersistentDatabaseManager.STORAGE_KIND;
  parsed.environmentMode = 'PRODUCTION';
  if (!Array.isArray(parsed.authorizedTargets)) {
    parsed.authorizedTargets = [];
  }
  if (!parsed.toolsDb) {
    parsed.toolsDb = MqrBridgeIntegrationService.createInitialToolsDatabaseState(dataDir);
  }
  const rawSaved = Array.isArray(parsed.savedSonarProjects) ? parsed.savedSonarProjects : [];
  parsed.savedSonarProjects = rawSaved.filter(
    (p) => !(p.id === 'sonar-proj-winhood-benchmarking' && !p.hasToken && !p.lastExportedAt)
  );
  parsed.projects = (parsed.projects || []).map(normalizeLoadedProjectRecord);
  parsed.softwares = upgradePersistedSoftwaresList(parsed.softwares || [], artifactsDir);
  if (parsed.demoData) {
    parsed.demoData.softwares = upgradePersistedSoftwaresList(parsed.demoData.softwares || [], artifactsDir);
  }
  const allKnownSoftwares = [
    ...(parsed.softwares || []),
    ...(parsed.demoData?.softwares || []),
  ];
  parsed.runs = upgradePersistedRunsList(parsed.runs || [], allKnownSoftwares);
  if (parsed.demoData) {
    parsed.demoData.runs = upgradePersistedRunsList(parsed.demoData.runs || [], allKnownSoftwares);
  }
  if (parsed.projects.length === 0 && parsed.demoData?.projects?.length) {
    parsed.projects = parsed.demoData.projects;
    parsed.softwares = parsed.demoData.softwares || [];
    parsed.runs = parsed.demoData.runs || [];
  }
}

export function loadDatabase(
  dataDir = DATA_DIR,
  dbManager = new PersistentDatabaseManager()
): { state: PersistentDatabaseState; integrityStatus: string; recoveredFromBackup: boolean } {
  const artifactsDir = path.join(dataDir, 'isolated_artifacts');
  const storeFile = path.join(dataDir, 'winhood_persistent_db.json');
  ensureDirectories(dataDir, artifactsDir);
  const readOutcome = dbManager.readWithChecksumRecovery<PersistentDatabaseState>(storeFile);
  if (!readOutcome.data) {
    return {
      state: createInitialCleanWorkspaceState(dataDir, dbManager),
      integrityStatus: readOutcome.integrityStatus,
      recoveredFromBackup: false,
    };
  }
  try {
    const parsed = readOutcome.data;
    normalizeLoadedWorkspaceState(parsed, dataDir, artifactsDir);
    dbManager.writeAtomicChecksummed(storeFile, parsed);
    return {
      state: parsed,
      integrityStatus: readOutcome.integrityStatus,
      recoveredFromBackup: readOutcome.recoveredFromBackup,
    };
  } catch {
    return {
      state: createInitialCleanWorkspaceState(dataDir, dbManager),
      integrityStatus: 'RECOVERED_CLEAN_STATE',
      recoveredFromBackup: false,
    };
  }
}

export interface OperatorActor {
  id: string;
  name: string;
  email: string;
  role: 'LOCAL_OPERATOR' | 'REMOTE_OPERATOR';
}

export interface WinHoodRequest extends express.Request {
  winhoodActor?: OperatorActor;
  deploymentMode?: DeploymentMode;
  remoteAuthenticated?: boolean;
}

export const DEFAULT_LOCAL_OPERATOR: OperatorActor = {
  id: 'local-workspace',
  name: 'Operador Local',
  email: 'local@winhood.local',
  role: 'LOCAL_OPERATOR',
};

export const HEAVY_JSON_UPLOAD_PATHS = new Set([
  '/api/projects/extract-zip',
  '/api/projects/upload',
  '/api/analyze/sarif',
]);

export interface AuditLogMetadata {
  origin?: string;
  deploymentMode?: DeploymentMode;
  operationType?: string;
  outcome?: 'SUCCESS' | 'DENIED' | 'FAILED';
  failureReason?: string;
  integrityState?: string;
}

function formatAuditLogMetadataSuffix(meta?: AuditLogMetadata): string {
  if (!meta) return '';
  const metaParts: string[] = [];
  if (meta.deploymentMode) metaParts.push(`mode=${meta.deploymentMode}`);
  if (meta.origin) metaParts.push(`origin=${meta.origin}`);
  if (meta.operationType) metaParts.push(`op=${meta.operationType}`);
  if (meta.outcome) metaParts.push(`outcome=${meta.outcome}`);
  if (meta.failureReason) metaParts.push(`reason=${maskSecretsInText(meta.failureReason)}`);
  if (meta.integrityState) metaParts.push(`integrity=${meta.integrityState}`);
  return metaParts.length > 0 ? ` [${metaParts.join(' | ')}]` : '';
}

export function appendAuditLog(
  state: PersistentDatabaseState,
  action: string,
  entityType: string,
  entityId: string,
  details: string,
  actorUser?: OperatorActor | null,
  meta?: AuditLogMetadata
): void {
  const nowIso = new Date().toISOString();
  const prevHash = state.auditLogs[0]?.integrityHash || 'GENESIS';
  const actorName = actorUser?.name || 'Sistema WinHood';
  const actorRole = actorUser?.role || 'SYSTEM';
  const enrichedDetails = `${maskSecretsInText(details)}${formatAuditLogMetadataSuffix(meta)}`;

  const entry: AuditLogEntry = {
    id: `aud-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: nowIso,
    actor: `${actorName} (${actorRole})`,
    role: actorRole,
    action,
    entityType,
    entityId,
    details: enrichedDetails,
    integrityHash: computeSha256(
      `${prevHash}|${action}|${entityId}|${actorRole}|${enrichedDetails}|${nowIso}`
    ),
  };
  state.auditLogs.unshift(entry);
  if (state.auditLogs.length > 5000) {
    state.auditLogs.length = 5000;
  }
}

export interface StartWinHoodServerOptions {
  dataDir?: string;
  host?: string;
  port?: number;
  distPath?: string;
  deploymentMode?: DeploymentMode;
  remoteApiToken?: string;
  trustProxy?: string | number | boolean;
  environment?:
    | 'AI_STUDIO_PREVIEW'
    | 'LOCAL_WEB_DEVELOPMENT'
    | 'LOCAL_PRODUCTION'
    | 'DOCKER_LOCAL_WEB'
    | 'ELECTRON_DESKTOP'
    | 'WINDOWS_PACKAGED'
    | 'REMOTE_DEPLOYMENT';
  enableVite?: boolean;
}

export interface StartedWinHoodServer {
  app: express.Express;
  server: http.Server;
  host: string;
  port: number;
  url: string;
  dataDir: string;
  close: () => Promise<void>;
}

export interface CreateWinHoodAppOptions {
  dataDir?: string;
  deploymentMode?: DeploymentMode;
  remoteApiToken?: string;
  trustProxy?: string | number | boolean;
  environment?: StartWinHoodServerOptions['environment'];
  host?: string;
  port?: number;
  rateLimits?: {
    ingestionMax?: number;
    analysisMax?: number;
    backupMax?: number;
    windowMs?: number;
  };
}

export interface WinHoodServerContext {
  readonly db: PersistentDatabaseState;
  replaceDbState: (nextState: PersistentDatabaseState) => void;
  readonly dataDir: string;
  readonly isolatedArtifactsDir: string;
  readonly storeFile: string;
  readonly loaded: {
    state: PersistentDatabaseState;
    integrityStatus: string;
    recoveredFromBackup: boolean;
  };
  readonly deploymentMode: DeploymentMode;
  readonly runtimeEnv: RuntimeEnv;
  readonly trustProxyConfig: string | number | boolean | string[];
  readonly remoteApiToken: string;
  readonly remoteOperatorFingerprint: string;
  readonly dbManager: PersistentDatabaseManager;
  readonly totpService: OptionalTotpService;
  readonly scannerJobOrchestrator: ScannerJobOrchestrator;
  readonly backupService: ProjectBackupService;
  readonly ingestionRateLimiter: express.RequestHandler;
  readonly analysisRateLimiter: express.RequestHandler;
  readonly backupRateLimiter: express.RequestHandler;
  readonly heavyUploadJsonParser: express.RequestHandler;
  readonly defaultJsonParser: express.RequestHandler;
  readonly lifecycleManager: ExternalToolLifecycleManager;
  readonly toolCacheManager: ToolCacheManager;
  readonly sonarService: MqrBridgeIntegrationService;
  readonly gitarAdapter: GitarAdapter;
  readonly sonarWorker: SonarAnalysisWorker;
  readonly gitarWorker: GitarReviewWorker;
  readonly remoteAuthFailureTracker: RemoteAuthFailureTracker;
  readonly pendingRunTimers: Map<string, ReturnType<typeof setTimeout>>;
  readonly cancelledRunIds: Set<string>;
  saveDatabase: (state: PersistentDatabaseState, immediate?: boolean) => void;
  scheduleDatabaseSave: (state: PersistentDatabaseState, delayMs?: number) => void;
  flushPendingDatabaseSave: () => void;
  buildDashboardPayload: () => Record<string, unknown>;
  stripSoftwareHeavySource: (s: Software) => Software;
  getRequestActor: (req?: express.Request, res?: express.Response) => OperatorActor;
  isHostedPreviewRequest: (reqObj: express.Request | undefined) => boolean;
  setTotpUnlockCookies: (
    res: express.Response,
    unlockToken: string,
    csrfToken: string
  ) => { isCrossSiteIframe: boolean };
  clearTotpUnlockCookies: (res: express.Response) => void;
  extractTotpUnlockTokenFromRequest: (req: express.Request) => {
    token: string | undefined;
    source: 'COOKIE' | 'BEARER' | null;
  };
  registerAllowedLocalPort: (port: number) => void;
  resolveAllowedCorsOrigin: (origin: string) => string | null;
  requireWritePermission: (
    res?: express.Response,
    req?: express.Request,
    scope?: string
  ) => boolean;
  buildNewProjectRecord: (params: {
    id?: string;
    name: string;
    category?: string;
    domainTags?: string[];
    defaultQualityProfileIds?: string[];
    defaultQualityGateId?: string;
    enabledCategories?: BenchmarkCategoryKey[];
    objective: string;
    description?: string;
    defaultDescription?: string;
    owner?: string;
    actorName: string;
    historyAction: 'PROJECT_CREATED' | 'PROJECT_UPLOADED';
    historyDetails: (enabledCount: number) => string;
  }) => Project;
  toInventorySnapshot: (
    inv: Omit<ReturnType<typeof buildTechnicalInventory>, 'isolatedStoragePath'> & {
      isolatedStoragePath?: string;
    },
    isolatedPath: string | undefined
  ) => Software['inventory'];
  commitCompletedRunToDb: (runId: string, completedRun: BenchmarkRun, auditMessage: string) => void;
}

function runStartupArtifactMigrationAndAudit(
  isolatedArtifactsDir: string,
  storeFile: string,
  db: PersistentDatabaseState,
  dbManager: PersistentDatabaseManager,
  recoveredFromBackup: boolean
): ReturnType<typeof EncryptedArtifactStore.migrateLegacyPlaintextArtifacts> | null {
  let startupMigrationReport = null as ReturnType<
    typeof EncryptedArtifactStore.migrateLegacyPlaintextArtifacts
  > | null;
  try {
    startupMigrationReport =
      EncryptedArtifactStore.migrateLegacyPlaintextArtifacts(isolatedArtifactsDir);
  } catch (migrationErr) {
    console.error('[WinHood EncryptedStorage] Erro na migração automática de legado:', migrationErr);
  }
  if (recoveredFromBackup) {
    appendAuditLog(
      db,
      'DATABASE_RECOVERED_FROM_BACKUP',
      'STORAGE',
      storeFile,
      'Banco principal apresentou falha de integridade/checksum e foi restaurado automaticamente a partir de .bak.'
    );
    dbManager.writeAtomicChecksummed(storeFile, db);
  }
  if (startupMigrationReport && startupMigrationReport.migratedSlugs > 0) {
    appendAuditLog(
      db,
      'LEGACY_PLAINTEXT_ARTIFACTS_MIGRATED',
      'STORAGE_SECURITY',
      isolatedArtifactsDir,
      `Migração idempotente concluída: ${startupMigrationReport.migratedSlugs} repositório(s) criptografado(s) e ${startupMigrationReport.plaintextFilesRemovedTotal} arquivo(s) em texto plano removido(s) após verificação de descriptografia.`
    );
    dbManager.writeAtomicChecksummed(storeFile, db);
  }
  return startupMigrationReport;
}

function createWinHoodContextRateLimiters(options?: CreateWinHoodAppOptions) {
  const rateLimitWindowMs = options?.rateLimits?.windowMs ?? 60_000;
  return {
    ingestionRateLimiter: createInMemoryRateLimiter({
      bucketName: 'ingestion',
      windowMs: rateLimitWindowMs,
      maxRequests: options?.rateLimits?.ingestionMax ?? 30,
    }),
    analysisRateLimiter: createInMemoryRateLimiter({
      bucketName: 'analysis',
      windowMs: rateLimitWindowMs,
      maxRequests: options?.rateLimits?.analysisMax ?? 40,
    }),
    backupRateLimiter: createInMemoryRateLimiter({
      bucketName: 'backup',
      windowMs: rateLimitWindowMs,
      maxRequests: options?.rateLimits?.backupMax ?? 30,
    }),
  };
}

export function createWinHoodServerContext(
  app: express.Express,
  options?: CreateWinHoodAppOptions
): WinHoodServerContext {
  const deploymentMode = resolveDeploymentMode({
    deploymentMode: options?.deploymentMode,
    environment: options?.environment,
    host: options?.host,
  });
  const runtimeEnv = resolveRuntimeEnv({
    environment: options?.environment,
  });
  const remoteApiToken = (
    options?.remoteApiToken ??
    process.env.WINHOOD_REMOTE_API_TOKEN ??
    ''
  ).trim();
  if (deploymentMode === 'REMOTE_DEPLOYMENT' && remoteApiToken.length < 32) {
    throw new Error(
      'REMOTE_DEPLOYMENT_TOKEN_REQUIRED: Modo REMOTE_DEPLOYMENT exige WINHOOD_REMOTE_API_TOKEN com no mínimo 32 caracteres de alta entropia.'
    );
  }
  const remoteOperatorFingerprint = remoteApiToken
    ? computeSha256(remoteApiToken).slice(0, 12)
    : '';

  const dataDir = resolveWinHoodDataRoot(options?.dataDir);
  ensureWinHoodDirectories(dataDir);
  const isolatedArtifactsDir = path.join(dataDir, 'isolated_artifacts');
  const storeFile = path.join(dataDir, 'winhood_persistent_db.json');
  const dbManager = new PersistentDatabaseManager();
  const totpService = new OptionalTotpService(dataDir);
  const scannerJobOrchestrator = new ScannerJobOrchestrator({ dataDir });

  const trustProxyRaw =
    options?.trustProxy !== undefined ? options.trustProxy : process.env.WINHOOD_TRUST_PROXY;
  const trustProxyConfig = resolveTrustProxyConfig(trustProxyRaw);
  app.set('trust proxy', trustProxyConfig);
  const backupService = new ProjectBackupService(dataDir);
  const { ingestionRateLimiter, analysisRateLimiter, backupRateLimiter } =
    createWinHoodContextRateLimiters(options);
  app.disable('x-powered-by');
  const heavyUploadJsonParser = express.json({ limit: '50mb' });
  const defaultJsonParser = express.json({ limit: '2mb' });

  const loaded = loadDatabase(dataDir, dbManager);
  const db = loaded.state;
  runStartupArtifactMigrationAndAudit(
    isolatedArtifactsDir,
    storeFile,
    db,
    dbManager,
    loaded.recoveredFromBackup
  );

  const replaceDbState = (nextState: PersistentDatabaseState): void => {
    Object.assign(db, nextState);
  };

  let pendingSaveTimer: NodeJS.Timeout | null = null;
  let pendingSaveState: PersistentDatabaseState | null = null;
  const writeDatabaseAtomically = (state: PersistentDatabaseState): void => {
    ensureDirectories(dataDir, isolatedArtifactsDir);
    dbManager.writeAtomicChecksummed(storeFile, state);
  };
  const scheduleDatabaseSave = (state: PersistentDatabaseState, delayMs = 2000): void => {
    ensureDirectories(dataDir, isolatedArtifactsDir);
    pendingSaveState = state;
    if (pendingSaveTimer) {
      return;
    }
    pendingSaveTimer = setTimeout(() => {
      const targetState = pendingSaveState || state;
      pendingSaveTimer = null;
      pendingSaveState = null;
      try {
        writeDatabaseAtomically(targetState);
      } catch (persistErr) {
        console.error('[WinHood Persistence Error] Falha ao gravar banco atômico:', persistErr);
      }
    }, delayMs);
    pendingSaveTimer.unref();
  };
  const flushPendingDatabaseSave = (): void => {
    if (!pendingSaveTimer && !pendingSaveState) return;
    if (pendingSaveTimer) {
      clearTimeout(pendingSaveTimer);
      pendingSaveTimer = null;
    }
    const targetState = pendingSaveState || db;
    pendingSaveState = null;
    try {
      writeDatabaseAtomically(targetState);
    } catch (persistErr) {
      console.error('[WinHood Persistence Error] Falha no flush final do banco atômico:', persistErr);
    }
  };
  const saveDatabase = (state: PersistentDatabaseState, immediate = false): void => {
    ensureDirectories(dataDir, isolatedArtifactsDir);
    if (immediate) {
      if (pendingSaveTimer) {
        clearTimeout(pendingSaveTimer);
        pendingSaveTimer = null;
      }
      pendingSaveState = null;
      writeDatabaseAtomically(state);
      return;
    }
    pendingSaveState = state;
    if (pendingSaveTimer) {
      clearTimeout(pendingSaveTimer);
    }
    pendingSaveTimer = setTimeout(() => {
      const targetState = pendingSaveState || state;
      pendingSaveTimer = null;
      pendingSaveState = null;
      try {
        writeDatabaseAtomically(targetState);
      } catch (persistErr) {
        console.error('[WinHood Persistence Error] Falha ao gravar banco atômico:', persistErr);
      }
    }, 80);
    pendingSaveTimer.unref();
  };

  const lifecycleManager = new ExternalToolLifecycleManager();
  const toolCacheManager = new ToolCacheManager(dataDir);
  const sonarService = new MqrBridgeIntegrationService(lifecycleManager, toolCacheManager);
  const gitarAdapter = new GitarAdapter();
  const sonarWorker = new SonarAnalysisWorker(sonarService);
  const gitarWorker = new GitarReviewWorker(gitarAdapter);

  const buildDashboardPayload = (): Record<string, unknown> => {
    const totalProjects = db.projects.length;
    const totalSoftwares = db.softwares.length;
    const totalRuns = db.runs.length;
    const runningAnalyses = db.runs.filter((r) => r.status === 'RUNNING').length;
    const completedAnalyses = db.runs.filter(
      (r) => r.status === 'COMPLETED' || r.status === 'COMPLETED_WITH_WARNINGS'
    ).length;
    const failedAnalyses = db.runs.filter(
      (r) => r.status === 'FAILED' || r.status === 'INCOMPLETE'
    ).length;

    const latestRun = db.runs[0] || null;
    if (latestRun && latestRun.signedManifest) {
      enforceVerifiedQualityGateOnRun(latestRun);
    }
    const allFindings = latestRun ? latestRun.findings : [];
    const vulnerabilitiesCount = allFindings.filter((f) =>
      ['SAST', 'SCA', 'SECRETS', 'DAST', 'DATABASE'].includes(f.category)
    ).length;
    const codeQualityIssuesCount = allFindings.filter((f) =>
      ['CODE_QUALITY', 'ARCHITECTURE'].includes(f.category)
    ).length;

    const measuredPerfCards = latestRun
      ? latestRun.scoreCards.filter(
          (s) =>
            s.categoryScores?.performance !== null &&
            s.categoryDetails?.performance?.measurementState !== 'NOT_MEASURED'
        )
      : [];

    const avgPerformance =
      measuredPerfCards.length > 0
        ? Math.round(
            (measuredPerfCards.reduce((acc, s) => acc + s.groupedScores.performanceScore, 0) /
              measuredPerfCards.length) *
              100
          ) / 100
        : null;

    const avgQuality =
      latestRun && latestRun.scoreCards.length > 0
        ? Math.round(
            (latestRun.scoreCards.reduce((acc, s) => acc + s.groupedScores.qualityScore, 0) /
              latestRun.scoreCards.length) *
              100
          ) / 100
        : null;

    return {
      hasEvaluations: totalRuns > 0,
      kpis: {
        totalProjects,
        totalSoftwares,
        totalRuns,
        runningAnalyses,
        completedAnalyses,
        failedAnalyses,
        vulnerabilitiesCount,
        codeQualityIssuesCount,
        avgPerformance,
        avgQuality,
      },
      latestRun,
      recentRuns: db.runs.slice(0, 20),
      historicalRuns: db.runs.map((r) => ({
        id: r.id,
        projectName: r.projectName,
        profileName: r.profileName,
        completedAt: r.completedAt,
        status: r.status,
        scores: r.scoreCards.map((sc) => ({
          softwareId: sc.softwareId,
          softwareName: sc.softwareName,
          overallScore: sc.groupedScores.overallScore,
          securityScore: sc.groupedScores.securityScore,
          qualityScore: sc.groupedScores.qualityScore,
        })),
      })),
    };
  };

  const stripSoftwareHeavySource = (s: Software): Software => {
    const { sourceFilesContent: _omit, ...lightweight } = s;
    return lightweight;
  };

  const getRequestActor = (
    _req?: express.Request,
    _res?: express.Response
  ): OperatorActor => DEFAULT_LOCAL_OPERATOR;

  const isHostedPreviewRequest = (reqObj: express.Request | undefined): boolean => {
    if (!reqObj) return false;
    const forwardedHost = String(
      reqObj.headers['x-forwarded-host'] || reqObj.headers.host || ''
    ).toLowerCase();
    const referer = String(reqObj.headers.referer || '').toLowerCase();
    if (/(^|\.)run\.app(:\d+)?$/i.test(forwardedHost) || referer.includes('.run.app')) {
      return true;
    }
    const isLoopbackDirect =
      /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(forwardedHost) &&
      !reqObj.secure &&
      reqObj.headers['x-forwarded-proto'] !== 'https';
    if (
      isLoopbackDirect &&
      reqObj.headers['sec-fetch-site'] !== 'cross-site' &&
      reqObj.headers['sec-fetch-dest'] !== 'iframe'
    ) {
      return false;
    }
    return (
      Boolean(process.env.NG_ALLOWED_HOSTS) ||
      reqObj.headers['sec-fetch-site'] === 'cross-site' ||
      reqObj.headers['sec-fetch-dest'] === 'iframe'
    );
  };

  const isRequestHttps = (reqObj: express.Request | undefined, isHostedPreview: boolean): boolean => {
    if (isHostedPreview) return true;
    if (!reqObj) return process.env.NODE_ENV === 'production';
    if (reqObj.secure || reqObj.headers['x-forwarded-proto'] === 'https') return true;
    if (reqObj.headers.referer?.startsWith('https://')) return true;
    return process.env.NODE_ENV === 'production';
  };

  const resolveCookieSecurityContext = (res: express.Response) => {
    const reqObj = (res as unknown as { req?: express.Request }).req;
    const hostHeader = String(reqObj?.headers?.host || '');
    const isHostedPreview = isHostedPreviewRequest(reqObj);
    const isLoopbackHttp =
      !isHostedPreview &&
      /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(hostHeader) &&
      !reqObj?.secure &&
      reqObj?.headers['x-forwarded-proto'] !== 'https';
    const isHttps = !isLoopbackHttp && isRequestHttps(reqObj, isHostedPreview);
    const isCrossSiteIframe = isHttps && isHostedPreview;
    const sameSiteAttr = isCrossSiteIframe
      ? 'SameSite=None; Secure; Partitioned'
      : `SameSite=Strict${isHttps ? '; Secure' : ''}`;
    return { sameSiteAttr, isCrossSiteIframe, isHttps };
  };

  const setTotpUnlockCookies = (
    res: express.Response,
    unlockToken: string,
    csrfToken: string
  ) => {
    const { sameSiteAttr, isCrossSiteIframe } = resolveCookieSecurityContext(res);
    const maxAgeSec = Math.floor(OptionalTotpService.SESSION_TTL_MS / 1000);
    res.setHeader('Set-Cookie', [
      `winhood_totp_unlock=${encodeURIComponent(unlockToken)}; Path=/; HttpOnly; ${sameSiteAttr}; Max-Age=${maxAgeSec}`,
      `winhood_csrf=${encodeURIComponent(csrfToken)}; Path=/; ${sameSiteAttr}; Max-Age=${maxAgeSec}`,
    ]);
    res.setHeader('X-WinHood-CSRF-Token', csrfToken);
    if (isCrossSiteIframe) {
      res.setHeader('X-WinHood-Session-Token', unlockToken);
    }
    return { isCrossSiteIframe };
  };

  const clearTotpUnlockCookies = (res: express.Response) => {
    const { sameSiteAttr } = resolveCookieSecurityContext(res);
    res.setHeader('Set-Cookie', [
      `winhood_totp_unlock=; Path=/; HttpOnly; ${sameSiteAttr}; Max-Age=0`,
      `winhood_csrf=; Path=/; ${sameSiteAttr}; Max-Age=0`,
    ]);
  };

  const extractTotpUnlockTokenFromRequest = (
    req: express.Request
  ): {
    token: string | undefined;
    source: 'COOKIE' | 'BEARER' | null;
  } => {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.winhood_totp_unlock && cookies.winhood_totp_unlock.length >= 32) {
      return { token: cookies.winhood_totp_unlock, source: 'COOKIE' };
    }
    const headerSession =
      typeof req.headers['x-winhood-session'] === 'string'
        ? req.headers['x-winhood-session'].trim()
        : '';
    if (headerSession.length >= 32) {
      return { token: headerSession, source: 'BEARER' };
    }
    const authHeader =
      typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      const bearerTok = authHeader.slice(7).trim();
      if (bearerTok.length >= 32) {
        return { token: bearerTok, source: 'BEARER' };
      }
    }
    return { token: undefined, source: null };
  };

  const allowedOriginMap = buildAllowedOriginMap({
    deploymentMode,
    effectivePort: options?.port,
    envPort: process.env.PORT,
    winhoodPort: process.env.WINHOOD_PORT,
    allowedOriginsEnv: process.env.WINHOOD_ALLOWED_ORIGINS,
  });

  const registerAllowedLocalPort = (port: number): void => {
    if (deploymentMode !== 'LOCAL_WEB') return;
    const validPort = parseValidPortNumber(port);
    if (validPort === null) return;
    const localhostOrigin = `http://localhost:${validPort}`;
    const loopbackOrigin = `http://127.0.0.1:${validPort}`;
    allowedOriginMap.set(localhostOrigin, localhostOrigin);
    allowedOriginMap.set(loopbackOrigin, loopbackOrigin);
  };

  const resolveAllowedCorsOrigin = (origin: string): string | null => {
    if (!origin) return null;
    if (process.env.WINHOOD_RUNTIME_ENV === 'ELECTRON_DESKTOP') {
      const m = /^http:\/\/(127\.0\.0\.1|localhost):(\d{1,5})$/.exec(origin);
      if (!m) return null;
      const portNum = Number.parseInt(m[2], 10);
      if (portNum < 1 || portNum > 65535) return null;
      const safeHostLiteral = m[1] === '127.0.0.1' ? '127.0.0.1' : 'localhost';
      return `http://${safeHostLiteral}:${portNum}`;
    }
    return allowedOriginMap.get(origin) ?? null;
  };

  const remoteAuthFailureTracker = new RemoteAuthFailureTracker({
    maxTrackedIps: MAX_TRACKED_IPS,
  });

  const recordDeniedRemoteWrite = (
    res?: express.Response,
    req?: express.Request,
    scope?: string
  ): void => {
    const targetScope = scope || req?.path || 'mutation';
    appendAuditLog(
      db,
      'REMOTE_WRITE_DENIED',
      'SECURITY',
      targetScope,
      `Mutação bloqueada em REMOTE_DEPLOYMENT sem autenticação remota válida (${scope || 'write'}).`,
      null,
      {
        deploymentMode,
        origin: String(req?.headers?.origin || req?.ip || 'unknown'),
        operationType: req?.method || 'WRITE',
        outcome: 'DENIED',
        failureReason: 'REMOTE_WRITE_UNAUTHORIZED',
        integrityState: loaded.integrityStatus,
      }
    );
    saveDatabase(db);
    if (res && !res.headersSent) {
      res.status(403).json({
        error: 'REMOTE_WRITE_FORBIDDEN',
        code: 'REMOTE_WRITE_FORBIDDEN',
        message: 'Operação de escrita negada em modo REMOTE_DEPLOYMENT.',
      });
    }
  };

  const requireWritePermission = (
    res?: express.Response,
    req?: express.Request,
    scope?: string
  ): boolean => {
    if (deploymentMode !== 'REMOTE_DEPLOYMENT') {
      return true;
    }
    const whReq = req as WinHoodRequest | undefined;
    if (!whReq?.remoteAuthenticated) {
      recordDeniedRemoteWrite(res, req, scope);
      return false;
    }
    if (scope && req) {
      appendAuditLog(
        db,
        'REMOTE_WRITE_AUTHORIZED',
        'SECURITY',
        scope,
        `Mutação autorizada em ${req.method} ${req.path}`,
        whReq.winhoodActor || null,
        {
          deploymentMode,
          origin: String(req.headers.origin || req.ip || 'unknown'),
          operationType: req.method,
          outcome: 'SUCCESS',
          integrityState: loaded.integrityStatus,
        }
      );
    }
    return true;
  };

  const buildNewProjectRecord: WinHoodServerContext['buildNewProjectRecord'] = (params) => {
    const nowIso = new Date().toISOString();
    const resolvedTags =
      Array.isArray(params.domainTags) && params.domainTags.length > 0
        ? params.domainTags.map((t) => String(t).trim()).filter(Boolean)
        : params.category
          ? [params.category.trim(), 'multi-category', 'mqr-strict']
          : ['multi-category', 'devsecops', 'mqr-strict'];
    const resolvedCategory = (
      params.category ||
      resolvedTags[0] ||
      'Avaliação Multi-Categoria Transversal'
    ).trim();
    const resolvedEnabledCategories =
      Array.isArray(params.enabledCategories) && params.enabledCategories.length > 0
        ? params.enabledCategories
        : [...ALL_BENCHMARK_CATEGORIES];

    return {
      id: params.id || crypto.randomUUID(),
      name: params.name.trim(),
      category: resolvedCategory,
      domainTags: resolvedTags,
      defaultQualityProfileIds:
        Array.isArray(params.defaultQualityProfileIds) && params.defaultQualityProfileIds.length > 0
          ? params.defaultQualityProfileIds
          : ['sonar-way-ts-mqr-2026'],
      defaultQualityGateId: params.defaultQualityGateId || 'qg-sonar-way-mqr',
      enabledCategories: resolvedEnabledCategories,
      objective: params.objective.trim(),
      description: (params.description || params.defaultDescription || '').trim(),
      owner: (params.owner || params.actorName).trim(),
      createdAt: nowIso,
      updatedAt: nowIso,
      history: [
        {
          timestamp: nowIso,
          action: params.historyAction,
          actor: params.actorName,
          details: params.historyDetails(resolvedEnabledCategories.length),
        },
      ],
    };
  };

  const toInventorySnapshot: WinHoodServerContext['toInventorySnapshot'] = (inv, isolatedPath) => ({
    totalFiles: inv.totalFiles,
    eligibleFiles: inv.eligibleFiles,
    discoveredFilesCount: inv.discoveredFilesCount,
    receivedFilesCount: inv.receivedFilesCount,
    analyzedFilesCount: inv.analyzedFilesCount,
    ignoredFilesCount: inv.ignoredFilesCount,
    excludedFilesCount: inv.excludedFilesCount,
    unsupportedFilesCount: inv.unsupportedFilesCount,
    errorFilesCount: inv.errorFilesCount,
    partiallyProcessedFilesCount: inv.partiallyProcessedFilesCount,
    totalLinesOfCode: inv.totalLinesOfCode,
    totalSizeBytes: inv.totalSizeBytes,
    languageBreakdown: inv.languageBreakdown,
    frameworks: inv.frameworks,
    dependenciesIdentified: inv.dependenciesIdentified,
    files: inv.files,
    isolatedStoragePath: isolatedPath || inv.isolatedStoragePath || '',
    verifiedIntegrity: inv.verifiedIntegrity,
  });

  const commitCompletedRunToDb = (
    runId: string,
    completedRun: BenchmarkRun,
    auditMessage: string
  ): void => {
    const targetIdx = db.runs.findIndex((r) => r.id === runId);
    if (targetIdx === -1) return;
    const prevRecords = db.runs[targetIdx]?.executionRecords || [];
    if (prevRecords.length > 0) {
      const seenIds = new Set((completedRun.executionRecords || []).map((rec) => rec.id));
      completedRun.executionRecords = [
        ...prevRecords.filter((rec) => !seenIds.has(rec.id)),
        ...(completedRun.executionRecords || []),
      ];
    }
    db.runs[targetIdx] = completedRun;
    db.telemetry.workerExecutionsCount += completedRun.toolExecutions.length;
    appendAuditLog(db, 'BENCHMARK_RUN_EXECUTED', 'BENCHMARK_RUN', completedRun.id, auditMessage);
    saveDatabase(db, true);
  };

  const pendingRunTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const cancelledRunIds = new Set<string>();

  return {
    db,
    replaceDbState,
    dataDir,
    isolatedArtifactsDir,
    storeFile,
    loaded,
    deploymentMode,
    runtimeEnv,
    trustProxyConfig,
    remoteApiToken,
    remoteOperatorFingerprint,
    dbManager,
    totpService,
    scannerJobOrchestrator,
    backupService,
    ingestionRateLimiter,
    analysisRateLimiter,
    backupRateLimiter,
    heavyUploadJsonParser,
    defaultJsonParser,
    lifecycleManager,
    toolCacheManager,
    sonarService,
    gitarAdapter,
    sonarWorker,
    gitarWorker,
    remoteAuthFailureTracker,
    pendingRunTimers,
    cancelledRunIds,
    saveDatabase,
    scheduleDatabaseSave,
    flushPendingDatabaseSave,
    buildDashboardPayload,
    stripSoftwareHeavySource,
    getRequestActor,
    isHostedPreviewRequest,
    setTotpUnlockCookies,
    clearTotpUnlockCookies,
    extractTotpUnlockTokenFromRequest,
    registerAllowedLocalPort,
    resolveAllowedCorsOrigin,
    requireWritePermission,
    buildNewProjectRecord,
    toInventorySnapshot,
    commitCompletedRunToDb,
  };
}

function handleRemoteDeploymentAuth(
  req: express.Request,
  res: express.Response,
  whReq: WinHoodRequest,
  ctx: WinHoodServerContext,
  clientIp: string,
  requestOriginLabel: string
): boolean {
  const reqPath = req.path;
  const publicRemotePaths = new Set(['/health', '/openapi.json']);
  if (publicRemotePaths.has(reqPath)) {
    return true;
  }
  const lockState = ctx.remoteAuthFailureTracker.isLocked(clientIp);
  if (lockState.locked) {
    res.setHeader('Retry-After', String(lockState.retryAfterSeconds));
    appendAuditLog(
      ctx.db,
      'REMOTE_AUTH_LOCKED',
      'SECURITY',
      reqPath,
      `Tentativa remota bloqueada por brute-force lockout em ${req.method} ${reqPath}`,
      null,
      {
        deploymentMode: ctx.deploymentMode,
        origin: requestOriginLabel,
        operationType: req.method,
        outcome: 'DENIED',
        failureReason: 'BRUTE_FORCE_LOCKOUT',
        integrityState: ctx.loaded.integrityStatus,
      }
    );
    appendSecurityAuthAuditJsonl(ctx.dataDir, {
      timestamp: new Date().toISOString(),
      action: 'REMOTE_AUTH_LOCKED',
      method: req.method,
      path: reqPath,
      origin: requestOriginLabel,
      deploymentMode: ctx.deploymentMode,
      failureReason: 'BRUTE_FORCE_LOCKOUT',
      integrityState: ctx.loaded.integrityStatus,
    });
    ctx.scheduleDatabaseSave(ctx.db, 2000);
    res.status(429).json({
      error: 'REMOTE_AUTH_LOCKED',
      code: 'REMOTE_AUTH_LOCKED',
      retryAfterSeconds: lockState.retryAfterSeconds,
      message: `Acesso remoto temporariamente bloqueado após falhas repetidas. Tente novamente em ${lockState.retryAfterSeconds}s.`,
    });
    return false;
  }

  const authHeader = String(req.headers.authorization || '').trim();
  const bearerToken = authHeader.toLowerCase().startsWith('bearer ')
    ? authHeader.slice(7).trim()
    : '';
  if (!constantTimeTokenMatch(bearerToken, ctx.remoteApiToken)) {
    ctx.remoteAuthFailureTracker.recordFailure(clientIp);
    const failureReason = bearerToken ? 'INVALID_REMOTE_TOKEN' : 'MISSING_REMOTE_TOKEN';
    appendAuditLog(
      ctx.db,
      'REMOTE_AUTH_DENIED',
      'SECURITY',
      reqPath,
      `Acesso remoto rejeitado em ${req.method} ${reqPath} (token ausente ou inválido).`,
      null,
      {
        deploymentMode: ctx.deploymentMode,
        origin: requestOriginLabel,
        operationType: req.method,
        outcome: 'DENIED',
        failureReason,
        integrityState: ctx.loaded.integrityStatus,
      }
    );
    appendSecurityAuthAuditJsonl(ctx.dataDir, {
      timestamp: new Date().toISOString(),
      action: 'REMOTE_AUTH_DENIED',
      method: req.method,
      path: reqPath,
      origin: requestOriginLabel,
      deploymentMode: ctx.deploymentMode,
      failureReason,
      integrityState: ctx.loaded.integrityStatus,
    });
    ctx.scheduleDatabaseSave(ctx.db, 2000);
    res.status(401).json({
      error: 'REMOTE_AUTH_REQUIRED',
      code: 'REMOTE_AUTH_REQUIRED',
      message:
        'Modo REMOTE_DEPLOYMENT exige autenticação Bearer válida (WINHOOD_REMOTE_API_TOKEN).',
    });
    return false;
  }

  ctx.remoteAuthFailureTracker.clear(clientIp);
  whReq.winhoodActor = {
    id: `remote-operator:${ctx.remoteOperatorFingerprint}`,
    name: `Operador Remoto (${ctx.remoteOperatorFingerprint})`,
    email: 'remote@winhood.local',
    role: 'REMOTE_OPERATOR',
  };
  whReq.remoteAuthenticated = true;
  return true;
}

function handleOptionalTotpGate(
  req: express.Request,
  res: express.Response,
  ctx: WinHoodServerContext
): boolean {
  if (!ctx.totpService.isEnabled()) {
    return true;
  }
  const publicWhenTotpEnabled = new Set([
    '/health',
    '/openapi.json',
    '/totp/status',
    '/totp/verify',
    '/security/totp/status',
    '/security/totp/verify',
  ]);
  if (publicWhenTotpEnabled.has(req.path)) {
    return true;
  }
  const extracted = ctx.extractTotpUnlockTokenFromRequest(req);
  if (!ctx.totpService.isRequestUnlocked(extracted.token)) {
    res.status(401).json({
      error: 'TOTP_LOCKED',
      code: 'TOTP_LOCKED',
      totpEnabled: true,
      unlocked: false,
      message:
        'Sessão bloqueada pela proteção opcional 2FA (TOTP). Informe o código de 6 dígitos ou código de recuperação para desbloquear.',
    });
    return false;
  }
  if (
    extracted.source === 'COOKIE' &&
    ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase())
  ) {
    const providedCsrf = String(
      req.headers['x-csrf-token'] || req.headers['x-winhood-csrf'] || ''
    ).trim();
    if (!ctx.totpService.validateCsrfToken(extracted.token, providedCsrf)) {
      res.status(403).json({
        error: 'CSRF_INVALID',
        code: 'CSRF_INVALID',
        message: 'Token CSRF ausente ou inválido na requisição mutável com TOTP ativo.',
      });
      return false;
    }
  }
  return true;
}

export function attachWinHoodCoreMiddlewares(
  app: express.Express,
  ctx: WinHoodServerContext
): void {
  app.use((req, res, next) => {
    if (HEAVY_JSON_UPLOAD_PATHS.has(req.path)) {
      return next();
    }
    return ctx.defaultJsonParser(req, res, next);
  });
  app.use(express.urlencoded({ extended: true, limit: '2mb' }));

  app.use((req, res, next) => {
    const isHostedPreviewIframe = ctx.isHostedPreviewRequest(req);
    const isDevViteMode =
      process.env.NODE_ENV !== 'production' &&
      process.env.WINHOOD_RUNTIME_ENV !== 'ELECTRON_DESKTOP';

    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (!isHostedPreviewIframe) {
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    }
    res.setHeader('Referrer-Policy', 'no-referrer');
    const frameAncestorsDirective = isHostedPreviewIframe
      ? "frame-ancestors 'self' https://*.google.com https://*.googleusercontent.com"
      : "frame-ancestors 'self'";
    const scriptSrcDirective = isDevViteMode
      ? "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
      : "script-src 'self'";
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; ${scriptSrcDirective}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob: https://avatars.githubusercontent.com; font-src 'self' data: https://fonts.gstatic.com; connect-src 'self' ws: wss: https://api.github.com https://github.com https://sonarcloud.io https://api.osv.dev; ${frameAncestorsDirective}; object-src 'none'; base-uri 'self'`
    );
    next();
  });

  app.use('/api', (req, res, next) => {
    const whReq = req as WinHoodRequest;
    const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    const canonicalCorsOrigin = ctx.resolveAllowedCorsOrigin(rawOrigin);
    if (canonicalCorsOrigin) {
      res.setHeader('Access-Control-Allow-Origin', canonicalCorsOrigin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, Authorization, x-csrf-token, x-winhood-session'
      );
      res.setHeader(
        'Access-Control-Expose-Headers',
        'X-WinHood-Session-Token, X-WinHood-CSRF-Token'
      );
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader('Vary', 'Origin');
    }
    if (req.method === 'OPTIONS') {
      if (rawOrigin && !canonicalCorsOrigin) {
        return res.status(403).json({ error: 'ORIGIN_NOT_ALLOWED' });
      }
      return res.status(204).end();
    }

    const start = performance.now();
    ctx.db.telemetry.totalApiRequests += 1;
    res.on('finish', () => {
      const duration = performance.now() - start;
      ctx.db.telemetry.avgResponseTimeMs =
        Math.round((ctx.db.telemetry.avgResponseTimeMs * 0.85 + duration * 0.15) * 10) / 10;
      if (res.statusCode >= 400) {
        ctx.db.telemetry.failedRequests += 1;
      }
    });

    const clientIp = String(req.ip || req.socket?.remoteAddress || 'unknown');
    const requestOriginLabel = rawOrigin || clientIp;

    whReq.winhoodActor = DEFAULT_LOCAL_OPERATOR;
    whReq.deploymentMode = ctx.deploymentMode;

    if (
      ctx.deploymentMode === 'REMOTE_DEPLOYMENT' &&
      !handleRemoteDeploymentAuth(req, res, whReq, ctx, clientIp, requestOriginLabel)
    ) {
      return;
    }

    if (!handleOptionalTotpGate(req, res, ctx)) {
      return;
    }

    return next();
  });
}

export function attachWinHoodApiFallbacks(app: express.Express): void {
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'ENDPOINT_NOT_FOUND' });
  });
  app.use(
    '/api',
    (
      err: { type?: string; status?: number; message?: string } | Error | undefined,
      _req: express.Request,
      res: express.Response,
      _next: express.NextFunction
    ) => {
      const typedErr = err as { type?: string; status?: number; message?: string } | undefined;
      if (typedErr?.type === 'entity.too.large' || typedErr?.status === 413) {
        return res.status(413).json({
          error: 'PAYLOAD_TOO_LARGE',
          message: 'Payload excede o limite máximo permitido para este endpoint.',
        });
      }
      if (err instanceof SyntaxError && (err as { status?: number }).status === 400) {
        return res.status(400).json({
          error: 'INVALID_JSON_PAYLOAD',
          message: 'Corpo JSON malformado.',
        });
      }
      return res.status(typedErr?.status || 500).json({
        error: 'INTERNAL_API_ERROR',
        message: typedErr?.message || 'Erro interno no servidor WinHood.',
      });
    }
  );
}
