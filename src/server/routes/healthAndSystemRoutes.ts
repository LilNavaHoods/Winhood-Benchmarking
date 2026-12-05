import fs from 'node:fs';
import type express from 'express';
import type { AppEnvironment, Project } from '../../types/benchmark';
import { buildTechnicalInventory } from '../../engine/staticAnalyzer';
import {
  KEESAFE_OPEN_FILES,
  VAULTCORE_INTERNAL_FILES,
} from '../../engine/realSampleRepositories';
import { ToolResourceMonitor, type HostHardwareBenchmarkResult } from '../../services/tools/ToolResourceMonitor';
import { getHardwareProfile, updateHardwareProfile } from '../../engine/workerPool';
import { PersistentDatabaseManager } from '../../storage/PersistentDatabaseManager';
import {
  appendAuditLog,
  createInitialRealWorkspaceState,
  writeIsolatedArtifactsToDisk,
  type WinHoodServerContext,
} from '../serverContext';

function ensureDemoProject(projects: Project[]): Project {
  let demoProject = projects.find((p) => p.id === 'demo-project-passwords');
  if (!demoProject) {
    const nowIso = new Date().toISOString();
    demoProject = {
      id: 'demo-project-passwords',
      name: '[DEMO] Gerenciadores de Senhas & Cofres Criptográficos',
      category: 'Security & Cryptography',
      objective: 'Demonstração de avaliação comparativa A/B e auditoria individual com fixtures controladas.',
      description: 'Projeto demonstrativo oficial contendo fixtures VaultCore e KeeSafe.',
      owner: 'Equipe Demo WinHood',
      createdAt: nowIso,
      updatedAt: nowIso,
      history: [
        {
          timestamp: nowIso,
          action: 'PROJECT_CREATED',
          actor: 'Demo Seeder',
          details: 'Projeto de demonstração instanciado em modo DEMO.',
        },
      ],
    };
    projects.unshift(demoProject);
  }
  return demoProject;
}

function seedDemoSoftwaresIfNeeded(
  ctx: WinHoodServerContext,
  demoProjectId: string
): void {
  const { db, isolatedArtifactsDir } = ctx;
  const nowIso = new Date().toISOString();

  if (!db.softwares.some((s) => s.id === 'sw-vaultcore-internal')) {
    const vcFilesCount = Object.keys(VAULTCORE_INTERNAL_FILES).length;
    const vcPath = writeIsolatedArtifactsToDisk('sw-vaultcore-internal', VAULTCORE_INTERNAL_FILES, isolatedArtifactsDir);
    const vcInventory = buildTechnicalInventory(VAULTCORE_INTERNAL_FILES, vcPath);
    db.softwares.push({
      id: 'sw-vaultcore-internal',
      projectId: demoProjectId,
      name: 'VaultCore Pro (Demo Fixture)',
      vendor: 'Internal Security Labs (Demo)',
      description: 'Fixture demonstrativo de cofre de senhas corporativo.',
      category: 'Gerenciadores de Senhas & Criptografia',
      version: '2.4.1-demo',
      languages: Object.keys(vcInventory.languageBreakdown),
      architecture: 'Monólito Node.js + SQLite',
      operatingSystem: 'Windows / Linux',
      distributionModel: 'On-Premise',
      licenseType: 'Proprietária (Demo)',
      officialUrl: 'https://demo.winhood.local/vaultcore',
      repositoryUrl: 'local://fixtures/vaultcore',
      repoUrl: 'local://fixtures/vaultcore',
      documentationUrl: 'https://demo.winhood.local/vaultcore/docs',
      owner: 'Equipe Demo WinHood',
      notes: 'Fixture DEMO_FIXTURE excluído de rankings de produção.',
      sourceType: 'LOCAL_UPLOAD',
      gitProvider: 'LOCAL_UPLOAD',
      commitHash: vcInventory.packageSha256.slice(0, 12),
      packageSha256: vcInventory.packageSha256,
      dataOrigin: 'DEMO_FIXTURE',
      executionMode: 'DEMONSTRATION',
      sourceHash: vcInventory.packageSha256,
      sourceFilesContent: VAULTCORE_INTERNAL_FILES,
      inventory: {
        ...vcInventory,
        isolatedStoragePath: vcPath,
        primaryLanguage: 'TypeScript',
        category: 'Gerenciadores de Senhas & Criptografia',
      },
      sourceManifest: {
        discoveredFilesCount: vcFilesCount,
        ingestedFilesCount: vcFilesCount,
        analyzedFilesCount: vcFilesCount,
        excludedFilesCount: 0,
        failedFilesCount: 0,
        totalBytes: vcInventory.totalSizeBytes,
        provenanceEvidence: 'Arquivo fixture embutido marcado como DEMO_FIXTURE.',
      },
      verifiedSha256: vcInventory.packageSha256,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  }

  if (!db.softwares.some((s) => s.id === 'sw-keesafe-open')) {
    const ksFilesCount = Object.keys(KEESAFE_OPEN_FILES).length;
    const ksPath = writeIsolatedArtifactsToDisk('sw-keesafe-open', KEESAFE_OPEN_FILES, isolatedArtifactsDir);
    const ksInventory = buildTechnicalInventory(KEESAFE_OPEN_FILES, ksPath);
    db.softwares.push({
      id: 'sw-keesafe-open',
      projectId: demoProjectId,
      name: 'KeeSafe OpenVault (Demo Fixture)',
      vendor: 'Open Community Foundation (Demo)',
      description: 'Fixture demonstrativo de cofre open-source KDBX.',
      category: 'Gerenciadores de Senhas & Criptografia',
      version: '3.1.0-demo',
      languages: Object.keys(ksInventory.languageBreakdown),
      architecture: 'Clean Architecture Modular',
      operatingSystem: 'Cross-platform',
      distributionModel: 'Open Source',
      licenseType: 'GPL-3.0 (Demo)',
      officialUrl: 'https://demo.winhood.local/keesafe',
      repositoryUrl: 'local://fixtures/keesafe',
      repoUrl: 'local://fixtures/keesafe',
      documentationUrl: 'https://demo.winhood.local/keesafe/docs',
      owner: 'Equipe Demo WinHood',
      notes: 'Fixture DEMO_FIXTURE excluído de rankings de produção.',
      sourceType: 'LOCAL_UPLOAD',
      gitProvider: 'LOCAL_UPLOAD',
      commitHash: ksInventory.packageSha256.slice(0, 12),
      packageSha256: ksInventory.packageSha256,
      dataOrigin: 'DEMO_FIXTURE',
      executionMode: 'DEMONSTRATION',
      sourceHash: ksInventory.packageSha256,
      sourceFilesContent: KEESAFE_OPEN_FILES,
      inventory: {
        ...ksInventory,
        isolatedStoragePath: ksPath,
        primaryLanguage: 'TypeScript',
        category: 'Gerenciadores de Senhas & Criptografia',
      },
      sourceManifest: {
        discoveredFilesCount: ksFilesCount,
        ingestedFilesCount: ksFilesCount,
        analyzedFilesCount: ksFilesCount,
        excludedFilesCount: 0,
        failedFilesCount: 0,
        totalBytes: ksInventory.totalSizeBytes,
        provenanceEvidence: 'Arquivo fixture embutido marcado como DEMO_FIXTURE.',
      },
      verifiedSha256: ksInventory.packageSha256,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  }
}

export function registerHealthAndSystemRoutes(
  app: express.Express,
  ctx: WinHoodServerContext
): void {
  const {
    db,
    replaceDbState,
    dataDir,
    isolatedArtifactsDir,
    storeFile,
    loaded,
    deploymentMode,
    runtimeEnv,
    trustProxyConfig,
    dbManager,
    totpService,
    lifecycleManager,
    toolCacheManager,
    saveDatabase,
    buildDashboardPayload,
    stripSoftwareHeavySource,
    getRequestActor,
    extractTotpUnlockTokenFromRequest,
    requireWritePermission,
  } = ctx;

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ONLINE',
      healthStatus: 'HEALTHY',
      ready: true,
      deploymentMode,
      runtimeEnv,
      accessMode:
        deploymentMode === 'REMOTE_DEPLOYMENT'
          ? 'REMOTE_TOKEN_PROTECTED'
          : 'UNRESTRICTED_LOCAL',
      totpEnabled: totpService.isEnabled(),
      trustProxyEnabled: trustProxyConfig !== false,
      pid: process.pid,
      service: 'WinHood Software Benchmark & Quality Analyzer API',
      timestamp: new Date().toISOString(),
      dataDir: deploymentMode === 'REMOTE_DEPLOYMENT' ? '[RESTRICTED_IN_REMOTE_MODE]' : dataDir,
      storageEngine: PersistentDatabaseManager.STORAGE_KIND,
      schemaVersion: PersistentDatabaseManager.SCHEMA_VERSION,
      storageIntegrity: loaded.integrityStatus,
      storeFileExists: fs.existsSync(storeFile),
      projectsCount: db.projects.length,
      softwaresCount: db.softwares.length,
      runsCount: db.runs.length,
    });
  });

  app.get('/api/observability', (_req, res) => {
    res.json({
      telemetry: db.telemetry,
      adapters: db.adapters,
      isolatedSandboxPath: isolatedArtifactsDir,
      storageEngine: PersistentDatabaseManager.STORAGE_KIND,
      schemaVersion: PersistentDatabaseManager.SCHEMA_VERSION,
      databaseSizeBytes: fs.existsSync(storeFile) ? fs.statSync(storeFile).size : 0,
      evidenceRecordsCount: db.runs.reduce((acc, r) => acc + r.evidenceChain.length, 0),
      auditLogsCount: db.auditLogs.length,
    });
  });

  app.post('/api/system/reset-empty', (req, res) => {
    if (!requireWritePermission(res, req, 'system:reset')) return;
    db.projects = [];
    db.softwares = [];
    db.runs = [];
    appendAuditLog(
      db,
      'WORKSPACE_CLEARED_TO_EMPTY_STATE',
      'SYSTEM',
      'global',
      'Banco de dados limpo para verificação do estado inicial sem avaliações.',
      getRequestActor(req, res)
    );
    saveDatabase(db, true);
    res.json({ ok: true, message: 'Estado inicial vazio ativado.' });
  });

  app.post('/api/system/seed-real-workspace', (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    try {
      const nextState = createInitialRealWorkspaceState(dataDir, dbManager);
      replaceDbState(nextState);
      appendAuditLog(
        db,
        'WORKSPACE_SEEDED_REAL',
        'SYSTEM',
        'global',
        'Workspace real (VaultCore Internal v2.5.0 vs KeeSafe Open v2.56.0) recarregado, cifrado em AES-256-GCM e analisado.',
        getRequestActor(req, res)
      );
      saveDatabase(db, true);
      const storageEncryption = dbManager.inspectEncryptionAtRest(storeFile);
      res.json({
        ok: true,
        message:
          'Workspace real (VaultCore Internal v2.5.0 vs KeeSafe Open v2.56.0) recarregado, cifrado em AES-256-GCM e analisado.',
        projectCount: db.projects.length,
        softwareCount: db.softwares.length,
        latestRunId: db.runs[0]?.id || null,
        storageEncryption,
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Falha ao construir e analisar o workspace real A/B.';
      res.status(500).json({
        ok: false,
        error: 'SEED_WORKSPACE_FAILED',
        message: msg,
      });
    }
  });

  app.get('/api/system/hardware-profile', (_req, res) => {
    res.json(getHardwareProfile());
  });

  app.post('/api/system/hardware-profile', (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const profile = updateHardwareProfile(req.body);
    appendAuditLog(
      db,
      'HARDWARE_PROFILE_UPDATED',
      'SYSTEM',
      'hardware',
      `Perfil de hardware atualizado: Modo ${profile.performanceMode}, ${profile.activeThreadsLimit} threads ativas, limite ${profile.memoryLimitMb}MB RAM.`,
      getRequestActor(req, res)
    );
    saveDatabase(db);
    res.json(profile);
  });

  app.get('/api/bootstrap', (req, res) => {
    const extracted = extractTotpUnlockTokenFromRequest(req);
    res.json({
      deploymentMode,
      runtimeEnv,
      accessMode:
        deploymentMode === 'REMOTE_DEPLOYMENT'
          ? 'REMOTE_TOKEN_PROTECTED'
          : 'UNRESTRICTED_LOCAL',
      totp: totpService.getStatus(extracted.token),
      dashboard: buildDashboardPayload(),
      projects: db.projects,
      softwares: db.softwares.map(stripSoftwareHeavySource),
      profiles: db.profiles,
      adapters: db.adapters,
      auditLogs: db.auditLogs.slice(0, 50),
    });
  });

  app.get('/api/dashboard', (_req, res) => {
    res.json(buildDashboardPayload());
  });

  app.get('/api/environment', (_req, res) => {
    res.json({
      environmentMode: db.environmentMode,
      isProduction: db.environmentMode === 'PRODUCTION',
      isDemo: db.environmentMode === 'DEMO',
      isTest: db.environmentMode === 'TEST',
      rules: {
        noSyntheticData: db.environmentMode === 'PRODUCTION',
        syntheticFixturesAllowed: db.environmentMode === 'DEMO',
        isolatedTestMode: db.environmentMode === 'TEST',
      },
    });
  });

  app.post('/api/environment/switch', (req, res) => {
    if (!requireWritePermission(res, req, 'system:reset')) return;
    const { mode } = req.body as { mode: AppEnvironment };
    if (!['PRODUCTION', 'DEMO', 'TEST'].includes(mode)) {
      return res.status(400).json({ error: 'Modo inválido. Escolha PRODUCTION, DEMO ou TEST.' });
    }
    db.environmentMode = mode;
    appendAuditLog(db, 'ENVIRONMENT_SWITCHED', 'SYSTEM', mode, `Ambiente alterado para ${mode}`);
    saveDatabase(db);
    return res.json({ ok: true, environmentMode: db.environmentMode });
  });

  app.post('/api/demo/seed', (req, res) => {
    if (!requireWritePermission(res, req, 'system:reset')) return;
    if (db.environmentMode !== 'DEMO') {
      return res.status(403).json({
        error:
          'Dados demonstrativos (fixtures) só podem ser gerados no ambiente DEMO. Alterne o ambiente para DEMO antes de carregar exemplos.',
      });
    }

    const demoProject = ensureDemoProject(db.projects);
    seedDemoSoftwaresIfNeeded(ctx, demoProject.id);

    saveDatabase(db);
    return res.json({
      ok: true,
      projectId: demoProject.id,
      message: 'Dados de demonstração carregados com sucesso no ambiente DEMO.',
    });
  });

  app.get('/api/optimization/metrics', (_req, res) => {
    const cacheStats = toolCacheManager.getCacheStats();
    const report = ToolResourceMonitor.buildOptimizationReport(
      dataDir,
      cacheStats.sizeKb,
      lifecycleManager.isLocalServerRunning()
    );
    db.toolsDb.optimization_report = report;
    res.json({
      optimizationReport: report,
      cacheStats,
      hostResources: ToolResourceMonitor.inspectHostResources(),
    });
  });

  let latestHardwareBenchmark: HostHardwareBenchmarkResult | null = null;

  app.get('/api/hardware-benchmark/latest', (_req, res) => {
    if (!latestHardwareBenchmark) {
      latestHardwareBenchmark = ToolResourceMonitor.runHostHardwareBenchmark();
    }
    res.json({
      benchmark: latestHardwareBenchmark,
      hostResources: ToolResourceMonitor.inspectHostResources(),
      hardwareProfile: getHardwareProfile(),
    });
  });

  app.post('/api/hardware-benchmark/run', (req, res) => {
    if (!requireWritePermission(res, req, 'tests:run')) return;
    const result = ToolResourceMonitor.runHostHardwareBenchmark();
    latestHardwareBenchmark = result;
    appendAuditLog(
      db,
      'HARDWARE_BENCHMARK_EXECUTED',
      'HARDWARE_BENCHMARK',
      result.benchmarkId,
      `Benchmark de Hardware & Storage executado: Score ${result.overallHostScore}/100 (Tier ${result.tier}) | SHA-256: ${result.verificationSha256.slice(0, 16)}...`,
      getRequestActor(req, res)
    );
    saveDatabase(db);
    res.json({
      benchmark: result,
      hostResources: ToolResourceMonitor.inspectHostResources(),
      hardwareProfile: getHardwareProfile(),
    });
  });

  app.post('/api/hardware-benchmark/attach-to-run', (req, res) => {
    if (!requireWritePermission(res, req, 'runs:execute')) return;
    const { runId, compositeScore, tier, displaySummary, verificationHash } = req.body as {
      runId?: string;
      compositeScore?: number;
      tier?: string;
      displaySummary?: string;
      verificationHash?: string;
    };
    const targetRun = db.runs.find((r) => r.id === runId) || db.runs[0];
    if (!targetRun) {
      return res
        .status(404)
        .json({ error: 'Execução de benchmark não encontrada para vincular snapshot de hardware.' });
    }
    appendAuditLog(
      db,
      'HARDWARE_SNAPSHOT_ATTACHED',
      'BENCHMARK_RUN',
      targetRun.id,
      `Snapshot Hardware & Display vinculado à execução ${targetRun.id}: Score ${compositeScore ?? 0}/100 (Tier ${tier || 'A'}) — ${displaySummary || 'Display Telemetry'} [SHA-256: ${(verificationHash || '').slice(0, 16)}]`,
      getRequestActor(req, res)
    );
    saveDatabase(db);
    return res.json({
      attached: true,
      runId: targetRun.id,
      attachedAt: new Date().toISOString(),
    });
  });
}
