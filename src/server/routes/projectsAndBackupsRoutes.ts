import crypto from 'node:crypto';
import path from 'node:path';
import type express from 'express';
import type {
  BenchmarkCategoryKey,
  DataOrigin,
  FileInventoryItem,
  Project,
  Software,
} from '../../types/benchmark';
import { ALL_BENCHMARK_CATEGORIES } from '../../engine/scoringEngine';
import {
  buildTechnicalInventory,
  sanitizeUploadedFilesMap,
  validateSourceUploadSecurity,
} from '../../engine/staticAnalyzer';
import {
  KEESAFE_OPEN_FILES,
  VAULTCORE_INTERNAL_FILES,
} from '../../engine/realSampleRepositories';
import { SsrfGuard } from '../../execution/SsrfGuard';
import { SbomGenerator } from '../../analyzers/sca/SbomGenerator';
import { ScaCorrelator } from '../../analyzers/sca/ScaCorrelator';
import {
  extractZipBufferToFilesMap,
  hasExplicitPathTraversalOrSymlinkAttempt,
} from '../zipExtractor';
import {
  SAFE_BRANCH_REGEX,
  SAFE_REPO_REGEX,
  appendAuditLog,
  fetchWithTimeoutAndNoRedirect,
  writeIsolatedArtifactsToDisk,
  type WinHoodServerContext,
} from '../serverContext';

function formatErrorMsg(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}

interface GitHubApiRepoSearchItem {
  id: number;
  name: string;
  full_name: string;
  owner?: { login?: string; avatar_url?: string };
  description?: string;
  html_url: string;
  clone_url: string;
  stargazers_count: number;
  forks_count: number;
  open_issues_count: number;
  language?: string;
  topics?: string[];
  license?: { spdx_id?: string; name?: string };
  default_branch?: string;
  updated_at?: string;
}

const CURATED_GITHUB_REPOSITORIES = [
  {
    id: 11223344,
    name: 'keepassxc',
    fullName: 'keepassxreboot/keepassxc',
    owner: 'keepassxreboot',
    ownerAvatarUrl: 'https://avatars.githubusercontent.com/u/23565074?v=4',
    description:
      'KeePassXC is a modern, secure, and open-source password manager with cross-platform desktop UI.',
    htmlUrl: 'https://github.com/keepassxreboot/keepassxc',
    cloneUrl: 'https://github.com/keepassxreboot/keepassxc.git',
    stars: 23150,
    forks: 2180,
    openIssues: 520,
    language: 'C++',
    topics: ['password-manager', 'security', 'cryptography', 'keepass', 'desktop'],
    license: 'GPL-3.0',
    defaultBranch: 'develop',
    updatedAt: new Date().toISOString(),
  },
  {
    id: 22334455,
    name: 'server',
    fullName: 'bitwarden/server',
    owner: 'bitwarden',
    ownerAvatarUrl: 'https://avatars.githubusercontent.com/u/17887714?v=4',
    description:
      'Bitwarden infrastructure backend written in C# (.NET Core) with secure vault APIs.',
    htmlUrl: 'https://github.com/bitwarden/server',
    cloneUrl: 'https://github.com/bitwarden/server.git',
    stars: 16900,
    forks: 1850,
    openIssues: 210,
    language: 'C#',
    topics: ['bitwarden', 'c-sharp', 'security', 'vault', 'crypto'],
    license: 'GPL-3.0',
    defaultBranch: 'master',
    updatedAt: new Date().toISOString(),
  },
  {
    id: 33445566,
    name: 'vault',
    fullName: 'hashicorp/vault',
    owner: 'hashicorp',
    ownerAvatarUrl: 'https://avatars.githubusercontent.com/u/761456?v=4',
    description:
      'A tool for secrets management, encryption as a service, and privileged access management.',
    htmlUrl: 'https://github.com/hashicorp/vault',
    cloneUrl: 'https://github.com/hashicorp/vault.git',
    stars: 31200,
    forks: 4100,
    openIssues: 890,
    language: 'Go',
    topics: ['security', 'secrets', 'vault', 'encryption', 'zero-trust'],
    license: 'BSL-1.1',
    defaultBranch: 'main',
    updatedAt: new Date().toISOString(),
  },
  {
    id: 44556677,
    name: 'gitleaks',
    fullName: 'gitleaks/gitleaks',
    owner: 'gitleaks',
    ownerAvatarUrl: 'https://avatars.githubusercontent.com/u/37021115?v=4',
    description:
      'Protect and discover secrets & keys in code using high-entropy regex patterns and AST scanning.',
    htmlUrl: 'https://github.com/gitleaks/gitleaks',
    cloneUrl: 'https://github.com/gitleaks/gitleaks.git',
    stars: 18400,
    forks: 1420,
    openIssues: 180,
    language: 'Go',
    topics: ['secrets', 'security', 'sast', 'devsecops', 'git'],
    license: 'MIT',
    defaultBranch: 'master',
    updatedAt: new Date().toISOString(),
  },
  {
    id: 55667788,
    name: 'trivy',
    fullName: 'aquasecurity/trivy',
    owner: 'aquasecurity',
    ownerAvatarUrl: 'https://avatars.githubusercontent.com/u/12781474?v=4',
    description:
      'Comprehensive security scanner for containers, filesystems, Git repos, SBOM and IaC configurations.',
    htmlUrl: 'https://github.com/aquasecurity/trivy',
    cloneUrl: 'https://github.com/aquasecurity/trivy.git',
    stars: 26500,
    forks: 2300,
    openIssues: 340,
    language: 'Go',
    topics: ['vulnerability-scanner', 'containers', 'sbom', 'security', 'iac'],
    license: 'Apache-2.0',
    defaultBranch: 'main',
    updatedAt: new Date().toISOString(),
  },
  {
    id: 66778899,
    name: 'juice-shop',
    fullName: 'juice-shop/juice-shop',
    owner: 'juice-shop',
    ownerAvatarUrl: 'https://avatars.githubusercontent.com/u/10189914?v=4',
    description:
      'OWASP Juice Shop: Probably the most modern and sophisticated insecure web application.',
    htmlUrl: 'https://github.com/juice-shop/juice-shop',
    cloneUrl: 'https://github.com/juice-shop/juice-shop.git',
    stars: 12100,
    forks: 7300,
    openIssues: 45,
    language: 'TypeScript',
    topics: ['owasp', 'security', 'vulnerabilities', 'juice-shop', 'nodejs'],
    license: 'MIT',
    defaultBranch: 'master',
    updatedAt: new Date().toISOString(),
  },
];

const GITHUB_IMPORT_ELIGIBLE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.py',
  '.sql',
  '.json',
  '.cs',
  '.java',
  '.go',
  '.rs',
  '.md',
  '.yml',
  '.yaml',
  '.toml',
]);

function isEligibleGitHubTreeItem(item: { path: string; type: string; size?: number }): boolean {
  if (item.type !== 'blob' || !item.path) return false;
  const ext = path.extname(item.path).toLowerCase();
  if (!GITHUB_IMPORT_ELIGIBLE_EXTS.has(ext)) return false;
  const segments = item.path.split('/').filter(Boolean);
  if (segments.length === 0 || segments.length > 20) return false;
  if (
    item.path.includes('..') ||
    item.path.startsWith('/') ||
    item.path.includes('node_modules/') ||
    item.path.includes('dist/') ||
    item.path.includes('vendor/') ||
    item.path.includes('.git/')
  ) {
    return false;
  }
  return item.size === undefined || item.size < 500_000;
}

async function fetchGitHubBranchCommitSha(
  encodedOwner: string,
  encodedRepo: string,
  encodedBranchPath: string
): Promise<{ sha: string; rateLimited: boolean }> {
  const commitUrl = new URL(
    `/repos/${encodedOwner}/${encodedRepo}/commits/${encodedBranchPath}`,
    'https://api.github.com'
  );
  if (commitUrl.origin !== 'https://api.github.com') {
    throw new Error('Origem de API inválida');
  }
  const commitSsrf = await SsrfGuard.validateUrl({
    targetUrl: commitUrl.toString(),
    allowExplicitLoopback: false,
  });
  if (!commitSsrf.allowed) {
    throw new Error(commitSsrf.reason || 'SSRF_BLOCKED');
  }

  const commitRes = await fetchWithTimeoutAndNoRedirect(
    commitUrl.toString(),
    {
      headers: {
        'User-Agent': 'WinHood-Security-Analyzer',
        Accept: 'application/vnd.github.v3+json',
      },
    },
    5000
  );
  if (commitRes.status === 403) {
    return { sha: '', rateLimited: true };
  }
  if (commitRes.ok) {
    const commitData = (await commitRes.json()) as { sha?: string };
    const candidateSha = (commitData.sha || '').trim();
    if (/^[a-fA-F0-9]{7,40}$/.test(candidateSha)) {
      return { sha: candidateSha, rateLimited: false };
    }
  }
  return { sha: '', rateLimited: false };
}

async function fetchGitHubTreeAndFiles(params: {
  encodedOwner: string;
  encodedRepo: string;
  encodedBranchPath: string;
}): Promise<{
  filesMap: Record<string, string>;
  realCommitSha: string;
  treeSha: string;
  totalDiscovered: number;
  failedCount: number;
  rateLimited: boolean;
}> {
  const filesMap: Record<string, string> = {};
  let realCommitSha = '';
  let treeSha = '';
  let totalDiscovered = 0;
  let failedCount = 0;
  let rateLimited = false;

  try {
    const commitInfo = await fetchGitHubBranchCommitSha(
      params.encodedOwner,
      params.encodedRepo,
      params.encodedBranchPath
    );
    realCommitSha = commitInfo.sha;
    if (commitInfo.rateLimited) {
      rateLimited = true;
    }

    const encodedTreeRef = realCommitSha
      ? encodeURIComponent(realCommitSha)
      : params.encodedBranchPath;
    const treeUrl = new URL(
      `/repos/${params.encodedOwner}/${params.encodedRepo}/git/trees/${encodedTreeRef}?recursive=1`,
      'https://api.github.com'
    );
    if (treeUrl.origin !== 'https://api.github.com') {
      throw new Error('Origem de API inválida');
    }
    const treeSsrf = await SsrfGuard.validateUrl({
      targetUrl: treeUrl.toString(),
      allowExplicitLoopback: false,
    });
    if (!treeSsrf.allowed) {
      throw new Error(treeSsrf.reason || 'SSRF_BLOCKED');
    }

    const treeRes = await fetchWithTimeoutAndNoRedirect(
      treeUrl.toString(),
      {
        headers: {
          'User-Agent': 'WinHood-Security-Analyzer',
          Accept: 'application/vnd.github.v3+json',
        },
      },
      5000
    );

    if (treeRes.status === 403) {
      rateLimited = true;
    } else if (treeRes.ok) {
      const treeData = (await treeRes.json()) as {
        sha?: string;
        tree?: Array<{ path: string; type: string; size?: number }>;
      };
      treeSha = treeData.sha || realCommitSha;
      const allBlobs = (treeData.tree || []).filter((item) => item.type === 'blob' && item.path);
      totalDiscovered = allBlobs.length;
      const eligibleTreeItems = allBlobs.filter(isEligibleGitHubTreeItem).slice(0, 100);

      if (eligibleTreeItems.length > 0) {
        const rawSsrf = await SsrfGuard.validateUrl({
          targetUrl: 'https://raw.githubusercontent.com',
          allowExplicitLoopback: false,
        });
        if (!rawSsrf.allowed) {
          throw new Error(rawSsrf.reason || 'SSRF_BLOCKED');
        }

        const fetchedFiles = await Promise.all(
          eligibleTreeItems.map(async (item) => {
            try {
              const safePathSegments = item.path
                .split('/')
                .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..')
                .map((seg) => encodeURIComponent(seg))
                .join('/');
              const rawUrl = new URL(
                `/${params.encodedOwner}/${params.encodedRepo}/${encodedTreeRef}/${safePathSegments}`,
                'https://raw.githubusercontent.com'
              );
              if (rawUrl.origin !== 'https://raw.githubusercontent.com') {
                return null;
              }
              const rawRes = await fetchWithTimeoutAndNoRedirect(
                rawUrl.toString(),
                { headers: { 'User-Agent': 'WinHood-Security-Analyzer' } },
                5000
              );
              if (rawRes.ok) {
                const text = await rawRes.text();
                if (Buffer.byteLength(text, 'utf8') > 500_000) {
                  return null;
                }
                return { path: item.path, content: text };
              }
            } catch {
              failedCount += 1;
            }
            return null;
          })
        );

        let cumulativeBytes = 0;
        const maxCumulativeBytes = 8 * 1024 * 1024;
        for (const f of fetchedFiles) {
          if (f && f.content && f.content.trim().length > 0) {
            const byteLen = Buffer.byteLength(f.content, 'utf8');
            if (cumulativeBytes + byteLen > maxCumulativeBytes) {
              break;
            }
            filesMap[f.path] = f.content;
            cumulativeBytes += byteLen;
          }
        }
      }
    }
  } catch {
    // Handled by empty filesMap check in caller
  }

  return {
    filesMap,
    realCommitSha,
    treeSha,
    totalDiscovered,
    failedCount,
    rateLimited,
  };
}

function extractPackageJsonVersion(filesMap: Record<string, string>, explicitVersion?: string): string {
  const trimmed = (explicitVersion || '').trim();
  if (trimmed) return trimmed;
  if (filesMap['package.json']) {
    try {
      const pkg = JSON.parse(filesMap['package.json']) as { version?: unknown };
      if (pkg.version) return String(pkg.version);
    } catch {
      // Ignore malformed optional package.json
    }
  }
  return 'NOT_DECLARED';
}

function validateAndSanitizeUploadedSourceMap(
  rawFilesMap: Record<string, string>
):
  | { ok: true; filesMap: Record<string, string> }
  | {
      ok: false;
      status: number;
      payload: Record<string, unknown>;
    } {
  if (hasExplicitPathTraversalOrSymlinkAttempt(rawFilesMap)) {
    const strictSecurity = validateSourceUploadSecurity(rawFilesMap);
    return {
      ok: false,
      status: 400,
      payload: {
        error: 'UPLOAD_SECURITY_VIOLATION',
        message: `Upload bloqueado pela validação de segurança: ${strictSecurity.violations.join(' ')}`,
        violations: strictSecurity.violations,
        rejectedFiles: strictSecurity.rejectedFiles,
      },
    };
  }

  const { sanitizedMap: filesMap, skippedFiles } = sanitizeUploadedFilesMap(rawFilesMap);
  if (Object.keys(filesMap).length === 0) {
    return {
      ok: false,
      status: 400,
      payload: {
        error: 'NO_ELIGIBLE_SOURCE_FILES',
        message: `Nenhum arquivo de código-fonte ou manifesto elegível foi encontrado após filtrar ${skippedFiles.length} arquivo(s) ignorados (node_modules, binários ou imagens).`,
        skippedFiles,
      },
    };
  }

  const uploadSecurity = validateSourceUploadSecurity(filesMap);
  if (!uploadSecurity.valid) {
    return {
      ok: false,
      status: 400,
      payload: {
        error: 'UPLOAD_SECURITY_VIOLATION',
        message: `Upload bloqueado pela validação de segurança: ${uploadSecurity.violations.join(' ')}`,
        violations: uploadSecurity.violations,
        rejectedFiles: uploadSecurity.rejectedFiles,
      },
    };
  }

  return { ok: true, filesMap };
}

function ensureStandalonePortfolioProject(
  projects: Project[],
  actorName: string
): string {
  let defaultPortfolio =
    projects.find((p) => p.id === 'proj-standalone-portfolio') || projects[0];
  if (!defaultPortfolio) {
    const nowIso = new Date().toISOString();
    defaultPortfolio = {
      id: 'proj-standalone-portfolio',
      name: 'Portfólio Independente de Softwares',
      category: 'Avaliação Multi-Categoria Transversal',
      domainTags: ['multi-category', 'standalone', 'mqr-strict'],
      defaultQualityProfileIds: ['sonar-way-ts-mqr-2026'],
      defaultQualityGateId: 'qg-sonar-way-mqr',
      enabledCategories: [...ALL_BENCHMARK_CATEGORIES],
      objective: 'Portfólio automático para avaliação e comparação independente de softwares.',
      description:
        'Criado automaticamente para permitir cadastro e avaliação de softwares sem projeto prévio.',
      owner: actorName,
      createdAt: nowIso,
      updatedAt: nowIso,
      history: [
        {
          timestamp: nowIso,
          action: 'PROJECT_AUTO_CREATED',
          actor: actorName,
          details: 'Portfólio padrão instanciado automaticamente.',
        },
      ],
    };
    projects.unshift(defaultPortfolio);
  }
  return defaultPortfolio.id;
}

function resolveSoftwareSourceStates(
  hasSource: boolean,
  origin: DataOrigin,
  inv: ReturnType<typeof buildTechnicalInventory>,
  sourceType?: Software['sourceType']
): {
  sourceIngestionState: Software['sourceIngestionState'];
  sourceAvailability: Software['sourceAvailability'];
} {
  if (!hasSource) {
    const isPublicDocs = sourceType === 'PUBLIC_DOCUMENTATION_ONLY';
    return {
      sourceIngestionState: isPublicDocs ? 'PUBLIC_DOCUMENTATION_ONLY' : 'METADATA_ONLY',
      sourceAvailability: isPublicDocs ? 'PUBLIC_DOCUMENTATION_ONLY' : 'CLOSED_SOURCE',
    };
  }
  const sourceIngestionState: Software['sourceIngestionState'] =
    origin === 'DEMO_FIXTURE'
      ? 'DEMO_FIXTURE'
      : inv.eligibleFiles > 0
        ? 'SOURCE_VALIDATED'
        : 'SOURCE_PARTIAL';
  const sourceAvailability: Software['sourceAvailability'] =
    inv.eligibleFiles === inv.totalFiles ? 'FULL_SOURCE' : 'PARTIAL_SOURCE';
  return { sourceIngestionState, sourceAvailability };
}

function buildDirectRegistrationSourceManifest(params: {
  swId: string;
  body: Partial<Software>;
  hasSource: boolean;
  commit: string;
  nowIso: string;
  inv: ReturnType<typeof buildTechnicalInventory>;
}): Software['sourceManifest'] {
  const { swId, body, hasSource, commit, nowIso, inv } = params;
  return {
    softwareId: swId,
    sourceType: body.sourceType || 'LOCAL_AUTHORIZED',
    sourceUrl: body.repositoryUrl || body.officialUrl || 'local://manual-entry',
    branch: 'MAIN',
    commitSha: commit,
    treeSha: hasSource ? inv.packageSha256.slice(0, 20) : 'NOT_APPLICABLE',
    artifactSha256: inv.packageSha256,
    importedAt: nowIso,
    importStatus: hasSource ? 'COMPLETE' : 'SOURCE_MISSING',
    ingestionState: hasSource ? 'SOURCE_VALIDATED' : 'METADATA_ONLY',
    sourceAvailability: hasSource ? 'FULL_SOURCE' : 'CLOSED_SOURCE',
    filesDiscovered: hasSource ? inv.discoveredFilesCount : 0,
    filesReceived: hasSource ? inv.receivedFilesCount : 0,
    filesAnalyzed: inv.analyzedFilesCount,
    filesExcluded: inv.excludedFilesCount,
    filesFailed: inv.errorFilesCount,
    unsupportedFiles: inv.unsupportedFilesCount,
    sourceProvider: 'Cadastro Direto',
    authenticationMode: 'MANUAL',
    provenanceEvidence: hasSource
      ? `Ingestão validada de ${inv.totalFiles} arquivos com hash SHA-256 ${inv.packageSha256}.`
      : 'Cadastro apenas de metadados. Código-fonte não fornecido (METADATA_ONLY / SOURCE_MISSING).',
    failureReasons: hasSource ? [] : ['Nenhum arquivo de código-fonte fornecido no cadastro.'],
  };
}

function resolveSoftwareTextDefaults(body: Partial<Software>, actorName: string) {
  return {
    name: (body.name || '').trim(),
    vendor: (body.vendor || '').trim(),
    description: (body.description || '').trim(),
    version: (body.version || 'NOT_DECLARED').trim(),
    architecture: (body.architecture || 'Modular Service Architecture').trim(),
    operatingSystem: (body.operatingSystem || 'Windows 11 / Linux').trim(),
    distributionModel: (body.distributionModel || 'On-Premise / Container').trim(),
    licenseType: (body.licenseType || 'Proprietária / Comercial').trim(),
    officialUrl: (body.officialUrl || '').trim(),
    repositoryUrl: (body.repositoryUrl || '').trim(),
    documentationUrl: (body.documentationUrl || '').trim(),
    owner: (body.owner || actorName).trim(),
    notes: (body.notes || '').trim(),
  };
}

function buildRegisteredSoftwareRecord(params: {
  body: Partial<Software> & {
    templatePreset?: 'VAULTCORE' | 'KEESAFE' | 'CUSTOM_FILES';
    customFilesMap?: Record<string, string>;
  };
  resolvedProjectId: string;
  hasSource: boolean;
  origin: DataOrigin;
  filesMap: Record<string, string>;
  isolatedPath: string;
  inv: ReturnType<typeof buildTechnicalInventory>;
  actorName: string;
  toInventorySnapshot: WinHoodServerContext['toInventorySnapshot'];
}): Software {
  const { body, resolvedProjectId, hasSource, origin, filesMap, isolatedPath, inv, actorName, toInventorySnapshot } =
    params;
  const swId = `sw-${crypto.randomUUID().slice(0, 8)}`;
  const customCommit = body.commitHash?.trim() || '';
  const commit = customCommit || (hasSource ? `PKG_${inv.packageSha256.slice(0, 16)}` : 'NOT_DECLARED');

  const resolvedDomainTags =
    Array.isArray(body.domainTags) && body.domainTags.length > 0
      ? body.domainTags.map((t) => String(t).trim()).filter(Boolean)
      : [
          body.category ? body.category.trim() : 'multi-category',
          ...Object.keys(inv.languageBreakdown).map((l) => l.toLowerCase()),
        ];

  const { sourceIngestionState, sourceAvailability } = resolveSoftwareSourceStates(
    hasSource,
    origin,
    inv,
    body.sourceType
  );
  const textDefaults = resolveSoftwareTextDefaults(body, actorName);
  const nowIso = new Date().toISOString();

  return {
    id: swId,
    projectId: resolvedProjectId,
    ...textDefaults,
    category: (body.category || resolvedDomainTags[0] || 'Aplicação Multi-Domínio').trim(),
    domainTags: resolvedDomainTags,
    functionalDomain: body.functionalDomain,
    sourceIngestionState,
    sourceAvailability,
    defaultQualityProfileIds:
      Array.isArray(body.defaultQualityProfileIds) && body.defaultQualityProfileIds.length > 0
        ? body.defaultQualityProfileIds
        : ['sonar-way-ts-mqr-2026'],
    defaultQualityGateId: body.defaultQualityGateId || 'qg-sonar-way-mqr',
    enabledCategories:
      Array.isArray(body.enabledCategories) && body.enabledCategories.length > 0
        ? body.enabledCategories
        : [...ALL_BENCHMARK_CATEGORIES],
    languages: Object.keys(inv.languageBreakdown),
    sourceType: body.sourceType || 'LOCAL_AUTHORIZED',
    commitHash: commit,
    packageSha256: inv.packageSha256,
    createdAt: nowIso,
    dataOrigin: origin,
    sourceManifest: buildDirectRegistrationSourceManifest({
      swId,
      body,
      hasSource,
      commit,
      nowIso,
      inv,
    }),
    inventory: toInventorySnapshot(inv, isolatedPath),
    sourceFilesContent: hasSource ? filesMap : undefined,
  };
}

export function registerProjectsAndBackupsRoutes(
  app: express.Express,
  ctx: WinHoodServerContext
): void {
  const {
    db,
    isolatedArtifactsDir,
    backupService,
    ingestionRateLimiter,
    backupRateLimiter,
    heavyUploadJsonParser,
    saveDatabase,
    stripSoftwareHeavySource,
    getRequestActor,
    requireWritePermission,
    buildNewProjectRecord,
    toInventorySnapshot,
  } = ctx;

  app.get('/api/projects', (_req, res) => {
    res.json({ projects: db.projects });
  });

  app.post('/api/projects', (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const {
      name,
      category,
      domainTags,
      defaultQualityProfileIds,
      defaultQualityGateId,
      enabledCategories,
      objective,
      description,
      owner,
    } = req.body as Partial<Project>;
    if (!name || !name.trim() || !objective || !objective.trim()) {
      return res.status(400).json({
        error: 'Campos obrigatórios ausentes: Nome e Objetivo do projeto são exigidos.',
      });
    }
    const actor = getRequestActor(req, res);
    const project = buildNewProjectRecord({
      name,
      category,
      domainTags,
      defaultQualityProfileIds,
      defaultQualityGateId,
      enabledCategories,
      objective,
      description,
      owner,
      actorName: actor.name,
      historyAction: 'PROJECT_CREATED',
      historyDetails: (count) =>
        `Projeto "${name.trim()}" registrado com UUID v4 (${count}/12 categorias habilitadas).`,
    });
    db.projects.unshift(project);
    appendAuditLog(db, 'PROJECT_CREATED', 'PROJECT', project.id, `Projeto "${project.name}" criado.`, actor);
    saveDatabase(db);
    return res.status(201).json({ project });
  });

  app.put('/api/projects/:id', (req, res) => {
    if (!requireWritePermission(res, req)) return;
    const proj = db.projects.find((p) => p.id === req.params.id);
    if (!proj) {
      return res.status(404).json({ error: 'Projeto não encontrado.' });
    }
    const {
      name,
      category,
      domainTags,
      defaultQualityProfileIds,
      defaultQualityGateId,
      enabledCategories,
      objective,
      description,
      owner,
    } = req.body as Partial<Project>;
    if (!name || !name.trim()) {
      return res.status(400).json({ error: 'O nome do projeto não pode ser vazio.' });
    }
    const nowIso = new Date().toISOString();
    proj.name = name.trim();
    if (category !== undefined) proj.category = category.trim() || proj.category;
    if (Array.isArray(domainTags)) {
      proj.domainTags = domainTags.map((t) => String(t).trim()).filter(Boolean);
    }
    if (Array.isArray(defaultQualityProfileIds)) {
      proj.defaultQualityProfileIds = defaultQualityProfileIds;
    }
    if (defaultQualityGateId) proj.defaultQualityGateId = defaultQualityGateId;
    if (Array.isArray(enabledCategories) && enabledCategories.length > 0) {
      proj.enabledCategories = enabledCategories;
    }
    if (objective) proj.objective = objective.trim();
    if (description !== undefined) proj.description = description.trim();
    if (owner) proj.owner = owner.trim();
    proj.updatedAt = nowIso;
    proj.history.unshift({
      timestamp: nowIso,
      action: 'PROJECT_UPDATED',
      actor: getRequestActor(req, res).name,
      details: `Metadados e escopo multi-categoria do projeto atualizados.`,
    });
    appendAuditLog(db, 'PROJECT_UPDATED', 'PROJECT', proj.id, `Projeto "${proj.name}" editado.`);
    saveDatabase(db);
    return res.json({ project: proj });
  });

  app.delete('/api/projects/:id', (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const idx = db.projects.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: 'Projeto não encontrado.' });
    }
    const removed = db.projects.splice(idx, 1)[0];
    db.softwares = db.softwares.filter((s) => s.projectId !== removed.id);
    db.runs = db.runs.filter((r) => r.projectId !== removed.id);
    appendAuditLog(
      db,
      'PROJECT_DELETED',
      'PROJECT',
      removed.id,
      `Projeto "${removed.name}" e seus artefatos vinculados foram removidos.`
    );
    saveDatabase(db);
    return res.json({ ok: true, deletedId: removed.id });
  });

  app.get('/api/projects/backups', (req, res) => {
    if (!requireWritePermission(res, req, 'read:all')) return;
    try {
      const backups = backupService.listBackups();
      return res.json({ backups });
    } catch (err: unknown) {
      return res.status(500).json({ error: formatErrorMsg(err, 'Falha ao listar backups.') });
    }
  });

  app.post('/api/projects/:id/backup', backupRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const project = db.projects.find((p) => p.id === req.params.id);
    if (!project) {
      return res.status(404).json({ error: 'Projeto não encontrado.' });
    }
    const softwares = db.softwares.filter((s) => s.projectId === project.id);
    try {
      const manifest = backupService.createBackup(project, softwares);
      appendAuditLog(
        db,
        'PROJECT_BACKED_UP',
        'PROJECT',
        project.id,
        `Backup físico criado para o projeto "${project.name}" (ID: ${manifest.backupId}).`,
        getRequestActor(req, res)
      );
      saveDatabase(db);
      return res.status(201).json({ manifest });
    } catch (err: unknown) {
      return res.status(500).json({ error: formatErrorMsg(err, 'Falha ao criar backup do projeto.') });
    }
  });

  app.post('/api/projects/backups/:backupId/verify', (req, res) => {
    if (!requireWritePermission(res, req, 'audit:read')) return;
    try {
      const verification = backupService.verifyBackup(req.params.backupId);
      return res.json(verification);
    } catch (err: unknown) {
      const msg = formatErrorMsg(err, 'Falha ao verificar integridade do backup.');
      const status =
        msg.startsWith('INVALID_BACKUP_ID') || msg.startsWith('PATH_TRAVERSAL_BLOCKED')
          ? 400
          : 500;
      return res.status(status).json({ error: msg });
    }
  });

  app.post('/api/projects/backups/:backupId/restore', backupRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    try {
      const { restoredProject, restoredSoftwares } = backupService.restoreBackup(req.params.backupId);
      db.projects.push(restoredProject);
      db.softwares.push(...restoredSoftwares);
      appendAuditLog(
        db,
        'PROJECT_RESTORED_FROM_BACKUP',
        'PROJECT',
        restoredProject.id,
        `Projeto restaurado a partir do backup ID ${req.params.backupId} como "${restoredProject.name}".`,
        getRequestActor(req, res)
      );
      saveDatabase(db);
      return res.status(201).json({ project: restoredProject, softwares: restoredSoftwares });
    } catch (err: unknown) {
      return res.status(400).json({ error: formatErrorMsg(err, 'Falha ao restaurar backup.') });
    }
  });

  app.delete('/api/projects/backups/:backupId', (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    try {
      const deleted = backupService.deleteBackup(req.params.backupId);
      if (!deleted) {
        return res.status(404).json({ error: 'Backup não encontrado.' });
      }
      appendAuditLog(
        db,
        'PROJECT_BACKUP_DELETED',
        'PROJECT',
        req.params.backupId,
        `Backup ID ${req.params.backupId} foi excluído.`,
        getRequestActor(req, res)
      );
      saveDatabase(db);
      return res.json({ ok: true, backupId: req.params.backupId });
    } catch (err: unknown) {
      const msg = formatErrorMsg(err, 'Falha ao excluir backup.');
      const status =
        msg.startsWith('INVALID_BACKUP_ID') || msg.startsWith('PATH_TRAVERSAL_BLOCKED')
          ? 400
          : 500;
      return res.status(status).json({ error: msg });
    }
  });

  app.post('/api/projects/extract-zip', heavyUploadJsonParser, (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const { zipBase64 } = (req.body || {}) as { zipBase64?: string };
    if (!zipBase64 || typeof zipBase64 !== 'string') {
      return res.status(400).json({
        error: 'INVALID_BASE64_PAYLOAD',
        message: 'Pacote .zip em base64 ausente ou inválido.',
      });
    }
    const compactB64 = zipBase64.replace(/\s+/g, '');
    if (
      compactB64.length === 0 ||
      compactB64.length % 4 !== 0 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(compactB64)
    ) {
      return res.status(400).json({
        error: 'INVALID_BASE64_PAYLOAD',
        message: 'Conteúdo Base64 inválido ou corrompido.',
      });
    }
    try {
      const zipBuffer = Buffer.from(compactB64, 'base64');
      if (zipBuffer.length < 22 || zipBuffer.length > 40 * 1024 * 1024) {
        return res.status(400).json({
          error: 'ZIP_SIZE_INVALID',
          message: 'Tamanho do arquivo .zip inválido ou acima do limite (40MB).',
        });
      }
      const isZipSignature =
        zipBuffer[0] === 0x50 &&
        zipBuffer[1] === 0x4b &&
        ((zipBuffer[2] === 0x03 && zipBuffer[3] === 0x04) ||
          (zipBuffer[2] === 0x05 && zipBuffer[3] === 0x06));
      if (!isZipSignature) {
        return res.status(400).json({
          error: 'ZIP_EXTRACTION_FAILED',
          message: 'Assinatura binária de arquivo ZIP inválida ou corrompida.',
        });
      }
      const { filesMap: extractedMap, skippedCount } = extractZipBufferToFilesMap(zipBuffer);
      return res.json({
        filesMap: extractedMap,
        skippedCount,
        extractedCount: Object.keys(extractedMap).length,
      });
    } catch (err: unknown) {
      const msg = formatErrorMsg(err, 'Não foi possível extrair os arquivos do pacote .zip.');
      const errorCode = msg.startsWith('ZIP_BOMB_BLOCKED')
        ? 'ZIP_BOMB_BLOCKED'
        : msg.startsWith('ZIP_PATH_TRAVERSAL_BLOCKED')
          ? 'ZIP_PATH_TRAVERSAL_BLOCKED'
          : 'ZIP_EXTRACTION_FAILED';
      return res.status(400).json({
        error: errorCode,
        message: msg,
      });
    }
  });

  app.post('/api/projects/upload', ingestionRateLimiter, heavyUploadJsonParser, (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const body = req.body as {
      name?: string;
      category?: string;
      domainTags?: string[];
      defaultQualityProfileIds?: string[];
      defaultQualityGateId?: string;
      enabledCategories?: BenchmarkCategoryKey[];
      objective?: string;
      description?: string;
      owner?: string;
      softwareName?: string;
      softwareVendor?: string;
      softwareVersion?: string;
      filesMap?: Record<string, string>;
    };

    if (!body.name || !body.name.trim() || !body.objective || !body.objective.trim()) {
      return res.status(400).json({
        error: 'Nome do Projeto e Objetivo são obrigatórios para upload.',
      });
    }

    if (!body.filesMap || typeof body.filesMap !== 'object' || Object.keys(body.filesMap).length === 0) {
      return res.status(400).json({
        error: 'SOURCE_REQUIRED',
        message: 'Nenhum arquivo enviado. É obrigatório fornecer os arquivos reais do projeto para upload.',
      });
    }

    const sanitizedResult = validateAndSanitizeUploadedSourceMap(body.filesMap);
    if (!sanitizedResult.ok) {
      return res.status(sanitizedResult.status).json(sanitizedResult.payload);
    }
    const { filesMap } = sanitizedResult;

    const projectId = crypto.randomUUID();
    const actor = getRequestActor(req, res);
    const project = buildNewProjectRecord({
      id: projectId,
      name: body.name,
      category: body.category,
      domainTags: body.domainTags,
      defaultQualityProfileIds: body.defaultQualityProfileIds,
      defaultQualityGateId: body.defaultQualityGateId,
      enabledCategories: body.enabledCategories,
      objective: body.objective,
      description: body.description,
      defaultDescription:
        'Projeto importado via upload de artefatos com escopo transversal nas 12 categorias.',
      owner: body.owner,
      actorName: actor.name,
      historyAction: 'PROJECT_UPLOADED',
      historyDetails: (count) =>
        `Projeto "${body.name!.trim()}" criado através de upload de código-fonte (${count}/12 categorias habilitadas).`,
    });

    db.projects.unshift(project);
    appendAuditLog(
      db,
      'PROJECT_UPLOADED',
      'PROJECT',
      project.id,
      `Projeto "${project.name}" criado via upload com UUID ${project.id}.`,
      actor
    );

    const swName = (body.softwareName || body.name).trim();
    const swVendor = (body.softwareVendor || body.owner || 'Upload Local').trim();
    const swVersion = extractPackageJsonVersion(filesMap, body.softwareVersion);

    const slug = `${swName.toLowerCase().replace(/[^a-z0-9]+/g, '_')}_${Date.now()}`;
    const isolatedPath = writeIsolatedArtifactsToDisk(slug, filesMap, isolatedArtifactsDir);
    const inv = buildTechnicalInventory(filesMap, isolatedPath);
    const swId = `sw-${crypto.randomUUID().slice(0, 8)}`;

    const createdSoftware: Software = {
      id: swId,
      projectId: project.id,
      name: swName,
      vendor: swVendor,
      description: `Software ingerido a partir de upload (${inv.totalFiles} arquivos, ${inv.totalLinesOfCode} linhas de código).`,
      category: project.category,
      domainTags: project.domainTags,
      defaultQualityProfileIds: project.defaultQualityProfileIds,
      defaultQualityGateId: project.defaultQualityGateId,
      enabledCategories: project.enabledCategories,
      version: swVersion,
      languages: Object.keys(inv.languageBreakdown),
      architecture: 'Arquitetura Importada via Upload',
      operatingSystem: 'Windows 11 / Linux',
      distributionModel: 'Pacote Ingerido Localmente',
      licenseType: 'Proprietária / Inspecionada',
      officialUrl: '',
      repositoryUrl: '',
      documentationUrl: '',
      owner: (body.owner || actor.name).trim(),
      notes: `Pacote ingerido com hash SHA-256: ${inv.packageSha256}`,
      sourceType: 'LOCAL_AUTHORIZED',
      commitHash: `LOCAL_PACKAGE_${inv.packageSha256.slice(0, 16)}`,
      packageSha256: inv.packageSha256,
      createdAt: project.createdAt,
      dataOrigin: 'USER_SOURCE',
      sourceManifest: {
        softwareId: swId,
        sourceType: 'LOCAL_UPLOAD',
        sourceUrl: 'local://workspace/upload',
        branch: 'LOCAL',
        commitSha: 'NOT_APPLICABLE',
        treeSha: 'NOT_APPLICABLE',
        artifactSha256: inv.packageSha256,
        importedAt: project.createdAt,
        importStatus: 'COMPLETE',
        filesDiscovered: Object.keys(filesMap).length,
        filesReceived: Object.keys(filesMap).length,
        filesAnalyzed: inv.eligibleFiles,
        filesExcluded: Object.keys(filesMap).length - inv.eligibleFiles,
        filesFailed: 0,
        unsupportedFiles: 0,
        sourceProvider: 'Upload Local Direto',
        authenticationMode: 'USER_AUTHORIZED',
        provenanceEvidence: `Upload de ${inv.totalFiles} arquivos com SHA-256 ${inv.packageSha256}.`,
      },
      inventory: {
        totalFiles: inv.totalFiles,
        eligibleFiles: inv.eligibleFiles,
        totalLinesOfCode: inv.totalLinesOfCode,
        totalSizeBytes: inv.totalSizeBytes,
        languageBreakdown: inv.languageBreakdown,
        files: inv.files,
        isolatedStoragePath: isolatedPath,
        verifiedIntegrity: inv.verifiedIntegrity,
      },
      sourceFilesContent: filesMap,
    };

    db.softwares.push(createdSoftware);
    appendAuditLog(
      db,
      'SOFTWARE_UPLOADED_AND_INGESTED',
      'SOFTWARE',
      createdSoftware.id,
      `Software "${createdSoftware.name} v${createdSoftware.version}" criado a partir de upload com ${inv.totalFiles} arquivos e SHA-256 ${createdSoftware.packageSha256.slice(0, 16)}...`
    );

    saveDatabase(db);
    return res.status(201).json({ project, software: createdSoftware });
  });

  app.get('/api/search', (req, res) => {
    const q = ((req.query.q as string) || '').trim().toLowerCase();
    if (!q) {
      return res.json({
        projects: db.projects.slice(0, 5),
        softwares: db.softwares.slice(0, 5),
        runs: db.runs.slice(0, 5).map((r) => ({
          id: r.id,
          projectName: r.projectName,
          profileName: r.profileName,
          status: r.status,
          completedAt: r.completedAt,
        })),
      });
    }

    const matchedProjects = db.projects.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.category || '').toLowerCase().includes(q) ||
        (p.domainTags || []).some((t) => t.toLowerCase().includes(q)) ||
        p.objective.toLowerCase().includes(q) ||
        p.id.toLowerCase().includes(q)
    );

    const matchedSoftwares = db.softwares.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.vendor.toLowerCase().includes(q) ||
        s.version.toLowerCase().includes(q) ||
        (s.category || '').toLowerCase().includes(q) ||
        (s.domainTags || []).some((t) => t.toLowerCase().includes(q)) ||
        s.languages.some((l) => l.toLowerCase().includes(q)) ||
        s.id.toLowerCase().includes(q)
    );

    const matchedRuns = db.runs
      .filter(
        (r) =>
          r.id.toLowerCase().includes(q) ||
          r.projectName.toLowerCase().includes(q) ||
          r.profileName.toLowerCase().includes(q) ||
          r.status.toLowerCase().includes(q) ||
          r.softwareIds.some((sid) => sid.toLowerCase().includes(q))
      )
      .map((r) => ({
        id: r.id,
        projectName: r.projectName,
        profileName: r.profileName,
        status: r.status,
        completedAt: r.completedAt,
      }));

    return res.json({
      projects: matchedProjects,
      softwares: matchedSoftwares,
      runs: matchedRuns,
    });
  });

  app.get('/api/github/search', ingestionRateLimiter, async (req, res) => {
    const q = ((req.query.q as string) || '').trim();
    if (!q) {
      return res.json({ items: CURATED_GITHUB_REPOSITORIES, source: 'CURATED_SECURITY_BENCHMARKS' });
    }

    try {
      const ghUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(q)}&sort=stars&order=desc&per_page=12`;
      const ssrfCheck = await SsrfGuard.validateUrl({
        targetUrl: ghUrl,
        allowExplicitLoopback: false,
      });
      if (!ssrfCheck.allowed) {
        throw new Error(ssrfCheck.reason || 'SSRF_BLOCKED');
      }

      const ghRes = await fetchWithTimeoutAndNoRedirect(
        ghUrl,
        {
          headers: {
            'User-Agent': 'WinHood-Benchmark-Platform',
            Accept: 'application/vnd.github.v3+json',
          },
        },
        3500
      );

      if (ghRes.ok) {
        const data = (await ghRes.json()) as { items?: GitHubApiRepoSearchItem[] };
        const items = (data.items || []).map((item) => ({
          id: item.id,
          name: item.name,
          fullName: item.full_name,
          owner: item.owner?.login || 'unknown',
          ownerAvatarUrl: item.owner?.avatar_url || '',
          description: item.description || '',
          htmlUrl: item.html_url,
          cloneUrl: item.clone_url,
          stars: item.stargazers_count,
          forks: item.forks_count,
          openIssues: item.open_issues_count,
          language: item.language || 'Multi-Language',
          topics: item.topics || [],
          license: item.license?.spdx_id || item.license?.name || 'Não informada',
          defaultBranch: item.default_branch || 'main',
          updatedAt: item.updated_at,
        }));
        return res.json({ items, source: 'LIVE_GITHUB_API' });
      }
    } catch {
      // Fallback below
    }

    const lowerQ = q.toLowerCase();
    const filtered = CURATED_GITHUB_REPOSITORIES.filter(
      (r) =>
        r.name.toLowerCase().includes(lowerQ) ||
        r.fullName.toLowerCase().includes(lowerQ) ||
        r.description.toLowerCase().includes(lowerQ) ||
        r.language.toLowerCase().includes(lowerQ) ||
        r.topics.some((t) => t.toLowerCase().includes(lowerQ))
    );

    return res.json({
      items: filtered.length > 0 ? filtered : CURATED_GITHUB_REPOSITORIES,
      source: 'CURATED_SECURITY_BENCHMARKS',
      note: 'Resultados servidos com base no catálogo selecionado de repositórios open-source e de segurança.',
    });
  });

  const validateGithubImportParams = (body: {
    repoFullName?: string;
    repoName?: string;
    defaultBranch?: string;
  }):
    | { ok: true; sanitizedRepoFull: string; repoOwnerSegment: string; repoSlugSegment: string; sanitizedBranch: string }
    | { ok: false; error: string } => {
    const sanitizedRepoFull = (body.repoFullName || '').trim();
    if (
      !sanitizedRepoFull ||
      !body.repoName ||
      !SAFE_REPO_REGEX.test(sanitizedRepoFull) ||
      sanitizedRepoFull.includes('..')
    ) {
      return { ok: false, error: 'Repositório GitHub inválido ou formato não permitido.' };
    }
    const [repoOwnerSegment, repoSlugSegment] = sanitizedRepoFull.split('/');
    if (
      !repoOwnerSegment ||
      !repoSlugSegment ||
      repoOwnerSegment === '.' ||
      repoSlugSegment === '.'
    ) {
      return { ok: false, error: 'Segmentos de repositório GitHub inválidos.' };
    }
    const sanitizedBranch = (body.defaultBranch || 'main').trim();
    if (!SAFE_BRANCH_REGEX.test(sanitizedBranch) || sanitizedBranch.includes('..')) {
      return { ok: false, error: 'Branch do GitHub inválida.' };
    }
    return { ok: true, sanitizedRepoFull, repoOwnerSegment, repoSlugSegment, sanitizedBranch };
  };

  const buildImportedGithubSoftware = (params: {
    swId: string;
    targetProject: Project;
    body: {
      repoFullName?: string;
      repoName: string;
      owner?: string;
      description?: string;
      htmlUrl?: string;
      cloneUrl?: string;
      language?: string;
      license?: string;
      stars?: number;
    };
    detectedVersion: string;
    actorName: string;
    sanitizedBranch: string;
    nowIso: string;
    isolatedPath: string;
    fetchResult: Awaited<ReturnType<typeof fetchGitHubTreeAndFiles>>;
    inv: ReturnType<typeof buildTechnicalInventory>;
  }): Software => {
    const { swId, targetProject, body, detectedVersion, actorName, sanitizedBranch, nowIso, isolatedPath, fetchResult, inv } =
      params;
    const receivedCount = Object.keys(fetchResult.filesMap).length;
    const realSha = fetchResult.realCommitSha || sanitizedBranch;
    const treeSha = fetchResult.treeSha || 'TREE_ROOT';
    return {
      id: swId,
      projectId: targetProject.id,
      name: body.repoName,
      vendor: body.owner || 'Comunidade GitHub',
      description: (body.description || `Software importado do GitHub (${body.repoFullName}).`).trim(),
      category: targetProject.category,
      version: detectedVersion,
      languages: [body.language || 'TypeScript', ...Object.keys(inv.languageBreakdown)].filter(
        (v, i, a) => Boolean(v) && a.indexOf(v) === i
      ),
      architecture: 'Repositório Modular Git',
      operatingSystem: 'Multiplataforma',
      distributionModel: 'Open-Source (GitHub)',
      licenseType: body.license || 'Open-Source',
      officialUrl: body.htmlUrl || `https://github.com/${body.repoFullName}`,
      repositoryUrl: body.cloneUrl || `https://github.com/${body.repoFullName}.git`,
      documentationUrl: body.htmlUrl ? `${body.htmlUrl}#readme` : '',
      owner: actorName,
      notes: `Importado do GitHub (${body.stars || 0} estrelas). Branch: ${sanitizedBranch}. Commit SHA Real: ${fetchResult.realCommitSha || 'RESOLVED_LATEST'}. SHA-256 do Pacote: ${inv.packageSha256}`,
      sourceType: 'GIT_REPO',
      commitHash: fetchResult.realCommitSha || `GIT_BRANCH_${sanitizedBranch}`,
      packageSha256: inv.packageSha256,
      createdAt: nowIso,
      dataOrigin: 'GITHUB_SOURCE',
      sourceManifest: {
        softwareId: swId,
        sourceType: 'GITHUB_SOURCE',
        sourceUrl: `https://github.com/${body.repoFullName}`,
        branch: sanitizedBranch,
        commitSha: fetchResult.realCommitSha || 'HEAD',
        treeSha,
        artifactSha256: inv.packageSha256,
        importedAt: nowIso,
        importStatus: receivedCount < fetchResult.totalDiscovered ? 'PARTIAL' : 'COMPLETE',
        filesDiscovered: fetchResult.totalDiscovered,
        filesReceived: receivedCount,
        filesAnalyzed: inv.eligibleFiles,
        filesExcluded: Math.max(0, fetchResult.totalDiscovered - receivedCount),
        filesFailed: fetchResult.failedCount,
        unsupportedFiles: 0,
        sourceProvider: 'GitHub REST v3 & Raw Git',
        authenticationMode: 'PUBLIC_REST',
        provenanceEvidence: `Commit Git Real: ${realSha} | Tree SHA: ${treeSha} | ${inv.totalFiles} arquivos ingeridos.`,
      },
      inventory: {
        totalFiles: inv.totalFiles,
        eligibleFiles: inv.eligibleFiles,
        totalLinesOfCode: inv.totalLinesOfCode,
        totalSizeBytes: inv.totalSizeBytes,
        languageBreakdown: inv.languageBreakdown,
        files: inv.files,
        isolatedStoragePath: isolatedPath,
        verifiedIntegrity: inv.verifiedIntegrity,
      },
      sourceFilesContent: fetchResult.filesMap,
    };
  };

  app.post('/api/github/import', ingestionRateLimiter, async (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const body = req.body as {
      projectId?: string;
      newProjectName?: string;
      projectCategory?: string;
      repoFullName?: string;
      repoName?: string;
      owner?: string;
      description?: string;
      htmlUrl?: string;
      cloneUrl?: string;
      language?: string;
      license?: string;
      stars?: number;
      forks?: number;
      defaultBranch?: string;
    };

    const validated = validateGithubImportParams(body);
    if (!validated.ok) {
      return res.status(400).json({ error: validated.error });
    }
    const { sanitizedRepoFull, repoOwnerSegment, repoSlugSegment, sanitizedBranch } = validated;

    const existingProject = body.projectId ? db.projects.find((p) => p.id === body.projectId) : undefined;
    if (body.projectId && !existingProject) {
      return res.status(404).json({ error: 'Projeto informado para importação não encontrado.' });
    }

    const encodedBranchPath = sanitizedBranch
      .split('/')
      .filter(Boolean)
      .map((seg) => encodeURIComponent(seg))
      .join('/');

    const fetchResult = await fetchGitHubTreeAndFiles({
      encodedOwner: encodeURIComponent(repoOwnerSegment),
      encodedRepo: encodeURIComponent(repoSlugSegment),
      encodedBranchPath,
    });

    if (Object.keys(fetchResult.filesMap).length === 0) {
      const status = fetchResult.rateLimited ? 429 : 502;
      const error = fetchResult.rateLimited ? 'RATE_LIMITED' : 'FETCH_FAILED';
      const message = fetchResult.rateLimited
        ? 'Rate limit da API do GitHub atingido ou acesso restrito. Aguarde alguns minutos ou utilize autenticação com token.'
        : `Não foi possível obter arquivos reais do repositório ${body.repoFullName}. Regra WinHood: Não são permitidos fallbacks sintéticos.`;
      return res.status(status).json({ error, message });
    }

    const uploadSecurity = validateSourceUploadSecurity(
      fetchResult.filesMap,
      2 * 1024 * 1024,
      100,
      8 * 1024 * 1024
    );
    if (!uploadSecurity.valid) {
      return res.status(400).json({
        error: 'UPLOAD_SECURITY_VIOLATION',
        message: `Importação GitHub bloqueada pela validação de segurança: ${uploadSecurity.violations.join(' ')}`,
        violations: uploadSecurity.violations,
        rejectedFiles: uploadSecurity.rejectedFiles,
      });
    }

    const nowIso = new Date().toISOString();
    const actorName = getRequestActor(req, res).name;
    let targetProject = existingProject;
    if (!targetProject) {
      targetProject = {
        id: crypto.randomUUID(),
        name: (body.newProjectName || `Benchmark ${body.repoName}`).trim(),
        category: (body.projectCategory || 'Engenharia de Software & Segurança').trim(),
        objective: `Auditoria e benchmarking comparativo do repositório ${sanitizedRepoFull} (${body.stars || 0} estrelas).`,
        description: (
          body.description ||
          `Projeto criado a partir da importação do repositório GitHub ${sanitizedRepoFull}.`
        ).trim(),
        owner: actorName,
        createdAt: nowIso,
        updatedAt: nowIso,
        history: [
          {
            timestamp: nowIso,
            action: 'PROJECT_CREATED_FROM_GITHUB',
            actor: actorName,
            details: `Projeto criado via importação do repositório GitHub ${sanitizedRepoFull}.`,
          },
        ],
      };
      db.projects.unshift(targetProject);
      appendAuditLog(
        db,
        'PROJECT_CREATED',
        'PROJECT',
        targetProject.id,
        `Projeto "${targetProject.name}" criado a partir do GitHub.`
      );
    }

    const repoName = body.repoName!;
    const detectedVersion = extractPackageJsonVersion(fetchResult.filesMap);
    const slug = `${repoName.toLowerCase().replace(/[^a-z0-9]+/g, '_')}_${Date.now()}`;
    const isolatedPath = writeIsolatedArtifactsToDisk(slug, fetchResult.filesMap, isolatedArtifactsDir);
    const inv = buildTechnicalInventory(fetchResult.filesMap, isolatedPath);
    const swId = `sw-${crypto.randomUUID().slice(0, 8)}`;

    const newSoftware = buildImportedGithubSoftware({
      swId,
      targetProject,
      body: { ...body, repoName },
      detectedVersion,
      actorName,
      sanitizedBranch,
      nowIso,
      isolatedPath,
      fetchResult,
      inv,
    });

    db.softwares.push(newSoftware);
    appendAuditLog(
      db,
      'GITHUB_REPO_IMPORTED',
      'SOFTWARE',
      newSoftware.id,
      `Repositório "${body.repoFullName}" importado com commit real ${fetchResult.realCommitSha.slice(0, 8)}... (${inv.totalFiles} arquivos, SHA-256 ${inv.packageSha256.slice(0, 16)}...).`
    );
    saveDatabase(db);
    return res.status(201).json({ project: targetProject, software: newSoftware });
  });

  app.get('/api/softwares', (req, res) => {
    const projectId = req.query.projectId as string | undefined;
    const includeSource = req.query.includeSource === 'true';
    const list = projectId
      ? db.softwares.filter((s) => s.projectId === projectId)
      : db.softwares;
    res.json({
      softwares: includeSource ? list : list.map(stripSoftwareHeavySource),
    });
  });

  app.post('/api/softwares', ingestionRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const body = req.body as Partial<Software> & {
      templatePreset?: 'VAULTCORE' | 'KEESAFE' | 'CUSTOM_FILES';
      customFilesMap?: Record<string, string>;
    };

    if (!body.name || !body.version || !body.vendor) {
      return res.status(400).json({
        error: 'Campos obrigatórios: Nome do Software, Fabricante e Versão.',
      });
    }

    const actorName = getRequestActor(req, res).name;
    const resolvedProjectId =
      body.projectId && db.projects.some((p) => p.id === body.projectId)
        ? body.projectId
        : ensureStandalonePortfolioProject(db.projects, actorName);

    let filesMap: Record<string, string> = {};
    let hasSource = false;
    let origin: DataOrigin = 'USER_SOURCE';

    if (body.customFilesMap && Object.keys(body.customFilesMap).length > 0) {
      const sanitizedResult = validateAndSanitizeUploadedSourceMap(body.customFilesMap);
      if (!sanitizedResult.ok) {
        return res.status(sanitizedResult.status).json(sanitizedResult.payload);
      }
      filesMap = sanitizedResult.filesMap;
      hasSource = true;
    } else if (body.templatePreset === 'VAULTCORE' && db.environmentMode === 'DEMO') {
      filesMap = { ...VAULTCORE_INTERNAL_FILES };
      hasSource = true;
      origin = 'DEMO_FIXTURE';
    } else if (body.templatePreset === 'KEESAFE' && db.environmentMode === 'DEMO') {
      filesMap = { ...KEESAFE_OPEN_FILES };
      hasSource = true;
      origin = 'DEMO_FIXTURE';
    }

    let isolatedPath = '';
    let inv: ReturnType<typeof buildTechnicalInventory> = {
      packageSha256: 'SOURCE_MISSING',
      totalFiles: 0,
      eligibleFiles: 0,
      totalLinesOfCode: 0,
      totalSizeBytes: 0,
      languageBreakdown: {} as Record<string, number>,
      files: [] as FileInventoryItem[],
      isolatedStoragePath: '',
      verifiedIntegrity: false,
      discoveredFilesCount: 0,
      receivedFilesCount: 0,
      analyzedFilesCount: 0,
      ignoredFilesCount: 0,
      excludedFilesCount: 0,
      unsupportedFilesCount: 0,
      errorFilesCount: 0,
      partiallyProcessedFilesCount: 0,
      frameworks: [] as string[],
      dependenciesIdentified: [] as string[],
    };

    if (hasSource) {
      const slug = `${body.name.toLowerCase().replace(/[^a-z0-9]+/g, '_')}_${Date.now()}`;
      isolatedPath = writeIsolatedArtifactsToDisk(slug, filesMap, isolatedArtifactsDir);
      inv = buildTechnicalInventory(filesMap, isolatedPath);
    }

    const newSw = buildRegisteredSoftwareRecord({
      body,
      resolvedProjectId,
      hasSource,
      origin,
      filesMap,
      isolatedPath,
      inv,
      actorName,
      toInventorySnapshot,
    });

    db.softwares.push(newSw);
    appendAuditLog(
      db,
      hasSource ? 'SOFTWARE_REGISTERED_AND_INGESTED' : 'SOFTWARE_REGISTERED_METADATA_ONLY',
      'SOFTWARE',
      newSw.id,
      hasSource
        ? `Software "${newSw.name} v${newSw.version}" ingerido com SHA-256 ${newSw.packageSha256.slice(0, 16)}... (${inv.totalFiles} arquivos).`
        : `Software "${newSw.name} v${newSw.version}" registrado sem código-fonte (METADATA_ONLY).`
    );
    saveDatabase(db);
    return res.status(201).json({ software: newSw });
  });

  app.post('/api/softwares/:id/ingest', ingestionRateLimiter, (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const sw = db.softwares.find((s) => s.id === req.params.id);
    if (!sw) {
      return res.status(404).json({ error: 'Software não encontrado.' });
    }
    const { filesMap: rawIngestMap } = req.body as { filesMap?: Record<string, string> };
    if (!rawIngestMap || typeof rawIngestMap !== 'object' || Object.keys(rawIngestMap).length === 0) {
      return res.status(400).json({ error: 'Nenhum arquivo válido enviado para ingestão.' });
    }

    const sanitizedResult = validateAndSanitizeUploadedSourceMap(rawIngestMap);
    if (!sanitizedResult.ok) {
      return res.status(sanitizedResult.status).json(sanitizedResult.payload);
    }
    const { filesMap } = sanitizedResult;

    const mergedFiles = { ...(sw.sourceFilesContent || {}), ...filesMap };
    const mergedSecurity = validateSourceUploadSecurity(mergedFiles);
    if (!mergedSecurity.valid) {
      return res.status(400).json({
        error: 'UPLOAD_SECURITY_VIOLATION',
        message: `Inventário combinado excede limites de segurança: ${mergedSecurity.violations.join(' ')}`,
        violations: mergedSecurity.violations,
        rejectedFiles: mergedSecurity.rejectedFiles,
      });
    }
    const slug = `${sw.id}_rev_${Date.now()}`;
    const isolatedPath = writeIsolatedArtifactsToDisk(slug, mergedFiles, isolatedArtifactsDir);
    const inv = buildTechnicalInventory(mergedFiles, isolatedPath);

    sw.sourceFilesContent = mergedFiles;
    sw.packageSha256 = inv.packageSha256;
    sw.languages = Object.keys(inv.languageBreakdown);
    sw.sourceIngestionState = inv.eligibleFiles > 0 ? 'SOURCE_VALIDATED' : 'SOURCE_PARTIAL';
    sw.sourceAvailability = inv.eligibleFiles === inv.totalFiles ? 'FULL_SOURCE' : 'PARTIAL_SOURCE';
    sw.inventory = toInventorySnapshot(inv, isolatedPath);
    if (sw.sourceManifest) {
      sw.sourceManifest.importStatus = 'COMPLETE';
      sw.sourceManifest.ingestionState = sw.sourceIngestionState;
      sw.sourceManifest.sourceAvailability = sw.sourceAvailability;
      sw.sourceManifest.artifactSha256 = inv.packageSha256;
      sw.sourceManifest.filesDiscovered = inv.discoveredFilesCount;
      sw.sourceManifest.filesReceived = inv.receivedFilesCount;
      sw.sourceManifest.filesAnalyzed = inv.analyzedFilesCount;
    }

    appendAuditLog(
      db,
      'SOFTWARE_ARTIFACTS_INGESTED',
      'SOFTWARE',
      sw.id,
      `Inventário atualizado para "${sw.name}": novo hash SHA-256 ${sw.packageSha256.slice(0, 16)}... (${inv.totalLinesOfCode} LOC).`
    );
    saveDatabase(db);
    return res.json({ software: sw });
  });

  app.delete('/api/softwares/:id', (req, res) => {
    if (!requireWritePermission(res, req, 'projects:write')) return;
    const idx = db.softwares.findIndex((s) => s.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: 'Software não encontrado.' });
    }
    const removed = db.softwares.splice(idx, 1)[0];
    appendAuditLog(db, 'SOFTWARE_DELETED', 'SOFTWARE', removed.id, `Software "${removed.name}" removido.`);
    saveDatabase(db);
    return res.json({ ok: true });
  });

  app.get('/api/softwares/:softwareId/sbom', (req, res) => {
    const sw = db.softwares.find((s) => s.id === req.params.softwareId) || db.softwares[0];
    if (!sw) {
      return res.status(404).json({ error: 'Software não encontrado para geração de SBOM.' });
    }
    const format = req.query.format === 'spdx' ? 'spdx' : 'cyclonedx';
    const matchingRun = db.runs.find((r) => r.softwareIds.includes(sw.id));

    let sbom = matchingRun?.sbomsBySoftware?.[sw.id];
    let correlations = matchingRun?.scaCorrelationsBySoftware?.[sw.id];

    if (!sbom) {
      sbom = SbomGenerator.generateFromSoftware(sw, { signSbom: true });
      const correlated = ScaCorrelator.correlateSbom({
        software: sw,
        sbom,
        runId: matchingRun?.id || 'on-demand-sbom',
      });
      correlations = correlated.correlations;
    }

    const sbomVerification = SbomGenerator.verifySbomSignature(sbom);

    return res.json({
      runId: matchingRun?.id || 'on-demand-sbom',
      softwareId: sw.id,
      softwareName: sw.name,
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
}
