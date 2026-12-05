import crypto from 'node:crypto';
import {
  buildComparabilityManifest,
  sha256Canonical,
} from '../../comparability';
import type {
  BenchmarkMatchDecision,
  BenchmarkProfileConfig,
  ComparabilityManifest,
  Software,
  SoftwareScoreCard,
} from '../../types/benchmark';

export interface BenchmarkMatchInput {
  mode: BenchmarkMatchDecision['mode'];
  softwares: Software[];
  profile?: Partial<BenchmarkProfileConfig>;
  scoreCards?: SoftwareScoreCard[];
  algorithmVersion: string;
  environmentEquivalent: boolean;
  baselineAlgorithmVersion?: string;
  ruleCatalogSha256?: string;
  configHashSha256?: string;
  manifestsBySoftware?: Record<string, ComparabilityManifest>;
}

function detectLanguages(sw: Software): Set<string> {
  const langs = new Set<string>();
  const extMap: Record<string, string> = {
    '.ts': 'TypeScript',
    '.tsx': 'TypeScript',
    '.js': 'JavaScript',
    '.jsx': 'JavaScript',
    '.py': 'Python',
    '.java': 'Java',
    '.cs': 'C#',
    '.go': 'Go',
    '.rs': 'Rust',
    '.sql': 'SQL',
  };
  for (const p of Object.keys(sw.sourceFilesContent || {})) {
    const idx = p.lastIndexOf('.');
    if (idx !== -1) {
      const ext = p.slice(idx).toLowerCase();
      if (extMap[ext]) langs.add(extMap[ext]);
    }
  }
  return langs;
}

function detectFrameworks(sw: Software): Set<string> {
  const frameworks = new Set<string>();
  const pkgContent = Object.entries(sw.sourceFilesContent || {}).find(([p]) =>
    p.toLowerCase().endsWith('package.json')
  )?.[1];
  if (pkgContent) {
    try {
      const parsed = JSON.parse(pkgContent);
      const deps = { ...(parsed.dependencies || {}), ...(parsed.devDependencies || {}) };
      for (const name of Object.keys(deps)) {
        if (['react', 'next', 'express', 'fastify', 'nestjs', '@nestjs/core', 'vue', 'electron'].includes(name)) {
          frameworks.add(name);
        }
      }
    } catch {
      // Ignore invalid json
    }
  }
  return frameworks;
}

/**
 * BenchmarkMatcher (P2)
 * Valida comparabilidade em 11 critérios obrigatórios antes de permitir declaração oficial de vencedor.
 */
export class BenchmarkMatcher {
  private static resolveManifestProfileHashes(input: BenchmarkMatchInput) {
    const profile = input.profile;
    return {
      configHashSha256:
        input.configHashSha256 ||
        sha256Canonical({
          profileId: profile?.id || 'default',
          enabledCategories: profile?.enabledCategories || [],
          qualityGateId: profile?.qualityGateId || 'qg-sonar-way',
        }),
      analyticalProfile:
        profile?.name ||
        profile?.id ||
        (profile?.qualityProfileIds || ['qp-sonar-way-ts']).join(','),
      ruleCatalogSha256:
        input.ruleCatalogSha256 || sha256Canonical({ algorithmVersion: input.algorithmVersion }),
      weightsHashSha256: sha256Canonical(profile?.weights || {}),
    };
  }

  private static buildManifestForSingleSoftware(
    sw: Software,
    input: BenchmarkMatchInput
  ): ComparabilityManifest {
    const provided = input.manifestsBySoftware?.[sw.id];
    if (provided) return provided;

    const eligibleFiles = Object.keys(sw.sourceFilesContent || {}).sort((a, b) => a.localeCompare(b));
    const hasAnalyzed = (sw.inventory?.analyzedFilesCount ?? 0) > 0;
    const hasSource = eligibleFiles.length > 0;
    const analyticalDepth = hasAnalyzed
      ? 'FULL_AST_AND_TAINT'
      : hasSource
        ? 'STATIC_SOURCE_SCANNED'
        : 'METADATA_ONLY';
    const profileHashes = BenchmarkMatcher.resolveManifestProfileHashes(input);

    return buildComparabilityManifest({
      projectId: sw.projectId || 'default-project',
      sourceRepository: sw.repositoryUrl || sw.officialUrl || `local://${sw.id}`,
      commitSha: sw.commitHash || sw.packageSha256 || 'unverified-upload',
      workingTreeClean: Boolean(sw.commitHash),
      engineVersion: input.algorithmVersion,
      analyticalDepth,
      eligibleFilesScopeHash: sha256Canonical(eligibleFiles),
      evidenceIntegrityVerified: sw.sourceType !== 'PUBLIC_DOCUMENTATION_ONLY' && hasSource,
      ...profileHashes,
    });
  }

  private static buildManifestsForSoftwares(
    softwares: Software[],
    input: BenchmarkMatchInput,
    multiTarget: boolean,
    blockingReasons: string[]
  ): Record<string, ComparabilityManifest> {
    const comparabilityManifests: Record<string, ComparabilityManifest> = {};
    for (const sw of softwares) {
      const manifest = BenchmarkMatcher.buildManifestForSingleSoftware(sw, input);
      comparabilityManifests[sw.id] = manifest;
      if (!manifest.evidenceIntegrityVerified && multiTarget) {
        blockingReasons.push(
          `Manifesto de comparabilidade de "${sw.name}" sem integridade verificada (evidenceIntegrityVerified=false).`
        );
      }
    }
    return comparabilityManifests;
  }

  private static checkLanguagesAndFrameworks(
    softwares: Software[],
    multiTarget: boolean,
    checks: BenchmarkMatchDecision['checks'],
    warnings: string[]
  ): void {
    const langSets = softwares.map(detectLanguages);
    const commonLangs =
      langSets.length > 0 ? Array.from(langSets[0]).filter((l) => langSets.every((s) => s.has(l))) : [];
    const langOk = !multiTarget || commonLangs.length > 0;
    checks.push({
      criterion: 'LANGUAGES',
      passed: langOk,
      severity: langOk ? 'INFO' : 'WARNING',
      detail: langOk
        ? `Linguagens em comum: ${commonLangs.join(', ') || 'alvo único'}.`
        : 'Nenhuma linguagem primária em comum entre os alvos comparados.',
    });
    if (!langOk) {
      warnings.push('Linguagens distintas entre os softwares; interpretação comparativa requer ressalva.');
    }

    const fwSets = softwares.map(detectFrameworks);
    const fwDetail = fwSets
      .map((s, idx) => `${softwares[idx]?.name}: ${Array.from(s).join(', ') || 'core/stdlib'}`)
      .join(' | ');
    checks.push({
      criterion: 'FRAMEWORKS',
      passed: true,
      severity: 'INFO',
      detail: fwDetail || 'Frameworks inspecionados via manifestos.',
    });
  }

  private static checkDomainScopeAndBaseline(
    softwares: Software[],
    input: BenchmarkMatchInput,
    multiTarget: boolean,
    checks: BenchmarkMatchDecision['checks'],
    blockingReasons: string[],
    warnings: string[]
  ): void {
    const domains = Array.from(new Set(softwares.map((s) => (s.functionalDomain || 'GENERAL').toUpperCase())));
    const domainCompatible =
      !multiTarget ||
      domains.length <= 1 ||
      domains.every((d) => ['PASSWORD_MANAGER', 'SECRETS_VAULT', 'PASSWORD_SECURITY_VAULT'].includes(d)) ||
      domains.every((d) => ['API_SERVICE', 'MICROSERVICES', 'WEB_APP'].includes(d));
    checks.push({
      criterion: 'DOMAIN',
      passed: domainCompatible,
      severity: domainCompatible ? 'INFO' : 'BLOCKING',
      detail: domainCompatible
        ? `Domínio(s) compatível(is): ${domains.join(', ')}.`
        : `Domínios incompatíveis (${domains.join(' vs ')}): comparação direta inválida.`,
    });
    if (!domainCompatible) {
      blockingReasons.push(`Domínios funcionais incompatíveis: ${domains.join(' vs ')}.`);
    }

    const enabledCats = input.profile?.enabledCategories || [];
    const scopeOk = enabledCats.length > 0;
    checks.push({
      criterion: 'SCOPE',
      passed: scopeOk,
      severity: scopeOk ? 'INFO' : 'BLOCKING',
      detail: scopeOk
        ? `${enabledCats.length} categoria(s) habilitada(s) igualmente para todos os alvos.`
        : 'Nenhuma categoria habilitada no escopo.',
    });
    if (!scopeOk) blockingReasons.push('Escopo de avaliação vazio.');

    const missingCommit = softwares.filter((s) => !s.commitHash || s.commitHash.length < 7);
    const commitOk = missingCommit.length === 0;
    checks.push({
      criterion: 'COMMIT_BASELINE',
      passed: commitOk,
      severity: commitOk ? 'INFO' : 'WARNING',
      detail: commitOk
        ? 'Todos os alvos possuem commitHash / baseline versionado registrado.'
        : `${missingCommit.map((s) => s.name).join(', ')} sem commitHash explícito (comparação por snapshot de upload).`,
    });
    if (!commitOk) {
      warnings.push(`Commit baseline ausente para: ${missingCommit.map((s) => s.name).join(', ')}.`);
    }
  }

  private static evaluateCoreChecks(
    softwares: Software[],
    input: BenchmarkMatchInput,
    multiTarget: boolean,
    checks: BenchmarkMatchDecision['checks'],
    blockingReasons: string[],
    warnings: string[]
  ): void {
    BenchmarkMatcher.checkLanguagesAndFrameworks(softwares, multiTarget, checks, warnings);
    BenchmarkMatcher.checkDomainScopeAndBaseline(
      softwares,
      input,
      multiTarget,
      checks,
      blockingReasons,
      warnings
    );
  }

  private static checkEngineAndQualityProfiles(
    input: BenchmarkMatchInput,
    checks: BenchmarkMatchDecision['checks'],
    blockingReasons: string[]
  ): void {
    const engineMatch =
      !input.baselineAlgorithmVersion || input.baselineAlgorithmVersion === input.algorithmVersion;
    checks.push({
      criterion: 'ENGINE_VERSIONS',
      passed: engineMatch,
      severity: engineMatch ? 'INFO' : 'BLOCKING',
      detail: engineMatch
        ? `Versão do motor consistente (${input.algorithmVersion}).`
        : `Versão divergente (${input.algorithmVersion} vs ${input.baselineAlgorithmVersion}).`,
    });
    if (!engineMatch) blockingReasons.push('Versão do algoritmo diverge entre baseline e execução atual.');

    const qp = input.profile?.qualityProfileIds || ['qp-sonar-way-ts'];
    checks.push({
      criterion: 'QUALITY_PROFILES',
      passed: qp.length > 0,
      severity: 'INFO',
      detail: `Quality Profiles aplicados uniformemente: ${qp.join(', ')}.`,
    });

    const qg = input.profile?.qualityGateId || 'qg-sonar-way';
    checks.push({
      criterion: 'QUALITY_GATES',
      passed: Boolean(qg),
      severity: 'INFO',
      detail: `Quality Gate compartilhado: ${qg}.`,
    });
  }

  private static checkCoverageSymmetry(
    input: BenchmarkMatchInput,
    multiTarget: boolean,
    checks: BenchmarkMatchDecision['checks'],
    blockingReasons: string[],
    warnings: string[]
  ): void {
    const covList = (input.scoreCards || []).map((sc) => ({
      name: sc.softwareName,
      cov: sc.metricsSummary.testCoveragePercent,
    }));
    const measuredCovs = covList.filter((c): c is { name: string; cov: number } => typeof c.cov === 'number');
    const unmeasuredOrZero = covList.filter((c) => c.cov === null || c.cov === 0);
    const covMismatch =
      multiTarget && covList.length >= 2 && measuredCovs.some((c) => c.cov > 0) && unmeasuredOrZero.length > 0;
    const covFormatted = covList.map((c) => `${c.name}: ${c.cov === null ? 'NOT_MEASURED' : `${c.cov}%`}`).join(' vs ');
    checks.push({
      criterion: 'TEST_COVERAGE',
      passed: !covMismatch,
      severity: covMismatch ? 'BLOCKING' : 'INFO',
      detail: covMismatch
        ? `Assimetria de relatórios reais de cobertura (${covFormatted}).`
        : `Simetria de relatórios de cobertura verificada (${covFormatted || 'aguardando scorecard'}).`,
    });
    if (covMismatch) {
      blockingReasons.push(
        'Assimetria de cobertura de testes: um alvo possui relatório real medido e outro está NOT_MEASURED / 0%.'
      );
      warnings.push('Um dos alvos possui relatório real de cobertura (LCOV/JaCoCo) e o outro não (NOT_MEASURED).');
    }
  }

  private static evaluateExecutionAndSymmetryChecks(
    softwares: Software[],
    input: BenchmarkMatchInput,
    multiTarget: boolean,
    checks: BenchmarkMatchDecision['checks'],
    blockingReasons: string[],
    warnings: string[]
  ): void {
    BenchmarkMatcher.checkEngineAndQualityProfiles(input, checks, blockingReasons);

    const eligibleFlags = softwares.map(
      (s) =>
        s.sourceType !== 'PUBLIC_DOCUMENTATION_ONLY' &&
        s.sourceAvailability !== 'PUBLIC_DOCUMENTATION_ONLY' &&
        s.sourceAvailability !== 'CLOSED_SOURCE' &&
        Object.keys(s.sourceFilesContent || {}).length > 0
    );
    const reportsSymmetric = !eligibleFlags.some((f) => !f);
    checks.push({
      criterion: 'AVAILABLE_REPORTS',
      passed: reportsSymmetric,
      severity: reportsSymmetric ? 'INFO' : 'BLOCKING',
      detail: reportsSymmetric
        ? 'Todos os alvos possuem artefatos de código-fonte elegíveis e inventário verificado.'
        : 'Ao menos um software não possui código-fonte elegível completo (ex.: documentação pública ou metadados apenas).',
    });
    if (!reportsSymmetric) {
      blockingReasons.push('Assimetria de disponibilidade de código-fonte/relatórios entre os softwares.');
    }

    const envOk = input.environmentEquivalent || !multiTarget;
    checks.push({
      criterion: 'EXECUTION_ENVIRONMENT',
      passed: envOk,
      severity: envOk ? 'INFO' : 'BLOCKING',
      detail: envOk
        ? 'Ambiente experimental e limites de recursos equivalentes.'
        : 'Ambiente experimental não equivalente entre os alvos.',
    });
    if (!envOk) blockingReasons.push('Limites de hardware/ambiente experimental não equivalentes.');

    BenchmarkMatcher.checkCoverageSymmetry(input, multiTarget, checks, blockingReasons, warnings);
  }

  public static evaluate(input: BenchmarkMatchInput): BenchmarkMatchDecision {
    const checks: BenchmarkMatchDecision['checks'] = [];
    const blockingReasons: string[] = [];
    const warnings: string[] = [];

    const softwares = input.softwares || [];
    const multiTarget = softwares.length > 1;

    this.evaluateCoreChecks(softwares, input, multiTarget, checks, blockingReasons, warnings);
    this.evaluateExecutionAndSymmetryChecks(softwares, input, multiTarget, checks, blockingReasons, warnings);

    const passedCount = checks.filter((c) => c.passed).length;
    const compatibilityScorePercent = Math.round((passedCount / checks.length) * 100);
    const comparabilityManifests = this.buildManifestsForSoftwares(
      softwares,
      input,
      multiTarget,
      blockingReasons
    );

    const comparable = blockingReasons.length === 0;
    const comparisonModality: 'SAME_ENGINE' | 'CROSS_TOOL' =
      input.mode === 'VS_MQR_BRIDGE' || input.mode === 'VS_PUBLIC_REFERENCE'
        ? 'CROSS_TOOL'
        : 'SAME_ENGINE';
    const comparabilityClassification:
      | 'STRICTLY_COMPARABLE'
      | 'QUALIFIED_COMPARISON'
      | 'NOT_COMPARABLE' = !comparable
      ? 'NOT_COMPARABLE'
      : comparisonModality === 'CROSS_TOOL' || warnings.length > 0
        ? 'QUALIFIED_COMPARISON'
        : 'STRICTLY_COMPARABLE';
    const canDeclareOfficialWinner =
      comparable &&
      comparabilityClassification !== 'NOT_COMPARABLE' &&
      (input.mode === 'INDIVIDUAL' || softwares.length > 1);

    return {
      matchId: `match-${crypto.createHash('sha256').update(`${input.mode}:${softwares.map((s) => s.id).join('|')}`).digest('hex').slice(0, 12)}`,
      mode: input.mode,
      comparisonModality,
      comparabilityClassification,
      comparable,
      canDeclareOfficialWinner,
      compatibilityScorePercent,
      checks,
      blockingReasons,
      warnings,
      qualifications: [...warnings],
      comparabilityManifests,
    };
  }
}
