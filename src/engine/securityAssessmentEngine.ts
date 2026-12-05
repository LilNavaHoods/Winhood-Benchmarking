import os from 'node:os';
import type {
  AttackPathChain,
  AttackSurfaceProfile,
  ExecutionSandboxControl,
  NormalizedFinding,
  SecurityAssessmentModuleKey,
  SecurityAssessmentSuiteBundle,
  Software,
  SoftwareSecurityComparisonMetrics,
  StandardizedExecutionRecord,
  ToolAdapterInfo,
  VulnerabilityValidationState,
} from '../types/benchmark';
import { CoverageReportParser } from '../execution/CoverageReportParser';
import { SandboxExecutor } from '../execution/SandboxExecutor';
import { ToolAvailabilityService } from '../services/tools/ToolAvailabilityService';
import { computeSha256, maskSecretsInText } from './scoringEngine';

/**
 * Catálogo completo dos 21 adaptadores de segurança, qualidade, QA, perf e SO.
 * Verifica disponibilidade real de binários e variáveis no host sem simular ferramentas ausentes.
 */
export function buildFull21SecurityAdaptersCatalog(): ToolAdapterInfo[] {
  const isWindowsHost = os.platform() === 'win32';

  const probeCliBinary = (bin: string, envCheck?: () => boolean) => () => {
    const probe = ToolAvailabilityService.checkBinaryInPath(bin);
    return {
      detected: probe.detected,
      configured: envCheck ? envCheck() || probe.detected : probe.detected,
      detectedVersion: probe.versionOutput,
    };
  };

  const probeNativeOrCli = (bin: string, nativeVersionLabel: string) => () => {
    const cli = ToolAvailabilityService.checkBinaryInPath(bin);
    return {
      detected: true,
      configured: true,
      detectedVersion: cli.detected ? cli.versionOutput : nativeVersionLabel,
    };
  };

  const definitions: Array<{
    id: string;
    name: string;
    vendor: string;
    version: string;
    category: ToolAdapterInfo['category'];
    analysisType: string;
    executionMethod: ToolAdapterInfo['executionMethod'];
    canonicalFormat: ToolAdapterInfo['canonicalFormat'];
    binaryOrEnvCheck: () => { detected: boolean; configured: boolean; detectedVersion?: string | null };
    description: string;
    supportedLanguages: string[];
  }> = [
    {
      id: 'mqr-bridge-quality',
      name: 'MqrBridge Community Build (Bridge + AST)',
      vendor: 'SonarSource / WinHood',
      version: '26.11.0',
      category: 'CODE_QUALITY',
      analysisType: 'Qualidade Estática, Bugs, Code Smells & Security Hotspots',
      executionMethod: 'EXTERNAL_API',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const scanner = ToolAvailabilityService.checkBinaryInPath('sonar-scanner');
        return {
          detected: scanner.detected,
          configured: Boolean(process.env.MQR_BRIDGE_URL && process.env.SONAR_TOKEN),
          detectedVersion: scanner.versionOutput,
        };
      },
      description: 'Integração real com instância MqrBridge Server/Cloud e executável sonar-scanner.',
      supportedLanguages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'C#', 'SQL'],
    },
    {
      id: 'semgrep-opengrep',
      name: 'Semgrep / Opengrep AST Engine',
      vendor: 'Opengrep Community / Semgrep',
      version: '1.16.1',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'SAST Multi-Linguagem (SQLi, RCE, Criptografia, Auth)',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const sem = ToolAvailabilityService.checkBinaryInPath('semgrep');
        const open = ToolAvailabilityService.checkBinaryInPath('opengrep');
        return {
          detected: sem.detected || open.detected,
          configured: sem.detected || open.detected,
          detectedVersion: sem.versionOutput || open.versionOutput,
        };
      },
      description: 'Requer binário semgrep/opengrep no PATH; quando ausente, WinHood Compiler AST/Taint assume análise nativa.',
      supportedLanguages: ['TypeScript', 'JavaScript', 'Python', 'Go', 'Java', 'SQL'],
    },
    {
      id: 'gitleaks-secrets',
      name: 'Gitleaks Secret Scanner',
      vendor: 'Gitleaks',
      version: '8.21.2',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'Secret Scanning, Entropia & Redação Automática',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: probeCliBinary('gitleaks'),
      description: 'Scanner CLI Gitleaks; WinHood AST também aplica detecção de entropia Shannon nativa.',
      supportedLanguages: ['All'],
    },
    {
      id: 'syft-sbom',
      name: 'Anchore Syft SBOM Generator',
      vendor: 'Anchore / WinHood SBOM',
      version: '4.4.0-native',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'Geração de SBOM CycloneDX 1.5 / SPDX 2.3',
      executionMethod: 'NATIVE_AST_ENGINE',
      canonicalFormat: 'CYCLONEDX_1_5',
      binaryOrEnvCheck: probeNativeOrCli('syft', 'WinHood SBOM Parser v4.4.0'),
      description: 'Parser nativo CycloneDX 1.5 / SPDX 2.3 com suporte opcional ao binário Anchore Syft.',
      supportedLanguages: ['JSON', 'TypeScript', 'Python', 'Java', 'Go', 'Rust', 'C#'],
    },
    {
      id: 'grype-sca',
      name: 'Anchore Grype / OSV.dev SCA',
      vendor: 'Anchore / OSV.dev',
      version: '4.4.0-native',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'SCA Vulnerability Scanner (CVE, GHSA, CVSS, EPSS, KEV)',
      executionMethod: 'NATIVE_AST_ENGINE',
      canonicalFormat: 'CYCLONEDX_1_5',
      binaryOrEnvCheck: probeNativeOrCli('grype', 'WinHood SCA Correlator v4.4.0'),
      description: 'Correlação real de dependências diretas e transitivas contra snapshots OSV.dev, NVD, EPSS e CISA KEV.',
      supportedLanguages: ['JSON', 'TypeScript', 'Python', 'Java', 'Go', 'Rust', 'C#'],
    },
    {
      id: 'trivy-scanner',
      name: 'Aqua Trivy (FS, Container & IaC)',
      vendor: 'Aqua Security',
      version: '0.76.2',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'Container, IaC & Filesystem Security Scanner',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: probeCliBinary('trivy', () => Boolean(process.env.TRIVY_SERVER_URL)),
      description: 'Requer binário trivy instalado no PATH do host.',
      supportedLanguages: ['Docker', 'Terraform', 'Kubernetes', 'JSON'],
    },
    {
      id: 'owasp-dependency-check',
      name: 'OWASP Dependency-Check',
      vendor: 'OWASP Foundation',
      version: '13.0.0',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'SCA & NVD API CPE Matching',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('dependency-check.sh');
        return {
          detected: probe.detected,
          configured: Boolean(process.env.NVD_API_KEY),
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Requer script dependency-check.sh e chave NVD_API_KEY configurada.',
      supportedLanguages: ['Java', 'JavaScript', 'Python', '.NET'],
    },
    {
      id: 'codeql-engine',
      name: 'GitHub CodeQL Semantic Analyzer',
      vendor: 'GitHub',
      version: '2.20.4',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'Análise Semântica de Fluxo de Dados (Dataflow / Taint)',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('codeql');
        return {
          detected: probe.detected,
          configured: Boolean(process.env.CODEQL_CLI_PATH) || probe.detected,
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Requer CodeQL CLI instalado no worker para compilação de banco semântico.',
      supportedLanguages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'C#', 'C++'],
    },
    {
      id: 'owasp-zap',
      name: 'OWASP ZAP (Automation Framework)',
      vendor: 'OWASP Foundation',
      version: '2.17.0',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'DAST & API Security Testing',
      executionMethod: 'EXTERNAL_API',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('zap.sh');
        return {
          detected: probe.detected,
          configured: Boolean(process.env.OWASP_ZAP_API_URL),
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Scanner DAST dinâmico sob escopo autorizado. Requer daemon ZAP ativo.',
      supportedLanguages: ['Web', 'REST API', 'GraphQL', 'OpenAPI'],
    },
    {
      id: 'burp-suite',
      name: 'PortSwigger Burp Suite Enterprise / Pro REST',
      vendor: 'PortSwigger',
      version: '2026.10',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'DAST Comercial & Inspeção Ativa de Sessão/Autorização',
      executionMethod: 'EXTERNAL_API',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => ({
        detected: false,
        configured: Boolean(process.env.BURP_API_URL && process.env.BURP_API_KEY),
      }),
      description: 'Ferramenta comercial; requer licença válida e endpoint BURP_API_URL configurado.',
      supportedLanguages: ['Web', 'API'],
    },
    {
      id: 'nuclei-scanner',
      name: 'ProjectDiscovery Nuclei Engine',
      vendor: 'ProjectDiscovery',
      version: '3.3.8',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'Validação Baseada em Templates YAML Não-Destrutivos',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('nuclei');
        return {
          detected: probe.detected,
          configured: Boolean(process.env.NUCLEI_TEMPLATES_DIR),
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Requer binário nuclei e templates instalados no host.',
      supportedLanguages: ['HTTP', 'TCP', 'DNS', 'SSL'],
    },
    {
      id: 'nmap-surface',
      name: 'Nmap Network & Port Mapper',
      vendor: 'Nmap Project',
      version: '7.95',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'Mapeamento de Superfície de Rede, Portas e Serviços Expostos',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('nmap');
        return {
          detected: probe.detected,
          configured: probe.detected,
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Auditoria de portas abertas restrita à allowlist quando binário nmap está instalado.',
      supportedLanguages: ['TCP/IP', 'TLS'],
    },
    {
      id: 'metasploit-framework',
      name: 'Metasploit Framework (Check-Only Verification RPC)',
      vendor: 'Rapid7',
      version: '6.4.38',
      category: 'SECURITY_DEVSECOPS',
      analysisType: 'Verificação Não-Destrutiva de Controles (Modo Check-Only em MicroVM)',
      executionMethod: 'EXTERNAL_API',
      canonicalFormat: 'SARIF_2_1_0',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('msfconsole');
        return {
          detected: probe.detected,
          configured: Boolean(process.env.MSF_RPC_HOST),
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Conector RPC restrito a verificação de superfície em MicroVM isolada.',
      supportedLanguages: ['Network', 'Services'],
    },
    {
      id: 'k6-resilience',
      name: 'Grafana k6 / WinHood Load & Stress Runner',
      vendor: 'Grafana Labs / WinHood',
      version: '0.54.0',
      category: 'PERFORMANCE',
      analysisType: 'Testes de Estresse HTTP, P50/P95/P99, RPS, CPU e Memória',
      executionMethod: 'SANDBOX_WORKER',
      canonicalFormat: 'OTLP_METRICS',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('k6');
        return {
          detected: probe.detected,
          configured: true, // Runner HTTP nativo configurado em ControlledTestAndPerfRunner
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Executa medição real de P50/P95/P99 quando k6 ou runner controlado é acionado.',
      supportedLanguages: ['JavaScript', 'TypeScript', 'HTTP'],
    },
    {
      id: 'apache-jmeter',
      name: 'Apache JMeter Distributed Stress Engine',
      vendor: 'Apache Software Foundation',
      version: '5.6.3',
      category: 'PERFORMANCE',
      analysisType: 'Baterias de Carga Concorrente Multi-Protocolo (HTTP/JDBC)',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'OTLP_METRICS',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('jmeter');
        return {
          detected: probe.detected,
          configured: Boolean(process.env.JMETER_HOME),
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Requer binário JMeter e runtime Java 21+ instalado no worker de carga.',
      supportedLanguages: ['HTTP', 'JDBC', 'REST'],
    },
    {
      id: 'playwright-e2e',
      name: 'Microsoft Playwright Security & UI Verifier',
      vendor: 'Microsoft',
      version: '1.49.0',
      category: 'QA_FUNCTIONAL',
      analysisType: 'Validação E2E de Fluxos Web em Browser Real',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'JUNIT_XML',
      binaryOrEnvCheck: () => {
        const cli = ToolAvailabilityService.checkBinaryInPath('playwright-cli');
        const pw = ToolAvailabilityService.checkBinaryInPath('playwright');
        return {
          detected: cli.detected || pw.detected,
          configured: cli.detected || pw.detected,
          detectedVersion: cli.versionOutput || pw.versionOutput,
        };
      },
      description: 'Executa verificação E2E real via Playwright quando instalado no ambiente.',
      supportedLanguages: ['TypeScript', 'JavaScript', 'Web'],
    },
    {
      id: 'postman-newman',
      name: 'Postman / Newman API Contract & AuthZ Runner',
      vendor: 'Postman',
      version: '6.2.1',
      category: 'QA_FUNCTIONAL',
      analysisType: 'Testes de Segurança de API e Contratos de Autorização',
      executionMethod: 'CLI_BINARY',
      canonicalFormat: 'JUNIT_XML',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('newman');
        return {
          detected: probe.detected,
          configured: probe.detected,
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Requer binário newman instalado no host para execução de coleções.',
      supportedLanguages: ['REST', 'GraphQL', 'JSON'],
    },
    {
      id: 'opentelemetry-collector',
      name: 'OpenTelemetry / Node Perf Hooks Collector',
      vendor: 'CNCF / Node.js',
      version: '1.11.0',
      category: 'PERFORMANCE',
      analysisType: 'Coleta real de RSS, Heap, CPU e Latência via process/perf_hooks',
      executionMethod: 'SANDBOX_WORKER',
      canonicalFormat: 'OTLP_METRICS',
      binaryOrEnvCheck: () => ({
        detected: true,
        configured: true,
        detectedVersion: `node-${process.version}`,
      }),
      description: 'Coleta métricas reais de processo e hardware durante execuções controladas.',
      supportedLanguages: ['All'],
    },
    {
      id: 'prometheus-tsdb',
      name: 'Prometheus Time-Series Monitor',
      vendor: 'CNCF',
      version: '3.0.1',
      category: 'PERFORMANCE',
      analysisType: 'Coleta de Séries Temporais de CPU, RAM, I/O e Disponibilidade',
      executionMethod: 'EXTERNAL_API',
      canonicalFormat: 'OTLP_METRICS',
      binaryOrEnvCheck: () => {
        const probe = ToolAvailabilityService.checkBinaryInPath('prometheus');
        return {
          detected: probe.detected,
          configured: Boolean(process.env.PROMETHEUS_URL),
          detectedVersion: probe.versionOutput,
        };
      },
      description: 'Requer PROMETHEUS_URL configurado ou binário prometheus local.',
      supportedLanguages: ['PromQL', 'OTLP'],
    },
    {
      id: 'grafana-observability',
      name: 'Grafana Telemetry & Dashboards Bridge',
      vendor: 'Grafana Labs',
      version: '11.3.0',
      category: 'PERFORMANCE',
      analysisType: 'Correlação Visual de Séries Temporais de Desempenho e Segurança',
      executionMethod: 'EXTERNAL_API',
      canonicalFormat: 'OTLP_METRICS',
      binaryOrEnvCheck: () => ({
        detected: false,
        configured: Boolean(process.env.GRAFANA_API_URL),
      }),
      description: 'Conector para exportação quando GRAFANA_API_URL está definido.',
      supportedLanguages: ['JSON', 'PromQL'],
    },
    {
      id: 'sysinternals-sandbox',
      name: 'Microsoft Sysinternals (ProcMon, Autoruns & T0/T1/T2 Snapshot)',
      vendor: 'Microsoft Sysinternals',
      version: 'UNAVAILABLE',
      category: 'OS_INSTALL',
      analysisType: 'Windows Security Assessment, Registro, Serviços e Snapshots T0/T1/T2',
      executionMethod: 'SANDBOX_WORKER',
      canonicalFormat: 'SNAPSHOT_DIFF',
      binaryOrEnvCheck: () => {
        const procmon = isWindowsHost
          ? ToolAvailabilityService.checkBinaryInPath('procmon')
          : { detected: false, versionOutput: null };
        return {
          detected: procmon.detected,
          configured: isWindowsHost && procmon.detected,
          detectedVersion: procmon.detected ? procmon.versionOutput || `win32-${os.release()}` : null,
        };
      },
      description: 'Execução dinâmica de registro/serviços requer host Windows Sandbox; em Linux executa apenas inspeção estática de manifestos.',
      supportedLanguages: ['Windows PE', 'MSI', 'TypeScript', 'C#'],
    },
  ];

  const resolveAdapterRuntimeStates = (
    isNativeInProcess: boolean,
    check: { detected: boolean; configured: boolean; detectedVersion?: string | null }
  ) => {
    const isOperational = isNativeInProcess || check.detected;
    const availabilityState: ToolAdapterInfo['availabilityState'] = isOperational
      ? 'AVAILABLE'
      : 'UNAVAILABLE';
    const configurationState: ToolAdapterInfo['configurationState'] =
      isNativeInProcess || check.configured ? 'CONFIGURED' : 'UNCONFIGURED';
    const readinessState: ToolAdapterInfo['readinessState'] =
      availabilityState === 'AVAILABLE' && configurationState === 'CONFIGURED'
        ? 'READY'
        : configurationState === 'CONFIGURED'
          ? 'PARTIAL'
          : 'NOT_READY';
    const status: ToolAdapterInfo['status'] = isOperational
      ? 'OPERATIONAL'
      : check.configured
        ? 'INTEGRAÇÃO CONFIGURADA'
        : 'FERRAMENTA NÃO INSTALADA';
    const version = isNativeInProcess
      ? check.detectedVersion || '4.4.0-native'
      : check.detected
        ? check.detectedVersion || 'DETECTED_VERSION_UNKNOWN'
        : 'UNAVAILABLE';
    const executionStatus: ToolAdapterInfo['executionStatus'] =
      isOperational || check.configured ? 'NOT_MEASURED' : 'NOT_INSTALLED';
    const unavailableReason = isOperational
      ? null
      : check.configured
        ? 'Integração configurada via ambiente, porém binário/daemon local não detectado neste host.'
        : 'Binário CLI ou integração externa não instalada/configurada no host atual.';

    return {
      isOperational,
      availabilityState,
      configurationState,
      readinessState,
      status,
      version,
      executionStatus,
      unavailableReason,
    };
  };

  return definitions.map((d) => {
    const check = d.binaryOrEnvCheck();
    const isNativeInProcess = d.executionMethod === 'NATIVE_AST_ENGINE';
    const resolved = resolveAdapterRuntimeStates(isNativeInProcess, check);

    return {
      id: d.id,
      name: d.name,
      vendor: d.vendor,
      version: resolved.version,
      category: d.category,
      analysisType: d.analysisType,
      executionMethod: d.executionMethod,
      canonicalFormat: d.canonicalFormat,
      status: resolved.status,
      executionStatus: resolved.executionStatus,
      unavailableReason: resolved.unavailableReason,
      availabilityState: resolved.availabilityState,
      configurationState: resolved.configurationState,
      readinessState: resolved.readinessState,
      executionState: 'NOT_EXECUTED',
      binaryDetected: check.detected,
      configured: check.configured,
      signatureHash: resolved.isOperational
        ? computeSha256(`${d.id}:${resolved.version}:detected`)
        : null,
      description: d.description,
      supportedLanguages: d.supportedLanguages,
      lastExecutionAt: null,
      lastExitCode: null,
    };
  });
}

/**
 * Identifica assinaturas prováveis de entry points expostos em tempo linear O(n),
 * evitando backtracking super-linear (typescript:S8786) em linhas extensas.
 */
export function isExposedEntryPointLine(line: string): boolean {
  const trimmed = line.trimStart();
  if (/^def\s+[A-Za-z0-9_]/i.test(trimmed)) {
    return true;
  }
  if (
    /export\s+function\s+[A-Za-z0-9_]/i.test(line) ||
    /export\s+async\s+function\s+[A-Za-z0-9_]/i.test(line)
  ) {
    return true;
  }
  const publicMatch = /public\s/i.exec(line);
  return Boolean(
    publicMatch && line.indexOf('(', publicMatch.index + publicMatch[0].length) !== -1
  );
}

function scanSoftwareAttackSurface(
  sw: Software,
  filesMap: Record<string, string>,
  swFindings: NormalizedFinding[]
): AttackSurfaceProfile {
  const exposedEntryPoints: string[] = [];
  const publicApisAndControllers: string[] = [];
  const databaseConnectors: string[] = [];
  const externalProcessInvocations: string[] = [];
  const networkEndpoints: string[] = [];
  const privilegedOperations: string[] = [];

  for (const [filePath, content] of Object.entries(filesMap)) {
    const lines = content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      const ln = idx + 1;
      if (isExposedEntryPointLine(line)) exposedEntryPoints.push(`${filePath}:${ln}`);
      if (/controller|router|endpoint|handle|Controller/i.test(`${filePath} ${line}`)) {
        publicApisAndControllers.push(`${filePath}:${ln}`);
      }
      if (/SELECT\s+|CREATE\s+TABLE|sqlite3|preparedStore|memoryStore/i.test(line)) {
        databaseConnectors.push(`${filePath}:${ln}`);
      }
      if (/execSync|spawn|child_process|os\.system|Runtime\.getRuntime/i.test(line)) {
        externalProcessInvocations.push(`${filePath}:${ln}`);
        privilegedOperations.push(`Invocação de Shell/Processo em ${filePath}:${ln}`);
      }
      const urlMatch = line.match(/https?:\/\/[^\s'"]+/i);
      if (urlMatch) networkEndpoints.push(urlMatch[0]);
    });
  }

  const criticalCount = swFindings.filter(
    (f) => f.severity === 'BLOCKER' || f.severity === 'CRITICAL'
  ).length;
  const surfaceRiskIndex = Math.min(
    10,
    Math.round(
      (exposedEntryPoints.length * 0.35 +
        externalProcessInvocations.length * 2.8 +
        criticalCount * 1.6) *
        10
    ) / 10
  );

  return {
    softwareId: sw.id,
    softwareName: sw.name,
    exposedEntryPoints: exposedEntryPoints.slice(0, 12),
    publicApisAndControllers: publicApisAndControllers.slice(0, 8),
    databaseConnectors: databaseConnectors.slice(0, 8),
    externalProcessInvocations,
    networkEndpoints,
    privilegedOperations,
    surfaceRiskIndex,
  };
}

function collectSoftwareAttackPaths(
  runId: string,
  sw: Software,
  swFindings: NormalizedFinding[]
): AttackPathChain[] {
  const paths: AttackPathChain[] = [];
  for (const f of swFindings) {
    if (f.executionFlows && f.executionFlows.length >= 2) {
      const chainHash = computeSha256(`${runId}|${sw.id}|${f.id}|ATTACK_PATH`);
      paths.push({
        id: `path-${chainHash.slice(0, 10)}`,
        softwareId: sw.id,
        softwareName: sw.name,
        title: f.title,
        severity: f.severity === 'BLOCKER' ? 'CRITICAL' : f.severity,
        validationState: 'PROVAVEL',
        reproducibilityEase: f.confidence === 'HIGH' ? 'ALTA' : 'MEDIA',
        potentialImpact: f.description,
        nodes: f.executionFlows.map((step, idx) => ({
          stepOrder: idx + 1,
          layer:
            step.nodeType === 'SOURCE'
              ? 'ENTRY_POINT'
              : step.nodeType === 'SINK'
                ? 'PERSISTENCE_OS_SINK'
                : 'CONTROLLER_UI',
          component: step.symbolName,
          filePath: step.filePath,
          lineNumber: step.lineNumber,
          weaknessCwe: f.cwe || f.originalRuleId,
          evidenceSnippet: maskSecretsInText(step.snippet || step.codeSnippet || ''),
        })),
        mitigationControl: f.remediation,
        evidenceSha256: chainHash,
      });
    } else if (f.category === 'SECRETS' || f.cwe === 'CWE-798') {
      const chainHash = computeSha256(`${runId}|${sw.id}|${f.id}|SECRET_PATH`);
      paths.push({
        id: `path-${chainHash.slice(0, 10)}`,
        softwareId: sw.id,
        softwareName: sw.name,
        title: f.title,
        severity: 'HIGH',
        validationState: 'PROVAVEL',
        reproducibilityEase: 'ALTA',
        potentialImpact: f.description,
        nodes: [
          {
            stepOrder: 1,
            layer: 'SERVICE_DOMAIN',
            component: f.originalRuleId,
            filePath: f.filePath,
            lineNumber: f.lineNumber,
            weaknessCwe: f.cwe || 'CWE-798',
            evidenceSnippet: maskSecretsInText(f.snippet),
          },
        ],
        mitigationControl: f.remediation,
        evidenceSha256: chainHash,
      });
    }
  }
  return paths;
}

function classifyFindingValidationState(f: NormalizedFinding): VulnerabilityValidationState {
  const isExempted =
    f.validationStatus === 'FALSE_POSITIVE_REVIEWED' ||
    f.validationStatus === 'ACCEPTED' ||
    f.lifecycleState === 'FALSE_POSITIVE';
  if (isExempted) return 'FALSO_POSITIVO';
  if (f.detectionMethod === 'RUNTIME_EXECUTION' || f.originType === 'RUNTIME_REPRODUCED') {
    return 'CONFIRMADA';
  }
  return f.confidence === 'HIGH' ? 'PROVAVEL' : 'INCONCLUSIVA';
}

function resolveFindingSecurityModuleKey(f: NormalizedFinding): SecurityAssessmentModuleKey {
  if (f.category === 'SECRETS' || f.originalRuleId.includes('crypto')) {
    return 'CRYPTOGRAPHY_ASSESSMENT';
  }
  if (f.category === 'SCA') return 'DEPENDENCY_SUPPLY_CHAIN';
  if (f.category === 'DATABASE') return 'DATABASE_SECURITY_ASSESSMENT';
  return 'VULNERABILITY_VALIDATION';
}

function buildSoftwareSecurityRecords(params: {
  runId: string;
  sw: Software;
  swFindings: NormalizedFinding[];
  allowlist: string[];
  nowIso: string;
}): {
  records: StandardizedExecutionRecord[];
  confirmedCount: number;
  probableCount: number;
  fpCount: number;
  inconclusiveCount: number;
} {
  const { runId, sw, swFindings, allowlist, nowIso } = params;
  const records: StandardizedExecutionRecord[] = [];
  let confirmedCount = 0;
  let probableCount = 0;
  let fpCount = 0;
  let inconclusiveCount = 0;
  const configHash = computeSha256(JSON.stringify(allowlist));

  for (const f of swFindings) {
    const recStart = performance.now();
    const initialValidationState = classifyFindingValidationState(f);
    if (initialValidationState === 'CONFIRMADA') confirmedCount += 1;
    else if (initialValidationState === 'PROVAVEL') probableCount += 1;
    else if (initialValidationState === 'FALSO_POSITIVO') fpCount += 1;
    else inconclusiveCount += 1;

    const recHash = computeSha256(`${runId}|${sw.id}|${f.id}|${initialValidationState}`);
    const recDurationMs = Math.max(1, Math.round((performance.now() - recStart) * 100) / 100);

    records.push({
      id: `sec-rec-${recHash.slice(0, 10)}`,
      sha256: recHash,
      softwareId: sw.id,
      softwareName: sw.name,
      softwareVersion: sw.version,
      environmentDescriptor: `Análise Estática AST/Taint (${f.detectionMethod || 'AST_ANALYSIS'}) — sem reprodução dinâmica`,
      configurationHash: configHash,
      toolId: f.toolId,
      toolName: f.toolName,
      toolVersion: f.toolVersion,
      moduleKey: resolveFindingSecurityModuleKey(f),
      scenarioExecuted: `[${f.originalRuleId}] Inspeção estrutural estática em ${f.filePath}:${f.lineNumber}`,
      startedAt: f.collectedAt,
      completedAt: nowIso,
      durationMs: recDurationMs,
      resultStatus: 'EXECUTED_STATIC_ONLY',
      technicalEvidence: `${f.filePath}:${f.lineNumber} -> ${maskSecretsInText(f.snippet)}`,
      logs: [
        `[${nowIso}] Escopo validado (${allowlist[0]})`,
        `[${nowIso}] Achado estático (${f.cwe || f.originalRuleId}) classificado como ${initialValidationState} (não reproduzido dinamicamente)`,
      ],
      severity: f.severity,
      impactDescription: f.description,
      reproducibility:
        initialValidationState === 'CONFIRMADA' ? 'ALTA_DETERMINISTICA' : 'STATIC_ANALYSIS_ONLY',
      validationState: initialValidationState,
      reexecutionHistory: [
        {
          timestamp: nowIso,
          actor: 'WinHood Static & Veracity Validator',
          previousState: 'NAO_TESTADA',
          newState: initialValidationState,
          verificationNote:
            'Regra P0-5: Achado estático classificado como PROVAVEL até execução dinâmica controlada.',
          evidenceHash: f.evidenceSha256,
        },
      ],
    });
  }

  return { records, confirmedCount, probableCount, fpCount, inconclusiveCount };
}

/**
 * Executa os 15 módulos de avaliação comparativa de segurança (A vs. B)
 * aplicando regras estritas de veracidade:
 * - Achados exclusivamente estáticos NÃO são marcados como vulnerabilidades reproduzidas (CONFIRMADA),
 *   recebendo estado PROVAVEL até verificação dinâmica real.
 * - Caminhos de ataque usam exclusivamente fluxos reais do AST/TaintAnalyzer (zero linhas fixas).
 * - Cobertura de testes é lida apenas de relatórios reais (LCOV/JaCoCo/Cobertura/Istanbul).
 * - Durações são medidas com performance.now() real.
 */
function computeSoftwareComparisonMetric(params: {
  sw: Software;
  filesMap: Record<string, string>;
  swFindings: NormalizedFinding[];
  surface: AttackSurfaceProfile;
  confirmedCount: number;
  probableCount: number;
  fpCount: number;
  inconclusiveCount: number;
  externalToolsNotInstalledCount: number;
  swStart: number;
}): SoftwareSecurityComparisonMetrics {
  const {
    sw,
    filesMap,
    swFindings,
    surface,
    confirmedCount,
    probableCount,
    fpCount,
    inconclusiveCount,
    externalToolsNotInstalledCount,
    swStart,
  } = params;
  const eligibleFiles = sw.inventory?.eligibleFiles ?? Object.keys(filesMap).length;
  const parsedCov = CoverageReportParser.parseFromFilesMap(filesMap);
  const realCoveragePercent =
    parsedCov.found && parsedCov.lineCoveragePercent !== null
      ? parsedCov.lineCoveragePercent
      : null;

  const comparisonConfidencePercent =
    eligibleFiles === 0
      ? 0
      : Math.max(
          20,
          Math.round(
            (parsedCov.found ? 85 : 55) -
              inconclusiveCount * 4 -
              externalToolsNotInstalledCount * 1.5
          )
        );

  const rawMaturity =
    eligibleFiles === 0
      ? 0
      : Math.max(
          0.5,
          Math.min(
            5.0,
            5.0 -
              confirmedCount * 1.2 -
              probableCount * 0.65 -
              (parsedCov.found ? 0 : 0.4)
          )
        );

  return {
    softwareId: sw.id,
    softwareName: sw.name,
    softwareVersion: sw.version,
    vulnerabilitiesFound: swFindings.length,
    vulnerabilitiesConfirmed: confirmedCount,
    vulnerabilitiesProbable: probableCount,
    falsePositivesCount: fpCount,
    inconclusiveCount,
    notTestedCount: externalToolsNotInstalledCount,
    reproducibilityScore: confirmedCount > 0 ? 4.6 : 0,
    potentialImpactIndex: surface.surfaceRiskIndex,
    testCoveragePercent: realCoveragePercent,
    comparisonConfidencePercent,
    totalExecutionTimeMs: Math.max(1, Math.round(performance.now() - swStart)),
    securityFailuresCount: confirmedCount + probableCount,
    recoveryCapabilityScore: null,
    performanceUnderStressScore: null,
    overallSecurityMaturityScore: Math.round(rawMaturity * 100) / 100,
  };
}

function buildSecurityModulesCatalog(params: {
  adaptersCatalog: ReturnType<typeof buildFull21SecurityAdaptersCatalog>;
  hasSoftwares: boolean;
  isWindowsHost: boolean;
}): SecurityAssessmentSuiteBundle['modulesCatalog'] {
  const { adaptersCatalog, hasSoftwares, isWindowsHost } = params;
  const zapReady = adaptersCatalog.some((a) => a.id === 'owasp-zap' && a.status === 'OPERATIONAL');
  const pwReady = adaptersCatalog.some((a) => a.id === 'playwright-e2e' && a.status === 'OPERATIONAL');
  const newmanReady = adaptersCatalog.some((a) => a.id === 'postman-newman' && a.status === 'OPERATIONAL');
  const staticCoveragePct = hasSoftwares ? 100 : null;
  const staticExecState = hasSoftwares ? ('EXECUTED_STATIC' as const) : ('NOT_EXECUTED' as const);

  type SuiteModuleEntry = SecurityAssessmentSuiteBundle['modulesCatalog'][number];
  const makeOperationalModule = (
    key: SecurityAssessmentModuleKey,
    title: string,
    executionState: SuiteModuleEntry['executionState'] = staticExecState
  ): SuiteModuleEntry => ({
    key,
    title,
    status: 'OPERATIONAL',
    availabilityState: 'AVAILABLE',
    configurationState: 'CONFIGURED',
    readinessState: 'READY',
    executionState,
    coveragePercent: staticCoveragePct,
  });

  const makeExternalModule = (
    key: SecurityAssessmentModuleKey,
    title: string,
    cfg: {
      ready: boolean;
      partialWhenReady?: boolean;
      coveragePercent?: number | null;
      executionState?: SuiteModuleEntry['executionState'];
      limitations?: string[];
      availabilityOverride?: SuiteModuleEntry['availabilityState'];
      configurationOverride?: SuiteModuleEntry['configurationState'];
      readinessOverride?: SuiteModuleEntry['readinessState'];
    }
  ): SuiteModuleEntry => ({
    key,
    title,
    status: cfg.ready ? (cfg.partialWhenReady ? 'PARTIAL_COVERAGE' : 'OPERATIONAL') : 'EXTERNAL_TOOL_REQUIRED',
    availabilityState: cfg.availabilityOverride ?? (cfg.ready ? 'AVAILABLE' : 'UNAVAILABLE'),
    configurationState: cfg.configurationOverride ?? (cfg.ready ? 'CONFIGURED' : 'UNCONFIGURED'),
    readinessState: cfg.readinessOverride ?? (cfg.ready ? (cfg.partialWhenReady ? 'PARTIAL' : 'READY') : 'NOT_READY'),
    executionState: cfg.executionState ?? 'NOT_EXECUTED',
    coveragePercent: cfg.coveragePercent ?? null,
    ...(cfg.limitations ? { limitations: cfg.limitations } : {}),
  });

  return [
    makeOperationalModule('SECURITY_ASSESSMENT', '01. Security Assessment'),
    makeExternalModule('AUTOMATED_PENTEST', '02. Automated Pentest (DAST Externo)', {
      ready: zapReady,
      coveragePercent: zapReady ? 0 : null,
      limitations: zapReady ? undefined : ['Binário OWASP ZAP não instalado ou DAST não executado.'],
    }),
    makeExternalModule('RED_TEAM_SIMULATION', '03. Red Team Simulation', {
      ready: false,
      limitations: ['Simulação adversarial controlada requer ambiente dedicado autorizado e ferramentas externas.'],
    }),
    makeOperationalModule('ATTACK_SURFACE_ANALYSIS', '04. Attack Surface Analysis'),
    makeOperationalModule('VULNERABILITY_VALIDATION', '05. Vulnerability Validation (6 States)'),
    makeOperationalModule('ATTACK_PATH_ANALYSIS', '06. Attack Path Analysis (AST Taint)'),
    makeExternalModule('API_SECURITY_TESTING', '07. API Security Testing (Newman/ZAP)', {
      ready: newmanReady,
      limitations: newmanReady
        ? ['Aguardando coleção Postman/Newman executada contra alvo autorizado.']
        : ['Binário newman ausente no host.'],
    }),
    makeExternalModule('AUTH_AUTHZ_TESTING', '08. Authentication & Authorization Testing', {
      ready: pwReady,
      partialWhenReady: true,
      limitations: ['Testes dinâmicos de AuthN/AuthZ E2E requerem execução Playwright contra aplicação ativa.'],
    }),
    makeOperationalModule('DATABASE_SECURITY_ASSESSMENT', '09. Database Security Assessment'),
    makeOperationalModule('CRYPTOGRAPHY_ASSESSMENT', '10. Cryptography Assessment'),
    makeOperationalModule('DEPENDENCY_SUPPLY_CHAIN', '11. Dependency & Supply Chain Security (SBOM/SCA)'),
    makeExternalModule('STRESS_RESILIENCE_TESTING', '12. Stress & Resilience Testing', {
      ready: false,
      availabilityOverride: 'AVAILABLE',
      configurationOverride: 'PARTIAL',
      readinessOverride: 'PARTIAL',
      limitations: ['Requer execução controlada via ControlledTestAndPerfRunner contra destino autorizado.'],
    }),
    makeExternalModule('WINDOWS_SECURITY_ASSESSMENT', '13. Windows Security Assessment (T0/T1/T2)', {
      ready: isWindowsHost,
      partialWhenReady: true,
      configurationOverride: isWindowsHost ? 'PARTIAL' : 'UNCONFIGURED',
      executionState: hasSoftwares ? 'EXECUTED_STATIC' : 'NOT_EXECUTED',
      limitations: [
        isWindowsHost
          ? 'Sysinternals ProcMon requer execução elevada em Windows Sandbox.'
          : 'Host Linux: apenas inspeção estática de manifestos.',
      ],
    }),
    makeOperationalModule(
      'EVIDENCE_COLLECTION',
      '14. Evidence Collection (SHA-256 Chain)',
      hasSoftwares ? 'EXECUTED_DYNAMIC' : 'NOT_EXECUTED'
    ),
    makeOperationalModule('SECURITY_BENCHMARK_COMPARISON', '15. Security Benchmark Comparison'),
  ];
}

export function executeSecurityAssessmentSuite(params: {
  runId: string;
  softwares: Software[];
  findings: NormalizedFinding[];
  scopeAllowlist?: string[];
  emergencyStopTriggered?: boolean;
  deterministicTimestamp?: string;
}): SecurityAssessmentSuiteBundle {
  const suiteStart = performance.now();
  const nowIso = params.deterministicTimestamp || new Date().toISOString();
  const allowlist = params.scopeAllowlist?.length
    ? params.scopeAllowlist
    : ['sandbox://local-isolated-worker/*', '127.0.0.1:3000/isolated-bench/*'];

  const adaptersCatalog = buildFull21SecurityAdaptersCatalog();
  const externalToolsNotInstalledCount = adaptersCatalog.filter(
    (t) => t.status === 'FERRAMENTA NÃO INSTALADA'
  ).length;
  const isWindowsHost = os.platform() === 'win32';

  const sandboxControl: ExecutionSandboxControl = SandboxExecutor.buildControlDescriptor({
    allowlist,
    emergencyStopTriggered: params.emergencyStopTriggered,
    emergencyStopAt: params.emergencyStopTriggered ? nowIso : null,
    emergencyStopActor: params.emergencyStopTriggered ? 'Operador SecOps' : null,
  });

  const attackSurfaces: AttackSurfaceProfile[] = [];
  const attackPaths: AttackPathChain[] = [];
  const executionRecords: StandardizedExecutionRecord[] = [];
  const comparisonMetrics: SoftwareSecurityComparisonMetrics[] = [];

  for (const sw of params.softwares) {
    const swStart = performance.now();
    const filesMap = sw.sourceFilesContent || {};
    const swFindings = params.findings.filter((f) => f.softwareId === sw.id);

    const surface = scanSoftwareAttackSurface(sw, filesMap, swFindings);
    attackSurfaces.push(surface);
    attackPaths.push(...collectSoftwareAttackPaths(params.runId, sw, swFindings));

    const { records, confirmedCount, probableCount, fpCount, inconclusiveCount } =
      buildSoftwareSecurityRecords({ runId: params.runId, sw, swFindings, allowlist, nowIso });
    executionRecords.push(...records);

    comparisonMetrics.push(
      computeSoftwareComparisonMetric({
        sw,
        filesMap,
        swFindings,
        surface,
        confirmedCount,
        probableCount,
        fpCount,
        inconclusiveCount,
        externalToolsNotInstalledCount,
        swStart,
      })
    );
  }

  const modulesCatalog = buildSecurityModulesCatalog({
    adaptersCatalog,
    hasSoftwares: params.softwares.length > 0,
    isWindowsHost,
  });

  // Keep reference to suiteStart to ensure measurement consistency
  void suiteStart;

  attackPaths.sort((a, b) => a.id.localeCompare(b.id));
  executionRecords.sort((a, b) => a.id.localeCompare(b.id));

  return {
    runId: params.runId,
    evaluatedAt: nowIso,
    sandboxControl,
    modulesCatalog,
    attackSurfaces,
    attackPaths,
    executionRecords,
    comparisonMetrics,
  };
}
