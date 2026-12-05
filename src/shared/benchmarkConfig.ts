/**
 * WinHood Canonical Benchmark Configuration, Domain Profiles & Pre-Analysis Catalog (Browser-Safe)
 *
 * Single canonical source of truth shared between Frontend (BenchmarkWizardModule,
 * SonarDockerCloudHubModule) and Backend (benchmarkOrchestrator, server.ts).
 * 100% browser-safe and Node.js-compatible (zero Node.js built-in imports).
 */

import type {
  BenchmarkCategoryKey,
  BenchmarkProfileConfig,
  ComparabilityReport,
  CriterionEvaluationOutcome,
  DimensionComparabilityEntry,
  DomainSpecializedProfile,
  EvaluationCriterionDefinition,
  NormalizedFinding,
  PreAnalysisSummary,
  Software,
  SourceAvailabilityKind,
  SourceIngestionState,
  ToolAdapterInfo,
} from '../types/benchmark';
import { ALL_BENCHMARK_CATEGORIES } from './benchmarkCategories';

export interface HardwareProfile {
  cpuModel: string;
  totalLogicalCores: number;
  activeThreadsLimit: number;
  totalMemoryMb: number;
  freeMemoryMb: number;
  memoryLimitMb: number;
  platform: string;
  architecture: string;
  performanceMode: 'ECONOMICAL' | 'BALANCED' | 'TURBO_MAX';
  multithreadCapable: boolean;
}

export const DEFAULT_EQUIVALENCE_ENVIRONMENT: BenchmarkProfileConfig['equivalenceEnvironment'] = {
  cpuCoresLimit: 4,
  memoryMbLimit: 4096,
  osTarget: 'Windows 11 Enterprise Sandbox / Linux Worker 6.8',
  workloadConcurrency: 100,
  dastFormalAuthorization: true,
  authorizedByOwner: 'CISO & Architecture Board (Auth #WH-2026-884)',
};

export const METHODOLOGY_CATALOG_VERSION = 'WINHOOD-CATALOG-v4.0.0';

/**
 * Canonical alias to ALL_BENCHMARK_CATEGORIES (single source of truth; no duplication).
 */
export const ALL_12_CATEGORIES: BenchmarkCategoryKey[] = ALL_BENCHMARK_CATEGORIES;

const EVALUATION_CRITERIA_TABLE = `
CRIT-FUNC-001|Implementação e Cobertura de Fluxos Funcionais Core|Verifica se os módulos principais do domínio declarados possuem implementação real verificável por AST e testes automatizados.|functionality|Confirmar implementação funcional real além de cascas vazias ou mocks.|AST_ANALYSIS|WinHood Native AST Engine|Módulos exportados;;Funções de domínio implementadas;;Arquivos de teste quando existentes|Aprovar apenas quando houver implementação verificável no código-fonte; ausência de erros de sintaxe isoladamente não aprova funcionalidade.|HIGH|25|Reduz pontuação proporcionalmente a requisitos não implementados ou não verificados.|Testes funcionais dinâmicos exigem execução de suíte de testes real.|||Qualquer software com código-fonte disponível
CRIT-FUNC-002|Validação de Contratos e Tratamento de Entradas Funcionais|Avalia se controladores, serviços ou handlers validam entradas e contratos de domínio.|functionality|Garantir que entradas inválidas não corrompam fluxos funcionais.|STATIC_ANALYSIS|WinHood Native AST Engine|Schemas de validação, guards de tipo ou verificações explícitas|Requer evidência positiva de validação de parâmetros/contratos.|MEDIUM|15|Penaliza ausência de validação em pontos de entrada públicos.|Validações delegadas a gateways externos não são visíveis no código local.|||Softwares que processam entrada de usuário, API ou CLI
CRIT-FUNC-KDBX-003|Derivação Criptográfica Argon2id/PBKDF2 e Cofre KDBX 4.x|Verifica implementação de derivação de chave resistente a GPU e parser autenticado de cofre de senhas/segredos.|functionality|Confirmar conformidade funcional específica para Gerenciadores de Senhas e Cofres de Segredos.|AST_ANALYSIS|WinHood Native AST Engine|Referências explícitas a Argon2id/PBKDF2/scrypt e cifragem autenticada AES-GCM/ChaCha20-Poly1305|Não aplicável (NOT_APPLICABLE) para softwares fora do domínio de cofre/senhas.|CRITICAL|30|Obrigatório para cofres de senhas; isento (NOT_APPLICABLE) para demais domínios.|Análise estática inspeciona primitivas invocadas, não entropia de hardware em runtime.|PASSWORD_MANAGER|Domínio Gerenciador de Senhas ou Cofre de Segredos|Somente aplicável a PASSWORD_MANAGER e SECRETS_VAULT
CRIT-QUAL-001|Complexidade Ciclomática e Cognitiva Controlada|Mede a complexidade ciclomática e cognitiva por função/arquivo em relação ao tamanho do código.|code_quality|Prevenir funções monolíticas de difícil manutenção e teste.|AST_ANALYSIS|WinHood Native Quality & Complexity Analyzer|Contagem de desvios condicionais, loops e aninhamento por arquivo|Complexidade média <= 15 por arquivo mantém nota máxima; acima aplica dedução graduada.|MEDIUM|20|Dedução baseada em limiares auditáveis de complexidade e dívida técnica.|Arquivos gerados automaticamente devem ser filtrados no inventário.|||
CRIT-QUAL-002|Controle de Duplicação de Código e Símbolos Órfãos|Audita densidade de blocos duplicados e variáveis/exportações mortas.|code_quality|Reduzir custo de manutenção e regressões por cópia de código.|STATIC_ANALYSIS|WinHood Native Quality & Complexity Analyzer|Percentual de linhas duplicadas e contagem de dead code|Densidade de duplicação <= 5.0% mantém conformidade Sonar way.|LOW|15|Dedução proporcional à densidade de linhas duplicadas.|Boilerplate de DTOs pode gerar similaridade sintática.|||
CRIT-SEC-001|Ausência de Execução Remota de Comandos / Code Injection (CWE-78 / CWE-94)|Inspeciona fluxos Source-to-Sink para eval, new Function, child_process.exec/execSync com interpolação não sanitizada.|security|Impedir execução arbitrária de código ou comandos de sistema operacional.|AST_ANALYSIS|WinHood Native SAST (AST/Pattern)|Grafo de chamadas AST e trechos de código de sinks de execução|Qualquer sink de execução dinâmica com dados externos reprova o critério com severidade BLOCKER/CRITICAL.|BLOCKER|35|Aplica dedução severa e aciona Penalty Cap de segurança.|Ofuscação extrema ou binários nativos exigem DAST/engenharia reversa.|||
CRIT-SEC-002|Gestão Segura de Segredos e Ausência de Credenciais Hardcoded (CWE-798)|Verifica se chaves privadas, tokens de API ou senhas estão embutidos no código-fonte.|security|Garantir que segredos residam exclusivamente em cofres ou variáveis de ambiente protegidas.|STATIC_ANALYSIS|WinHood Native Secret Scanner|Varredura de literais de alta entropia e padrões de chaves/tokens|Credenciais reais ou hardcoded em código de produção reprovam o critério.|CRITICAL|30|Dedução direta na dimensão security e bloqueio no Quality Gate.|Não audita variáveis injetadas apenas no ambiente de CI/CD externo.|||
CRIT-SEC-003|Criptografia Forte e Proteção de Dados em Repouso (CWE-327)|Exige evidência positiva de uso de algoritmos modernos (AES-256-GCM, ChaCha20, SHA-256/512, Argon2id, PBKDF2) e ausência de MD5/SHA1/DES.|security|Evitar algoritmos criptográficos quebrados e comprovar proteção criptográfica quando aplicável.|AST_ANALYSIS|WinHood Native SAST (AST/Pattern)|Importações e chamadas a primitivas criptográficas padronizadas|Ausência de MD5/SHA1 sem evidência positiva de criptografia forte resulta em INCONCLUSIVE/NOT_VERIFIED para bônus criptográfico, nunca aprovação automática.|HIGH|20|Penaliza algoritmos fracos; concede bônus apenas mediante evidência positiva real no código.|Configurações TLS de proxy reverso externo não constam no código da aplicação.|||Softwares que manipulam autenticação, sessões, tokens ou dados sensíveis
CRIT-SEC-004|Segurança da Cadeia de Suprimentos de Software (SCA / SBOM CycloneDX)|Audita dependências declaradas em manifestos contra CVEs conhecidas, EPSS e catálogo CISA KEV.|security|Mitigar riscos de pacotes de terceiros vulneráveis.|STATIC_ANALYSIS|WinHood Native SCA & Manifest Inspector|Lista de pacotes e correlação de CVEs|CVEs críticas ou presentes no CISA KEV aplicam penalidade severa em segurança.|HIGH|15|Dedução por CVE de acordo com severidade CVSS/EPSS.|Dependências transitivas exigem lockfile presente no pacote.||Manifesto de dependências (package.json, requirements.txt, etc.)|Qualquer software que utilize bibliotecas externas
CRIT-PERF-001|Eficiência Assintótica e Ausência de Bloqueio Síncrono de Event Loop / I/O|Identifica operações síncronas bloqueantes em rotas críticas, loops aninhados O(N^2+) evitáveis e vazamentos de timers/listeners.|performance|Prevenir degradação de latência P95/P99 e exaustão de CPU/memória.|STATIC_ANALYSIS|WinHood Native Quality & Complexity Analyzer|Inspeção estática de chamadas I/O síncronas e telemetria de runtime quando medida|Se não houver benchmark de runtime real medido, a avaliação limita-se a evidências estáticas de I/O e complexidade, registrando limitação explícita.|MEDIUM|20|Penaliza bloqueios síncronos; se runtime não foi executado, reduz confiança para MEDIUM/LOW.|Latência P95/P99 real requer execução de carga em ambiente equivalente.|||Qualquer software executável
CRIT-PERF-002|Telemetria de Latência P50/P95/P99 e Consumo de Memória sob Carga Controlada|Avalia medições reais de latência e memória coletadas por worker de carga em ambiente equivalente.|performance|Verificar cumprimento de SLAs de latência e footprint de recursos.|PERFORMANCE_TEST|k6 & OpenTelemetry Controlled Load Profiler|Métricas OTLP medidas em runtime|Marcado como NOT_EXECUTED quando apenas análise estática é realizada.|MEDIUM|20|Avaliado exclusivamente com telemetria real; nunca inferido estaticamente.|Não executável em modo puramente estático.||Ambiente de execução equivalente ativo|Serviços, APIs e aplicações executáveis
CRIT-ARCH-001|Acoplamento Modular, Coesão e Ausência de Dependências Circulares|Constrói o grafo de dependências entre módulos e verifica ciclos e violações de camadas.|architecture|Garantir arquitetura modular, testável e sem ciclos entre camadas.|AST_ANALYSIS|WinHood Native Architecture Graph Analyzer|Grafo de importações, índices de acoplamento aferente/eferente e lista de ciclos|Ciclos de dependência e violações de camada reduzem a nota com rastreabilidade ao módulo.|MEDIUM|20|Dedução por cada ciclo arquitetural ou violação de fronteira de camada.|Injeção de dependência puramente dinâmica por reflexão pode não aparecer em imports estáticos.||Múltiplos módulos de código-fonte disponíveis|Qualquer software com código-fonte estruturado em módulos
CRIT-ARCH-002|Isolamento de Camadas Clean/Hexagonal (Presentation -> Domain -> Persistence)|Verifica se controladores/UI não acessam diretamente drivers de banco de dados ou infraestrutura.|architecture|Preservar independência de regras de negócio em relação a detalhes de infraestrutura.|AST_ANALYSIS|WinHood Native Architecture Graph Analyzer|Arestas do grafo arquitetural entre camadas|Importações diretas de apresentação para persistência geram violação de camada.|MEDIUM|15|Dedução por violação de fronteira arquitetural.|Scripts utilitários de arquivo único não possuem separação multicamada.||Código-fonte estruturado em camadas|Sistemas em camadas, APIs e aplicações corporativas
CRIT-DB-001|Segurança de Queries Parametrizadas e Integridade de Persistência (CWE-89)|Avalia queries SQL/NoSQL, uso de prepared statements/ORM, transações e índices.|database|Prevenir SQL Injection e corrupção de estado persistente.|STATIC_ANALYSIS|WinHood Native SQL & Schema Auditor|Queries parametrizadas, schemas/migrations ou adaptadores de persistência|Se o software não possui camada de banco de dados e o domínio não exige persistência relacional/NoSQL, classificar como NOT_APPLICABLE.|CRITICAL|20|SQL Injection reprova o critério; ausência de banco em software stateless marca NOT_APPLICABLE.|Performance de plano de execução (EXPLAIN ANALYZE) requer instância de banco ativa.||Camada de persistência, banco de dados ou armazenamento estruturado presente|Softwares que utilizam banco de dados SQL/NoSQL ou persistência estruturada
CRIT-DB-002|Otimização de Schemas, Índices de Chaves Estrangeiras e Prevenção de SELECT *|Verifica presença de índices em colunas de junção e ausência de projeções irrestritas SELECT *.|database|Evitar full table scans e vazamento acidental de colunas sensíveis.|STATIC_ANALYSIS|WinHood Native SQL & Schema Auditor|Inspeção de arquivos .sql e repositórios de dados|Não aplicável para ferramentas stateless sem banco de dados.|MEDIUM|15|Dedução por ausência de índice ou SELECT * em tabela sensível.|Índices criados manualmente no SGBD fora das migrations não são visíveis.||Scripts SQL ou schemas ORM presentes|Softwares com persistência SQL/relacional
CRIT-REL-001|Tratamento Estruturado de Exceções e Recuperação de Falhas|Verifica blocos catch vazios, promises sem tratamento e ausência de fallbacks resilientes.|reliability|Evitar falhas silenciosas e quedas abruptas em produção.|AST_ANALYSIS|WinHood Native Quality & Complexity Analyzer|Inspeção de blocos try/catch, handlers de erro e testes automatizados|Blocos catch silenciosos ou erros engolidos geram penalidade direta.|HIGH|20|Penaliza cada bloco de exceção silenciado ou ausência de verificação de falha.|Testes de caos/resiliência sob falha de rede requerem execução em sandbox.|||
CRIT-REL-002|Densidade de Testes Automatizados e Verificação de Regressão|Verifica a existência e abrangência de arquivos de teste unitário e de integração no repositório.|reliability|Garantir rede de segurança contra regressões funcionais e operacionais.|STATIC_ANALYSIS|WinHood Native Quality & Complexity Analyzer|Arquivos *.test.* / *.spec.* e asserções verificadas|Zero arquivos de teste resulta em 0% de cobertura verificada (nunca fabricada).|MEDIUM|15|Ajusta nota de confiabilidade conforme cobertura real de testes.|Cobertura de linha/branch exata requer instrumentação de runtime.|||
CRIT-COMP-001|Portabilidade Multiplataforma e Padronização de Dependências|Inspeciona caminhos hardcoded dependentes de SO, manifestos de pacote e motores suportados.|compatibility|Garantir execução previsível nos sistemas operacionais e runtimes declarados.|STATIC_ANALYSIS|WinHood Native SCA & Manifest Inspector|package.json/manifestos, uso de path.join/resolve e APIs padrão|Caminhos absolutos hardcoded ou APIs obsoletas reduzem a pontuação.|LOW|10|Dedução proporcional a incompatibilidades de caminho ou runtime.|Compatibilidade binária de drivers de kernel exige teste em host nativo.||Código-fonte ou manifesto de empacotamento disponível|Qualquer software
CRIT-COMP-002|Interoperabilidade de Contratos e Padronização de Formatos de Exportação|Verifica suporte a formatos abertos padronizados (JSON, SARIF, CycloneDX, UTF-8).|compatibility|Facilitar integração com pipelines e ferramentas externas.|STATIC_ANALYSIS|WinHood Native AST Engine|Serializadores e parsers padronizados|Aderência a padrões abertos preserva pontuação máxima.|LOW|10|Dedução em caso de formatos proprietários bloqueantes.|Protocolos binários legados exigem especificação adicional.||Código-fonte disponível|Qualquer software
CRIT-USAB-001|Acessibilidade, Semântica de Interface e Feedback de Erros|Verifica atributos de acessibilidade (aria-*, role, labels), mensagens de erro claras e estrutura de componentes ou CLI.|usability|Assegurar operabilidade humana clara em interfaces gráficas ou CLIs.|STATIC_ANALYSIS|WinHood Native AST Engine|Componentes UI/CLI, atributos semânticos e mensagens de feedback|Para daemons/bibliotecas/CLIs puras sem UI gráfica, pode ser NOT_APPLICABLE conforme perfil de domínio.|LOW|10|Avalia presença de semântica acessível e tratamento amigável de estados.|Teste de usabilidade com usuários reais exige avaliação manual complementar.||Componentes de interface web/desktop ou interface CLI presentes|Softwares com UI (Web/Desktop/Mobile) ou CLI interativa
CRIT-INST-001|Automação de Build, Empacotamento e Higiene de Instalação|Verifica scripts de build/instalação reprodutíveis e ausência de mutações inseguras no sistema.|installation|Garantir instalação/deploy limpo, determinístico e auditável.|STATIC_ANALYSIS|WinHood Native SCA & Manifest Inspector|Scripts de build/start, lockfiles ou manifestos de instalação|Sem execução em Windows Sandbox real, a verificação é classificada como inspeção estática de manifesto (nunca simulada como execução real).|LOW|10|Penaliza ausência de scripts reprodutíveis ou comandos de instalação inseguros.|Diff de registro Windows T0/T1/T2 exige host Windows Sandbox ativo.||Manifestos de build, scripts de instalação ou configuração de container|Qualquer software distribuível ou implantável
CRIT-PRIV-001|Minimização de Dados, Ausência de Vazamento de PII em Logs e Rastreabilidade|Verifica se senhas, tokens, CPF/cartões ou segredos são despejados em console.log/telemetria sem mascaramento.|privacy|Garantir conformidade com LGPD/GDPR por design no código-fonte.|AST_ANALYSIS|WinHood Native SAST (AST/Pattern)|Inspeção de chamadas de log, serialização e controles de auditoria/redação|Exige ausência de vazamento em logs E evidência positiva de sanitização/auditoria para nota máxima.|HIGH|15|Vazamento de segredo/PII em log aplica penalidade severa em privacy e security.|Políticas jurídicas externas de retenção exigem revisão documental.|||Qualquer software que processe dados de usuários, credenciais ou logs
CRIT-PRIV-002|Trilha de Auditoria Imutável (Append-Only) e Redação de Segredos|Verifica se operações sensíveis geram registros de auditoria íntegros sem expor dados secretos.|privacy|Garantir não-repúdio e conformidade LGPD Art. 46.|AST_ANALYSIS|WinHood Native Data Protection & Encryption Scanner|Funções de auditoria/redação verificadas no código|Ausência de trilha de auditoria aplica dedução estrutural em privacidade.|MEDIUM|15|Concede nota máxima apenas com evidência positiva de redação e auditoria.|Sistemas de log externos (SIEM) fora do repositório não são inspecionados.||Código-fonte disponível|Sistemas corporativos, cofres e APIs
CRIT-DOC-001|Documentação Técnica, Arquitetural e Guias de Operação|Verifica a existência e densidade de documentação técnica (README, ARCHITECTURE, comentários JSDoc/TSDoc, contratos de API).|documentation|Permitir auditoria, onboarding e operação segura do software.|DOCUMENTATION_REVIEW|WinHood Native Quality & Complexity Analyzer|Arquivos Markdown (.md), especificações OpenAPI ou comentários de documentação estruturados|Avalia proporção real de artefatos de documentação e comentários técnicos no inventário.|LOW|10|Pontuação proporcional à presença verificada de documentação técnica e exemplos.|Wikis externas fora do repositório só são avaliadas se a URL oficial for fornecida.||Repositório ou pacote de código-fonte|Qualquer software
`.trim();

export const EVALUATION_CRITERIA_CATALOG: EvaluationCriterionDefinition[] =
  EVALUATION_CRITERIA_TABLE.split('\n').map((row) => {
    const [
      id,
      name,
      description,
      dimension,
      objective,
      verificationMethod,
      requiredTool,
      evidenceRaw,
      interpretationRule,
      severity,
      weightRaw,
      scoringRule,
      knownLimitation,
      domainRaw,
      prereqsRaw,
      applicabilityRaw,
    ] = row.split('|');
    return {
      id,
      name,
      description,
      domain: (domainRaw || 'GENERAL') as EvaluationCriterionDefinition['domain'],
      dimension: dimension as BenchmarkCategoryKey,
      objective,
      verificationMethod: verificationMethod as EvaluationCriterionDefinition['verificationMethod'],
      requiredTools: [requiredTool],
      prerequisites: prereqsRaw ? prereqsRaw.split(';;') : ['Código-fonte elegível disponível'],
      applicabilityConditions: applicabilityRaw
        ? applicabilityRaw.split(';;')
        : ['Qualquer software com código-fonte'],
      mandatoryEvidence: evidenceRaw.split(';;'),
      interpretationRule,
      severity: severity as EvaluationCriterionDefinition['severity'],
      weight: Number(weightRaw),
      scoringRule,
      version: '4.0.0',
      maintenanceState: 'ACTIVE',
      knownLimitations: [knownLimitation],
    };
  });

// 12 General Dimension Profiles + 15 Domain-Specialized Profiles = 27 Official Profiles
const DOMAIN_SPECIALIZED_PROFILES_JSON = "[{\"id\":\"general-functionality\",\"name\":\"Perfil Geral — Funcionalidade e Conformidade de Requisitos\",\"domainKey\":\"GENERAL_FUNCTIONALITY\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Avaliação transversal com foco prioritário em completude funcional, contratos e fluxos de negócio.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":26,\"code_quality\":11,\"security\":11,\"performance\":7,\"architecture\":7,\"database\":6,\"reliability\":11,\"compatibility\":4,\"usability\":4,\"installation\":4,\"privacy\":5,\"documentation\":4},\"requiredCriteriaIds\":[\"CRIT-FUNC-001\",\"CRIT-FUNC-002\",\"CRIT-REL-001\"],\"specializedChecks\":[\"Verificação de exportações de domínio\",\"Validação de entradas\"],\"targetApplications\":[\"Qualquer aplicação em validação funcional\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-code-quality\",\"name\":\"Perfil Geral — Qualidade de Código e Manutenibilidade (MQR)\",\"domainKey\":\"GENERAL_CODE_QUALITY\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Foco em Clean Code, baixa complexidade ciclomática/cognitiva, ausência de code smells e dívida técnica.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":24,\"security\":10,\"performance\":7,\"architecture\":14,\"database\":6,\"reliability\":7,\"compatibility\":3,\"usability\":3,\"installation\":3,\"privacy\":5,\"documentation\":11},\"requiredCriteriaIds\":[\"CRIT-QUAL-001\",\"CRIT-ARCH-001\",\"CRIT-DOC-001\"],\"specializedChecks\":[\"Densidade de dívida técnica\",\"Complexidade cognitiva por módulo\"],\"targetApplications\":[\"Bibliotecas, SDKs, Monolitos e Sistemas Corporativos\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-security\",\"name\":\"Perfil Geral — Segurança AppSec & DevSecOps (OWASP/CWE)\",\"domainKey\":\"GENERAL_SECURITY\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Auditoria intensiva de vulnerabilidades SAST, Taint Analysis Source-to-Sink, segredos e criptografia.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":7,\"security\":28,\"performance\":7,\"architecture\":7,\"database\":6,\"reliability\":10,\"compatibility\":3,\"usability\":3,\"installation\":3,\"privacy\":14,\"documentation\":5},\"requiredCriteriaIds\":[\"CRIT-SEC-001\",\"CRIT-SEC-002\",\"CRIT-SEC-003\",\"CRIT-PRIV-001\"],\"specializedChecks\":[\"Análise Source-to-Sink\",\"Detecção de CWE Top 25\",\"Varredura de segredos\"],\"targetApplications\":[\"Sistemas críticos e aplicações expostas\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-performance\",\"name\":\"Perfil Geral — Desempenho, Eficiência e Escalabilidade\",\"domainKey\":\"GENERAL_PERFORMANCE\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Foco em eficiência algorítmica, I/O não-bloqueante, uso de memória e latência.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":7,\"security\":11,\"performance\":25,\"architecture\":11,\"database\":6,\"reliability\":14,\"compatibility\":4,\"usability\":4,\"installation\":4,\"privacy\":5,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-PERF-001\",\"CRIT-REL-001\"],\"specializedChecks\":[\"Detecção de I/O síncrono bloqueante\",\"Complexidade de loops\"],\"targetApplications\":[\"Serviços de alto throughput e motores de processamento\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-architecture\",\"name\":\"Perfil Geral — Arquitetura, Modularidade e Acoplamento\",\"domainKey\":\"GENERAL_ARCHITECTURE\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Inspeção de grafos de dependência, acoplamento aferente/eferente, coesão e separação de camadas.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":17,\"security\":10,\"performance\":7,\"architecture\":24,\"database\":6,\"reliability\":7,\"compatibility\":3,\"usability\":3,\"installation\":3,\"privacy\":5,\"documentation\":8},\"requiredCriteriaIds\":[\"CRIT-ARCH-001\",\"CRIT-QUAL-001\"],\"specializedChecks\":[\"Detecção de ciclos entre módulos\",\"Violações de fronteira de camada\"],\"targetApplications\":[\"Sistemas distribuídos, monolitos modulares e plataformas\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-database\",\"name\":\"Perfil Geral — Persistência e Segurança de Dados\",\"domainKey\":\"GENERAL_DATABASE\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Foco em integridade de schemas, queries parametrizadas, prevenção de SQLi e eficiência de acesso a dados.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":7,\"security\":15,\"performance\":11,\"architecture\":7,\"database\":26,\"reliability\":7,\"compatibility\":4,\"usability\":4,\"installation\":4,\"privacy\":5,\"documentation\":3},\"requiredCriteriaIds\":[\"CRIT-DB-001\",\"CRIT-SEC-001\"],\"specializedChecks\":[\"Inspeção de queries SQL/ORM\",\"Prevenção de SQL Injection\"],\"targetApplications\":[\"Sistemas intensivos em dados\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-reliability\",\"name\":\"Perfil Geral — Confiabilidade, Resiliência e Tolerância a Falhas\",\"domainKey\":\"GENERAL_RELIABILITY\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Avalia tratamento de exceções, recuperação de falhas, cobertura de testes e estabilidade operacional.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":15,\"security\":11,\"performance\":7,\"architecture\":7,\"database\":6,\"reliability\":26,\"compatibility\":4,\"usability\":4,\"installation\":4,\"privacy\":5,\"documentation\":4},\"requiredCriteriaIds\":[\"CRIT-REL-001\",\"CRIT-FUNC-001\"],\"specializedChecks\":[\"Auditoria de blocos catch vazios\",\"Verificação de fluxos de erro\"],\"targetApplications\":[\"Sistemas de missão crítica\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-compatibility\",\"name\":\"Perfil Geral — Compatibilidade e Portabilidade Multiplataforma\",\"domainKey\":\"GENERAL_COMPATIBILITY\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Avalia aderência a padrões multiplataforma, dependências e interoperabilidade de SO/runtime.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":7,\"security\":10,\"performance\":7,\"architecture\":10,\"database\":5,\"reliability\":7,\"compatibility\":23,\"usability\":3,\"installation\":13,\"privacy\":5,\"documentation\":3},\"requiredCriteriaIds\":[\"CRIT-COMP-001\",\"CRIT-INST-001\"],\"specializedChecks\":[\"Verificação de caminhos agnósticos de SO\",\"Compatibilidade de motores\"],\"targetApplications\":[\"Aplicações multiplataforma Windows/Linux/macOS\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-usability\",\"name\":\"Perfil Geral — Usabilidade, Acessibilidade e Experiência Operacional\",\"domainKey\":\"GENERAL_USABILITY\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Foco em acessibilidade WCAG/ARIA, clareza de mensagens de erro e ergonomia de interface/CLI.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":13,\"code_quality\":7,\"security\":10,\"performance\":7,\"architecture\":7,\"database\":5,\"reliability\":7,\"compatibility\":3,\"usability\":23,\"installation\":3,\"privacy\":5,\"documentation\":10},\"requiredCriteriaIds\":[\"CRIT-USAB-001\",\"CRIT-FUNC-001\"],\"specializedChecks\":[\"Inspeção de semântica acessível\",\"Feedback estruturado de erro\"],\"targetApplications\":[\"Portais Web, Aplicações Desktop e CLIs interativas\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-installation\",\"name\":\"Perfil Geral — Instalação, Empacotamento e Ciclo de Vida\",\"domainKey\":\"GENERAL_INSTALLATION\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Foco em reprodutibilidade de build, limpeza de artefatos e segurança de scripts de instalação.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":7,\"security\":10,\"performance\":7,\"architecture\":7,\"database\":6,\"reliability\":7,\"compatibility\":14,\"usability\":3,\"installation\":24,\"privacy\":5,\"documentation\":3},\"requiredCriteriaIds\":[\"CRIT-INST-001\",\"CRIT-COMP-001\"],\"specializedChecks\":[\"Auditoria de scripts postinstall/build\",\"Higiene de desinstalação\"],\"targetApplications\":[\"Instaladores Desktop, pacotes CLI e imagens de container\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-privacy\",\"name\":\"Perfil Geral — Privacidade e Proteção de Dados (LGPD/GDPR)\",\"domainKey\":\"GENERAL_PRIVACY\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Auditoria de minimização de dados, redação de logs, proteção de PII e trilhas de auditoria.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":7,\"security\":21,\"performance\":7,\"architecture\":7,\"database\":7,\"reliability\":7,\"compatibility\":3,\"usability\":3,\"installation\":3,\"privacy\":24,\"documentation\":4},\"requiredCriteriaIds\":[\"CRIT-PRIV-001\",\"CRIT-SEC-002\",\"CRIT-SEC-003\"],\"specializedChecks\":[\"Prevenção de vazamento de PII em logs\",\"Criptografia em repouso\"],\"targetApplications\":[\"Sistemas que processam dados pessoais e sensíveis\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"general-documentation\",\"name\":\"Perfil Geral — Documentação Técnica e Auditabilidade\",\"domainKey\":\"GENERAL_DOCUMENTATION\",\"profileKind\":\"GENERAL_DIMENSION\",\"description\":\"Avalia completude de guias de arquitetura, operação, contratos de API e comentários técnicos.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":7,\"code_quality\":13,\"security\":10,\"performance\":7,\"architecture\":13,\"database\":5,\"reliability\":7,\"compatibility\":3,\"usability\":3,\"installation\":3,\"privacy\":5,\"documentation\":24},\"requiredCriteriaIds\":[\"CRIT-DOC-001\",\"CRIT-ARCH-001\"],\"specializedChecks\":[\"Inspeção de README/ARCHITECTURE\",\"Densidade de documentação técnica\"],\"targetApplications\":[\"Projetos Open Source, SDKs e plataformas corporativas\"],\"profileType\":\"GENERAL_DIMENSION\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"domain-vpn\",\"name\":\"Domínio Especializado — VPN e Tunelamento Seguro\",\"domainKey\":\"VPN\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Avaliação especializada para clientes/servidores VPN (WireGuard, OpenVPN, IPsec): foco em criptografia, kill-switch, prevenção de DNS leak, performance de rede e ausência de logs de tráfego.\",\"recommendedCategories\":[\"security\",\"privacy\",\"performance\",\"reliability\",\"compatibility\",\"installation\",\"code_quality\",\"architecture\",\"functionality\",\"documentation\"],\"notApplicableCategories\":[\"database\",\"usability\"],\"weights\":{\"functionality\":2,\"code_quality\":5,\"security\":30,\"performance\":15,\"architecture\":3,\"database\":0,\"reliability\":12,\"compatibility\":8,\"usability\":0,\"installation\":5,\"privacy\":20,\"documentation\":0},\"requiredCriteriaIds\":[\"CRIT-SEC-001\",\"CRIT-SEC-002\",\"CRIT-SEC-003\",\"CRIT-PRIV-001\",\"CRIT-PERF-001\",\"CRIT-REL-001\"],\"specializedChecks\":[\"Política No-Log / Ausência de telemetria de tráfego\",\"Criptografia de túnel autenticada\",\"Isolamento de privilégios de rede\"],\"targetApplications\":[\"Clientes VPN, Gateways WireGuard/OpenVPN, Proxies de Rede Segura\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"security\",\"privacy\",\"performance\",\"reliability\",\"compatibility\",\"installation\",\"code_quality\",\"architecture\",\"functionality\",\"documentation\"]},{\"id\":\"domain-password-manager\",\"name\":\"Domínio Especializado — Gerenciador de Senhas (KDBX / Zero-Knowledge)\",\"domainKey\":\"PASSWORD_MANAGER\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Perfil rigoroso para cofres de senhas pessoais e corporativos: exige KDF resistente a GPU (Argon2id/PBKDF2), cifragem autenticada (AES-256-GCM/ChaCha20), higienização de memória/clipboard e zero vazamento em logs.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":14,\"code_quality\":8,\"security\":32,\"performance\":2,\"architecture\":4,\"database\":5,\"reliability\":10,\"compatibility\":2,\"usability\":3,\"installation\":1,\"privacy\":18,\"documentation\":1},\"requiredCriteriaIds\":[\"CRIT-FUNC-KDBX-003\",\"CRIT-SEC-001\",\"CRIT-SEC-002\",\"CRIT-SEC-003\",\"CRIT-PRIV-001\"],\"specializedChecks\":[\"Derivação Argon2id/PBKDF2\",\"Integridade autenticada de cofre KDBX\",\"Zero exposição de senha mestre em logs\"],\"targetApplications\":[\"KeePassXC, Bitwarden, VaultCore, 1Password, Passbolt\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"domain-secrets-vault\",\"name\":\"Domínio Especializado — Cofre de Segredos e KMS Corporativo\",\"domainKey\":\"SECRETS_VAULT\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Avaliação para cofres de segredos de infraestrutura, rotação de credenciais, envelopes criptográficos, RBAC e trilhas de auditoria imutáveis.\",\"recommendedCategories\":[\"security\",\"privacy\",\"reliability\",\"functionality\",\"architecture\",\"code_quality\",\"performance\",\"database\",\"documentation\",\"compatibility\",\"installation\"],\"notApplicableCategories\":[\"usability\"],\"weights\":{\"functionality\":10,\"code_quality\":6,\"security\":35,\"performance\":3,\"architecture\":8,\"database\":4,\"reliability\":14,\"compatibility\":0,\"usability\":0,\"installation\":0,\"privacy\":18,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-FUNC-KDBX-003\",\"CRIT-SEC-001\",\"CRIT-SEC-002\",\"CRIT-SEC-003\",\"CRIT-PRIV-001\",\"CRIT-REL-001\"],\"specializedChecks\":[\"Envelope Encryption / KMS\",\"Trilha de auditoria criptográfica\",\"Controle de acesso de privilégio mínimo\"],\"targetApplications\":[\"HashiCorp Vault, Infisical, CyberArk, SOPS, Keywhiz\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"security\",\"privacy\",\"reliability\",\"functionality\",\"architecture\",\"code_quality\",\"performance\",\"database\",\"documentation\",\"compatibility\",\"installation\"]},{\"id\":\"domain-backup\",\"name\":\"Domínio Especializado — Sistemas de Backup, Deduplicação e Disaster Recovery\",\"domainKey\":\"BACKUP\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Foco em integridade de restauração (verificação SHA-256/Merkle), criptografia em repouso/trânsito, resiliência contra interrupções e throughput de I/O.\",\"recommendedCategories\":[\"reliability\",\"security\",\"performance\",\"functionality\",\"privacy\",\"compatibility\",\"installation\",\"code_quality\",\"architecture\",\"documentation\"],\"notApplicableCategories\":[\"usability\",\"database\"],\"weights\":{\"functionality\":12,\"code_quality\":5,\"security\":20,\"performance\":16,\"architecture\":2,\"database\":0,\"reliability\":30,\"compatibility\":5,\"usability\":0,\"installation\":0,\"privacy\":8,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-REL-001\",\"CRIT-SEC-003\",\"CRIT-PERF-001\",\"CRIT-FUNC-001\"],\"specializedChecks\":[\"Verificação de checksum de blocos\",\"Criptografia de snapshots\",\"Tolerância a falhas de I/O\"],\"targetApplications\":[\"Restic, BorgBackup, Duplicati, Kopia, Velero\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"reliability\",\"security\",\"performance\",\"functionality\",\"privacy\",\"compatibility\",\"installation\",\"code_quality\",\"architecture\",\"documentation\"]},{\"id\":\"domain-ticketing-itsm\",\"name\":\"Domínio Especializado — Gestão de Chamados, Service Desk e ITSM\",\"domainKey\":\"TICKETING_ITSM\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Avalia fluxos de SLA, filas de atendimento, persistência relacional, controle de acesso multi-tenant, privacidade de anexos/tickets e usabilidade.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":22,\"code_quality\":8,\"security\":14,\"performance\":4,\"architecture\":4,\"database\":14,\"reliability\":10,\"compatibility\":0,\"usability\":12,\"installation\":0,\"privacy\":10,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-FUNC-001\",\"CRIT-FUNC-002\",\"CRIT-DB-001\",\"CRIT-USAB-001\",\"CRIT-PRIV-001\"],\"specializedChecks\":[\"Isolamento de tickets por perfil\",\"Segurança de queries de busca/filtro\",\"Acessibilidade de formulários\"],\"targetApplications\":[\"GLPI, Zammad, osTicket, Redmine, Request Tracker\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"domain-crm\",\"name\":\"Domínio Especializado — CRM (Customer Relationship Management)\",\"domainKey\":\"CRM\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Foco em proteção de dados pessoais de clientes (LGPD/GDPR), integridade de banco de dados, segurança de APIs, usabilidade e regras de funil de vendas.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":18,\"code_quality\":8,\"security\":18,\"performance\":2,\"architecture\":4,\"database\":14,\"reliability\":6,\"compatibility\":0,\"usability\":10,\"installation\":0,\"privacy\":20,\"documentation\":0},\"requiredCriteriaIds\":[\"CRIT-PRIV-001\",\"CRIT-DB-001\",\"CRIT-SEC-001\",\"CRIT-FUNC-001\",\"CRIT-USAB-001\"],\"specializedChecks\":[\"Conformidade LGPD/PII de contatos\",\"Prevenção de SQLi em relatórios\",\"Controle de exportação de dados\"],\"targetApplications\":[\"SuiteCRM, EspoCRM, Twenty, Odoo CRM, Krayin\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"domain-erp\",\"name\":\"Domínio Especializado — ERP e Gestão Empresarial Integrada\",\"domainKey\":\"ERP\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Avalia consistência transacional financeira/estoque, arquitetura modular, banco de dados, auditoria fiscal/operacional e segurança RBAC.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":18,\"code_quality\":8,\"security\":16,\"performance\":5,\"architecture\":12,\"database\":20,\"reliability\":16,\"compatibility\":0,\"usability\":0,\"installation\":0,\"privacy\":5,\"documentation\":0},\"requiredCriteriaIds\":[\"CRIT-DB-001\",\"CRIT-REL-001\",\"CRIT-ARCH-001\",\"CRIT-SEC-001\",\"CRIT-FUNC-001\"],\"specializedChecks\":[\"Integridade transacional ACID\",\"Separação modular de domínios\",\"Trilha de auditoria financeira\"],\"targetApplications\":[\"ERPNext, Odoo, Dolibarr, iDempiere, Metasfresh\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"domain-desktop-app\",\"name\":\"Domínio Especializado — Aplicações Desktop (Windows / Electron / Tauri / Nativo)\",\"domainKey\":\"DESKTOP_APP\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Foco em segurança de IPC/empacotamento, higiene de instalação/desinstalação Windows, consumo de memória, responsividade de UI e compatibilidade de SO.\",\"recommendedCategories\":[\"security\",\"installation\",\"compatibility\",\"usability\",\"performance\",\"reliability\",\"functionality\",\"code_quality\",\"architecture\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[\"database\"],\"weights\":{\"functionality\":10,\"code_quality\":5,\"security\":20,\"performance\":12,\"architecture\":0,\"database\":0,\"reliability\":10,\"compatibility\":12,\"usability\":12,\"installation\":15,\"privacy\":4,\"documentation\":0},\"requiredCriteriaIds\":[\"CRIT-INST-001\",\"CRIT-COMP-001\",\"CRIT-USAB-001\",\"CRIT-SEC-001\",\"CRIT-PERF-001\"],\"specializedChecks\":[\"Isolamento de processo principal/renderer\",\"Artefatos residuais de instalação\",\"Portabilidade de caminhos de sistema\"],\"targetApplications\":[\"Aplicações Windows, Electron, Tauri, Qt, .NET WPF/WinUI\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"security\",\"installation\",\"compatibility\",\"usability\",\"performance\",\"reliability\",\"functionality\",\"code_quality\",\"architecture\",\"privacy\",\"documentation\"]},{\"id\":\"domain-web-app\",\"name\":\"Domínio Especializado — Aplicações Web Modernas (SPA / SSR / Full-Stack)\",\"domainKey\":\"WEB_APP\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Foco em prevenção de XSS/CSRF/Injection, acessibilidade WCAG, usabilidade, arquitetura de componentes, performance de renderização e privacidade.\",\"recommendedCategories\":[\"security\",\"usability\",\"functionality\",\"code_quality\",\"performance\",\"architecture\",\"privacy\",\"reliability\",\"compatibility\",\"documentation\"],\"notApplicableCategories\":[\"installation\",\"database\"],\"weights\":{\"functionality\":16,\"code_quality\":14,\"security\":22,\"performance\":10,\"architecture\":10,\"database\":0,\"reliability\":4,\"compatibility\":0,\"usability\":16,\"installation\":0,\"privacy\":6,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-SEC-001\",\"CRIT-USAB-001\",\"CRIT-FUNC-001\",\"CRIT-QUAL-001\",\"CRIT-ARCH-001\"],\"specializedChecks\":[\"Prevenção de DOM XSS / dangerouslySetInnerHTML\",\"Semântica ARIA e acessibilidade\",\"Modularidade de componentes\"],\"targetApplications\":[\"Aplicações React, Next.js, Vue, Angular, Svelte\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"security\",\"usability\",\"functionality\",\"code_quality\",\"performance\",\"architecture\",\"privacy\",\"reliability\",\"compatibility\",\"documentation\"]},{\"id\":\"domain-api\",\"name\":\"Domínio Especializado — APIs REST / GraphQL / gRPC e Gateways\",\"domainKey\":\"API_SERVICE\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Avalia segurança de endpoints (OWASP API Top 10), validação de payloads, latência/throughput, confiabilidade, contratos e persistência; isenta avaliação de interface visual (usability).\",\"recommendedCategories\":[\"security\",\"performance\",\"reliability\",\"functionality\",\"architecture\",\"code_quality\",\"database\",\"privacy\",\"documentation\",\"compatibility\"],\"notApplicableCategories\":[\"usability\",\"installation\"],\"weights\":{\"functionality\":14,\"code_quality\":10,\"security\":26,\"performance\":18,\"architecture\":8,\"database\":4,\"reliability\":16,\"compatibility\":0,\"usability\":0,\"installation\":0,\"privacy\":2,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-SEC-001\",\"CRIT-SEC-002\",\"CRIT-FUNC-002\",\"CRIT-PERF-001\",\"CRIT-REL-001\"],\"specializedChecks\":[\"Validação estrita de schema de entrada\",\"Autenticação/Autorização por rota\",\"Ausência de bloqueio de Event Loop\"],\"targetApplications\":[\"Backends Node.js/Express/Fastify, Go, Python FastAPI, Spring Boot, .NET Web API\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"security\",\"performance\",\"reliability\",\"functionality\",\"architecture\",\"code_quality\",\"database\",\"privacy\",\"documentation\",\"compatibility\"]},{\"id\":\"domain-microservices\",\"name\":\"Domínio Especializado — Microsserviços e Sistemas Distribuídos\",\"domainKey\":\"MICROSERVICES\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Foco em desacoplamento arquitetural, tolerância a falhas, observabilidade, contratos assíncronos, performance e segurança entre serviços.\",\"recommendedCategories\":[\"architecture\",\"reliability\",\"performance\",\"security\",\"code_quality\",\"functionality\",\"database\",\"documentation\",\"compatibility\",\"installation\"],\"notApplicableCategories\":[\"usability\",\"privacy\"],\"weights\":{\"functionality\":8,\"code_quality\":10,\"security\":16,\"performance\":16,\"architecture\":24,\"database\":4,\"reliability\":20,\"compatibility\":0,\"usability\":0,\"installation\":0,\"privacy\":0,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-ARCH-001\",\"CRIT-REL-001\",\"CRIT-PERF-001\",\"CRIT-SEC-001\"],\"specializedChecks\":[\"Baixo acoplamento eferente\",\"Resiliência e tratamento de falhas de rede\",\"Isolamento de contexto delimitado\"],\"targetApplications\":[\"Malhas de microsserviços, Workers de mensageria, Event-Driven Systems\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"architecture\",\"reliability\",\"performance\",\"security\",\"code_quality\",\"functionality\",\"database\",\"documentation\",\"compatibility\",\"installation\"]},{\"id\":\"domain-database-engine\",\"name\":\"Domínio Especializado — Motores de Banco de Dados, ORMs e Camadas de Dados\",\"domainKey\":\"DATABASE_ENGINE\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Avaliação aprofundada de motores de armazenamento, indexação, concorrência, segurança de queries, performance de I/O e confiabilidade.\",\"recommendedCategories\":[\"database\",\"performance\",\"reliability\",\"security\",\"architecture\",\"code_quality\",\"functionality\",\"compatibility\",\"documentation\"],\"notApplicableCategories\":[\"usability\",\"installation\",\"privacy\"],\"weights\":{\"functionality\":4,\"code_quality\":6,\"security\":12,\"performance\":20,\"architecture\":8,\"database\":32,\"reliability\":18,\"compatibility\":0,\"usability\":0,\"installation\":0,\"privacy\":0,\"documentation\":0},\"requiredCriteriaIds\":[\"CRIT-DB-001\",\"CRIT-PERF-001\",\"CRIT-REL-001\",\"CRIT-SEC-001\"],\"specializedChecks\":[\"Prevenção de SQL/Query Injection\",\"Consistência de transações e locks\",\"Eficiência de estruturas de dados\"],\"targetApplications\":[\"Engines SQL/NoSQL, Drivers, Query Builders, ORMs e Camadas de Cache\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"database\",\"performance\",\"reliability\",\"security\",\"architecture\",\"code_quality\",\"functionality\",\"compatibility\",\"documentation\"]},{\"id\":\"domain-monitoring\",\"name\":\"Domínio Especializado — Sistemas de Monitoramento, Observabilidade e SIEM\",\"domainKey\":\"MONITORING_OBSERVABILITY\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Avalia coletores de métricas/logs/traces, baixo overhead de CPU/memória, retenção segura, sanitização de dados sensíveis e confiabilidade.\",\"recommendedCategories\":[\"performance\",\"reliability\",\"security\",\"privacy\",\"architecture\",\"functionality\",\"code_quality\",\"usability\",\"documentation\",\"compatibility\",\"installation\"],\"notApplicableCategories\":[\"database\"],\"weights\":{\"functionality\":8,\"code_quality\":6,\"security\":16,\"performance\":24,\"architecture\":10,\"database\":0,\"reliability\":22,\"compatibility\":0,\"usability\":0,\"installation\":0,\"privacy\":12,\"documentation\":2},\"requiredCriteriaIds\":[\"CRIT-PERF-001\",\"CRIT-REL-001\",\"CRIT-PRIV-001\",\"CRIT-SEC-001\"],\"specializedChecks\":[\"Sanitização de credenciais em telemetria\",\"Baixo overhead de coleta\",\"Resiliência de buffer de eventos\"],\"targetApplications\":[\"Prometheus Exporters, Agentes OpenTelemetry, SIEMs, Dashboards de Observabilidade\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"performance\",\"reliability\",\"security\",\"privacy\",\"architecture\",\"functionality\",\"code_quality\",\"usability\",\"documentation\",\"compatibility\",\"installation\"]},{\"id\":\"domain-devsecops-tool\",\"name\":\"Domínio Especializado — Ferramentas DevSecOps, SAST, SCA e Auditoria\",\"domainKey\":\"DEVSECOPS_TOOL\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Perfil calibrado para analisadores estáticos, scanners de segurança, motores de benchmark e ferramentas de CI/CD: exige determinismo, rastreabilidade, precisão e segurança na análise de código não-confiável.\",\"recommendedCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"],\"notApplicableCategories\":[],\"weights\":{\"functionality\":14,\"code_quality\":18,\"security\":24,\"performance\":6,\"architecture\":10,\"database\":2,\"reliability\":16,\"compatibility\":0,\"usability\":0,\"installation\":0,\"privacy\":4,\"documentation\":6},\"requiredCriteriaIds\":[\"CRIT-SEC-001\",\"CRIT-QUAL-001\",\"CRIT-REL-001\",\"CRIT-ARCH-001\",\"CRIT-FUNC-001\",\"CRIT-DOC-001\"],\"specializedChecks\":[\"Determinismo de execução\",\"Isolamento ao analisar artefatos externos\",\"Rastreabilidade SHA-256 de achados\"],\"targetApplications\":[\"Scanners SAST/SCA, Plataformas de Benchmarking, Linters, Orquestradores DevSecOps\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"functionality\",\"code_quality\",\"security\",\"performance\",\"architecture\",\"database\",\"reliability\",\"compatibility\",\"usability\",\"installation\",\"privacy\",\"documentation\"]},{\"id\":\"prof-domain-cli-tool\",\"name\":\"Domínio Especializado — Ferramentas CLI, Infraestrutura (IaC) e Utilitários de Sistema\",\"domainKey\":\"CLI_TOOL\",\"profileKind\":\"DOMAIN_SPECIALIZED\",\"description\":\"Foco em hardening de linha de comando/infraestrutura, execução com privilégio mínimo, reprodutibilidade, segurança de segredos e portabilidade; isenta banco de dados e UI gráfica.\",\"recommendedCategories\":[\"security\",\"installation\",\"reliability\",\"compatibility\",\"architecture\",\"code_quality\",\"performance\",\"documentation\",\"privacy\",\"functionality\"],\"notApplicableCategories\":[\"usability\",\"database\"],\"weights\":{\"functionality\":0,\"code_quality\":6,\"security\":28,\"performance\":0,\"architecture\":10,\"database\":0,\"reliability\":18,\"compatibility\":12,\"usability\":0,\"installation\":20,\"privacy\":0,\"documentation\":6},\"requiredCriteriaIds\":[\"CRIT-SEC-001\",\"CRIT-SEC-002\",\"CRIT-INST-001\",\"CRIT-COMP-001\",\"CRIT-REL-001\"],\"specializedChecks\":[\"Ausência de credenciais em manifestos\",\"Scripts idempotentes e auditáveis\",\"Execução sem root desnecessário\"],\"targetApplications\":[\"Ferramentas CLI, Módulos Terraform/Ansible, Dockerfiles, Daemons Linux/Windows\"],\"profileType\":\"DOMAIN_SPECIALIZED\",\"enabledCategories\":[\"security\",\"installation\",\"reliability\",\"compatibility\",\"architecture\",\"code_quality\",\"performance\",\"documentation\",\"privacy\",\"functionality\"]}]";

export const DOMAIN_SPECIALIZED_PROFILES: DomainSpecializedProfile[] = JSON.parse(
  DOMAIN_SPECIALIZED_PROFILES_JSON
) as DomainSpecializedProfile[];

export function getProfileByIdOrDomain(profileId?: string, domainKey?: string): DomainSpecializedProfile | undefined {
  if (profileId) {
    const byId = DOMAIN_SPECIALIZED_PROFILES.find(
      (p) => p.id === profileId || (profileId === 'domain-infrastructure' && p.id === 'prof-domain-cli-tool')
    );
    if (byId) return byId;
  }
  if (domainKey) {
    const normalized = domainKey.trim().toUpperCase();
    const byDomain = DOMAIN_SPECIALIZED_PROFILES.find(
      (p) =>
        p.domainKey.toUpperCase() === normalized ||
        p.id.toUpperCase() === normalized ||
        (normalized === 'INFRASTRUCTURE' && p.id === 'prof-domain-cli-tool')
    );
    if (byDomain) return byDomain;
  }
  return undefined;
}

export function inferSoftwareDomainKey(software: Software): string {
  if (software.functionalDomain && software.functionalDomain.trim()) {
    const explicit = software.functionalDomain.trim().toUpperCase();
    if (explicit === 'PASSWORD_SECURITY_VAULT') return 'PASSWORD_MANAGER';
    return explicit;
  }
  const tags = [
    ...(software.domainTags || []),
    software.category || '',
    software.name || '',
    software.description || '',
  ]
    .join(' ')
    .toLowerCase();

  const domainInferenceRules = `
PASSWORD_MANAGER|kdbx,password,senha,keepass,bitwarden
SECRETS_VAULT|vault,secret,segredo,kms
GAME_INTERACTIVE|game,arcade,engine 2d,unity
CLI_TOOL|cli,command line
VPN|vpn,wireguard,openvpn,tunnel
BACKUP|backup,restic,borg,snapshot
TICKETING_ITSM|ticket,chamado,itsm,helpdesk,glpi
CRM|crm,customer relationship
ERP|erp,enterprise resource
DEVSECOPS_TOOL|sast,devsecops,benchmark,sonar,scanner
MONITORING_OBSERVABILITY|monitor,observability,prometheus,telemetry
MICROSERVICES|microservice,microsservi
API_SERVICE|api,graphql,rest,grpc
DESKTOP_APP|desktop,electron,tauri,wpf
DATABASE_ENGINE|database,postgres,sqlite,orm
CLI_TOOL|infra,terraform,docker,kubernetes
`.trim();

  for (const row of domainInferenceRules.split('\n')) {
    const [domainKey, keywordsCsv] = row.split('|');
    if (keywordsCsv.split(',').some((kw) => tags.includes(kw))) {
      return domainKey;
    }
  }
  return 'WEB_APP';
}

const PUBLIC_DOC_ORIGINS = new Set(['PUBLIC_DOCUMENTATION_ONLY', 'OFFICIAL_MARKET_SOURCE']);

function resolveDeclaredIngestionState(software: Software): SourceIngestionState | null {
  if (software.ingestionState) return software.ingestionState;
  if (software.dataOrigin === 'DEMO_FIXTURE' || software.dataOrigin === 'TEST_FIXTURE') {
    return software.dataOrigin;
  }
  if (
    software.sourceType === 'PUBLIC_DOCUMENTATION_ONLY' ||
    (software.dataOrigin && PUBLIC_DOC_ORIGINS.has(software.dataOrigin))
  ) {
    return 'PUBLIC_DOCUMENTATION_ONLY';
  }
  if (software.sourceType === 'METADATA_ONLY' || software.dataOrigin === 'METADATA_ONLY') {
    return 'METADATA_ONLY';
  }
  return null;
}

export function determineSourceIngestionState(software: Software): SourceIngestionState {
  const declared = resolveDeclaredIngestionState(software);
  if (declared) return declared;

  const fileEntries = Object.keys(software.sourceFilesContent || {});
  const invEligible = software.inventory?.eligibleFiles ?? fileEntries.length;
  if (fileEntries.length === 0 && invEligible === 0) {
    return software.sourceManifest?.importStatus === 'FAILED' ? 'SOURCE_FAILED' : 'METADATA_ONLY';
  }
  const hasPartialStatus =
    software.sourceManifest?.importStatus === 'PARTIAL' ||
    (software.inventory?.errorFilesCount ?? 0) > 0;
  if (hasPartialStatus) {
    return 'SOURCE_PARTIAL';
  }
  return software.inventory?.verifiedIntegrity && fileEntries.length > 0
    ? 'SOURCE_VALIDATED'
    : 'SOURCE_IMPORTED';
}

export function determineSourceAvailability(software: Software): SourceAvailabilityKind {
  if (software.sourceAvailability) {
    return software.sourceAvailability;
  }
  const ingestion = determineSourceIngestionState(software);
  if (ingestion === 'PUBLIC_DOCUMENTATION_ONLY') return 'PUBLIC_DOCUMENTATION_ONLY';
  if (ingestion === 'METADATA_ONLY' || ingestion === 'SOURCE_FAILED') return 'CLOSED_SOURCE';
  if (ingestion === 'SOURCE_PARTIAL') return 'PARTIAL_SOURCE';
  return 'FULL_SOURCE';
}

const EXEMPT_FINDING_STATES = new Set([
  'ACCEPTED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
  'FALSE_POSITIVE_REVIEWED',
  'WONT_FIX',
  'VERIFIED_RESOLVED',
  'NOT_REPRODUCIBLE',
  'INCONCLUSIVE',
]);

function filterActiveSoftwareFindings(
  findings: NormalizedFinding[],
  softwareId: string
): NormalizedFinding[] {
  return findings.filter((f) => {
    if (f.softwareId !== softwareId) return false;
    const st = f.lifecycleState || f.validationStatus || '';
    return !EXEMPT_FINDING_STATES.has(st) && !EXEMPT_FINDING_STATES.has(f.validationStatus || '');
  });
}

function buildCriterionBaseOutcome(
  crit: (typeof EVALUATION_CRITERIA_CATALOG)[number],
  nowIso: string,
  fields: Omit<
    CriterionEvaluationOutcome,
    'criterionId' | 'criterionName' | 'dimension' | 'domain' | 'verificationMethod' | 'evaluatedAt'
  >
): CriterionEvaluationOutcome {
  return {
    criterionId: crit.id,
    criterionName: crit.name,
    dimension: crit.dimension,
    domain: crit.domain,
    verificationMethod: crit.verificationMethod,
    evaluatedAt: nowIso,
    ...fields,
  };
}

function evaluateCriterionPrecheck(params: {
  crit: (typeof EVALUATION_CRITERIA_CATALOG)[number];
  swDomain: string;
  allCode: string;
  hasRealSource: boolean;
  ingestionState: SourceIngestionState;
  enabledCategories: BenchmarkCategoryKey[];
  notApplicableCategories: BenchmarkCategoryKey[];
  nowIso: string;
}): CriterionEvaluationOutcome | null {
  const {
    crit,
    swDomain,
    allCode,
    hasRealSource,
    ingestionState,
    enabledCategories,
    notApplicableCategories,
    nowIso,
  } = params;

  const isDimensionNotApplicable = notApplicableCategories.includes(crit.dimension);
  const isCriterionDomainMismatch =
    crit.domain !== 'GENERAL' &&
    crit.domain !== swDomain &&
    !(crit.domain === 'PASSWORD_MANAGER' && swDomain === 'SECRETS_VAULT');
  const hasDatabaseCode =
    /(?:\bSELECT\b|\bINSERT\s+INTO\b|\bUPDATE\b|\bCREATE\s+TABLE\b|prisma\.|sequelize|typeorm|knex|mongoose|sqlite|postgres|redis|localStorage|IndexedDB|writeFileSync|readFileSync)/i.test(
      allCode
    );
  const isDbNotApplicable =
    crit.dimension === 'database' &&
    !hasDatabaseCode &&
    !['DATABASE_ENGINE', 'ERP', 'CRM', 'TICKETING_ITSM'].includes(swDomain);

  if (isDimensionNotApplicable || isCriterionDomainMismatch || isDbNotApplicable) {
    return buildCriterionBaseOutcome(crit, nowIso, {
      status: 'NOT_APPLICABLE',
      verificationLevel: 'NOT_APPLICABLE',
      scoreImpact: 0,
      evidenceSummary: isCriterionDomainMismatch
        ? `Critério específico do domínio ${crit.domain}; não aplicável ao domínio ${swDomain} deste software.`
        : `Dimensão ${crit.dimension} classificada como NÃO APLICÁVEL para a arquitetura/domínio do software.`,
      evidenceReferences: [],
      limitations: [],
    });
  }

  if (!enabledCategories.includes(crit.dimension)) {
    return buildCriterionBaseOutcome(crit, nowIso, {
      status: 'NOT_EXECUTED',
      verificationLevel: 'NOT_FOUND',
      scoreImpact: 0,
      evidenceSummary: `Dimensão ${crit.dimension} desabilitada no escopo desta execução.`,
      evidenceReferences: [],
      limitations: ['Dimensão fora do escopo selecionado pelo usuário.'],
    });
  }

  if (!hasRealSource) {
    return buildCriterionBaseOutcome(crit, nowIso, {
      status: 'NOT_VERIFIED',
      verificationLevel: 'INCONCLUSIVE',
      scoreImpact: 0,
      evidenceSummary: `Código-fonte real não disponível (estado de ingestão: ${ingestionState}). Critério não pôde ser verificado tecnicamente.`,
      evidenceReferences: [],
      limitations: [`Ingestão em estado ${ingestionState} impede verificação estática/AST.`],
    });
  }

  return null;
}

function evaluateSpecializedCryptoCriterion(params: {
  crit: (typeof EVALUATION_CRITERIA_CATALOG)[number];
  allCode: string;
  filePaths: string[];
  activeFindings: NormalizedFinding[];
  nowIso: string;
}): CriterionEvaluationOutcome | null {
  const { crit, allCode, filePaths, activeFindings, nowIso } = params;

  if (crit.id === 'CRIT-FUNC-KDBX-003') {
    const hasKdf = /(argon2id|argon2|pbkdf2Sync|scryptSync)/i.test(allCode);
    const hasAead = /(aes-256-gcm|chacha20-poly1305|createCipheriv)/i.test(allCode);
    const ok = hasKdf && hasAead;
    return buildCriterionBaseOutcome(crit, nowIso, {
      status: ok ? 'PASSED_VALIDATED' : 'FAILED_VALIDATED',
      verificationLevel: ok ? 'IMPLEMENTATION_FOUND' : 'NOT_FOUND',
      scoreImpact: ok ? 0 : -1.5,
      evidenceSummary: ok
        ? 'Primitivas Argon2id/PBKDF2 e cifragem autenticada AES-256-GCM/ChaCha20-Poly1305 identificadas no código-fonte.'
        : 'Cofre de senhas/segredos sem evidência completa de derivação KDF forte (Argon2id/PBKDF2) + cifragem autenticada AEAD.',
      evidenceReferences: filePaths.slice(0, ok ? 3 : 2),
      limitations: crit.knownLimitations,
    });
  }

  if (crit.id !== 'CRIT-SEC-003') return null;

  const weakCrypto = activeFindings.filter(
    (f) => f.cwe === 'CWE-327' || /MD5|SHA-?1|DES/i.test(f.title)
  );
  if (weakCrypto.length > 0) {
    return buildCriterionBaseOutcome(crit, nowIso, {
      status: 'FAILED_VALIDATED',
      verificationLevel: 'IMPLEMENTATION_FOUND',
      scoreImpact: -1.2,
      evidenceSummary: `Detectado uso de primitiva criptográfica fraca ou obsoleta (${weakCrypto.map((w) => w.originalRuleId).join(', ')}).`,
      evidenceReferences: weakCrypto.map((w) => `${w.filePath}:${w.lineNumber}`),
      limitations: crit.knownLimitations,
    });
  }

  const strongCrypto =
    /(aes-256-gcm|chacha20-poly1305|argon2id|pbkdf2Sync|scryptSync|crypto\.subtle|createHmac\(\s*['"]sha256['"])/i.test(
      allCode
    );
  if (strongCrypto) {
    return buildCriterionBaseOutcome(crit, nowIso, {
      status: 'PASSED_VALIDATED',
      verificationLevel: 'IMPLEMENTATION_FOUND',
      scoreImpact: 0.15,
      evidenceSummary:
        'Primitivas criptográficas fortes (AES-256-GCM / SHA-256 / Argon2id / PBKDF2) verificadas positivamente no código.',
      evidenceReferences: filePaths.slice(0, 3),
      limitations: crit.knownLimitations,
    });
  }

  return buildCriterionBaseOutcome(crit, nowIso, {
    status: 'INCONCLUSIVE',
    verificationLevel: 'INCONCLUSIVE',
    scoreImpact: 0,
    evidenceSummary:
      'Nenhum algoritmo fraco detectado, porém não há evidência positiva de implementação de criptografia em repouso/autenticada nos arquivos analisados.',
    evidenceReferences: [],
    limitations: [
      'Ausência de padrão vulnerável isoladamente não comprova implementação de proteção criptográfica.',
    ],
  });
}

function evaluateSingleCriterion(params: {
  crit: (typeof EVALUATION_CRITERIA_CATALOG)[number];
  swDomain: string;
  allCode: string;
  filePaths: string[];
  hasRealSource: boolean;
  ingestionState: SourceIngestionState;
  activeFindings: NormalizedFinding[];
  enabledCategories: BenchmarkCategoryKey[];
  notApplicableCategories: BenchmarkCategoryKey[];
  nowIso: string;
}): CriterionEvaluationOutcome {
  const { crit, filePaths, activeFindings, nowIso } = params;

  const precheck = evaluateCriterionPrecheck(params);
  if (precheck) return precheck;

  const specialized = evaluateSpecializedCryptoCriterion(params);
  if (specialized) return specialized;

  const dimFindings = activeFindings.filter((f) =>
    f.mqrImpacts.some((m) => (m.benchmarkCategory || m.category) === crit.dimension)
  );
  if (dimFindings.length > 0) {
    const totalDeduction = dimFindings.reduce((acc, f) => {
      const imp = f.mqrImpacts.find((m) => (m.benchmarkCategory || m.category) === crit.dimension);
      return acc + (imp ? imp.scoreDeduction : -0.25);
    }, 0);
    return buildCriterionBaseOutcome(crit, nowIso, {
      status: 'FAILED_VALIDATED',
      verificationLevel: 'IMPLEMENTATION_FOUND',
      scoreImpact: Number(totalDeduction.toFixed(2)),
      evidenceSummary: `${dimFindings.length} apontamento(s) confirmado(s) em ${crit.dimension}: ${dimFindings
        .slice(0, 3)
        .map((f) => `${f.originalRuleId} (${f.filePath}:${f.lineNumber})`)
        .join('; ')}.`,
      evidenceReferences: dimFindings.map((f) => `${f.filePath}:${f.lineNumber}`),
      limitations: crit.knownLimitations,
    });
  }

  const hasTests = filePaths.some((p) => /\.(test|spec)\.(ts|tsx|js|jsx|py|go|rs|java|cs)$/i.test(p));
  return buildCriterionBaseOutcome(crit, nowIso, {
    status: 'PASSED_VALIDATED',
    verificationLevel: hasTests ? 'VALIDATED_BY_TEST' : 'IMPLEMENTATION_FOUND',
    scoreImpact: 0,
    evidenceSummary: `Inspeção estática/AST concluída em ${filePaths.length} arquivo(s) elegível(is) sem violações para ${crit.id}.`,
    evidenceReferences: filePaths.slice(0, 3),
    limitations: crit.knownLimitations,
  });
}

export function evaluateCriteriaForSoftware(params: {
  software: Software;
  findings: NormalizedFinding[];
  enabledCategories: BenchmarkCategoryKey[];
  notApplicableCategories: BenchmarkCategoryKey[];
}): CriterionEvaluationOutcome[] {
  const { software, findings, enabledCategories, notApplicableCategories } = params;
  const swDomain = inferSoftwareDomainKey(software);
  const sourceFiles = software.sourceFilesContent || {};
  const filePaths = Object.keys(sourceFiles);
  const allCode = Object.values(sourceFiles).join('\n');
  const ingestionState = determineSourceIngestionState(software);
  const hasRealSource =
    filePaths.length > 0 &&
    ingestionState !== 'METADATA_ONLY' &&
    ingestionState !== 'PUBLIC_DOCUMENTATION_ONLY' &&
    ingestionState !== 'SOURCE_FAILED';
  const activeFindings = filterActiveSoftwareFindings(findings, software.id);
  const nowIso = new Date().toISOString();

  return EVALUATION_CRITERIA_CATALOG.map((crit) =>
    evaluateSingleCriterion({
      crit,
      swDomain,
      allCode,
      filePaths,
      hasRealSource,
      ingestionState,
      activeFindings,
      enabledCategories,
      notApplicableCategories,
      nowIso,
    })
  );
}

function buildDimensionComparabilityEntry(params: {
  category: BenchmarkCategoryKey;
  softwares: Software[];
  enabledCats: BenchmarkCategoryKey[];
  notApplicableCats: BenchmarkCategoryKey[];
  sourceAvailabilityBySoftware: Record<string, SourceAvailabilityKind>;
  criteriaOutcomesBySoftware: Record<string, CriterionEvaluationOutcome[]>;
}): DimensionComparabilityEntry {
  const {
    category,
    softwares,
    enabledCats,
    notApplicableCats,
    sourceAvailabilityBySoftware,
    criteriaOutcomesBySoftware,
  } = params;

  if (notApplicableCats.includes(category)) {
    return {
      category,
      comparable: false,
      status: 'NOT_APPLICABLE',
      coverageBySoftware: Object.fromEntries(softwares.map((s) => [s.id, 0])),
      sourceAvailabilityBySoftware,
      commonCriteriaCount: 0,
      notes: 'Dimensão marcada como NÃO APLICÁVEL pelo perfil de domínio.',
    };
  }

  if (!enabledCats.includes(category)) {
    return {
      category,
      comparable: false,
      status: 'NOT_COMPARABLE',
      coverageBySoftware: Object.fromEntries(softwares.map((s) => [s.id, 0])),
      sourceAvailabilityBySoftware,
      commonCriteriaCount: 0,
      notes: 'Dimensão desabilitada no escopo configurado.',
    };
  }

  const coverageBySoftware: Record<string, number> = {};
  let allHaveFullCoverage = true;
  let anyHasCoverage = false;

  for (const sw of softwares) {
    const avail = sourceAvailabilityBySoftware[sw.id];
    const swOutcomes = (criteriaOutcomesBySoftware[sw.id] || []).filter(
      (o) => o.dimension === category
    );
    const isSwNotApplicable =
      swOutcomes.length > 0 && swOutcomes.every((o) => o.status === 'NOT_APPLICABLE');

    if (isSwNotApplicable) {
      coverageBySoftware[sw.id] = 0;
      allHaveFullCoverage = false;
    } else if (avail === 'FULL_SOURCE') {
      coverageBySoftware[sw.id] = 100;
      anyHasCoverage = true;
    } else if (avail === 'PARTIAL_SOURCE') {
      coverageBySoftware[sw.id] = 55;
      allHaveFullCoverage = false;
      anyHasCoverage = true;
    } else {
      coverageBySoftware[sw.id] = 0;
      allHaveFullCoverage = false;
    }
  }

  const status: DimensionComparabilityEntry['status'] = allHaveFullCoverage
    ? 'COMPARABLE'
    : anyHasCoverage
      ? 'PARTIALLY_COMPARABLE'
      : 'NOT_COMPARABLE';

  const notesMap: Record<DimensionComparabilityEntry['status'], string> = {
    COMPARABLE: 'Mesma metodologia, versão de algoritmo e disponibilidade integral de código.',
    PARTIALLY_COMPARABLE:
      'Comparabilidade parcial devido a diferença de cobertura ou aplicabilidade entre os alvos.',
    NOT_COMPARABLE: 'Dimensão não comparável por ausência de artefatos verificáveis.',
    NOT_APPLICABLE: 'Dimensão marcada como NÃO APLICÁVEL pelo perfil de domínio.',
  };

  return {
    category,
    comparable: status === 'COMPARABLE',
    status,
    coverageBySoftware,
    sourceAvailabilityBySoftware,
    commonCriteriaCount: EVALUATION_CRITERIA_CATALOG.filter((c) => c.dimension === category).length,
    notes: notesMap[status],
  };
}

function checkComparabilityPremises(
  softwares: Software[],
  environmentEquivalent: boolean,
  blockingReasons: string[]
): {
  sourceAvailabilityBySoftware: Record<string, SourceAvailabilityKind>;
  domainCompatible: boolean;
  sourceAvailabilityCompatible: boolean;
} {
  const sourceAvailabilityBySoftware: Record<string, SourceAvailabilityKind> = {};
  const domainsBySoftware: Record<string, string> = {};
  const blockedIngestionStates = new Set([
    'METADATA_ONLY',
    'SOURCE_FAILED',
    'PUBLIC_DOCUMENTATION_ONLY',
  ]);

  for (const sw of softwares) {
    sourceAvailabilityBySoftware[sw.id] = determineSourceAvailability(sw);
    domainsBySoftware[sw.id] = inferSoftwareDomainKey(sw);
    const ing = determineSourceIngestionState(sw);
    if (blockedIngestionStates.has(ing)) {
      blockingReasons.push(
        `Software "${sw.name}" possui estado de ingestão ${ing} (sem código-fonte auditável completo).`
      );
    }
  }

  const distinctDomains = Array.from(new Set(Object.values(domainsBySoftware)));
  const domainCompatible =
    distinctDomains.length <= 1 ||
    distinctDomains.every((d) =>
      ['PASSWORD_MANAGER', 'SECRETS_VAULT', 'PASSWORD_SECURITY_VAULT'].includes(d)
    ) ||
    distinctDomains.every((d) => ['API_SERVICE', 'MICROSERVICES', 'WEB_APP'].includes(d));

  if (!domainCompatible && softwares.length > 1) {
    blockingReasons.push(
      `Domínios funcionais incompatíveis para comparação direta: ${softwares
        .map((s) => `${s.name} (${domainsBySoftware[s.id]})`)
        .join(' vs ')}.`
    );
  }

  const availabilities = Object.values(sourceAvailabilityBySoftware);
  const hasFullSource = availabilities.includes('FULL_SOURCE');
  const hasNonSource = availabilities.some((a) =>
    ['PUBLIC_DOCUMENTATION_ONLY', 'CLOSED_SOURCE', 'MANUAL_ASSESSMENT'].includes(a)
  );
  const sourceAvailabilityCompatible =
    !(hasFullSource && hasNonSource) && !availabilities.includes('CLOSED_SOURCE');

  if (!sourceAvailabilityCompatible && softwares.length > 1) {
    blockingReasons.push(
      `Assimetria severa de disponibilidade de código-fonte entre os softwares (${softwares
        .map((s) => `${s.name}: ${sourceAvailabilityBySoftware[s.id]}`)
        .join(' vs ')}) impede declaração justa de vencedor oficial.`
    );
  }

  if (!environmentEquivalent && softwares.length > 1) {
    blockingReasons.push(
      'Ambientes de execução ou limites de recursos não equivalentes entre os softwares avaliados.'
    );
  }

  return { sourceAvailabilityBySoftware, domainCompatible, sourceAvailabilityCompatible };
}

function resolveOverallComparabilityStatus(params: {
  overallComparable: boolean;
  domainCompatible: boolean;
  sourceAvailabilityCompatible: boolean;
  hasBlockingReasons: boolean;
}): NonNullable<ComparabilityReport['overallStatus']> {
  if (params.overallComparable) return 'COMPARABLE';
  if (!params.domainCompatible) return 'NOT_COMPARABLE';
  if (!params.sourceAvailabilityCompatible || params.hasBlockingReasons) {
    return 'INCONCLUSIVE_COMPARISON';
  }
  return 'PARTIALLY_COMPARABLE';
}

export function evaluateSoftwareComparability(params: {
  softwares: Software[];
  profile?: BenchmarkProfileConfig;
  enabledCategories?: BenchmarkCategoryKey[];
  notApplicableCategories?: BenchmarkCategoryKey[];
  algorithmVersion?: string;
  environmentEquivalent?: boolean;
  criteriaOutcomesBySoftware?: Record<string, CriterionEvaluationOutcome[]>;
}): ComparabilityReport {
  const {
    softwares,
    profile,
    enabledCategories: paramEnabledCategories,
    notApplicableCategories: paramNotApplicableCategories,
    algorithmVersion = 'WINHOOD-SONAR-MQR-v3.0.0',
    environmentEquivalent = true,
    criteriaOutcomesBySoftware = {},
  } = params;

  const blockingReasons: string[] = [];
  const warnings: string[] = [];
  const { sourceAvailabilityBySoftware, domainCompatible, sourceAvailabilityCompatible } =
    checkComparabilityPremises(softwares, environmentEquivalent, blockingReasons);

  const enabledCats =
    paramEnabledCategories?.length
      ? paramEnabledCategories
      : profile?.enabledCategories?.length
        ? profile.enabledCategories
        : ALL_12_CATEGORIES;
  const notApplicableCats = paramNotApplicableCategories || profile?.notApplicableCategories || [];

  const dimensionMatrix = ALL_12_CATEGORIES.map((category) =>
    buildDimensionComparabilityEntry({
      category,
      softwares,
      enabledCats,
      notApplicableCats,
      sourceAvailabilityBySoftware,
      criteriaOutcomesBySoftware,
    })
  );

  const scopeCompatible = dimensionMatrix.some((d) => d.comparable);
  if (!scopeCompatible) {
    blockingReasons.push('Nenhuma dimensão possui cobertura equivalente para comparação técnica.');
  }

  const overallComparable =
    domainCompatible &&
    scopeCompatible &&
    environmentEquivalent &&
    sourceAvailabilityCompatible &&
    blockingReasons.length === 0;

  const canDeclareOfficialWinner = softwares.length > 1 && overallComparable;
  if (!canDeclareOfficialWinner && softwares.length > 1) {
    warnings.push(
      'Declaração de vencedor oficial bloqueada pelo Motor de Imparcialidade: consulte as razões de bloqueio e a matriz de comparabilidade por dimensão.'
    );
  }

  const overallStatus = resolveOverallComparabilityStatus({
    overallComparable,
    domainCompatible,
    sourceAvailabilityCompatible,
    hasBlockingReasons: blockingReasons.length > 0,
  });

  return {
    overallComparable,
    overallStatus,
    canDeclareOfficialWinner,
    domainCompatible,
    objectiveCompatible: true,
    scopeCompatible,
    methodologyCompatible: true,
    environmentCompatible: environmentEquivalent,
    sourceAvailabilityCompatible,
    algorithmVersionMatches: Boolean(algorithmVersion),
    blockingReasons,
    warnings,
    sourceAvailabilityBySoftware,
    dimensionMatrix,
  };
}

function normalizePreAnalysisCallArgs(
  paramsOrSoftware:
    | {
        software: Software;
        profile?: BenchmarkProfileConfig;
        adapters?: ToolAdapterInfo[];
      }
    | Software,
  enabledCategoriesArg?: BenchmarkCategoryKey[],
  weightsArg?: Record<BenchmarkCategoryKey, number>,
  profileIdArg?: string
): {
  software: Software;
  profile: Partial<BenchmarkProfileConfig>;
  adapters: ToolAdapterInfo[];
} {
  const isObjectCall = (
    val:
      | {
          software: Software;
          profile?: BenchmarkProfileConfig;
          adapters?: ToolAdapterInfo[];
        }
      | Software
  ): val is {
    software: Software;
    profile?: BenchmarkProfileConfig;
    adapters?: ToolAdapterInfo[];
  } => typeof val === 'object' && val !== null && 'software' in val;

  if (isObjectCall(paramsOrSoftware)) {
    return {
      software: paramsOrSoftware.software,
      profile: paramsOrSoftware.profile || {},
      adapters: paramsOrSoftware.adapters || [],
    };
  }

  const matchedProfile = getProfileByIdOrDomain(profileIdArg, paramsOrSoftware.functionalDomain);
  return {
    software: paramsOrSoftware,
    profile: {
      id: profileIdArg || matchedProfile?.id || 'custom-profile',
      name: matchedProfile?.name || 'Perfil Customizado',
      enabledCategories:
        enabledCategoriesArg || matchedProfile?.recommendedCategories || ALL_12_CATEGORIES,
      notApplicableCategories: matchedProfile?.notApplicableCategories || [],
      weights: weightsArg || matchedProfile?.weights,
    },
    adapters: [],
  };
}

const DEFAULT_NATIVE_TOOLS = [
  'WinHood Native AST Engine',
  'WinHood Native SAST (Taint Mode)',
  'WinHood Native Secret Scanner',
  'WinHood Native Quality & Complexity Analyzer',
  'WinHood Native Architecture Graph Analyzer',
];

function computePreAnalysisCriteriaCounts(
  swDomain: string,
  enabledCats: BenchmarkCategoryKey[],
  notApplicableCats: BenchmarkCategoryKey[],
  filesEligible: number
): {
  applicableCriteriaCount: number;
  notApplicableCriteriaCount: number;
  nonExecutableCriteriaCount: number;
} {
  let applicableCriteriaCount = 0;
  let notApplicableCriteriaCount = 0;
  let nonExecutableCriteriaCount = 0;

  for (const crit of EVALUATION_CRITERIA_CATALOG) {
    const isNa =
      notApplicableCats.includes(crit.dimension) ||
      (crit.domain !== 'GENERAL' && crit.domain !== swDomain);
    if (isNa) {
      notApplicableCriteriaCount += 1;
    } else if (!enabledCats.includes(crit.dimension) || filesEligible === 0) {
      nonExecutableCriteriaCount += 1;
    } else {
      applicableCriteriaCount += 1;
    }
  }
  return { applicableCriteriaCount, notApplicableCriteriaCount, nonExecutableCriteriaCount };
}

function resolvePreAnalysisFileCounts(software: Software) {
  const inv = software.inventory;
  const sourceFiles = Object.keys(software.sourceFilesContent || {});
  const filesDiscovered = inv?.discoveredFilesCount ?? inv?.totalFiles ?? sourceFiles.length;
  const filesReceived = inv?.receivedFilesCount ?? inv?.totalFiles ?? sourceFiles.length;
  const filesEligible = inv?.eligibleFiles ?? sourceFiles.length;
  const totalLinesOfCode =
    inv?.totalLinesOfCode ??
    Object.values(software.sourceFilesContent || {}).reduce(
      (acc, c) => acc + c.split(/\r?\n/).filter((l) => l.trim().length > 0).length,
      0
    );
  const filesIgnored = inv?.ignoredFilesCount ?? Math.max(0, filesDiscovered - filesEligible);
  const filesUnsupported = inv?.unsupportedFilesCount ?? 0;
  return {
    inv,
    filesDiscovered,
    filesReceived,
    filesEligible,
    totalLinesOfCode,
    filesIgnored,
    filesUnsupported,
  };
}

function resolvePreAnalysisToolLists(adapters: ToolAdapterInfo[]) {
  const availableTools =
    adapters.length > 0
      ? adapters
          .filter((a) => a.status === 'OPERATIONAL' || a.status === 'INTEGRAÇÃO CONFIGURADA')
          .map((a) => a.name)
      : DEFAULT_NATIVE_TOOLS;
  const missingTools = adapters
    .filter(
      (a) => a.status === 'FERRAMENTA NÃO INSTALADA' || a.status === 'INTEGRAÇÃO NÃO CONFIGURADA'
    )
    .map((a) => `${a.name} (${a.status})`);
  return { availableTools, missingTools };
}

export function buildPreAnalysisSummary(
  paramsOrSoftware:
    | {
        software: Software;
        profile?: BenchmarkProfileConfig;
        adapters?: ToolAdapterInfo[];
      }
    | Software,
  enabledCategoriesArg?: BenchmarkCategoryKey[],
  weightsArg?: Record<BenchmarkCategoryKey, number>,
  profileIdArg?: string
): PreAnalysisSummary {
  const { software, profile, adapters } = normalizePreAnalysisCallArgs(
    paramsOrSoftware,
    enabledCategoriesArg,
    weightsArg,
    profileIdArg
  );

  const ingestionState = determineSourceIngestionState(software);
  const sourceAvailability = determineSourceAvailability(software);
  const {
    inv,
    filesDiscovered,
    filesReceived,
    filesEligible,
    totalLinesOfCode,
    filesIgnored,
    filesUnsupported,
  } = resolvePreAnalysisFileCounts(software);
  const { availableTools, missingTools } = resolvePreAnalysisToolLists(adapters);

  const enabledCats = profile.enabledCategories?.length
    ? profile.enabledCategories
    : ALL_12_CATEGORIES;
  const swDomain = inferSoftwareDomainKey(software);
  const domainProfile = getProfileByIdOrDomain(profile.id, swDomain);
  const notApplicableCats = profile.notApplicableCategories?.length
    ? profile.notApplicableCategories
    : domainProfile?.notApplicableCategories || [];

  const { applicableCriteriaCount, notApplicableCriteriaCount, nonExecutableCriteriaCount } =
    computePreAnalysisCriteriaCounts(swDomain, enabledCats, notApplicableCats, filesEligible);

  const limitations: string[] = [];
  if (filesEligible === 0) {
    limitations.push(
      `Nenhum arquivo de código-fonte elegível disponível (estado: ${ingestionState}). A avaliação não atribuirá notas numéricas sem evidência.`
    );
  }
  if (missingTools.length > 0) {
    limitations.push(
      `Ferramentas CLI externas não instaladas no host (${missingTools.length}): a análise utilizará exclusivamente o motor AST nativo do WinHood e registrará as ferramentas externas como NOT_INSTALLED.`
    );
  }
  if (!profile.equivalenceEnvironment?.dastFormalAuthorization) {
    limitations.push(
      'Testes intrusivos/DAST desabilitados por ausência de autorização formal do proprietário.'
    );
  }

  const estimatedPotentialCoveragePercent =
    filesEligible === 0
      ? 0
      : sourceAvailability === 'FULL_SOURCE'
        ? Math.round(
            (applicableCriteriaCount /
              Math.max(1, applicableCriteriaCount + nonExecutableCriteriaCount)) *
              100
          )
        : 50;

  return {
    softwareId: software.id,
    softwareName: software.name,
    softwareVersion: software.version,
    ingestionState,
    sourceAvailability,
    integrityVerified: Boolean((inv?.verifiedIntegrity ?? true) && filesEligible > 0),
    calculatedPackageSha256: software.packageSha256 || 'UNVERIFIED',
    filesDiscovered,
    filesReceived,
    filesEligible,
    eligibleFiles: filesEligible,
    totalFiles: filesReceived,
    totalLinesOfCode,
    filesIgnored,
    filesUnsupported,
    availableTools,
    missingTools,
    applicableCriteriaCount,
    verifiableCriteriaCount: applicableCriteriaCount,
    notApplicableCriteriaCount,
    nonExecutableCriteriaCount,
    notApplicableCategories: notApplicableCats,
    inferredDomain: swDomain,
    recommendedProfileName: domainProfile?.name || profile.name || 'Benchmark Completo Corporativo',
    requiresFormalAuthorization: true,
    limitations,
    warnings: limitations,
    estimatedPotentialCoveragePercent,
  };
}
