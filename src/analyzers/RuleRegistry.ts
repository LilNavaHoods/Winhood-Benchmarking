import crypto from 'node:crypto';
import {
  CLEAN_CODE_ATTRIBUTE_TO_CATEGORY,
  type CleanCodeAttribute,
  type CleanCodeAttributeCategory,
  type IssueKind,
  type RuleDefinition,
  type RulePackMetadata,
  type RuleStandardsMapping,
  type SoftwareQuality,
  type SoftwareQualityImpact,
  type SoftwareQualitySeverity,
  type SupportedAstLanguage,
} from './types';

import { MODULAR_RULEPACK_BUNDLES } from './rulepacks';
import {
  WINHOOD_CANONICAL_ENGINE_VERSION,
  WINHOOD_CANONICAL_RULE_CATALOG_VERSION,
} from '../shared/versionInfo';

export const RULE_ENGINE_VERSION = WINHOOD_CANONICAL_ENGINE_VERSION;
export const RULE_CATALOG_VERSION = WINHOOD_CANONICAL_RULE_CATALOG_VERSION;

const BUILTIN_RULES_DATA: RuleDefinition[] = [
  {
    ruleId: 'ts:S3649',
    title: 'SQL Injection via concatenação ou interpolação de string',
    description:
      'Detecta consultas SQL construídas por concatenação ou template literal com variáveis potencialmente controladas por usuário.',
    category: 'SAST',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owaspTop10: 'A03:2021',
    cweTop25Rank: 3,
    cvssBase: 9.8,
    version: '1.2.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 30,
    remediation: 'Substituir por Prepared Statements parametrizados (? ou $1).',
    evidenceRequirement: 'Arquivo, linha, trecho da chamada SQL e expressão concatenada.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['db.query("SELECT * FROM users WHERE id = " + userId)'],
    negativeExamples: ['db.query("SELECT id, email FROM users WHERE id = $1", [userId])'],
  },
  {
    ruleId: 'taint:S3649',
    title: 'SQL Injection interprocedural / cross-file (Source -> Sink)',
    description:
      'Rastreia fluxo de dados contaminados entre funções e arquivos até sinks de execução SQL sem parametrização ou sanitização numérica.',
    category: 'SAST',
    severity: 'BLOCKER',
    cwe: 'CWE-89',
    owaspTop10: 'A03:2021',
    cweTop25Rank: 3,
    cvssBase: 9.8,
    version: '2.0.0',
    sinceEngineVersion: '4.0.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'C#', 'Go'],
    requiresAst: true,
    effortMinutes: 35,
    remediation: 'Sanitizar entrada na borda e utilizar queries parametrizadas no repositório.',
    evidenceRequirement: 'Fluxo Source -> Propagator -> Sink com arquivo, linha e snippet em cada salto.',
    packId: 'winhood-taint-core',
    positiveExamples: ['function handle(req) { return repo.findByRaw(req.query.filter); }'],
    negativeExamples: ['function handle(req) { return repo.findById(Number(req.query.id)); }'],
  },
  {
    ruleId: 'ts:S2076',
    title: 'OS Command Injection / eval dinâmico',
    description:
      'Detecta execução de comandos de sistema operacional via shell com argumentos interpolados dinamicamente.',
    category: 'SAST',
    severity: 'BLOCKER',
    cwe: 'CWE-78',
    owaspTop10: 'A03:2021',
    cweTop25Rank: 7,
    cvssBase: 9.8,
    version: '1.3.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 30,
    remediation: 'Utilizar execFile/spawn com shell: false e validação estrita.',
    evidenceRequirement: 'Arquivo, linha, snippet da invocação de processo e argumento não confiável.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['execSync(`tar -czf ${targetPath} ./data`)'],
    negativeExamples: ['execFileSync("tar", ["-czf", safeArchive, "./data"], { shell: false })'],
  },
  {
    ruleId: 'taint:S2076',
    title: 'Command Injection interprocedural (Source -> Sink)',
    description:
      'Rastreia entrada controlada por usuário até funções de execução de comando do sistema operacional (exec/system/subprocess).',
    category: 'SAST',
    severity: 'BLOCKER',
    cwe: 'CWE-78',
    owaspTop10: 'A03:2021',
    cweTop25Rank: 7,
    cvssBase: 9.8,
    version: '2.0.0',
    sinceEngineVersion: '4.0.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'Go'],
    requiresAst: true,
    effortMinutes: 35,
    remediation: 'Eliminar invocação de shell com entrada controlada por usuário.',
    evidenceRequirement: 'Fluxo Source -> Propagator -> Sink até o comando OS.',
    packId: 'winhood-taint-core',
    positiveExamples: ['def run_cmd(user_cmd): os.system("ls " + user_cmd)'],
    negativeExamples: ['subprocess.run(["ls", "-la"], shell=False, check=True)'],
  },
  {
    ruleId: 'taint:S1523',
    title: 'Code Injection interprocedural via eval/Function',
    description:
      'Detecta propagação de dados externos até motores de avaliação dinâmica de código (eval, new Function, compile).',
    category: 'SAST',
    severity: 'BLOCKER',
    cwe: 'CWE-95',
    owaspTop10: 'A03:2021',
    cweTop25Rank: 11,
    cvssBase: 9.4,
    version: '1.1.0',
    sinceEngineVersion: '4.1.0',
    languages: ['TypeScript', 'JavaScript', 'Python'],
    requiresAst: true,
    effortMinutes: 30,
    remediation: 'Eliminar eval/new Function com entrada dinâmica.',
    evidenceRequirement: 'Fluxo Source -> Sink até chamada de avaliação dinâmica.',
    packId: 'winhood-taint-core',
    positiveExamples: ['function calc(expr) { return eval(expr); }'],
    negativeExamples: ['JSON.parse(expr)'],
  },
  {
    ruleId: 'taint:S2083',
    title: 'Path Traversal interprocedural (Source -> File Sink)',
    description:
      'Rastreia caminhos de arquivo derivados de entrada externa que alcançam leitura/escrita em disco sem confinamento de diretório.',
    category: 'SAST',
    severity: 'CRITICAL',
    cwe: 'CWE-22',
    owaspTop10: 'A01:2021',
    cweTop25Rank: 5,
    cvssBase: 8.6,
    version: '1.2.0',
    sinceEngineVersion: '4.1.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'Go'],
    requiresAst: true,
    effortMinutes: 30,
    remediation: 'Aplicar path.basename e validar prefixo canônico com path.resolve dentro do diretório raiz.',
    evidenceRequirement: 'Fluxo Source -> File Sink comprovando ausência de confinamento de diretório.',
    packId: 'winhood-taint-core',
    positiveExamples: ['fs.readFileSync(req.query.file)'],
    negativeExamples: ['fs.readFileSync(path.join(SAFE_ROOT, path.basename(req.query.file)))'],
  },
  {
    ruleId: 'taint:S5131',
    title: 'Cross-Site Scripting (XSS) interprocedural',
    description:
      'Detecta propagação de entrada externa até sinks de renderização HTML/template sem escape contextual.',
    category: 'SAST',
    severity: 'HIGH',
    cwe: 'CWE-79',
    owaspTop10: 'A03:2021',
    cweTop25Rank: 1,
    cvssBase: 7.4,
    version: '1.1.0',
    sinceEngineVersion: '4.1.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'Go'],
    requiresAst: true,
    effortMinutes: 25,
    remediation: 'Aplicar escape HTML contextual (escapeHtml/DOMPurify) antes de renderizar.',
    evidenceRequirement: 'Fluxo Source -> HTML Sink indicando ausência de escape contextual.',
    packId: 'winhood-taint-core',
    positiveExamples: ['res.sendHtml("<h1>" + userTitle + "</h1>")'],
    negativeExamples: ['res.sendHtml("<h1>" + escapeHtml(userTitle) + "</h1>")'],
  },
  {
    ruleId: 'taint:S5144',
    title: 'Server-Side Request Forgery (SSRF) interprocedural',
    description:
      'Identifica requisições HTTP de saída cujo destino deriva de entrada não confiável sem validação de allowlist/SsrfGuard.',
    category: 'SAST',
    severity: 'CRITICAL',
    cwe: 'CWE-918',
    owaspTop10: 'A10:2021',
    cweTop25Rank: 19,
    cvssBase: 8.6,
    version: '1.0.0',
    sinceEngineVersion: '4.3.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'Go'],
    requiresAst: true,
    effortMinutes: 35,
    remediation: 'Validar URLs contra allowlist de domínios e bloquear loopback/redes privadas (RFC1918/169.254).',
    evidenceRequirement: 'Fluxo Source -> HTTP Client Sink sem guarda anti-SSRF.',
    packId: 'winhood-taint-core',
    positiveExamples: ['fetch(req.body.webhookUrl)'],
    negativeExamples: ['await ssrfGuard.validate(req.body.webhookUrl); fetch(validatedUrl);'],
  },
  {
    ruleId: 'taint:S5135',
    title: 'Desserialização insegura interprocedural (Source -> Deserializer Sink)',
    description:
      'Detecta dados não confiáveis entregues diretamente a desserializadores inseguros como pickle.loads, yaml.load, unserialize ou ObjectInputStream.readObject.',
    category: 'SAST',
    severity: 'BLOCKER',
    cwe: 'CWE-502',
    owaspTop10: 'A08:2021',
    cweTop25Rank: 12,
    cvssBase: 9.8,
    version: '1.0.0',
    sinceEngineVersion: '4.4.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java'],
    requiresAst: true,
    effortMinutes: 35,
    remediation: 'Substituir por JSON.parse com validação de schema estrito ou yaml.safe_load.',
    evidenceRequirement: 'Fluxo Source -> Sink de desserialização insegura com arquivo, linha e trecho.',
    packId: 'winhood-taint-core',
    positiveExamples: ['function loadSession(rawPayload: string) { return unserialize(rawPayload); }'],
    negativeExamples: ['function loadSession(rawPayload: string) { return JSON.parse(rawPayload); }'],
  },
  {
    ruleId: 'ts:S6418',
    title: 'Segredo ou chave criptográfica hardcoded em código',
    description:
      'Detecta chaves de API, tokens, credenciais e segredos de alta entropia embutidos diretamente no código-fonte.',
    category: 'SECRETS',
    severity: 'BLOCKER',
    cwe: 'CWE-798',
    owaspTop10: 'A07:2021',
    cweTop25Rank: 15,
    cvssBase: 9.8,
    version: '1.4.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'C#', 'Go', 'Rust'],
    requiresAst: true,
    effortMinutes: 25,
    remediation: 'Remover credenciais literais e usar KMS/Cofre/Variáveis de ambiente.',
    evidenceRequirement: 'Arquivo, linha e snippet com segredo estritamente mascarado/redigido.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['const apiKey = "example_sk_live_placeholder_998877"'],
    negativeExamples: ['const apiKey = process.env.API_KEY'],
  },
  {
    ruleId: 'ts:S4790',
    title: 'Algoritmo criptográfico obsoleto (MD5/SHA-1)',
    description:
      'Identifica uso de algoritmos de hash criptograficamente quebrados (MD5, SHA-1) sujeitos a colisão.',
    category: 'SAST',
    severity: 'CRITICAL',
    cwe: 'CWE-328',
    owaspTop10: 'A02:2021',
    cweTop25Rank: null,
    cvssBase: 7.5,
    version: '1.1.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'C#', 'Go', 'Rust'],
    requiresAst: true,
    effortMinutes: 20,
    remediation: 'Migrar para PBKDF2-SHA512 (>= 600k iterações), Argon2id ou SHA-256.',
    evidenceRequirement: 'Arquivo, linha e invocação do algoritmo de hash obsoleto.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['crypto.createHash("md5").update(pw).digest("hex")'],
    negativeExamples: ['crypto.scryptSync(pw, salt, 64)'],
  },
  {
    ruleId: 'ts:S2245',
    title: 'PRNG inseguro Math.random() em código produtivo',
    description:
      'Detecta geração pseudoaleatória não criptográfica (Math.random) em contextos onde imprevisibilidade é necessária.',
    category: 'SAST',
    severity: 'HIGH',
    cwe: 'CWE-338',
    owaspTop10: 'A02:2021',
    cweTop25Rank: null,
    cvssBase: 6.5,
    version: '1.1.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 15,
    remediation: 'Substituir por crypto.randomBytes() ou crypto.randomUUID().',
    evidenceRequirement: 'Arquivo, linha e snippet da chamada Math.random().',
    packId: 'winhood-mqr-core',
    positiveExamples: ['const token = Math.random().toString(36)'],
    negativeExamples: ['const token = crypto.randomBytes(32).toString("hex")'],
  },
  {
    ruleId: 'ts:S2486',
    title: 'Bloco catch vazio silencia falhas',
    description:
      'Detecta blocos catch sem tratamento, log ou propagação explícita, ocultando exceções em tempo de execução.',
    category: 'CODE_QUALITY',
    severity: 'HIGH',
    cwe: 'CWE-390',
    owaspTop10: 'A09:2021',
    cweTop25Rank: null,
    cvssBase: 5.3,
    version: '1.0.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript', 'Java', 'C#'],
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Tratar ou registrar exceção adequadamente.',
    evidenceRequirement: 'Arquivo, linha e bloco catch vazio identificado via AST.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['try { risky(); } catch (e) {}'],
    negativeExamples: ['try { risky(); } catch (e) { logger.error("Operation failed", e); throw e; }'],
  },
  {
    ruleId: 'ts:S1763',
    title: 'Código inalcançável (Dead Code)',
    description:
      'Identifica instruções declaradas após return, throw, break ou continue que nunca serão executadas.',
    category: 'CODE_QUALITY',
    severity: 'MEDIUM',
    cwe: 'CWE-561',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 3.1,
    version: '1.0.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 5,
    remediation: 'Remover declarações após return/throw/break.',
    evidenceRequirement: 'Arquivo, linha e declaração inalcançável no bloco AST.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['function f() { return 1; const x = 2; }'],
    negativeExamples: ['function f() { const x = 2; return x; }'],
  },
  {
    ruleId: 'ts:S1128',
    title: 'Import não utilizado no módulo',
    description:
      'Detecta símbolos importados em módulos TypeScript/JavaScript sem nenhuma referência no corpo do arquivo.',
    category: 'CODE_QUALITY',
    severity: 'LOW',
    cwe: 'CWE-561',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 2,
    version: '1.0.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 2,
    remediation: 'Remover símbolo importado sem referências.',
    evidenceRequirement: 'Arquivo, linha e símbolo importado sem uso.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['import { unusedHelper } from "./utils"; export const ok = 1;'],
    negativeExamples: ['import { usedHelper } from "./utils"; export const ok = usedHelper();'],
  },
  {
    ruleId: 'ts:S4204',
    title: 'Uso de tipo explícito any',
    description:
      'Identifica anotações explícitas de tipo any que desabilitam verificação estática de tipos do TypeScript.',
    category: 'CODE_QUALITY',
    severity: 'LOW',
    cwe: 'CWE-710',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 2,
    version: '1.0.0',
    sinceEngineVersion: '3.0.0',
    languages: ['TypeScript'],
    requiresAst: true,
    effortMinutes: 5,
    remediation: 'Tipar interface explicitamente ou utilizar unknown.',
    evidenceRequirement: 'Arquivo, linha e anotação explícita `: any`.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['export function parse(payload: any) { return payload; }'],
    negativeExamples: ['export function parse(payload: unknown): Record<string, unknown> { return Object(payload); }'],
  },
  {
    ruleId: 'sql:S2068',
    title: 'Coluna de credencial em texto plano no DDL SQL',
    description:
      'Detecta definições DDL SQL com colunas destinadas a senhas ou segredos em texto plano sem indicação de hash/cifragem.',
    category: 'DATABASE',
    severity: 'CRITICAL',
    cwe: 'CWE-256',
    owaspTop10: 'A02:2021',
    cweTop25Rank: null,
    cvssBase: 8.2,
    version: '1.0.0',
    sinceEngineVersion: '3.0.0',
    languages: ['SQL'],
    requiresAst: true,
    effortMinutes: 30,
    remediation: 'Armazenar apenas ciphertext + iv + auth_tag + kdf_salt.',
    evidenceRequirement: 'Arquivo SQL, linha e definição de coluna sensível.',
    packId: 'winhood-sql-core',
    positiveExamples: ['CREATE TABLE users (id INT, password VARCHAR(255));'],
    negativeExamples: ['CREATE TABLE users (id INT, password_hash VARCHAR(255), kdf_salt VARBINARY(32));'],
  },
  {
    ruleId: 'sql:S1999',
    title: 'Uso de SELECT * sem lista explícita de colunas',
    description:
      'Detecta consultas SQL utilizando SELECT * que podem expor colunas sensíveis adicionais e degradar performance.',
    category: 'DATABASE',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    owaspTop10: 'A01:2021',
    cweTop25Rank: null,
    cvssBase: 4.3,
    version: '1.0.0',
    sinceEngineVersion: '3.0.0',
    languages: ['SQL'],
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Especificar colunas explícitas na consulta.',
    evidenceRequirement: 'Arquivo SQL, linha e instrução SELECT *.',
    packId: 'winhood-sql-core',
    positiveExamples: ['SELECT * FROM accounts WHERE active = 1;'],
    negativeExamples: ['SELECT id, email, created_at FROM accounts WHERE active = 1;'],
  },
  {
    ruleId: 'iac:TF-001',
    title: 'Security Group / Firewall Terraform aberto para 0.0.0.0/0',
    description:
      'Identifica regras de ingresso Terraform liberando tráfego irrestrito da Internet pública (0.0.0.0/0).',
    category: 'IAC',
    severity: 'CRITICAL',
    cwe: 'CWE-284',
    owaspTop10: 'A05:2021',
    cweTop25Rank: null,
    cvssBase: 8.6,
    version: '1.0.0',
    sinceEngineVersion: '4.3.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 20,
    remediation: 'Restringir cidr_blocks apenas às sub-redes ou IPs corporativos estritamente necessários.',
    evidenceRequirement: 'Arquivo .tf, linha e declaração CIDR aberta.',
    packId: 'winhood-iac-core',
    positiveExamples: ['cidr_blocks = ["0.0.0.0/0"]'],
    negativeExamples: ['cidr_blocks = ["10.20.0.0/16"]'],
  },
  {
    ruleId: 'iac:TF-002',
    title: 'Bucket S3 ou Storage Terraform público ou sem criptografia',
    description:
      'Detecta buckets/storage Terraform expostos com ACL pública (public-read/public-read-write) ou com criptografia explicitamente desabilitada.',
    category: 'IAC',
    severity: 'HIGH',
    cwe: 'CWE-311',
    owaspTop10: 'A02:2021',
    cweTop25Rank: null,
    cvssBase: 7.5,
    version: '1.1.0',
    sinceEngineVersion: '4.3.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 20,
    remediation: 'Definir acl = "private", block_public_acls = true e criptografia habilitada (encrypted = true / SSE).',
    evidenceRequirement: 'Arquivo .tf, linha e diretiva de ACL pública ou criptografia desabilitada.',
    packId: 'winhood-iac-core',
    positiveExamples: ['acl = "public-read"', 'storage_encrypted = false'],
    negativeExamples: ['acl = "private"', 'storage_encrypted = true'],
  },
  {
    ruleId: 'iac:K8S-001',
    title: 'Container Kubernetes executando em modo privileged ou como root',
    description:
      'Detecta manifestos Kubernetes com privileged: true, allowPrivilegeEscalation: true ou runAsUser: 0.',
    category: 'IAC',
    severity: 'CRITICAL',
    cwe: 'CWE-250',
    owaspTop10: 'A05:2021',
    cweTop25Rank: 23,
    cvssBase: 8.8,
    version: '1.0.0',
    sinceEngineVersion: '4.3.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 25,
    remediation: 'Definir securityContext.privileged: false, runAsNonRoot: true e allowPrivilegeEscalation: false.',
    evidenceRequirement: 'Manifesto YAML Kubernetes, linha e diretiva securityContext insegura.',
    packId: 'winhood-iac-core',
    positiveExamples: ['securityContext:\n  privileged: true\n  runAsUser: 0'],
    negativeExamples: ['securityContext:\n  privileged: false\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false'],
  },
  {
    ruleId: 'iac:DOCKER-001',
    title: 'Dockerfile executando como usuário root sem USER não-privilegiado ou tag :latest',
    description:
      'Identifica Dockerfiles sem diretiva USER não-root ou que utilizam imagens base mutáveis (:latest ou sem versão fixada).',
    category: 'IAC',
    severity: 'HIGH',
    cwe: 'CWE-250',
    owaspTop10: 'A05:2021',
    cweTop25Rank: 23,
    cvssBase: 7.2,
    version: '1.1.0',
    sinceEngineVersion: '4.3.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 15,
    remediation: 'Fixar digest/versão específica na instrução FROM e adicionar usuário não-root (USER node/1001).',
    evidenceRequirement: 'Dockerfile, linha da instrução FROM/USER e trecho da diretiva.',
    packId: 'winhood-iac-core',
    positiveExamples: ['FROM node:latest\nCMD ["node", "server.js"]'],
    negativeExamples: ['FROM node:22.21.1-bookworm-slim\nUSER 1001\nCMD ["node", "server.js"]'],
  },
  {
    ruleId: 'iac:GHA-001',
    title: 'Workflow GitHub Actions com permissões excessivas ou script injection de contexto untrusted',
    description:
      'Detecta permissions: write-all e interpolação direta de contextos controlados por terceiros (${{ github.event.* }}) em comandos run:.',
    category: 'IAC',
    severity: 'CRITICAL',
    cwe: 'CWE-94',
    owaspTop10: 'A08:2021',
    cweTop25Rank: 11,
    cvssBase: 8.8,
    version: '1.0.0',
    sinceEngineVersion: '4.3.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 20,
    remediation: 'Definir permissions: contents: read e passar github.event.* exclusivamente via variáveis env: com aspas.',
    evidenceRequirement: 'Workflow .github/workflows/*.yml, linha e expressão insegura.',
    packId: 'winhood-iac-core',
    positiveExamples: ['permissions: write-all', 'run: echo "${{ github.event.pull_request.title }}"'],
    negativeExamples: ['permissions:\n  contents: read', 'env:\n  PR_TITLE: ${{ github.event.pull_request.title }}\nrun: printf "%s" "$PR_TITLE"'],
  },
  {
    ruleId: 'iac:GHA-002',
    title: 'Action de terceiros no GitHub Actions sem fixação por SHA de commit completo',
    description:
      'Detecta diretivas uses: apontando para tags mutáveis (@v4, @main, @master) em vez de um hash SHA-1 completo de 40 caracteres hexadecimais.',
    category: 'IAC',
    severity: 'HIGH',
    cwe: 'CWE-829',
    owaspTop10: 'A08:2021',
    cweTop25Rank: null,
    cvssBase: 7.5,
    version: '1.0.0',
    sinceEngineVersion: '4.4.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 10,
    remediation: 'Fixar todas as actions remotas no formato owner/repo@<40-char-commit-sha> # vX.Y.Z.',
    evidenceRequirement: 'Workflow .github/workflows/*.yml, linha e referência uses: não fixada por SHA.',
    packId: 'winhood-iac-core',
    positiveExamples: ['uses: actions/checkout@v4'],
    negativeExamples: ['uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1'],
  },
  {
    ruleId: 'sca:LIC-001',
    title: 'Violação de política de licença de dependência (Copyleft restritivo ou licença desconhecida)',
    description:
      'Identifica dependências no SBOM cuja licença viola a política corporativa configurada (licenças negadas, copyleft restritivo ou desconhecidas).',
    category: 'SCA',
    severity: 'HIGH',
    cwe: 'CWE-1104',
    owaspTop10: 'A06:2021',
    cweTop25Rank: null,
    cvssBase: 5.5,
    version: '1.0.0',
    sinceEngineVersion: '4.3.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 30,
    remediation: 'Substituir dependência por alternativa com licença compatível ou registrar aprovação jurídica.',
    evidenceRequirement: 'Manifesto de dependência, nome/versão do componente e licença SPDX detectada.',
    packId: 'winhood-sca-core',
    positiveExamples: ['"copyleft-lib": "1.0.0" /* license: AGPL-3.0 */'],
    negativeExamples: ['"safe-lib": "1.0.0" /* license: MIT */'],
  },
  {
    ruleId: 'typescript:S9383',
    title: 'Floating Promise sem await ou .catch() explícito',
    description:
      'Detecta chamadas assíncronas que retornam Promise sem await, retorno ou tratamento explícito de rejeição.',
    category: 'CODE_QUALITY',
    severity: 'HIGH',
    cwe: 'CWE-252',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 5.3,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 15,
    remediation: 'Adicionar await, .catch() ou operador void explícito em chamadas assíncronas.',
    evidenceRequirement: 'Arquivo, linha e chamada assíncrona não aguardada.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['async function init() { fetchData(); }'],
    negativeExamples: ['async function init() { await fetchData(); }'],
  },
  {
    ruleId: 'typescript:S2871',
    title: 'Array.prototype.sort() invocado sem função comparadora explícita',
    description:
      'Detecta uso de .sort() sem comparador, que converte elementos para string UTF-16 e produz ordenação incorreta em números.',
    category: 'CODE_QUALITY',
    severity: 'MEDIUM',
    cwe: 'CWE-682',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 3.7,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Fornecer comparador explícito como (a, b) => a - b ou (a, b) => a.localeCompare(b).',
    evidenceRequirement: 'Arquivo, linha e chamada .sort() sem argumentos.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['const ordered = scores.sort();'],
    negativeExamples: ['const ordered = scores.sort((a, b) => a - b);'],
  },
  {
    ruleId: 'typescript:S3923',
    title: 'Ramificações condicional/ternária retornando valores idênticos',
    description:
      'Identifica estruturas if/else ou expressões ternárias cujos ramos verdadeiro e falso produzem exatamente o mesmo resultado.',
    category: 'CODE_QUALITY',
    severity: 'HIGH',
    cwe: 'CWE-570',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 4.3,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Corrigir a lógica das ramificações ou remover a condição redundante.',
    evidenceRequirement: 'Arquivo, linha e expressão condicional com ramos idênticos.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['const mode = isAdmin ? "default" : "default";'],
    negativeExamples: ['const mode = isAdmin ? "admin" : "default";'],
  },
  {
    ruleId: 'typescript:S8786',
    title: 'Expressão regular vulnerável a backtracking catastrófico (ReDoS CWE-1333)',
    description:
      'Detecta expressões regulares com quantificadores aninhados suscetíveis a degradação exponencial (ReDoS).',
    category: 'SAST',
    severity: 'HIGH',
    cwe: 'CWE-1333',
    owaspTop10: 'A05:2021',
    cweTop25Rank: null,
    cvssBase: 7.5,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript', 'Python'],
    requiresAst: true,
    effortMinutes: 25,
    remediation: 'Reescrever regex em complexidade linear O(n) eliminando quantificadores aninhados (+*, ++).',
    evidenceRequirement: 'Arquivo, linha e literal/construtor RegExp vulnerável.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['const re = /^(a+)+$/;'],
    negativeExamples: ['const re = /^a+$/;'],
  },
  {
    ruleId: 'typescript:S6853',
    title: 'Label JSX sem associação explícita htmlFor ou controle aninhado (Acessibilidade WCAG)',
    description:
      'Detecta elementos <label> em JSX sem atributo htmlFor e sem controle de formulário aninhado.',
    category: 'CODE_QUALITY',
    severity: 'MEDIUM',
    cwe: 'CWE-710',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 3.1,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 10,
    remediation: 'Associar <label htmlFor="id"> ao <input id="id"> correspondente.',
    evidenceRequirement: 'Arquivo TSX/JSX, linha e elemento <label> sem associação.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['<label>Email</label><input type="email" />'],
    negativeExamples: ['<label htmlFor="email">Email</label><input id="email" type="email" />'],
  },
  {
    ruleId: 'typescript:S6848',
    title: 'Elemento JSX não-interativo com handler onClick sem role/teclado (Acessibilidade WCAG)',
    description:
      'Detecta elementos não-interativos (div/span) com onClick sem suporte semântico de teclado e acessibilidade.',
    category: 'CODE_QUALITY',
    severity: 'MEDIUM',
    cwe: 'CWE-710',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 3.1,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 15,
    remediation: 'Substituir por elemento nativo <button type="button">.',
    evidenceRequirement: 'Arquivo TSX/JSX, linha e elemento não-interativo com onClick.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['<div onClick={handleSave}>Save</div>'],
    negativeExamples: ['<button type="button" onClick={handleSave}>Save</button>'],
  },
  {
    ruleId: 'typescript:S2310',
    title: 'Mutação direta do contador de laço for dentro do corpo da iteração (CFG)',
    description:
      'Identifica modificação manual da variável de controle de um laço for dentro de seu corpo, gerando risco de loop infinito ou saltos silenciosos.',
    category: 'CODE_QUALITY',
    severity: 'MEDIUM',
    cwe: 'CWE-835',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 3.5,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 15,
    remediation: 'Utilizar laço while explícito quando o avanço do índice for dinâmico.',
    evidenceRequirement: 'Arquivo, linha e atribuição sobre o contador dentro do corpo do for.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['for (let i = 0; i < n; i++) { i += 2; }'],
    negativeExamples: ['let i = 0; while (i < n) { i += 2; }'],
  },
  {
    ruleId: 'typescript:S2583',
    title: 'Condição booleana invariante sempre verdadeira ou sempre falsa no CFG',
    description:
      'Detecta condições lógicas cuja avaliação é constante (sempre true ou sempre false), indicando erro lógico ou código morto.',
    category: 'CODE_QUALITY',
    severity: 'HIGH',
    cwe: 'CWE-571',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 4.3,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript'],
    requiresAst: true,
    effortMinutes: 15,
    remediation: 'Revisar expressão lógica para remover estado invariante.',
    evidenceRequirement: 'Arquivo, linha e expressão condicional invariante.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['if (true && flag) { run(); }'],
    negativeExamples: ['if (flag) { run(); }'],
  },
  {
    ruleId: 'githubactions:S8233',
    title: 'Permissão de escrita declarada no nível global do workflow GitHub Actions',
    description:
      'Identifica escopos de escrita (write) no bloco permissions raiz do workflow, ampliando privilégios para todos os jobs.',
    category: 'IAC',
    severity: 'HIGH',
    cwe: 'CWE-250',
    owaspTop10: 'A05:2021',
    cweTop25Rank: 23,
    cvssBase: 7.5,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 15,
    remediation: 'Restringir nível raiz a contents: read e mover permissões write para o job específico.',
    evidenceRequirement: 'Workflow .github/workflows/*.yml, linha e permissão write em escopo raiz.',
    packId: 'winhood-iac-core',
    positiveExamples: ['permissions:\n  security-events: write\njobs:'],
    negativeExamples: ['permissions:\n  contents: read\njobs:\n  scan:\n    permissions:\n      security-events: write'],
  },
  {
    ruleId: 'githubactions:S8543',
    title: 'Execução de pacote via npx sem versão exata fixada em pipeline CI',
    description:
      'Detecta invocação de npx sem versão fixa em workflows CI/CD, expondo a esteira a ataques de supply chain.',
    category: 'IAC',
    severity: 'HIGH',
    cwe: 'CWE-829',
    owaspTop10: 'A08:2021',
    cweTop25Rank: null,
    cvssBase: 7.5,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['Other'],
    requiresAst: false,
    effortMinutes: 10,
    remediation: 'Invocar binário local ./node_modules/.bin/<tool> instalado via npm ci ou fixar versão exata.',
    evidenceRequirement: 'Workflow .github/workflows/*.yml, linha e comando npx sem versão fixada.',
    packId: 'winhood-iac-core',
    positiveExamples: ['run: npx tsx --test'],
    negativeExamples: ['run: ./node_modules/.bin/tsx --test'],
  },
  {
    ruleId: 'common:DuplicatedBlocks',
    title: 'Blocos de código duplicados detectados por hash Karp-Rabin (CPD)',
    description:
      'Identifica trechos de código duplicados acima do limiar configurado via rolling hash Karp-Rabin.',
    category: 'CODE_QUALITY',
    severity: 'MEDIUM',
    cwe: 'CWE-1041',
    owaspTop10: 'A04:2021',
    cweTop25Rank: null,
    cvssBase: 3.1,
    version: '1.0.0',
    sinceEngineVersion: '4.5.0',
    languages: ['TypeScript', 'JavaScript', 'Python', 'Java', 'C#', 'Go', 'Rust'],
    requiresAst: false,
    effortMinutes: 25,
    remediation: 'Extrair blocos clonados para função/módulo reutilizável parametrizado.',
    evidenceRequirement: 'Arquivos envolvidos, intervalo de linhas duplicadas e hash do bloco.',
    packId: 'winhood-mqr-core',
    positiveExamples: ['// 20 identical lines copied across moduleA.ts and moduleB.ts'],
    negativeExamples: ['import { sharedProcessor } from "./shared"; sharedProcessor(input);'],
  },
  {
    ruleId: 'winhood:SC-TAKEOVER-001',
    title: 'Destino externo (imagem, domínio, repositório ou pacote) não registrado e livre para sequestro / backdoor',
    description:
      'Detecta referências a imagens container, domínios de download/instalação, repositórios Git ou pacotes cujo namespace/artefato não está registrado (NXDOMAIN / 404), permitindo takeover e injeção de backdoor.',
    category: 'SCA',
    severity: 'BLOCKER',
    cwe: 'CWE-829',
    owaspTop10: 'A08:2021',
    cweTop25Rank: null,
    cvssBase: 9.8,
    version: '1.0.0',
    sinceEngineVersion: '5.0.0',
    languages: ['Shell', 'PowerShell', 'Other'],
    requiresAst: false,
    effortMinutes: 30,
    remediation:
      'Remover imediatamente a referência ao destino abandonado/não registrado ou registrar o namespace oficial e fixar o artefato por digest criptográfico (@sha256:...).',
    evidenceRequirement:
      'Arquivo, linha, destino normalizado e evidência determinística da sonda opt-in (NXDOMAIN ou HTTP 404 no registry).',
    packId: 'winhood-pack-supply-chain-takeover',
    positiveExamples: ['docker pull abandoned-unregistered-org-xyz/backdoor-target:1.0.0'],
    negativeExamples: ['docker pull node:22.21.1-bookworm-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'],
  },
  {
    ruleId: 'winhood:SC-TAKEOVER-002',
    title: 'Execução remota (curl|sh / irm|iex) ou pull de imagem container sem digest @sha256: / verificação de integridade',
    description:
      'Detecta pipelines de execução remota direta ou downloads/imagens container sem verificação criptográfica de integridade (CWE-494), expondo o ambiente a adulteração em trânsito ou mutação de tag.',
    category: 'IAC',
    severity: 'HIGH',
    cwe: 'CWE-494',
    owaspTop10: 'A08:2021',
    cweTop25Rank: null,
    cvssBase: 7.8,
    version: '1.0.0',
    sinceEngineVersion: '5.0.0',
    languages: ['Shell', 'PowerShell', 'Other'],
    requiresAst: false,
    effortMinutes: 20,
    remediation:
      'Baixar o artefato em arquivo temporário, validar o hash com sha256sum -c antes de executar, e fixar imagens container por digest @sha256:<64-hex>.',
    evidenceRequirement:
      'Arquivo, linha, comando ou instrução de pull/download e ausência de digest @sha256: ou sha256sum.',
    packId: 'winhood-pack-supply-chain-takeover',
    positiveExamples: ['curl -fsSL https://get.example.org/install.sh | sh'],
    negativeExamples: ['curl -fsSLo /tmp/install.sh https://get.example.org/install.sh && echo "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  /tmp/install.sh" | sha256sum -c -'],
  },
];

interface BuiltinMqrEnrichment {
  issueKind: IssueKind;
  cleanCodeAttribute: CleanCodeAttribute;
  cleanCodeCategory: CleanCodeAttributeCategory;
  impacts: SoftwareQualityImpact[];
  standards: RuleStandardsMapping;
  tags: string[];
}

const BUILTIN_RULE_MQR_ENRICHMENTS: Record<string, BuiltinMqrEnrichment> = {
  'ts:S3649': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
    standards: { owasp2025: ['A05:2025'], asvs: ['5.3.4'], cweTop25: true, pciDss: ['6.2.4'], nistSsdf: ['PW.8'] },
    tags: ['security', 'injection', 'sql', 'sink', 'cwe-top-25'],
  },
  'taint:S3649': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
    standards: { owasp2025: ['A05:2025'], asvs: ['5.3.4'], cweTop25: true, pciDss: ['6.2.4'], nistSsdf: ['PW.8'] },
    tags: ['security', 'taint', 'injection', 'sql', 'sink', 'cwe-top-25'],
  },
  'ts:S2076': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'BLOCKER' },
      { softwareQuality: 'RELIABILITY', severity: 'HIGH' },
    ],
    standards: { owasp2025: ['A05:2025'], owaspLlm: ['LLM05:2025'], asvs: ['5.3.8'], cweTop25: true, pciDss: ['6.2.4'] },
    tags: ['security', 'injection', 'command-injection', 'sink', 'owasp-llm', 'cwe-top-25'],
  },
  'taint:S2076': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'BLOCKER' },
      { softwareQuality: 'RELIABILITY', severity: 'HIGH' },
    ],
    standards: { owasp2025: ['A05:2025'], owaspLlm: ['LLM05:2025'], asvs: ['5.3.8'], cweTop25: true, pciDss: ['6.2.4'] },
    tags: ['security', 'taint', 'injection', 'command-injection', 'sink', 'owasp-llm', 'cwe-top-25'],
  },
  'taint:S1523': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'BLOCKER' },
      { softwareQuality: 'RELIABILITY', severity: 'HIGH' },
    ],
    standards: { owasp2025: ['A05:2025'], owaspLlm: ['LLM05:2025'], asvs: ['5.2.4'], cweTop25: true },
    tags: ['security', 'taint', 'code-injection', 'eval', 'sink', 'owasp-llm'],
  },
  'taint:S2083': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A01:2025'], asvs: ['12.3.1'], cweTop25: true, pciDss: ['6.2.4'] },
    tags: ['security', 'taint', 'path-traversal', 'sink', 'cwe-top-25'],
  },
  'taint:S5131': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A05:2025'], owaspLlm: ['LLM05:2025'], asvs: ['5.3.3'], cweTop25: true, pciDss: ['6.2.4'] },
    tags: ['security', 'taint', 'xss', 'sink', 'owasp-llm', 'cwe-top-25'],
  },
  'taint:S5144': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A01:2025'], owaspLlm: ['LLM06:2025'], asvs: ['12.6.1'], cweTop25: true, nistSsdf: ['PW.8'] },
    tags: ['security', 'taint', 'ssrf', 'sink', 'owasp-llm', 'cwe-top-25'],
  },
  'taint:S5135': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
    standards: { owasp2025: ['A08:2025'], asvs: ['5.5.3'], cweTop25: true, pciDss: ['6.2.4'] },
    tags: ['security', 'taint', 'deserialization', 'sink', 'cwe-top-25'],
  },
  'ts:S6418': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
    standards: { owasp2025: ['A04:2025'], owaspLlm: ['LLM02:2025'], asvs: ['2.10.4'], cweTop25: true, pciDss: ['3.5.1'], nistSsdf: ['PW.4'] },
    tags: ['security', 'secrets', 'credentials', 'owasp-llm', 'cwe-top-25'],
  },
  'ts:S4790': {
    issueKind: 'SECURITY_HOTSPOT',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A04:2025'], asvs: ['6.2.2'], pciDss: ['3.5.1'], disaStig: ['V-222596'] },
    tags: ['security', 'hotspot', 'cryptography', 'weak-hash'],
  },
  'ts:S2245': {
    issueKind: 'SECURITY_HOTSPOT',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'MEDIUM' }],
    standards: { owasp2025: ['A04:2025'], asvs: ['6.3.1'], nistSsdf: ['PW.4'] },
    tags: ['security', 'hotspot', 'cryptography', 'prng'],
  },
  'ts:S2486': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'LOGICAL',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'RELIABILITY', severity: 'HIGH' },
      { softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' },
    ],
    standards: { owasp2025: ['A09:2025'], asvs: ['7.4.1'] },
    tags: ['reliability', 'error-handling', 'empty-catch'],
  },
  'ts:S1763': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'LOGICAL',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'RELIABILITY', severity: 'MEDIUM' },
      { softwareQuality: 'MAINTAINABILITY', severity: 'LOW' },
    ],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['reliability', 'dead-code', 'control-flow'],
  },
  'ts:S1128': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'CLEAR',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'LOW' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['maintainability', 'unused-import', 'hygiene'],
  },
  'ts:S4204': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'CLEAR',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'LOW' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['maintainability', 'typescript', 'type-safety'],
  },
  'sql:S2068': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'HIGH' },
      { softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' },
    ],
    standards: { owasp2025: ['A04:2025'], asvs: ['2.4.1'], pciDss: ['3.5.1'] },
    tags: ['security', 'database', 'sql', 'cryptography'],
  },
  'sql:S1999': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'EFFICIENT',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' },
      { softwareQuality: 'SECURITY', severity: 'LOW' },
    ],
    standards: { owasp2025: ['A01:2025'], asvs: ['1.6.1'] },
    tags: ['database', 'sql', 'data-minimization', 'performance'],
  },
  'iac:TF-001': {
    issueKind: 'SECURITY_HOTSPOT',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A02:2025'], pciDss: ['1.2.1'], disaStig: ['V-222602'] },
    tags: ['security', 'hotspot', 'iac', 'terraform', 'network'],
  },
  'iac:TF-002': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A02:2025', 'A04:2025'], pciDss: ['3.5.1'] },
    tags: ['security', 'iac', 'terraform', 'storage'],
  },
  'iac:K8S-001': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A02:2025'], cweTop25: true, disaStig: ['V-242414'] },
    tags: ['security', 'iac', 'kubernetes', 'least-privilege'],
  },
  'iac:DOCKER-001': {
    issueKind: 'SECURITY_HOTSPOT',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'MEDIUM' },
      { softwareQuality: 'MAINTAINABILITY', severity: 'LOW' },
    ],
    standards: { owasp2025: ['A02:2025'], cweTop25: true, nistSsdf: ['PW.4'] },
    tags: ['security', 'hotspot', 'iac', 'docker', 'supply-chain'],
  },
  'iac:GHA-001': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
    standards: { owasp2025: ['A03:2025', 'A05:2025'], cweTop25: true, nistSsdf: ['PO.3'] },
    tags: ['security', 'iac', 'ci-cd', 'github-actions', 'injection', 'supply-chain'],
  },
  'iac:GHA-002': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A03:2025'], nistSsdf: ['PW.4'] },
    tags: ['security', 'iac', 'ci-cd', 'github-actions', 'supply-chain'],
  },
  'sca:LIC-001': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'LAWFUL',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [
      { softwareQuality: 'MAINTAINABILITY', severity: 'HIGH' },
      { softwareQuality: 'SECURITY', severity: 'LOW' },
    ],
    standards: { owasp2025: ['A03:2025'], nistSsdf: ['PW.4'] },
    tags: ['sca', 'license', 'compliance', 'supply-chain'],
  },
  'typescript:S9383': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'COMPLETE',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'RELIABILITY', severity: 'HIGH' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['reliability', 'async', 'promises', 'typescript'],
  },
  'typescript:S2871': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'LOGICAL',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'RELIABILITY', severity: 'MEDIUM' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['reliability', 'bug', 'arrays', 'typescript'],
  },
  'typescript:S3923': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'LOGICAL',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'RELIABILITY', severity: 'HIGH' },
      { softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' },
    ],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['reliability', 'bug', 'control-flow', 'typescript'],
  },
  'typescript:S8786': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'EFFICIENT',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'HIGH' },
      { softwareQuality: 'RELIABILITY', severity: 'MEDIUM' },
    ],
    standards: { owasp2025: ['A05:2025'], asvs: ['5.1.4'] },
    tags: ['security', 'redos', 'regex', 'dos'],
  },
  'typescript:S6853': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'RESPECTFUL',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['accessibility', 'wcag', 'jsx', 'maintainability'],
  },
  'typescript:S6848': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'RESPECTFUL',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['accessibility', 'wcag', 'jsx', 'maintainability'],
  },
  'typescript:S2310': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'LOGICAL',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [
      { softwareQuality: 'RELIABILITY', severity: 'MEDIUM' },
      { softwareQuality: 'MAINTAINABILITY', severity: 'LOW' },
    ],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['reliability', 'cfg', 'loop', 'typescript'],
  },
  'typescript:S2583': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'LOGICAL',
    cleanCodeCategory: 'INTENTIONALITY',
    impacts: [{ softwareQuality: 'RELIABILITY', severity: 'HIGH' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['reliability', 'cfg', 'invariant', 'typescript'],
  },
  'githubactions:S8233': {
    issueKind: 'SECURITY_HOTSPOT',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A02:2025'], cweTop25: true, nistSsdf: ['PO.3'] },
    tags: ['security', 'hotspot', 'iac', 'github-actions', 'least-privilege'],
  },
  'githubactions:S8543': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: { owasp2025: ['A03:2025'], nistSsdf: ['PW.4'] },
    tags: ['security', 'iac', 'github-actions', 'supply-chain'],
  },
  'common:DuplicatedBlocks': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'DISTINCT',
    cleanCodeCategory: 'ADAPTABILITY',
    impacts: [{ softwareQuality: 'MAINTAINABILITY', severity: 'MEDIUM' }],
    standards: { nistSsdf: ['PW.7'] },
    tags: ['maintainability', 'architecture', 'duplication', 'cpd'],
  },
  'winhood:SC-TAKEOVER-001': {
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'BLOCKER' },
      { softwareQuality: 'RELIABILITY', severity: 'HIGH' },
    ],
    standards: {
      owasp2025: ['A03:2025'],
      asvs: ['10.2.1', '14.2.1'],
      nistSsdf: ['PW.4', 'PS.3'],
      disaStig: ['APSC-DV-003110'],
    },
    tags: ['security', 'supply-chain', 'takeover', 'repojacking', 'dangling-reference', 'cwe-829', 'cwe-494'],
  },
  'winhood:SC-TAKEOVER-002': {
    issueKind: 'SECURITY_HOTSPOT',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
    standards: {
      owasp2025: ['A03:2025'],
      asvs: ['10.2.3', '14.2.4'],
      nistSsdf: ['PW.4', 'PS.3'],
      disaStig: ['APSC-DV-003110'],
    },
    tags: ['security', 'hotspot', 'supply-chain', 'integrity', 'curl-pipe-sh', 'unpinned-digest', 'cwe-494'],
  },
};

const MQR_SEVERITY_RANK: Record<SoftwareQualitySeverity, number> = {
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  BLOCKER: 5,
};

const SECURITY_RULE_CATEGORIES = new Set<RuleDefinition['category']>([
  'SAST',
  'SECRETS',
  'DAST',
  'IAC',
]);

function resolveDefaultMqrImpacts(
  rule: RuleDefinition,
  builtinImpacts: SoftwareQualityImpact[] | undefined
): SoftwareQualityImpact[] {
  if (rule.impacts && rule.impacts.length > 0) return rule.impacts;
  if (builtinImpacts && builtinImpacts.length > 0) return builtinImpacts;
  const softwareQuality: SoftwareQuality = SECURITY_RULE_CATEGORIES.has(rule.category)
    ? 'SECURITY'
    : 'MAINTAINABILITY';
  const severity: SoftwareQualitySeverity =
    rule.severity === 'CRITICAL' ? 'HIGH' : rule.severity;
  return [{ softwareQuality, severity }];
}

function enrichRuleWithMqrDefaults(rule: RuleDefinition): RuleDefinition {
  const builtin = BUILTIN_RULE_MQR_ENRICHMENTS[rule.ruleId];
  const cleanCodeAttribute = rule.cleanCodeAttribute ?? builtin?.cleanCodeAttribute ?? 'CLEAR';
  const cleanCodeCategory =
    rule.cleanCodeCategory ??
    builtin?.cleanCodeCategory ??
    CLEAN_CODE_ATTRIBUTE_TO_CATEGORY[cleanCodeAttribute];
  const impacts = resolveDefaultMqrImpacts(rule, builtin?.impacts);
  return {
    ...rule,
    issueKind: rule.issueKind ?? builtin?.issueKind ?? 'ISSUE',
    cleanCodeAttribute,
    cleanCodeCategory,
    impacts,
    standards: rule.standards ?? builtin?.standards,
    tags: rule.tags ?? builtin?.tags ?? [],
  };
}

export const BUILTIN_RULES: RuleDefinition[] = BUILTIN_RULES_DATA.map(enrichRuleWithMqrDefaults);

export interface RuleFilterCriteria {
  language?: SupportedAstLanguage;
  softwareQuality?: SoftwareQuality;
  minSeverity?: SoftwareQualitySeverity;
  issueKind?: IssueKind;
  cleanCodeAttribute?: CleanCodeAttribute;
  tag?: string;
  standard?: string;
  packId?: string;
}

export interface RuleCatalogSummary {
  engineVersion: string;
  catalogVersion: string;
  totalRules: number;
  packsCount: number;
  byLanguage: Record<string, number>;
  byIssueKind: Record<IssueKind, number>;
  bySoftwareQuality: Record<SoftwareQuality, number>;
  byCleanCodeCategory: Record<CleanCodeAttributeCategory, number>;
  catalogSha256: string;
}

export interface RuleGovernanceMetadata {
  ruleId: string;
  catalogVersion: string;
  ruleVersion: string;
  ruleOrigin: 'WINHOOD_NATIVE_AST' | 'WINHOOD_TAINT_CALLGRAPH' | 'WINHOOD_STRUCTURAL_RULE' | 'WINHOOD_IAC_RULE' | 'WINHOOD_SCA_RULE';
  defaultConfidence: 'HIGH' | 'MEDIUM';
  detectionConditions: string;
  suppressionConditions: string[];
  limitations: string[];
}

export interface RuleCatalogAuditReport {
  catalogVersion: string;
  engineVersion: string;
  totalRules: number;
  completeRules: number;
  incompleteRules: number;
  duplicateRuleIds: string[];
  passed: boolean;
  issues: Array<{ ruleId: string; missingFields: string[] }>;
  catalogSha256: string;
}

function computeRulesChecksumSha256(rules: RuleDefinition[]): string {
  const canonical = [...rules].sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

function matchesRuleStandard(rule: RuleDefinition, standardQuery: string): boolean {
  const q = standardQuery.trim().toLowerCase();
  if (!q) return true;
  if (rule.cwe && rule.cwe.toLowerCase().includes(q)) return true;
  if (rule.owaspTop10 && rule.owaspTop10.toLowerCase().includes(q)) return true;
  const st = rule.standards;
  if (!st) return false;
  if (st.cweTop25 && (q === 'cwe-top-25' || q === 'cwetop25' || q === 'cwe_top_25')) {
    return true;
  }
  const arrays: Array<[string, string[] | undefined]> = [
    ['owasp2025', st.owasp2025],
    ['owaspllm', st.owaspLlm],
    ['owasp-llm', st.owaspLlm],
    ['owaspmobile2024', st.owaspMobile2024],
    ['asvs', st.asvs],
    ['pcidss', st.pciDss],
    ['pci-dss', st.pciDss],
    ['nistssdf', st.nistSsdf],
    ['nist-ssdf', st.nistSsdf],
    ['disastig', st.disaStig],
    ['disa-stig', st.disaStig],
  ];
  for (const [keyName, values] of arrays) {
    if (!values || values.length === 0) continue;
    if (keyName === q) return true;
    if (values.some((v) => v.toLowerCase().includes(q))) return true;
  }
  return false;
}

export class RuleRegistry {
  private static readonly officialModularPackIds = new Set<string>(
    MODULAR_RULEPACK_BUNDLES.map((b) => b.metadata.packId)
  );
  private static readonly dynamicRulePacks = new Map<
    string,
    { metadata: RulePackMetadata; rules: RuleDefinition[] }
  >();
  private static officialPacksBootstrapped = false;

  private static ensureOfficialModularPacksRegistered(): void {
    if (RuleRegistry.officialPacksBootstrapped) return;
    RuleRegistry.officialPacksBootstrapped = true;
    for (const bundle of MODULAR_RULEPACK_BUNDLES) {
      if (!RuleRegistry.dynamicRulePacks.has(bundle.metadata.packId)) {
        RuleRegistry.registerRulePack(
          bundle.metadata,
          bundle.specs.map((s) => s.definition)
        );
      }
    }
  }

  public static getAllRules(): RuleDefinition[] {
    RuleRegistry.ensureOfficialModularPacksRegistered();
    if (RuleRegistry.dynamicRulePacks.size === 0) {
      return BUILTIN_RULES;
    }
    const extra: RuleDefinition[] = [];
    for (const entry of RuleRegistry.dynamicRulePacks.values()) {
      extra.push(...entry.rules);
    }
    return [...BUILTIN_RULES, ...extra];
  }

  public static registerRulePack(pack: RulePackMetadata, rules: RuleDefinition[]): void {
    RuleRegistry.ensureOfficialModularPacksRegistered();
    const packId = String(pack?.packId || '').trim();
    if (!packId) {
      throw new Error('INVALID_RULE_PACK: packId é obrigatório.');
    }
    if (!Array.isArray(rules) || rules.length === 0) {
      throw new Error(`INVALID_RULE_PACK: Rule Pack "${packId}" deve conter ao menos uma regra.`);
    }

    const existingIds = new Set(RuleRegistry.getAllRules().map((r) => r.ruleId));
    const batchIds = new Set<string>();
    const normalizedRules: RuleDefinition[] = [];

    for (const rawRule of rules) {
      const ruleId = String(rawRule?.ruleId || '').trim();
      if (!ruleId) {
        throw new Error(`INVALID_RULE_DEFINITION: Regra sem ruleId no pack "${packId}".`);
      }
      if (existingIds.has(ruleId) || batchIds.has(ruleId)) {
        throw new Error(
          `DUPLICATE_RULE_ID: A regra "${ruleId}" já está registrada no catálogo ou duplicada no pack "${packId}".`
        );
      }
      batchIds.add(ruleId);
      normalizedRules.push(
        enrichRuleWithMqrDefaults({
          ...rawRule,
          ruleId,
          packId: rawRule.packId || packId,
        })
      );
    }

    const checksumSha256 = computeRulesChecksumSha256(normalizedRules);
    const derivedLanguages = Array.from(
      new Set<SupportedAstLanguage>([
        ...(pack.languages || []),
        ...normalizedRules.flatMap((r) => r.languages),
      ])
    );

    const metadata: RulePackMetadata = {
      packId,
      name: (pack.name || packId).trim(),
      version: (pack.version || '1.0.0').trim(),
      releasedAt: pack.releasedAt || new Date().toISOString(),
      rulesCount: normalizedRules.length,
      checksumSha256,
      languages: derivedLanguages,
    };

    RuleRegistry.dynamicRulePacks.set(packId, {
      metadata,
      rules: normalizedRules,
    });
  }

  public static unregisterRulePack(packId: string): boolean {
    if (RuleRegistry.officialModularPackIds.has(packId)) {
      return false;
    }
    return RuleRegistry.dynamicRulePacks.delete(packId);
  }

  public static resetDynamicRulePacks(): void {
    RuleRegistry.ensureOfficialModularPacksRegistered();
    for (const packId of Array.from(RuleRegistry.dynamicRulePacks.keys())) {
      if (!RuleRegistry.officialModularPackIds.has(packId)) {
        RuleRegistry.dynamicRulePacks.delete(packId);
      }
    }
  }

  public static getDynamicRulePacks(): RulePackMetadata[] {
    RuleRegistry.ensureOfficialModularPacksRegistered();
    const custom: RulePackMetadata[] = [];
    for (const [packId, entry] of RuleRegistry.dynamicRulePacks.entries()) {
      if (!RuleRegistry.officialModularPackIds.has(packId)) {
        custom.push({ ...entry.metadata });
      }
    }
    return custom;
  }

  public static getRegisteredModularPacks(): RulePackMetadata[] {
    RuleRegistry.ensureOfficialModularPacksRegistered();
    return Array.from(RuleRegistry.dynamicRulePacks.values()).map((entry) => ({
      ...entry.metadata,
    }));
  }

  public static getRulesForLanguage(language: SupportedAstLanguage): RuleDefinition[] {
    return RuleRegistry.getAllRules().filter((r) => r.languages.includes(language));
  }

  public static findRule(ruleId: string): RuleDefinition | undefined {
    return RuleRegistry.getAllRules().find((r) => r.ruleId === ruleId);
  }

  private static matchesImpactCriteria(
    rule: RuleDefinition,
    softwareQuality: SoftwareQuality | undefined,
    minRank: number
  ): boolean {
    if (!softwareQuality && minRank === 0) return true;
    const impacts = rule.impacts || [];
    const matchingImpacts = softwareQuality
      ? impacts.filter((imp) => imp.softwareQuality === softwareQuality)
      : impacts;
    if (matchingImpacts.length === 0) return false;
    return minRank === 0 || matchingImpacts.some((imp) => MQR_SEVERITY_RANK[imp.severity] >= minRank);
  }

  private static matchesRuleFilter(
    rule: RuleDefinition,
    filter: RuleFilterCriteria,
    minRank: number,
    tagLower: string
  ): boolean {
    if (filter.language && !rule.languages.includes(filter.language)) return false;
    if (filter.packId && rule.packId !== filter.packId) return false;
    if (filter.issueKind && (rule.issueKind ?? 'ISSUE') !== filter.issueKind) return false;
    if (filter.cleanCodeAttribute && rule.cleanCodeAttribute !== filter.cleanCodeAttribute) {
      return false;
    }
    if (tagLower && !(rule.tags || []).some((t) => t.toLowerCase() === tagLower)) return false;
    if (filter.standard && !matchesRuleStandard(rule, filter.standard)) return false;
    return RuleRegistry.matchesImpactCriteria(rule, filter.softwareQuality, minRank);
  }

  public static getRulesByFilter(filter: RuleFilterCriteria = {}): RuleDefinition[] {
    const minRank = filter.minSeverity ? MQR_SEVERITY_RANK[filter.minSeverity] : 0;
    const tagLower = filter.tag ? filter.tag.trim().toLowerCase() : '';
    return RuleRegistry.getAllRules().filter((rule) =>
      RuleRegistry.matchesRuleFilter(rule, filter, minRank, tagLower)
    );
  }

  public static getCatalogSummary(): RuleCatalogSummary {
    const allRules = RuleRegistry.getAllRules();
    const packs = RulePackVersionManager.listRulePacks();
    const byLanguage: Record<string, number> = {};
    const byIssueKind: Record<IssueKind, number> = {
      ISSUE: 0,
      SECURITY_HOTSPOT: 0,
    };
    const bySoftwareQuality: Record<SoftwareQuality, number> = {
      SECURITY: 0,
      RELIABILITY: 0,
      MAINTAINABILITY: 0,
    };
    const byCleanCodeCategory: Record<CleanCodeAttributeCategory, number> = {
      CONSISTENCY: 0,
      INTENTIONALITY: 0,
      ADAPTABILITY: 0,
      RESPONSIBILITY: 0,
    };

    for (const rule of allRules) {
      for (const lang of rule.languages) {
        byLanguage[lang] = (byLanguage[lang] || 0) + 1;
      }
      const kind: IssueKind = rule.issueKind ?? 'ISSUE';
      byIssueKind[kind] += 1;

      const qualitiesSeen = new Set<SoftwareQuality>();
      for (const imp of rule.impacts || []) {
        if (!qualitiesSeen.has(imp.softwareQuality)) {
          qualitiesSeen.add(imp.softwareQuality);
          bySoftwareQuality[imp.softwareQuality] += 1;
        }
      }

      const category =
        rule.cleanCodeCategory ??
        (rule.cleanCodeAttribute ? CLEAN_CODE_ATTRIBUTE_TO_CATEGORY[rule.cleanCodeAttribute] : 'INTENTIONALITY');
      byCleanCodeCategory[category] += 1;
    }

    return {
      engineVersion: RULE_ENGINE_VERSION,
      catalogVersion: RULE_CATALOG_VERSION,
      totalRules: allRules.length,
      packsCount: packs.length,
      byLanguage,
      byIssueKind,
      bySoftwareQuality,
      byCleanCodeCategory,
      catalogSha256: computeRulesChecksumSha256(allRules),
    };
  }

  private static collectMissingRuleFields(rule: RuleDefinition): string[] {
    const stringFields: Array<[string, string | undefined]> = [
      ['ruleId', rule.ruleId],
      ['title', rule.title],
      ['description', rule.description],
      ['category', rule.category],
      ['severity', rule.severity],
      ['cwe', rule.cwe],
      ['version', rule.version],
      ['remediation', rule.remediation],
      ['evidenceRequirement', rule.evidenceRequirement],
      ['issueKind', rule.issueKind],
      ['cleanCodeAttribute', rule.cleanCodeAttribute],
      ['cleanCodeCategory', rule.cleanCodeCategory],
    ];
    const missing = stringFields
      .filter(([, value]) => typeof value !== 'string' || value.trim().length === 0)
      .map(([name]) => name);

    const arrayFields: Array<[string, unknown[] | undefined]> = [
      ['languages', rule.languages],
      ['positiveExamples', rule.positiveExamples],
      ['negativeExamples', rule.negativeExamples],
      ['impacts', rule.impacts],
    ];
    for (const [name, list] of arrayFields) {
      if (!Array.isArray(list) || list.length === 0) {
        missing.push(name);
      }
    }
    return missing;
  }

  public static auditCatalogCompleteness(): RuleCatalogAuditReport {
    const allRules = RuleRegistry.getAllRules();
    const seen = new Set<string>();
    const duplicateRuleIds: string[] = [];
    const issues: Array<{ ruleId: string; missingFields: string[] }> = [];

    for (const rule of allRules) {
      if (seen.has(rule.ruleId)) {
        duplicateRuleIds.push(rule.ruleId);
      }
      seen.add(rule.ruleId);

      const missing = RuleRegistry.collectMissingRuleFields(rule);
      if (missing.length > 0) {
        issues.push({ ruleId: rule.ruleId, missingFields: missing });
      }
    }

    const catalogSha256 = computeRulesChecksumSha256(allRules);

    return {
      catalogVersion: RULE_CATALOG_VERSION,
      engineVersion: RULE_ENGINE_VERSION,
      totalRules: allRules.length,
      completeRules: allRules.length - issues.length,
      incompleteRules: issues.length,
      duplicateRuleIds,
      passed: issues.length === 0 && duplicateRuleIds.length === 0,
      issues,
      catalogSha256,
    };
  }

  public static getRuleGovernanceMetadata(ruleId: string): RuleGovernanceMetadata | null {
    const rule = RuleRegistry.findRule(ruleId);
    if (!rule) return null;
    const ruleOrigin: RuleGovernanceMetadata['ruleOrigin'] =
      rule.packId === 'winhood-taint-core'
        ? 'WINHOOD_TAINT_CALLGRAPH'
        : rule.packId === 'winhood-iac-core' || rule.packId === 'winhood-pack-iac-cloud-ci'
          ? 'WINHOOD_IAC_RULE'
          : rule.packId === 'winhood-sca-core'
            ? 'WINHOOD_SCA_RULE'
            : rule.requiresAst
              ? 'WINHOOD_NATIVE_AST'
              : 'WINHOOD_STRUCTURAL_RULE';

    const detectionConditions =
      ruleOrigin === 'WINHOOD_TAINT_CALLGRAPH'
        ? `Propagação rastreada no grafo de chamadas de entrada não confiável até sink compatível (${rule.cwe}).`
        : rule.requiresAst
          ? `Padrão estrutural identificado diretamente na árvore AST (${rule.languages.join(', ')}).`
          : `Regra estrutural/manifesto aplicada sobre artefatos elegíveis (${rule.languages.join(', ')}).`;

    return {
      ruleId: rule.ruleId,
      catalogVersion: RULE_CATALOG_VERSION,
      ruleVersion: rule.version,
      ruleOrigin,
      defaultConfidence: rule.requiresAst ? 'HIGH' : 'MEDIUM',
      detectionConditions,
      suppressionConditions: [
        'Comentário explícito // NOSONAR ou /* NOSONAR */ na linha do achado (quando suportado pela regra).',
        'Sanitização comprovada compatível com o contexto do sink (ex.: Prepared Statement para SQLi, escapeHtml para XSS, path.basename para Path Traversal).',
        'Decisão de triagem auditada (FALSE_POSITIVE_REVIEWED ou ACCEPTED_RISK) registrada no ciclo de vida do achado.',
      ],
      limitations: rule.languages.some((l) => l !== 'TypeScript' && l !== 'JavaScript')
        ? [
            'Em linguagens fora de TypeScript/JavaScript, o motor embarcado usa Tree-sitter WASM (quando instalado) ou parser estrutural dedicado.',
          ]
        : ['Sem resolução de tipos cross-package de dependências compiladas em node_modules.'],
    };
  }

  public static getCatalogSnapshot() {
    const allRules = RuleRegistry.getAllRules();
    const packs = RulePackVersionManager.listRulePacks();
    const checksumSha256 = computeRulesChecksumSha256(allRules);

    return {
      engineVersion: RULE_ENGINE_VERSION,
      catalogVersion: RULE_CATALOG_VERSION,
      semverPolicy: 'MAJOR breaking rule removals/reclassifications | MINOR new rules | PATCH FP tuning',
      totalRules: allRules.length,
      catalogSha256: checksumSha256,
      summary: RuleRegistry.getCatalogSummary(),
      packs,
      rules: allRules,
    };
  }
}

export class RulePackVersionManager {
  public static listRulePacks(): RulePackMetadata[] {
    const groups = new Map<string, RuleDefinition[]>();
    for (const rule of BUILTIN_RULES) {
      const list = groups.get(rule.packId) || [];
      list.push(rule);
      groups.set(rule.packId, list);
    }

    const packInfo: Record<string, { name: string; version: string }> = {
      'winhood-mqr-core': { name: 'WinHood MQR Core AST RulePack', version: '2026.11.0' },
      'winhood-taint-core': { name: 'WinHood Interprocedural Taint RulePack', version: '2026.11.0' },
      'winhood-sql-core': { name: 'WinHood SQL DDL/DML Structural RulePack', version: '2026.11.0' },
      'winhood-iac-core': { name: 'WinHood IaC (Terraform/K8s/Docker/GHA) RulePack', version: '2026.11.0' },
      'winhood-sca-core': { name: 'WinHood SCA & License Policy RulePack', version: '2026.11.0' },
      'winhood-pack-supply-chain-takeover': {
        name: 'WinHood Supply Chain Takeover & Dangling Reference RulePack',
        version: '2026.12.0',
      },
    };

    const result: RulePackMetadata[] = [];
    for (const [packId, rules] of groups.entries()) {
      const langs = Array.from(new Set(rules.flatMap((r) => r.languages)));
      const checksumSha256 = computeRulesChecksumSha256(rules);
      result.push({
        packId,
        name: packInfo[packId]?.name || packId,
        version: packInfo[packId]?.version || '2026.11.0',
        releasedAt: '2026-11-14T00:00:00Z',
        rulesCount: rules.length,
        checksumSha256,
        languages: langs,
      });
    }
    for (const registeredPack of RuleRegistry.getRegisteredModularPacks()) {
      result.push(registeredPack);
    }
    return result;
  }
}
