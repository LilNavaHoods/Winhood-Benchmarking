import crypto from 'node:crypto';
import type { RuleDefinition, RulePackMetadata, SupportedAstLanguage } from './types';

export const RULE_ENGINE_VERSION = '4.3.0';
export const RULE_CATALOG_VERSION = '4.4.0';

const BUILTIN_RULES_JSON = "[{\"ruleId\":\"ts:S3649\",\"title\":\"SQL Injection via concatenação ou interpolação de string\",\"category\":\"SAST\",\"severity\":\"BLOCKER\",\"cwe\":\"CWE-89\",\"owaspTop10\":\"A03:2021\",\"cweTop25Rank\":3,\"cvssBase\":9.8,\"version\":\"1.2.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":30,\"remediation\":\"Substituir por Prepared Statements parametrizados (? ou $1).\",\"packId\":\"winhood-mqr-core\",\"positiveExamples\":[\"db.query(\\\"SELECT * FROM users WHERE id = \\\" + userId)\"],\"negativeExamples\":[\"db.query(\\\"SELECT id, email FROM users WHERE id = $1\\\", [userId])\"]},{\"ruleId\":\"taint:S3649\",\"title\":\"SQL Injection interprocedural / cross-file (Source -> Sink)\",\"category\":\"SAST\",\"severity\":\"BLOCKER\",\"cwe\":\"CWE-89\",\"owaspTop10\":\"A03:2021\",\"cweTop25Rank\":3,\"cvssBase\":9.8,\"version\":\"2.0.0\",\"sinceEngineVersion\":\"4.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"C#\",\"Go\"],\"requiresAst\":true,\"effortMinutes\":35,\"remediation\":\"Sanitizar entrada na borda e utilizar queries parametrizadas no repositório.\",\"packId\":\"winhood-taint-core\",\"positiveExamples\":[\"function handle(req) { return repo.findByRaw(req.query.filter); }\"],\"negativeExamples\":[\"function handle(req) { return repo.findById(Number(req.query.id)); }\"]},{\"ruleId\":\"ts:S2076\",\"title\":\"OS Command Injection / eval dinâmico\",\"category\":\"SAST\",\"severity\":\"BLOCKER\",\"cwe\":\"CWE-78\",\"owaspTop10\":\"A03:2021\",\"cweTop25Rank\":7,\"cvssBase\":9.8,\"version\":\"1.3.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":30,\"remediation\":\"Utilizar execFile/spawn com shell: false e validação estrita.\",\"packId\":\"winhood-mqr-core\",\"positiveExamples\":[\"execSync(`tar -czf ${targetPath} ./data`)\"],\"negativeExamples\":[\"execFileSync(\\\"tar\\\", [\\\"-czf\\\", safeArchive, \\\"./data\\\"], { shell: false })\"]},{\"ruleId\":\"taint:S2076\",\"title\":\"Command Injection interprocedural (Source -> Sink)\",\"category\":\"SAST\",\"severity\":\"BLOCKER\",\"cwe\":\"CWE-78\",\"owaspTop10\":\"A03:2021\",\"cweTop25Rank\":7,\"cvssBase\":9.8,\"version\":\"2.0.0\",\"sinceEngineVersion\":\"4.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"Go\"],\"requiresAst\":true,\"effortMinutes\":35,\"remediation\":\"Eliminar invocação de shell com entrada controlada por usuário.\",\"packId\":\"winhood-taint-core\",\"positiveExamples\":[\"def run_cmd(user_cmd): os.system(\\\"ls \\\" + user_cmd)\"],\"negativeExamples\":[\"subprocess.run([\\\"ls\\\", \\\"-la\\\"], shell=False, check=True)\"]},{\"ruleId\":\"taint:S1523\",\"title\":\"Code Injection interprocedural via eval/Function\",\"category\":\"SAST\",\"severity\":\"BLOCKER\",\"cwe\":\"CWE-95\",\"owaspTop10\":\"A03:2021\",\"cweTop25Rank\":11,\"cvssBase\":9.4,\"version\":\"1.1.0\",\"sinceEngineVersion\":\"4.1.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\"],\"requiresAst\":true,\"effortMinutes\":30,\"remediation\":\"Eliminar eval/new Function com entrada dinâmica.\",\"packId\":\"winhood-taint-core\",\"positiveExamples\":[\"function calc(expr) { return eval(expr); }\"],\"negativeExamples\":[\"JSON.parse(expr)\"]},{\"ruleId\":\"taint:S2083\",\"title\":\"Path Traversal interprocedural (Source -> File Sink)\",\"category\":\"SAST\",\"severity\":\"CRITICAL\",\"cwe\":\"CWE-22\",\"owaspTop10\":\"A01:2021\",\"cweTop25Rank\":5,\"cvssBase\":8.6,\"version\":\"1.2.0\",\"sinceEngineVersion\":\"4.1.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"Go\"],\"requiresAst\":true,\"effortMinutes\":30,\"remediation\":\"Aplicar path.basename e validar prefixo canônico com path.resolve dentro do diretório raiz.\",\"packId\":\"winhood-taint-core\",\"positiveExamples\":[\"fs.readFileSync(req.query.file)\"],\"negativeExamples\":[\"fs.readFileSync(path.join(SAFE_ROOT, path.basename(req.query.file)))\"]},{\"ruleId\":\"taint:S5131\",\"title\":\"Cross-Site Scripting (XSS) interprocedural\",\"category\":\"SAST\",\"severity\":\"HIGH\",\"cwe\":\"CWE-79\",\"owaspTop10\":\"A03:2021\",\"cweTop25Rank\":1,\"cvssBase\":7.4,\"version\":\"1.1.0\",\"sinceEngineVersion\":\"4.1.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"Go\"],\"requiresAst\":true,\"effortMinutes\":25,\"remediation\":\"Aplicar escape HTML contextual (escapeHtml/DOMPurify) antes de renderizar.\",\"packId\":\"winhood-taint-core\",\"positiveExamples\":[\"res.sendHtml(\\\"<h1>\\\" + userTitle + \\\"</h1>\\\")\"],\"negativeExamples\":[\"res.sendHtml(\\\"<h1>\\\" + escapeHtml(userTitle) + \\\"</h1>\\\")\"]},{\"ruleId\":\"taint:S5144\",\"title\":\"Server-Side Request Forgery (SSRF) interprocedural\",\"category\":\"SAST\",\"severity\":\"CRITICAL\",\"cwe\":\"CWE-918\",\"owaspTop10\":\"A10:2021\",\"cweTop25Rank\":19,\"cvssBase\":8.6,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.3.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"Go\"],\"requiresAst\":true,\"effortMinutes\":35,\"remediation\":\"Validar URLs contra allowlist de domínios e bloquear loopback/redes privadas (RFC1918/169.254).\",\"packId\":\"winhood-taint-core\",\"positiveExamples\":[\"fetch(req.body.webhookUrl)\"],\"negativeExamples\":[\"await ssrfGuard.validate(req.body.webhookUrl); fetch(validatedUrl);\"]},{\"ruleId\":\"ts:S6418\",\"title\":\"Segredo ou chave criptográfica hardcoded em código\",\"category\":\"SECRETS\",\"severity\":\"BLOCKER\",\"cwe\":\"CWE-798\",\"owaspTop10\":\"A07:2021\",\"cweTop25Rank\":15,\"cvssBase\":9.8,\"version\":\"1.4.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"C#\",\"Go\",\"Rust\"],\"requiresAst\":true,\"effortMinutes\":25,\"remediation\":\"Remover credenciais literais e usar KMS/Cofre/Variáveis de ambiente.\",\"packId\":\"winhood-mqr-core\",\"positiveExamples\":[\"const apiKey = \\\"example_sk_live_placeholder_998877\\\"\"],\"negativeExamples\":[\"const apiKey = process.env.API_KEY\"]},{\"ruleId\":\"ts:S4790\",\"title\":\"Algoritmo criptográfico obsoleto (MD5/SHA-1)\",\"category\":\"SAST\",\"severity\":\"CRITICAL\",\"cwe\":\"CWE-328\",\"owaspTop10\":\"A02:2021\",\"cweTop25Rank\":null,\"cvssBase\":7.5,\"version\":\"1.1.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"C#\",\"Go\",\"Rust\"],\"requiresAst\":true,\"effortMinutes\":20,\"remediation\":\"Migrar para PBKDF2-SHA512 (>= 600k iterações), Argon2id ou SHA-256.\",\"packId\":\"winhood-mqr-core\",\"positiveExamples\":[\"crypto.createHash(\\\"md5\\\").update(pw).digest(\\\"hex\\\")\"],\"negativeExamples\":[\"crypto.scryptSync(pw, salt, 64)\"]},{\"ruleId\":\"ts:S2245\",\"title\":\"PRNG inseguro Math.random() em código produtivo\",\"category\":\"SAST\",\"severity\":\"HIGH\",\"cwe\":\"CWE-338\",\"owaspTop10\":\"A02:2021\",\"cweTop25Rank\":null,\"cvssBase\":6.5,\"version\":\"1.1.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":15,\"remediation\":\"Substituir por crypto.randomBytes() ou crypto.randomUUID().\",\"packId\":\"winhood-mqr-core\",\"positiveExamples\":[\"const token = Math.random().toString(36)\"],\"negativeExamples\":[\"const token = crypto.randomBytes(32).toString(\\\"hex\\\")\"]},{\"ruleId\":\"ts:S2486\",\"title\":\"Bloco catch vazio silencia falhas\",\"category\":\"CODE_QUALITY\",\"severity\":\"HIGH\",\"cwe\":\"CWE-390\",\"owaspTop10\":\"A09:2021\",\"cweTop25Rank\":null,\"cvssBase\":5.3,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Java\",\"C#\"],\"requiresAst\":true,\"effortMinutes\":10,\"remediation\":\"Tratar ou registrar exceção adequadamente.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"ts:S1763\",\"title\":\"Código inalcançável (Dead Code)\",\"category\":\"CODE_QUALITY\",\"severity\":\"MEDIUM\",\"cwe\":\"CWE-561\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":3.1,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":5,\"remediation\":\"Remover declarações após return/throw/break.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"ts:S1128\",\"title\":\"Import não utilizado no módulo\",\"category\":\"CODE_QUALITY\",\"severity\":\"LOW\",\"cwe\":\"CWE-561\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":2,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":2,\"remediation\":\"Remover símbolo importado sem referências.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"ts:S4204\",\"title\":\"Uso de tipo explícito any\",\"category\":\"CODE_QUALITY\",\"severity\":\"LOW\",\"cwe\":\"CWE-710\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":2,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"TypeScript\"],\"requiresAst\":true,\"effortMinutes\":5,\"remediation\":\"Tipar interface explicitamente ou utilizar unknown.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"sql:S2068\",\"title\":\"Coluna de credencial em texto plano no DDL SQL\",\"category\":\"DATABASE\",\"severity\":\"CRITICAL\",\"cwe\":\"CWE-256\",\"owaspTop10\":\"A02:2021\",\"cweTop25Rank\":null,\"cvssBase\":8.2,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"SQL\"],\"requiresAst\":true,\"effortMinutes\":30,\"remediation\":\"Armazenar apenas ciphertext + iv + auth_tag + kdf_salt.\",\"packId\":\"winhood-sql-core\"},{\"ruleId\":\"sql:S1999\",\"title\":\"Uso de SELECT * sem lista explícita de colunas\",\"category\":\"DATABASE\",\"severity\":\"MEDIUM\",\"cwe\":\"CWE-200\",\"owaspTop10\":\"A01:2021\",\"cweTop25Rank\":null,\"cvssBase\":4.3,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"3.0.0\",\"languages\":[\"SQL\"],\"requiresAst\":true,\"effortMinutes\":10,\"remediation\":\"Especificar colunas explícitas na consulta.\",\"packId\":\"winhood-sql-core\"},{\"ruleId\":\"iac:TF-001\",\"title\":\"Security Group / Firewall Terraform aberto para 0.0.0.0/0\",\"category\":\"IAC\",\"severity\":\"CRITICAL\",\"cwe\":\"CWE-284\",\"owaspTop10\":\"A05:2021\",\"cweTop25Rank\":null,\"cvssBase\":8.6,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.3.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":20,\"remediation\":\"Restringir cidr_blocks apenas às sub-redes ou IPs corporativos estritamente necessários.\",\"packId\":\"winhood-iac-core\",\"positiveExamples\":[\"cidr_blocks = [\\\"0.0.0.0/0\\\"]\"],\"negativeExamples\":[\"cidr_blocks = [\\\"10.20.0.0/16\\\"]\"]},{\"ruleId\":\"iac:TF-002\",\"title\":\"Bucket S3 ou Storage Terraform público ou sem criptografia\",\"category\":\"IAC\",\"severity\":\"HIGH\",\"cwe\":\"CWE-311\",\"owaspTop10\":\"A02:2021\",\"cweTop25Rank\":null,\"cvssBase\":7.5,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.3.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":20,\"remediation\":\"Definir acl = \\\"private\\\", block_public_acls = true e server_side_encryption_configuration.\",\"packId\":\"winhood-iac-core\"},{\"ruleId\":\"iac:K8S-001\",\"title\":\"Container Kubernetes executando em modo privileged ou como root\",\"category\":\"IAC\",\"severity\":\"CRITICAL\",\"cwe\":\"CWE-250\",\"owaspTop10\":\"A05:2021\",\"cweTop25Rank\":23,\"cvssBase\":8.8,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.3.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":25,\"remediation\":\"Definir securityContext.privileged: false, runAsNonRoot: true e allowPrivilegeEscalation: false.\",\"packId\":\"winhood-iac-core\"},{\"ruleId\":\"iac:DOCKER-001\",\"title\":\"Dockerfile executando como usuário root sem USER não-privilegiado ou tag :latest\",\"category\":\"IAC\",\"severity\":\"HIGH\",\"cwe\":\"CWE-250\",\"owaspTop10\":\"A05:2021\",\"cweTop25Rank\":23,\"cvssBase\":7.2,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.3.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":15,\"remediation\":\"Fixar digest/versão específica na instrução FROM e adicionar usuário não-root (USER node/1000).\",\"packId\":\"winhood-iac-core\"},{\"ruleId\":\"iac:GHA-001\",\"title\":\"Workflow GitHub Actions com permissões excessivas ou script injection de contexto untrusted\",\"category\":\"IAC\",\"severity\":\"CRITICAL\",\"cwe\":\"CWE-94\",\"owaspTop10\":\"A08:2021\",\"cweTop25Rank\":11,\"cvssBase\":8.8,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.3.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":20,\"remediation\":\"Definir permissions: read-all/contents: read, fixar actions por SHA-1 commit e não interpolar github.event.* direto em run:.\",\"packId\":\"winhood-iac-core\"},{\"ruleId\":\"sca:LIC-001\",\"title\":\"Violação de política de licença de dependência (Copyleft restritivo ou licença desconhecida)\",\"category\":\"SCA\",\"severity\":\"HIGH\",\"cwe\":\"CWE-1104\",\"owaspTop10\":\"A06:2021\",\"cweTop25Rank\":null,\"cvssBase\":5.5,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.3.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":30,\"remediation\":\"Substituir dependência por alternativa com licença compatível ou registrar aprovação jurídica.\",\"packId\":\"winhood-sca-core\"},{\"ruleId\":\"typescript:S9383\",\"title\":\"Floating Promise sem await ou .catch() explícito\",\"category\":\"CODE_QUALITY\",\"severity\":\"HIGH\",\"cwe\":\"CWE-252\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":5.3,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":15,\"remediation\":\"Adicionar await, .catch() ou operador void explícito em chamadas assíncronas.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"typescript:S2871\",\"title\":\"Array.prototype.sort() invocado sem função comparadora explícita\",\"category\":\"CODE_QUALITY\",\"severity\":\"MEDIUM\",\"cwe\":\"CWE-682\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":3.7,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":10,\"remediation\":\"Fornecer comparador explícito como (a, b) => a - b ou (a, b) => a.localeCompare(b).\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"typescript:S3923\",\"title\":\"Ramificações condicional/ternária retornando valores idênticos\",\"category\":\"CODE_QUALITY\",\"severity\":\"HIGH\",\"cwe\":\"CWE-570\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":4.3,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":10,\"remediation\":\"Corrigir a lógica das ramificações ou remover a condição redundante.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"typescript:S8786\",\"title\":\"Expressão regular vulnerável a backtracking catastrófico (ReDoS CWE-1333)\",\"category\":\"SAST\",\"severity\":\"HIGH\",\"cwe\":\"CWE-1333\",\"owaspTop10\":\"A05:2021\",\"cweTop25Rank\":null,\"cvssBase\":7.5,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\"],\"requiresAst\":true,\"effortMinutes\":25,\"remediation\":\"Reescrever regex em complexidade linear O(n) eliminando quantificadores aninhados (+*, ++).\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"typescript:S6853\",\"title\":\"Label JSX sem associação explícita htmlFor ou controle aninhado (Acessibilidade WCAG)\",\"category\":\"CODE_QUALITY\",\"severity\":\"MEDIUM\",\"cwe\":\"CWE-710\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":3.1,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":10,\"remediation\":\"Associar <label htmlFor=\\\"id\\\"> ao <input id=\\\"id\\\"> correspondente.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"typescript:S6848\",\"title\":\"Elemento JSX não-interativo com handler onClick sem role/teclado (Acessibilidade WCAG)\",\"category\":\"CODE_QUALITY\",\"severity\":\"MEDIUM\",\"cwe\":\"CWE-710\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":3.1,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":15,\"remediation\":\"Substituir por elemento nativo <button type=\\\"button\\\">.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"typescript:S2310\",\"title\":\"Mutação direta do contador de laço for dentro do corpo da iteração (CFG)\",\"category\":\"CODE_QUALITY\",\"severity\":\"MEDIUM\",\"cwe\":\"CWE-835\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":3.5,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":15,\"remediation\":\"Utilizar laço while explícito quando o avanço do índice for dinâmico.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"typescript:S2583\",\"title\":\"Condição booleana invariante sempre verdadeira ou sempre falsa no CFG\",\"category\":\"CODE_QUALITY\",\"severity\":\"HIGH\",\"cwe\":\"CWE-571\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":4.3,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\"],\"requiresAst\":true,\"effortMinutes\":15,\"remediation\":\"Revisar expressão lógica para remover estado invariante.\",\"packId\":\"winhood-mqr-core\"},{\"ruleId\":\"githubactions:S8233\",\"title\":\"Permissão de escrita declarada no nível global do workflow GitHub Actions\",\"category\":\"IAC\",\"severity\":\"HIGH\",\"cwe\":\"CWE-250\",\"owaspTop10\":\"A05:2021\",\"cweTop25Rank\":23,\"cvssBase\":7.5,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":15,\"remediation\":\"Restringir nível raiz a contents: read e mover permissões write para o job específico.\",\"packId\":\"winhood-iac-core\"},{\"ruleId\":\"githubactions:S8543\",\"title\":\"Execução de pacote via npx sem versão exata fixada em pipeline CI\",\"category\":\"IAC\",\"severity\":\"HIGH\",\"cwe\":\"CWE-829\",\"owaspTop10\":\"A08:2021\",\"cweTop25Rank\":null,\"cvssBase\":7.5,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"Other\"],\"requiresAst\":false,\"effortMinutes\":10,\"remediation\":\"Invocar binário local ./node_modules/.bin/<tool> instalado via npm ci ou fixar versão exata.\",\"packId\":\"winhood-iac-core\"},{\"ruleId\":\"common:DuplicatedBlocks\",\"title\":\"Blocos de código duplicados detectados por hash Karp-Rabin (CPD)\",\"category\":\"CODE_QUALITY\",\"severity\":\"MEDIUM\",\"cwe\":\"CWE-1041\",\"owaspTop10\":\"A04:2021\",\"cweTop25Rank\":null,\"cvssBase\":3.1,\"version\":\"1.0.0\",\"sinceEngineVersion\":\"4.5.0\",\"languages\":[\"TypeScript\",\"JavaScript\",\"Python\",\"Java\",\"C#\",\"Go\",\"Rust\"],\"requiresAst\":false,\"effortMinutes\":25,\"remediation\":\"Extrair blocos clonados para função/módulo reutilizável parametrizado.\",\"packId\":\"winhood-mqr-core\"}]";

export const BUILTIN_RULES: RuleDefinition[] = JSON.parse(BUILTIN_RULES_JSON) as RuleDefinition[];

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

export class RuleRegistry {
  public static getAllRules(): RuleDefinition[] {
    return BUILTIN_RULES;
  }

  public static getRulesForLanguage(language: SupportedAstLanguage): RuleDefinition[] {
    return BUILTIN_RULES.filter((r) => r.languages.includes(language));
  }

  public static findRule(ruleId: string): RuleDefinition | undefined {
    return BUILTIN_RULES.find((r) => r.ruleId === ruleId);
  }

  public static getRuleGovernanceMetadata(ruleId: string): RuleGovernanceMetadata | null {
    const rule = RuleRegistry.findRule(ruleId);
    if (!rule) return null;
    const ruleOrigin: RuleGovernanceMetadata['ruleOrigin'] =
      rule.packId === 'winhood-taint-core'
        ? 'WINHOOD_TAINT_CALLGRAPH'
        : rule.packId === 'winhood-iac-core'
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
            'Em linguagens fora de TypeScript/JavaScript, o motor embarcado usa parser estrutural por tokens (não compilador completo da linguagem).',
          ]
        : ['Sem resolução de tipos cross-package de dependências compiladas em node_modules.'],
    };
  }

  public static getCatalogSnapshot() {
    const packs = RulePackVersionManager.listRulePacks();
    const checksumSha256 = crypto
      .createHash('sha256')
      .update(JSON.stringify(BUILTIN_RULES))
      .digest('hex');

    return {
      engineVersion: RULE_ENGINE_VERSION,
      catalogVersion: RULE_CATALOG_VERSION,
      semverPolicy: 'MAJOR breaking rule removals/reclassifications | MINOR new rules | PATCH FP tuning',
      totalRules: BUILTIN_RULES.length,
      catalogSha256: checksumSha256,
      packs,
      rules: BUILTIN_RULES,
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
    };

    const result: RulePackMetadata[] = [];
    for (const [packId, rules] of groups.entries()) {
      const langs = Array.from(new Set(rules.flatMap((r) => r.languages)));
      const checksumSha256 = crypto
        .createHash('sha256')
        .update(JSON.stringify(rules))
        .digest('hex');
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
    return result;
  }
}
