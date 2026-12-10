import path from 'node:path';
import type {
  AnalyzerPlugin,
  AnalyzerPluginContext,
  AnalyzerPluginOutput,
  AstIssueCandidate,
} from '../types';

function makeCandidate(
  base: Omit<
    AstIssueCandidate,
    'detectionMethod' | 'confidence' | 'endLineNumber'
  > & {
    endLineNumber?: number;
    confidence?: AstIssueCandidate['confidence'];
  }
): AstIssueCandidate {
  return {
    ...base,
    endLineNumber: base.endLineNumber ?? base.lineNumber,
    detectionMethod: 'STATIC_PATTERN',
    confidence: base.confidence ?? 'HIGH',
  };
}

function runPluginOverFiles(
  pluginId: string,
  pluginVersion: string,
  ctx: AnalyzerPluginContext,
  matcher: (filePath: string, content: string) => boolean,
  scanner: (filePath: string, content: string) => AstIssueCandidate[]
): AnalyzerPluginOutput {
  const t0 = performance.now();
  const candidates: AstIssueCandidate[] = [];
  const limitations: string[] = [];
  let filesScanned = 0;
  let filesFailed = 0;

  for (const file of ctx.files) {
    if (performance.now() - t0 > ctx.slaBudgetMs) {
      limitations.push(`SLA budget (${ctx.slaBudgetMs}ms) atingido no plugin ${pluginId}.`);
      return {
        pluginId,
        pluginVersion,
        filesScanned,
        filesFailed,
        candidates,
        limitations,
        timedOut: true,
        durationMs: Math.round(performance.now() - t0),
      };
    }
    if (!matcher(file.filePath, file.content)) continue;
    filesScanned += 1;
    try {
      candidates.push(...scanner(file.filePath, file.content));
    } catch (err: unknown) {
      filesFailed += 1;
      limitations.push(
        `Falha ao analisar ${file.filePath} no plugin ${pluginId}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  return {
    pluginId,
    pluginVersion,
    filesScanned,
    filesFailed,
    candidates,
    limitations,
    durationMs: Math.max(1, Math.round(performance.now() - t0)),
  };
}

// ============================================================================
// 1. GitLab CI Plugin (.gitlab-ci.yml)
// ============================================================================

const GITLAB_SECURITY_JOB_HINT =
  /(sec|sast|dast|secret|trivy|semgrep|gitleaks|grype|osv|audit|compliance|scan|vuln|dependency_scanning|container_scanning)/i;
const GITLAB_SENSITIVE_VAR_HINT =
  /\$(?:\{)?(?:[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL)[A-Z0-9_]*)\}?/;

function isUnpinnedContainerImage(rawImage: string): boolean {
  const cleaned = rawImage.trim().replace(/^['"]|['"]$/g, '').split(/\s+/)[0] || '';
  if (!cleaned || cleaned.includes('$')) return false;
  if (cleaned.includes('@sha256:')) return false;
  const lastSegment = cleaned.split('/').pop() || cleaned;
  if (!lastSegment.includes(':')) return true;
  const tag = lastSegment.split(':').pop() || '';
  return tag.toLowerCase() === 'latest' || tag.length === 0;
}

function makeGitLabUnpinnedImageIssue(
  filePath: string,
  lineNumber: number,
  snippet: string,
  jobName: string
): AstIssueCandidate {
  return makeCandidate({
    ruleId: 'iac:GITLAB-001',
    title: `Imagem Docker sem tag fixa em GitLab CI (${jobName || 'global'})`,
    description:
      'Uso de imagem sem tag imutável ou com :latest quebra reprodutibilidade e expõe o pipeline a comprometimento de supply chain.',
    category: 'IAC',
    severity: 'HIGH',
    cwe: 'CWE-829',
    filePath,
    lineNumber,
    snippet,
    remediation: 'Fixar versão exata ou digest SHA-256 (ex: node:22.14.0-alpine@sha256:...).',
    effortMinutes: 15,
    issueKind: 'ISSUE',
    cleanCodeAttribute: 'TRUSTWORTHY',
    cleanCodeCategory: 'RESPONSIBILITY',
    impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
  });
}

function evaluateGitLabLine(
  trimmed: string,
  lineNumber: number,
  filePath: string,
  currentTopKey: string,
  currentSection: string,
  issues: AstIssueCandidate[]
): void {
  if (currentSection === 'image') {
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx > 0 && trimmed.slice(0, colonIdx).trim() === 'name') {
      const imageName = trimmed.slice(colonIdx + 1).trim();
      if (imageName && isUnpinnedContainerImage(imageName)) {
        issues.push(makeGitLabUnpinnedImageIssue(filePath, lineNumber, trimmed, currentTopKey));
      }
    }
  }

  if (/^allow_failure\s*:\s*true\b/i.test(trimmed) && GITLAB_SECURITY_JOB_HINT.test(currentTopKey)) {
    issues.push(
      makeCandidate({
        ruleId: 'iac:GITLAB-002',
        title: `Job de segurança "${currentTopKey}" configurado com allow_failure: true`,
        description:
          'Permitir falha silenciosa em jobs de SAST/DAST/Secrets/SCA anula o Quality Gate de segurança no GitLab CI.',
        category: 'IAC',
        severity: 'HIGH',
        cwe: 'CWE-693',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation: 'Definir allow_failure: false em jobs críticos de segurança e conformidade.',
        effortMinutes: 10,
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
      })
    );
  }

  const inScriptSection =
    currentSection === 'script' || currentSection === 'before_script' || currentSection === 'after_script';
  const exposesSecret =
    (/\b(echo|printf|cat)\b/.test(trimmed) && GITLAB_SENSITIVE_VAR_HINT.test(trimmed)) ||
    /(?:^|[;&|]\s*)(printenv|env)\b/.test(trimmed.replace(/^-\s*/, ''));
  if (inScriptSection && exposesSecret) {
    issues.push(
      makeCandidate({
        ruleId: 'iac:GITLAB-003',
        title: `Exposição potencial de variável sensível em script GitLab CI (${currentTopKey || 'pipeline'})`,
        description:
          'Imprimir variáveis secretas ou despejar o ambiente completo (env/printenv) expõe credenciais nos logs de build.',
        category: 'SECRETS',
        severity: 'CRITICAL',
        cwe: 'CWE-532',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation: 'Remover echo/printenv de variáveis sensíveis e marcar segredos como Masked e Protected no GitLab.',
        effortMinutes: 20,
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
      })
    );
  }

  const isPrivileged =
    /^privileged\s*:\s*true\b/i.test(trimmed) ||
    /^DOCKER_TLS_CERTDIR\s*:\s*(['"])\s*\1\s*$/.test(trimmed) ||
    /--privileged\b/.test(trimmed);
  if (isPrivileged) {
    issues.push(
      makeCandidate({
        ruleId: 'iac:GITLAB-004',
        title: `Execução privilegiada ou DinD sem TLS em GitLab CI (${currentTopKey || 'pipeline'})`,
        description:
          'Execução privilegiada ou desativação de DOCKER_TLS_CERTDIR permite escalação de privilégio para o runner host.',
        category: 'IAC',
        severity: 'CRITICAL',
        cwe: 'CWE-250',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation: 'Usar Kaniko/Buildah rootless sem privileged: true e manter DOCKER_TLS_CERTDIR="/certs".',
        effortMinutes: 30,
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
      })
    );
  }
}

function scanGitLabCiFile(filePath: string, content: string): AstIssueCandidate[] {
  const issues: AstIssueCandidate[] = [];
  const lines = content.split(/\r?\n/);

  let currentTopKey = '';
  let currentSection = '';
  let currentSectionIndent = -1;

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const raw = lines[i] || '';
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = raw.search(/\S/);
    if (indent === 0) {
      currentTopKey = trimmed.match(/^([A-Za-z0-9_.-]+)\s*:/)?.[1] || '';
      currentSection = '';
      currentSectionIndent = -1;
    } else if (indent <= currentSectionIndent) {
      currentSection = '';
      currentSectionIndent = -1;
    }

    const secMatch = trimmed.match(/^(script|before_script|after_script|variables|services|image)\s*:(.*)$/);
    if (secMatch) {
      const key = secMatch[1]!;
      const rest = (secMatch[2] || '').trim();
      if (key === 'image' && rest) {
        if (isUnpinnedContainerImage(rest)) {
          issues.push(makeGitLabUnpinnedImageIssue(filePath, lineNumber, trimmed, currentTopKey));
        }
      } else {
        currentSection = key;
        currentSectionIndent = indent;
      }
      continue;
    }

    evaluateGitLabLine(trimmed, lineNumber, filePath, currentTopKey, currentSection, issues);
  }

  return issues;
}

export const GitLabCiAnalyzerPlugin: AnalyzerPlugin = {
  id: 'winhood-gitlab-ci-plugin',
  name: 'WinHood GitLab CI Security Plugin',
  version: '5.0.0',
  supportedLanguages: ['GitLabCI', 'YAML'],
  supportedExtensions: ['.yml', '.yaml'],
  capabilities: ['IAC', 'SECRETS'],
  matchesFile: (filePath: string) => {
    const base = path.basename(filePath).toLowerCase();
    return base === '.gitlab-ci.yml' || base === '.gitlab-ci.yaml';
  },
  analyze: (ctx: AnalyzerPluginContext) =>
    runPluginOverFiles(
      'winhood-gitlab-ci-plugin',
      '5.0.0',
      ctx,
      GitLabCiAnalyzerPlugin.matchesFile,
      scanGitLabCiFile
    ),
};

// ============================================================================
// 2. Ansible & CloudFormation Plugin
// ============================================================================

function isAnsibleFile(filePath: string, content: string): boolean {
  const lower = filePath.replace(/\\/g, '/').toLowerCase();
  if (!lower.endsWith('.yml') && !lower.endsWith('.yaml')) return false;
  if (/(^|\/)playbook[^/]*\.ya?ml$/i.test(lower)) return true;
  if (/(^|\/)(tasks|handlers|roles\/[^/]+\/tasks)\/[^/]+\.ya?ml$/i.test(lower)) return true;
  let hasHosts = false;
  let hasTasks = false;
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!hasHosts && trimmed.startsWith('-')) {
      const afterDash = trimmed.slice(1).trimStart();
      if (/^hosts[ \t]*:/.test(afterDash)) hasHosts = true;
    }
    if (!hasTasks && /^tasks[ \t]*:/.test(trimmed)) {
      hasTasks = true;
    }
    if (hasHosts && hasTasks) return true;
  }
  return false;
}

function isCloudFormationFile(filePath: string, content: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  return (ext === '.yml' || ext === '.yaml' || ext === '.json') && /AWSTemplateFormatVersion/.test(content);
}

function scanAnsibleFile(filePath: string, content: string): AstIssueCandidate[] {
  const issues: AstIssueCandidate[] = [];
  const lines = content.split(/\r?\n/);

  let blockBecomeLine: { lineNumber: number; snippet: string } | null = null;
  let blockRestrictedBecomeUser = false;

  const flushAnsibleBlock = () => {
    if (blockBecomeLine && !blockRestrictedBecomeUser) {
      issues.push(
        makeCandidate({
          ruleId: 'iac:ANSIBLE-001',
          title: 'Escalação irrestrita de privilégio (become: yes/true) em Ansible',
          description:
            'Executar play ou task Ansible com become: yes sem restringir become_user para conta não-root amplia o raio de impacto.',
          category: 'IAC',
          severity: 'HIGH',
          cwe: 'CWE-250',
          filePath,
          lineNumber: blockBecomeLine.lineNumber,
          snippet: blockBecomeLine.snippet,
          remediation: 'Restringir become apenas às tasks estritamente necessárias e definir become_user dedicado (não-root).',
          effortMinutes: 15,
          issueKind: 'ISSUE',
          cleanCodeAttribute: 'TRUSTWORTHY',
          cleanCodeCategory: 'RESPONSIBILITY',
          impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
        })
      );
    }
    blockBecomeLine = null;
    blockRestrictedBecomeUser = false;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const trimmed = (lines[i] || '').trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/^-\s*(name|hosts)\s*:/.test(trimmed)) {
      flushAnsibleBlock();
    }

    if (/^become\s*:\s*(yes|true)\b/i.test(trimmed)) {
      blockBecomeLine = { lineNumber, snippet: trimmed };
    }

    const userMatch = trimmed.match(/^become_user\s*:\s*['"]?([A-Za-z0-9_.-]+)['"]?/i);
    if (userMatch && userMatch[1]!.toLowerCase() !== 'root') {
      blockRestrictedBecomeUser = true;
    }

    if (/^validate_certs\s*:\s*(no|false)\b/i.test(trimmed)) {
      issues.push(
        makeCandidate({
          ruleId: 'iac:ANSIBLE-002',
          title: 'Validação de certificado TLS desativada (validate_certs: no) em Ansible',
          description:
            'Desabilitar verificação TLS em módulos Ansible expõe downloads e chamadas de API a ataques Man-in-the-Middle.',
          category: 'IAC',
          severity: 'CRITICAL',
          cwe: 'CWE-295',
          filePath,
          lineNumber,
          snippet: trimmed,
          remediation: 'Definir validate_certs: true e configurar CA confiável no host alvo.',
          effortMinutes: 15,
          issueKind: 'ISSUE',
          cleanCodeAttribute: 'TRUSTWORTHY',
          cleanCodeCategory: 'RESPONSIBILITY',
          impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
        })
      );
    }
  }
  flushAnsibleBlock();

  return issues;
}

function scanCloudFormationFile(filePath: string, content: string): AstIssueCandidate[] {
  const issues: AstIssueCandidate[] = [];
  const lines = content.split(/\r?\n/);

  let currentResourceType = '';
  let inPublicAccessBlock = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const trimmed = (lines[i] || '').trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const typeMatch = trimmed.match(/^"?Type"?\s*:\s*['"]?(AWS::[A-Za-z0-9:]+)['"]?/);
    if (typeMatch) {
      currentResourceType = typeMatch[1]!;
      inPublicAccessBlock = false;
      continue;
    }

    if (/^"?PublicAccessBlockConfiguration"?\s*:/.test(trimmed)) {
      inPublicAccessBlock = true;
      continue;
    }

    const isSgContext =
      currentResourceType === 'AWS::EC2::SecurityGroup' ||
      currentResourceType === 'AWS::EC2::SecurityGroupIngress';
    if (isSgContext && /"?CidrIp(?:v6)?"?\s*:\s*['"]?(?:0\.0\.0\.0\/0|::\/0)['"]?/.test(trimmed)) {
      issues.push(
        makeCandidate({
          ruleId: 'iac:CFN-001',
          title: 'CloudFormation Security Group aberto para a internet (0.0.0.0/0)',
          description:
            'Regra de ingresso AWS::EC2::SecurityGroup expõe porta diretamente para qualquer endereço IP público.',
          category: 'IAC',
          severity: 'CRITICAL',
          cwe: 'CWE-284',
          filePath,
          lineNumber,
          snippet: trimmed,
          remediation: 'Restringir CidrIp a faixas privadas ou referenciar SourceSecurityGroupId.',
          effortMinutes: 20,
          issueKind: 'ISSUE',
          cleanCodeAttribute: 'TRUSTWORTHY',
          cleanCodeCategory: 'RESPONSIBILITY',
          impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
        })
      );
    }

    if (currentResourceType === 'AWS::S3::Bucket') {
      const publicAcl = /"?AccessControl"?\s*:\s*['"]?(PublicRead|PublicReadWrite|AuthenticatedRead)['"]?/.test(
        trimmed
      );
      const disabledBlock =
        inPublicAccessBlock &&
        /"?(BlockPublicAcls|BlockPublicPolicy|IgnorePublicAcls|RestrictPublicBuckets)"?\s*:\s*false\b/i.test(
          trimmed
        );
      if (publicAcl || disabledBlock) {
        issues.push(
          makeCandidate({
            ruleId: 'iac:CFN-002',
            title: 'Bucket S3 com exposição pública em template CloudFormation',
            description:
              'AWS::S3::Bucket configurado com AccessControl público ou PublicAccessBlockConfiguration desabilitado.',
            category: 'IAC',
            severity: 'CRITICAL',
            cwe: 'CWE-732',
            filePath,
            lineNumber,
            snippet: trimmed,
            remediation:
              'Definir AccessControl: Private e habilitar todas as flags de PublicAccessBlockConfiguration como true.',
            effortMinutes: 20,
            issueKind: 'ISSUE',
            cleanCodeAttribute: 'TRUSTWORTHY',
            cleanCodeCategory: 'RESPONSIBILITY',
            impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
          })
        );
      }
    }
  }

  return issues;
}

export const AnsibleAndCloudFormationPlugin: AnalyzerPlugin = {
  id: 'winhood-ansible-cfn-plugin',
  name: 'WinHood Ansible & CloudFormation Security Plugin',
  version: '5.0.0',
  supportedLanguages: ['Ansible', 'CloudFormation', 'YAML', 'JSON'],
  supportedExtensions: ['.yml', '.yaml', '.json'],
  capabilities: ['IAC'],
  matchesFile: (filePath: string, content: string) =>
    isAnsibleFile(filePath, content) || isCloudFormationFile(filePath, content),
  analyze: (ctx: AnalyzerPluginContext) =>
    runPluginOverFiles(
      'winhood-ansible-cfn-plugin',
      '5.0.0',
      ctx,
      AnsibleAndCloudFormationPlugin.matchesFile,
      (filePath, content) => [
        ...(isAnsibleFile(filePath, content) ? scanAnsibleFile(filePath, content) : []),
        ...(isCloudFormationFile(filePath, content) ? scanCloudFormationFile(filePath, content) : []),
      ]
    ),
};

// ============================================================================
// 3. Shell & PowerShell Security Plugin
// ============================================================================

const SHELL_PS_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.ps1', '.psm1', '.psd1']);
const SCRIPT_PLACEHOLDER_HINT =
  /^(changeme|replace-with|example|placeholder|dummy|mock|test|your[_-]|xxx+|\$\{?)/i;

function checkScriptLineSecurity(
  trimmed: string,
  lineNumber: number,
  filePath: string,
  isPs: boolean,
  issues: AstIssueCandidate[]
): void {
  const pipeToShell =
    /\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh)\b/.test(trimmed);
  const unsafeIex =
    isPs &&
    (/(?:Invoke-Expression|\bIEX\b)\s*(?:\(|'|"|\$)/i.test(trimmed) ||
      /\|\s*(?:Invoke-Expression|IEX)\b/i.test(trimmed));
  if (pipeToShell || unsafeIex) {
    issues.push(
      makeCandidate({
        ruleId: 'script:SH-001',
        title: isPs
          ? 'Execução dinâmica insegura via Invoke-Expression / IEX em PowerShell'
          : 'Download e execução direta via pipe para shell (curl/wget | sh)',
        description:
          'Executar conteúdo remoto ou variável diretamente em interpretador sem verificação criptográfica permite RCE/Supply Chain Attack.',
        category: 'SAST',
        severity: 'CRITICAL',
        cwe: 'CWE-78',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation:
          'Baixar o artefato para disco, verificar checksum SHA-256 ou assinatura GPG/Authenticode antes de executar.',
        effortMinutes: 25,
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
      })
    );
  }

  if (/\bchmod\b[^#\n]*(?:\b0?777\b|\ba\+rwx\b|\bo\+w\b)/.test(trimmed)) {
    issues.push(
      makeCandidate({
        ruleId: 'script:SH-002',
        title: 'Permissão excessiva de arquivo (chmod 777 / world-writable)',
        description: 'Conceder leitura, escrita e execução para todos os usuários permite adulteração local.',
        category: 'SAST',
        severity: 'HIGH',
        cwe: 'CWE-732',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation: 'Aplicar princípio do menor privilégio (chmod 600 para segredos, chmod 750 para executáveis).',
        effortMinutes: 10,
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
      })
    );
  }

  const credMatch = isPs
    ? trimmed.match(/^\$([A-Za-z0-9_]*(?:Password|Passwd|Secret|ApiKey|Token|PrivateKey)[A-Za-z0-9_]*)\s*=\s*['"]([^'"]{10,})['"]/i)
    : trimmed.match(/^(?:export\s+)?([A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)[A-Za-z0-9_]*)=['"]([^'"]{10,})['"]/i);
  if (credMatch) {
    const value = credMatch[2]!;
    if (!SCRIPT_PLACEHOLDER_HINT.test(value) && !value.includes('$env:') && !value.startsWith('$')) {
      issues.push(
        makeCandidate({
          ruleId: 'script:SH-003',
          title: `Credencial hardcoded em script (${credMatch[1]})`,
          description: 'Segredo ou senha atribuído como literal de texto diretamente no script.',
          category: 'SECRETS',
          severity: 'CRITICAL',
          cwe: 'CWE-798',
          filePath,
          lineNumber,
          snippet: `${credMatch[1]}=***REDACTED***`,
          remediation: 'Injetar segredo via variável de ambiente segura ou cofre de segredos em runtime.',
          effortMinutes: 20,
          issueKind: 'ISSUE',
          cleanCodeAttribute: 'TRUSTWORTHY',
          cleanCodeCategory: 'RESPONSIBILITY',
          impacts: [{ softwareQuality: 'SECURITY', severity: 'BLOCKER' }],
        })
      );
    }
  }

  const disabledTls =
    /\bcurl\b[^#\n]*(?:\s-k(?:\s|$)|\s--insecure\b)/.test(trimmed) ||
    /\bwget\b[^#\n]*--no-check-certificate\b/.test(trimmed) ||
    /ServerCertificateValidationCallback\s*=\s*\{\s*\$true\s*\}/i.test(trimmed) ||
    /-SkipCertificateCheck\b/i.test(trimmed);
  if (disabledTls) {
    issues.push(
      makeCandidate({
        ruleId: 'script:SH-004',
        title: 'Validação de certificado TLS desativada em script',
        description:
          'Desabilitar validação de certificado (curl -k, --no-check-certificate, -SkipCertificateCheck) permite interceptação MitM.',
        category: 'SAST',
        severity: 'HIGH',
        cwe: 'CWE-295',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation: 'Remover flags de bypass TLS e configurar bundle CA confiável (--cacert).',
        effortMinutes: 15,
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
      })
    );
  }
}

function scanShellOrPowerShellFile(filePath: string, content: string): AstIssueCandidate[] {
  const issues: AstIssueCandidate[] = [];
  const lines = content.split(/\r?\n/);
  const ext = path.extname(filePath).toLowerCase();
  const isPs = ext === '.ps1' || ext === '.psm1' || ext === '.psd1';
  let inPsBlockComment = false;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] || '').trim();
    if (!trimmed) continue;
    if (isPs && inPsBlockComment) {
      if (trimmed.includes('#>')) inPsBlockComment = false;
      continue;
    }
    if (isPs && trimmed.startsWith('<#')) {
      if (!trimmed.includes('#>')) inPsBlockComment = true;
      continue;
    }
    if (trimmed.startsWith('#')) continue;
    checkScriptLineSecurity(trimmed, i + 1, filePath, isPs, issues);
  }

  return issues;
}

export const ShellAndPowerShellSecurityPlugin: AnalyzerPlugin = {
  id: 'winhood-shell-powershell-plugin',
  name: 'WinHood Shell & PowerShell Security Plugin',
  version: '5.0.0',
  supportedLanguages: ['Shell', 'PowerShell'],
  supportedExtensions: ['.sh', '.bash', '.zsh', '.ps1', '.psm1', '.psd1'],
  capabilities: ['QUALITY', 'SECRETS'],
  matchesFile: (filePath: string) => SHELL_PS_EXTENSIONS.has(path.extname(filePath).toLowerCase()),
  analyze: (ctx: AnalyzerPluginContext) =>
    runPluginOverFiles(
      'winhood-shell-powershell-plugin',
      '5.0.0',
      ctx,
      ShellAndPowerShellSecurityPlugin.matchesFile,
      scanShellOrPowerShellFile
    ),
};

// ============================================================================
// 4. HTML & CSS Security / Quality Plugin
// ============================================================================

const HTML_EXTENSIONS = new Set(['.html', '.htm']);
const CSS_EXTENSIONS = new Set(['.css', '.scss', '.sass', '.less']);

function checkHtmlScriptTag(
  attrs: string,
  trimmed: string,
  lineNumber: number,
  filePath: string,
  issues: AstIssueCandidate[]
): void {
  const srcMatch = attrs.match(/\bsrc\s*=\s*['"]([^'"]+)['"]/i);
  if (srcMatch) {
    const isExternal = /^(?:https?:)?\/\//i.test(srcMatch[1]!);
    const hasIntegrity = /\bintegrity\s*=\s*['"]sha(?:256|384|512)-/i.test(attrs);
    if (isExternal && !hasIntegrity) {
      issues.push(
        makeCandidate({
          ruleId: 'web:HTML-002',
          title: 'Script externo (CDN) sem Subresource Integrity (SRI)',
          description:
            'Carregar script de origem externa sem atributo integrity permite execução de código adulterado em caso de comprometimento da CDN.',
          category: 'SAST',
          severity: 'HIGH',
          cwe: 'CWE-353',
          filePath,
          lineNumber,
          snippet: trimmed,
          remediation: 'Adicionar integrity="sha384-..." e crossorigin="anonymous" ou hospedar o asset localmente.',
          effortMinutes: 15,
          issueKind: 'ISSUE',
          cleanCodeAttribute: 'TRUSTWORTHY',
          cleanCodeCategory: 'RESPONSIBILITY',
          impacts: [{ softwareQuality: 'SECURITY', severity: 'HIGH' }],
        })
      );
    }
    return;
  }

  const isDataScript = /\btype\s*=\s*['"](?:application\/(?:ld\+)?json|importmap)['"]/i.test(attrs);
  const hasNonce = /\bnonce\s*=\s*['"][^'"]+['"]/i.test(attrs);
  if (!isDataScript && !hasNonce) {
    issues.push(
      makeCandidate({
        ruleId: 'web:HTML-001',
        title: 'Tag <script> inline sem atributo nonce (CSP)',
        description:
          'Scripts inline sem nonce exigem unsafe-inline na Content-Security-Policy, reduzindo a proteção contra XSS.',
        category: 'SAST',
        severity: 'MEDIUM',
        cwe: 'CWE-79',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation: 'Externalizar o script para arquivo .js ou aplicar nonce criptográfico por requisição.',
        effortMinutes: 15,
        issueKind: 'SECURITY_HOTSPOT',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'MEDIUM' }],
      })
    );
  }
}

function checkHtmlAnchorTag(
  attrs: string,
  trimmed: string,
  lineNumber: number,
  filePath: string,
  issues: AstIssueCandidate[]
): void {
  const hasBlankTarget = /\btarget\s*=\s*['"]_blank['"]/i.test(attrs);
  if (!hasBlankTarget) return;
  const relMatch = attrs.match(/\brel\s*=\s*['"]([^'"]*)['"]/i);
  const relTokens = (relMatch?.[1] || '').toLowerCase().split(/\s+/);
  if (!relTokens.includes('noopener') || !relTokens.includes('noreferrer')) {
    issues.push(
      makeCandidate({
        ruleId: 'web:HTML-003',
        title: 'Link target="_blank" sem rel="noopener noreferrer"',
        description:
          'Links abrindo em nova aba sem noopener/noreferrer expõem window.opener e vazam o cabeçalho Referer.',
        category: 'SAST',
        severity: 'MEDIUM',
        cwe: 'CWE-1022',
        filePath,
        lineNumber,
        snippet: trimmed,
        remediation: 'Adicionar rel="noopener noreferrer" em todos os links com target="_blank".',
        effortMinutes: 5,
        issueKind: 'ISSUE',
        cleanCodeAttribute: 'TRUSTWORTHY',
        cleanCodeCategory: 'RESPONSIBILITY',
        impacts: [{ softwareQuality: 'SECURITY', severity: 'MEDIUM' }],
      })
    );
  }
}

function scanHtmlFile(filePath: string, content: string): AstIssueCandidate[] {
  const issues: AstIssueCandidate[] = [];
  const lines = content.split(/\r?\n/);
  let inHtmlComment = false;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] || '').trim();
    if (!trimmed) continue;

    if (inHtmlComment) {
      if (trimmed.includes('-->')) inHtmlComment = false;
      continue;
    }
    if (trimmed.startsWith('<!--')) {
      if (!trimmed.includes('-->')) inHtmlComment = true;
      continue;
    }

    const scriptMatch = trimmed.match(/<script\b([^>]*)>/i);
    if (scriptMatch) checkHtmlScriptTag(scriptMatch[1] || '', trimmed, i + 1, filePath, issues);

    const anchorMatch = trimmed.match(/<a\b([^>]*)>/i);
    if (anchorMatch) checkHtmlAnchorTag(anchorMatch[1] || '', trimmed, i + 1, filePath, issues);
  }

  return issues;
}

function scanCssFile(filePath: string, content: string): AstIssueCandidate[] {
  const issues: AstIssueCandidate[] = [];
  const lines = content.split(/\r?\n/);
  let inBlockComment = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const trimmed = (lines[i] || '').trim();
    if (!trimmed) continue;

    if (inBlockComment) {
      if (trimmed.includes('*/')) inBlockComment = false;
      continue;
    }
    if (trimmed.startsWith('/*')) {
      if (!trimmed.includes('*/')) inBlockComment = true;
      continue;
    }
    if (trimmed.startsWith('//')) continue;

    if (/^@import\s+(?:url\(\s*)?['"]?http:\/\//i.test(trimmed)) {
      issues.push(
        makeCandidate({
          ruleId: 'web:CSS-001',
          title: 'Diretiva CSS @import sobre HTTP inseguro (cleartext)',
          description:
            'Importar folhas de estilo via http:// permite injeção de CSS/exfiltração de dados por ataque MitM e causa Mixed Content.',
          category: 'SAST',
          severity: 'MEDIUM',
          cwe: 'CWE-319',
          filePath,
          lineNumber,
          snippet: trimmed,
          remediation: 'Migrar o @import para HTTPS ou empacotar a folha de estilo localmente.',
          effortMinutes: 10,
          issueKind: 'ISSUE',
          cleanCodeAttribute: 'TRUSTWORTHY',
          cleanCodeCategory: 'RESPONSIBILITY',
          impacts: [{ softwareQuality: 'SECURITY', severity: 'MEDIUM' }],
        })
      );
    }
  }

  return issues;
}

export const HtmlAndCssSecurityPlugin: AnalyzerPlugin = {
  id: 'winhood-html-css-plugin',
  name: 'WinHood HTML & CSS Security Plugin',
  version: '5.0.0',
  supportedLanguages: ['HTML', 'CSS'],
  supportedExtensions: ['.html', '.htm', '.css', '.scss', '.sass', '.less'],
  capabilities: ['QUALITY'],
  matchesFile: (filePath: string) => {
    const ext = path.extname(filePath).toLowerCase();
    return HTML_EXTENSIONS.has(ext) || CSS_EXTENSIONS.has(ext);
  },
  analyze: (ctx: AnalyzerPluginContext) =>
    runPluginOverFiles(
      'winhood-html-css-plugin',
      '5.0.0',
      ctx,
      HtmlAndCssSecurityPlugin.matchesFile,
      (filePath, content) =>
        HTML_EXTENSIONS.has(path.extname(filePath).toLowerCase())
          ? scanHtmlFile(filePath, content)
          : scanCssFile(filePath, content)
    ),
};
