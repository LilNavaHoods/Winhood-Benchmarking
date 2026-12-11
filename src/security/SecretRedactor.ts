/**
 * WinHood Secret Redactor & Startup Secret Hygiene Guard.
 * Ensures credentials, API keys, tokens, and master secrets never leak into logs,
 * HTTP error responses, audit trails, AI prompts, or exported reports.
 */

export interface SecretValidationIssue {
  variable: string;
  severity: 'ERROR' | 'WARNING';
  code: string;
  message: string;
}

export interface StartupSecretValidationReport {
  valid: boolean;
  runtimeMode: 'PRODUCTION' | 'DEVELOPMENT' | 'TEST';
  issues: SecretValidationIssue[];
}

const KNOWN_PLACEHOLDER_PATTERNS: RegExp[] = [
  /^replace-with-/i,
  /^changeme$/i,
  /^your[-_]?.*[-_]?(key|secret|token)$/i,
  /^example/i,
  /^placeholder/i,
  /^dummy/i,
  /^test-secret/i,
  /^xxx+$/i,
];

const SECRET_REGEX_PATTERNS: Array<{ label: string; regex: RegExp; replacement: string }> = [
  // OpenAI keys (sk-..., sk-proj-..., sk-svcacct-...)
  {
    label: 'OPENAI_API_KEY',
    regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED_API_KEY]',
  },
  // DeepSeek / generic prefixed provider keys
  {
    label: 'DEEPSEEK_API_KEY',
    regex: /\b(?:ds|dsk)-[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED_API_KEY]',
  },
  // GitHub PATs
  {
    label: 'GITHUB_TOKEN',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  {
    label: 'GITHUB_FINE_GRAINED_PAT',
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  // Sonar tokens
  {
    label: 'SONAR_TOKEN',
    regex: /\bsq[upa]_[a-f0-9]{32,}\b/gi,
    replacement: '[REDACTED_SONAR_TOKEN]',
  },
  // AWS Access Key IDs
  {
    label: 'AWS_ACCESS_KEY',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
  },
  // Bearer / Basic authorization headers
  {
    label: 'AUTH_HEADER',
    regex: /(Authorization\s*[:=]\s*(?:Bearer|Basic)\s+)[^\s"',;}{]+/gi,
    replacement: '$1[REDACTED_TOKEN]',
  },
  {
    label: 'BEARER_TOKEN',
    regex: /\b(Bearer\s+)[A-Za-z0-9._~+/-]{16,}=*/gi,
    replacement: '$1[REDACTED_TOKEN]',
  },
  // Explicit key=value env assignments for sensitive variables
  {
    label: 'ENV_SECRET_ASSIGNMENT',
    regex:
      /\b(WINHOOD_KEYSTORE_MASTER_SECRET|WINHOOD_SCANNER_WORKER_TOKEN|WINHOOD_REMOTE_API_TOKEN|OPENAI_API_KEY|DEEPSEEK_API_KEY|SONAR_TOKEN|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)(\s*[:=]\s*['"]?)([^\s'",;\r\n}{]{8,})(['"]?)/gi,
    replacement: '$1$2[REDACTED_SECRET]$4',
  },
];

export function isPlaceholderSecretValue(rawValue: string | undefined | null): boolean {
  const value = (rawValue ?? '').trim();
  if (!value) return true;
  return KNOWN_PLACEHOLDER_PATTERNS.some((pattern) => pattern.test(value));
}

/**
 * Redacts both pattern-matched secrets and any active runtime env secret values
 * from arbitrary text (logs, error messages, reports, or AI outputs).
 */
export function redactSecretsInText(
  input: string,
  extraSecrets?: ReadonlyArray<string | undefined | null>,
): string {
  if (!input || typeof input !== 'string') return '';
  let sanitized = input;

  for (const rule of SECRET_REGEX_PATTERNS) {
    sanitized = sanitized.replace(rule.regex, rule.replacement);
  }

  // Also scrub exact values of sensitive env vars currently loaded in process.env
  const runtimeSecrets: string[] = [];
  const envKeys = [
    'WINHOOD_KEYSTORE_MASTER_SECRET',
    'WINHOOD_SCANNER_WORKER_TOKEN',
    'WINHOOD_REMOTE_API_TOKEN',
    'OPENAI_API_KEY',
    'DEEPSEEK_API_KEY',
    'SONAR_TOKEN',
  ];
  for (const key of envKeys) {
    const val = (process.env[key] ?? '').trim();
    if (val.length >= 12 && !isPlaceholderSecretValue(val)) {
      runtimeSecrets.push(val);
    }
  }
  if (extraSecrets) {
    for (const s of extraSecrets) {
      const trimmed = (s ?? '').trim();
      if (trimmed.length >= 12 && !isPlaceholderSecretValue(trimmed)) {
        runtimeSecrets.push(trimmed);
      }
    }
  }

  for (const secretVal of runtimeSecrets) {
    if (sanitized.includes(secretVal)) {
      sanitized = sanitized.split(secretVal).join('[REDACTED_SECRET]');
    }
  }

  return sanitized;
}

export function sanitizeErrorForClient(err: unknown, fallbackMessage = 'Erro interno ao processar requisição.'): string {
  const raw = err instanceof Error ? err.message : typeof err === 'string' ? err : fallbackMessage;
  const cleaned = redactSecretsInText(raw).trim();
  return cleaned || fallbackMessage;
}

function validateProductionRequiredSecrets(
  env: Record<string, string | undefined>,
  issues: SecretValidationIssue[],
): void {
  const masterSecret = (env.WINHOOD_KEYSTORE_MASTER_SECRET ?? '').trim();
  if (!masterSecret || isPlaceholderSecretValue(masterSecret)) {
    issues.push({
      variable: 'WINHOOD_KEYSTORE_MASTER_SECRET',
      severity: 'ERROR',
      code: 'MISSING_OR_PLACEHOLDER_MASTER_SECRET',
      message:
        'WINHOOD_KEYSTORE_MASTER_SECRET ausente ou usando placeholder inseguro em ambiente de produção. Defina uma chave de >= 32 caracteres sem rotacionar uma chave já utilizada em dados existentes.',
    });
  } else if (masterSecret.length < 32) {
    issues.push({
      variable: 'WINHOOD_KEYSTORE_MASTER_SECRET',
      severity: 'ERROR',
      code: 'WEAK_MASTER_SECRET',
      message: 'WINHOOD_KEYSTORE_MASTER_SECRET deve possuir ao menos 32 caracteres de alta entropia em produção.',
    });
  }

  const workerUrl = (env.WINHOOD_SCANNER_WORKER_URL ?? '').trim();
  const workerToken = (env.WINHOOD_SCANNER_WORKER_TOKEN ?? '').trim();
  if (workerUrl && (!workerToken || isPlaceholderSecretValue(workerToken) || workerToken.length < 24)) {
    issues.push({
      variable: 'WINHOOD_SCANNER_WORKER_TOKEN',
      severity: 'ERROR',
      code: 'MISSING_OR_WEAK_WORKER_TOKEN',
      message:
        'WINHOOD_SCANNER_WORKER_URL configurado sem WINHOOD_SCANNER_WORKER_TOKEN válido (>= 24 caracteres não-placeholder).',
    });
  }
}

function validateOptionalAiKeyPlaceholders(
  env: Record<string, string | undefined>,
  issues: SecretValidationIssue[],
): void {
  for (const aiKeyVar of ['OPENAI_API_KEY', 'DEEPSEEK_API_KEY'] as const) {
    const val = (env[aiKeyVar] ?? '').trim();
    if (val && isPlaceholderSecretValue(val)) {
      issues.push({
        variable: aiKeyVar,
        severity: 'WARNING',
        code: 'PLACEHOLDER_OPTIONAL_AI_KEY',
        message: `${aiKeyVar} contém valor placeholder; o provedor correspondente permanecerá indisponível até configuração válida.`,
      });
    }
  }
}

/**
 * Validates required secrets for startup without ever rotating or overwriting existing master keys.
 * External AI provider keys (OPENAI_API_KEY, DEEPSEEK_API_KEY) are strictly optional and NEVER block startup.
 */
export function validateStartupSecrets(
  env: Record<string, string | undefined> = process.env,
): StartupSecretValidationReport {
  const isTest = env.NODE_ENV === 'test' || env.WINHOOD_TEST_MODE === '1';
  const isProd =
    !isTest &&
    (env.NODE_ENV === 'production' ||
      env.WINHOOD_RUNTIME_ENV === 'DOCKER_LOCAL_WEB' ||
      env.WINHOOD_DEPLOYMENT_MODE === 'REMOTE_DEPLOYMENT');
  const runtimeMode: 'PRODUCTION' | 'DEVELOPMENT' | 'TEST' = isTest
    ? 'TEST'
    : isProd
      ? 'PRODUCTION'
      : 'DEVELOPMENT';

  const issues: SecretValidationIssue[] = [];
  if (isProd) {
    validateProductionRequiredSecrets(env, issues);
  }

  const remoteToken = (env.WINHOOD_REMOTE_API_TOKEN ?? '').trim();
  if (
    env.WINHOOD_DEPLOYMENT_MODE === 'REMOTE_DEPLOYMENT' &&
    (!remoteToken || isPlaceholderSecretValue(remoteToken) || remoteToken.length < 32)
  ) {
    issues.push({
      variable: 'WINHOOD_REMOTE_API_TOKEN',
      severity: 'ERROR',
      code: 'MISSING_OR_WEAK_REMOTE_TOKEN',
      message: 'Modo REMOTE_DEPLOYMENT exige WINHOOD_REMOTE_API_TOKEN com >= 32 caracteres não-placeholder.',
    });
  }

  validateOptionalAiKeyPlaceholders(env, issues);

  return {
    valid: !issues.some((i) => i.severity === 'ERROR'),
    runtimeMode,
    issues,
  };
}

/**
 * Audits an example env file text to ensure zero real secrets are committed.
 */
export function detectConcreteSecretsInEnvExample(envFileContent: string): string[] {
  const findings: string[] = [];
  const sensitiveKeys = new Set([
    'WINHOOD_KEYSTORE_MASTER_SECRET',
    'WINHOOD_SCANNER_WORKER_TOKEN',
    'WINHOOD_REMOTE_API_TOKEN',
    'WINHOOD_MASTER_SECRET',
    'WINHOOD_WORKER_AUTH_TOKEN',
    'OPENAI_API_KEY',
    'DEEPSEEK_API_KEY',
    'SONAR_TOKEN',
    'GITHUB_TOKEN',
  ]);

  const lines = envFileContent.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx += 1) {
    const trimmed = lines[idx]!.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const rawVal = trimmed.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
    if (!sensitiveKeys.has(key)) continue;
    if (!rawVal) continue;
    if (!isPlaceholderSecretValue(rawVal)) {
      findings.push(`Line ${idx + 1}: ${key} appears to contain a concrete non-placeholder secret value.`);
    }
  }
  return findings;
}
