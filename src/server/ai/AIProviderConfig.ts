import { isPlaceholderSecretValue } from '../../security/SecretRedactor';
import { validateOllamaBaseUrl } from '../routes/ollamaTranslatorRoutes';
import type { AIProviderId } from './AIProviderTypes';

export interface ResolvedAIProviderRuntimeConfig {
  defaultProvider: AIProviderId;
  ollama: {
    baseUrl: string;
    defaultModel: string;
    configured: boolean;
    validationError: string | null;
  };
  openai: {
    apiKey: string;
    defaultModel: string;
    endpoint: 'https://api.openai.com/v1/responses';
    configured: boolean;
    availableModels: string[];
  };
  deepseek: {
    apiKey: string;
    defaultModel: string;
    endpoint: 'https://api.deepseek.com/chat/completions';
    configured: boolean;
    availableModels: string[];
  };
}

export const OPENAI_OFFICIAL_ENDPOINT = 'https://api.openai.com/v1/responses' as const;
export const DEEPSEEK_OFFICIAL_ENDPOINT = 'https://api.deepseek.com/chat/completions' as const;

export const DEFAULT_OPENAI_MODELS = ['gpt-4.1-mini', 'gpt-4.1', 'gpt-4o-mini', 'gpt-4o', 'o4-mini'];
export const DEFAULT_DEEPSEEK_MODELS = ['deepseek-chat', 'deepseek-reasoner'];

function parseProviderId(raw: string | undefined): AIProviderId {
  const normalized = (raw ?? 'ollama').trim().toLowerCase();
  if (normalized === 'openai' || normalized === 'deepseek' || normalized === 'ollama') {
    return normalized;
  }
  return 'ollama';
}

function sanitizeModelName(raw: string | undefined, fallback: string): string {
  const trimmed = (raw ?? '').trim();
  if (!trimmed || trimmed.length > 100 || !/^[a-zA-Z0-9._:/-]+$/.test(trimmed)) {
    return fallback;
  }
  return trimmed;
}

/**
 * Resolves backend-only AI provider configuration from environment variables.
 * Missing external API keys NEVER throw or block WinHood startup; local Ollama remains default.
 * Never returns raw API keys to frontend consumers (use Sanitized status DTOs instead).
 */
export function resolveAIProviderConfig(
  env: Record<string, string | undefined> = process.env,
): ResolvedAIProviderRuntimeConfig {
  const defaultProvider = parseProviderId(env.WINHOOD_AI_PROVIDER);

  const rawOllamaUrl = (env.WINHOOD_OLLAMA_URL || 'http://127.0.0.1:11434').trim();
  const ollamaCheck = validateOllamaBaseUrl(rawOllamaUrl);
  const ollamaDefaultModel = sanitizeModelName(env.WINHOOD_OLLAMA_DEFAULT_MODEL, 'qwen2.5-coder:7b');

  const rawOpenAiKey = (env.OPENAI_API_KEY ?? '').trim();
  const openAiConfigured = rawOpenAiKey.length >= 16 && !isPlaceholderSecretValue(rawOpenAiKey);
  const openAiModel = sanitizeModelName(env.OPENAI_MODEL, 'gpt-4.1-mini');
  const openAiModels = Array.from(new Set([openAiModel, ...DEFAULT_OPENAI_MODELS]));

  const rawDeepSeekKey = (env.DEEPSEEK_API_KEY ?? '').trim();
  const deepSeekConfigured = rawDeepSeekKey.length >= 16 && !isPlaceholderSecretValue(rawDeepSeekKey);
  const deepSeekModel = sanitizeModelName(env.DEEPSEEK_MODEL, 'deepseek-chat');
  const deepSeekModels = Array.from(new Set([deepSeekModel, ...DEFAULT_DEEPSEEK_MODELS]));

  return {
    defaultProvider,
    ollama: {
      baseUrl: ollamaCheck.valid && ollamaCheck.normalizedBaseUrl ? ollamaCheck.normalizedBaseUrl : 'http://127.0.0.1:11434',
      defaultModel: ollamaDefaultModel,
      configured: ollamaCheck.valid,
      validationError: ollamaCheck.valid ? null : ollamaCheck.reason || 'URL do Ollama inválida.',
    },
    openai: {
      apiKey: openAiConfigured ? rawOpenAiKey : '',
      defaultModel: openAiModel,
      endpoint: OPENAI_OFFICIAL_ENDPOINT,
      configured: openAiConfigured,
      availableModels: openAiModels,
    },
    deepseek: {
      apiKey: deepSeekConfigured ? rawDeepSeekKey : '',
      defaultModel: deepSeekModel,
      endpoint: DEEPSEEK_OFFICIAL_ENDPOINT,
      configured: deepSeekConfigured,
      availableModels: deepSeekModels,
    },
  };
}
