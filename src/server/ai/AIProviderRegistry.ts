import { resolveAIProviderConfig } from './AIProviderConfig';
import type {
  AIProviderAdapter,
  AIProviderId,
  AIProviderStatusInfo,
  FetchLike,
} from './AIProviderTypes';
import { DeepSeekProvider } from './providers/DeepSeekProvider';
import { OllamaProvider } from './providers/OllamaProvider';
import { OpenAIProvider } from './providers/OpenAIProvider';

export interface AIProviderRegistryOptions {
  env?: Record<string, string | undefined>;
  fetchFn?: FetchLike;
  providersOverride?: Partial<Record<AIProviderId, AIProviderAdapter>>;
}

export class AIProviderRegistry {
  private readonly env?: Record<string, string | undefined>;
  private readonly fetchFn?: FetchLike;
  private readonly providersOverride?: Partial<Record<AIProviderId, AIProviderAdapter>>;

  public constructor(options?: AIProviderRegistryOptions) {
    this.env = options?.env;
    this.fetchFn = options?.fetchFn;
    this.providersOverride = options?.providersOverride;
  }

  public getDefaultProviderId(): AIProviderId {
    return resolveAIProviderConfig(this.env ?? process.env).defaultProvider;
  }

  public getAdapter(providerId: AIProviderId): AIProviderAdapter {
    const override = this.providersOverride?.[providerId];
    if (override) return override;

    const cfg = resolveAIProviderConfig(this.env ?? process.env);
    if (providerId === 'openai') {
      return new OpenAIProvider({
        apiKey: cfg.openai.apiKey,
        defaultModel: cfg.openai.defaultModel,
        availableModels: cfg.openai.availableModels,
        fetchFn: this.fetchFn,
      });
    }
    if (providerId === 'deepseek') {
      return new DeepSeekProvider({
        apiKey: cfg.deepseek.apiKey,
        defaultModel: cfg.deepseek.defaultModel,
        availableModels: cfg.deepseek.availableModels,
        fetchFn: this.fetchFn,
      });
    }
    return new OllamaProvider({
      baseUrl: cfg.ollama.baseUrl,
      defaultModel: cfg.ollama.defaultModel,
      fetchFn: this.fetchFn,
    });
  }

  public async listProviderStatuses(signal?: AbortSignal): Promise<{
    defaultProvider: AIProviderId;
    providers: AIProviderStatusInfo[];
  }> {
    const defaultProvider = this.getDefaultProviderId();
    const ids: AIProviderId[] = ['ollama', 'openai', 'deepseek'];
    const providers = await Promise.all(
      ids.map((id) => this.getAdapter(id).checkStatus(signal))
    );
    return { defaultProvider, providers };
  }
}
