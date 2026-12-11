import { redactSecretsInText } from '../../../security/SecretRedactor';
import { validateOllamaBaseUrl } from '../../routes/ollamaTranslatorRoutes';
import type {
  AIChatToolCall,
  AIChatToolDefinition,
  AIProviderAdapter,
  AIProviderChatMessage,
  AIProviderCompletionRequest,
  AIProviderCompletionResult,
  AIProviderStatusInfo,
  FetchLike,
} from '../AIProviderTypes';

export interface OllamaProviderOptions {
  baseUrl: string;
  defaultModel: string;
  fetchFn?: FetchLike;
}

function buildCombinedSignal(timeoutMs: number, externalSignal?: AbortSignal): {
  signal: AbortSignal;
  cleanup: () => void;
} {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error(`OLLAMA_TIMEOUT: Tempo limite de ${timeoutMs}ms excedido.`));
  }, timeoutMs);

  const onExternalAbort = (): void => {
    controller.abort(externalSignal?.reason ?? new Error('ABORTED_BY_USER'));
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    },
  };
}

function toOllamaMessages(messages: AIProviderChatMessage[]): Array<Record<string, unknown>> {
  return messages.map((msg) => {
    if (msg.role === 'tool') {
      return {
        role: 'tool',
        content: msg.content,
      };
    }
    if (msg.role === 'assistant' && msg.toolCalls && msg.toolCalls.length > 0) {
      return {
        role: 'assistant',
        content: msg.content || '',
        tool_calls: msg.toolCalls.map((tc) => ({
          function: {
            name: tc.name,
            arguments: tc.arguments,
          },
        })),
      };
    }
    return {
      role: msg.role,
      content: msg.content,
    };
  });
}

function toOllamaTools(tools?: AIChatToolDefinition[]): Array<Record<string, unknown>> | undefined {
  if (!tools || tools.length === 0) return undefined;
  return tools.map((t) => ({
    type: 'function',
    function: {
      name: t.name,
      description: t.description,
      parameters: t.parameters,
    },
  }));
}

function parseOllamaToolCalls(rawToolCalls: unknown): AIChatToolCall[] {
  if (!Array.isArray(rawToolCalls)) return [];
  const parsed: AIChatToolCall[] = [];
  for (let idx = 0; idx < rawToolCalls.length; idx += 1) {
    const item = rawToolCalls[idx] as {
      id?: string;
      function?: { name?: string; arguments?: Record<string, unknown> | string };
    };
    const name = item?.function?.name?.trim();
    if (!name) continue;
    let args: Record<string, unknown> = {};
    if (typeof item.function?.arguments === 'string') {
      try {
        const obj = JSON.parse(item.function.arguments);
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
          args = obj as Record<string, unknown>;
        }
      } catch {
        args = {};
      }
    } else if (item.function?.arguments && typeof item.function.arguments === 'object') {
      args = item.function.arguments;
    }
    parsed.push({
      id: item.id || `ollama_tc_${idx + 1}`,
      name,
      arguments: args,
    });
  }
  return parsed;
}

export class OllamaProvider implements AIProviderAdapter {
  public readonly id = 'ollama' as const;
  public readonly label = 'Ollama Local';
  public readonly isLocal = true;
  public readonly requiresExternalConsent = false;
  public readonly maxContextTokens = 16000;

  private readonly baseUrl: string;
  private readonly defaultModel: string;
  private readonly fetchFn: FetchLike;

  public constructor(options: OllamaProviderOptions) {
    const check = validateOllamaBaseUrl(options.baseUrl);
    this.baseUrl = check.valid && check.normalizedBaseUrl ? check.normalizedBaseUrl : 'http://127.0.0.1:11434';
    this.defaultModel = options.defaultModel || 'qwen2.5-coder:7b';
    this.fetchFn = options.fetchFn ?? fetch;
  }

  public async checkStatus(signal?: AbortSignal): Promise<AIProviderStatusInfo> {
    const check = validateOllamaBaseUrl(this.baseUrl);
    if (!check.valid) {
      return {
        id: this.id,
        label: this.label,
        description: 'Execução 100% local e privada via Ollama (sem saída de código para a internet).',
        isLocal: true,
        requiresExternalConsent: false,
        configured: false,
        available: false,
        defaultModel: this.defaultModel,
        availableModels: [],
        supportsStreaming: true,
        supportsTools: true,
        maxContextTokens: this.maxContextTokens,
        endpointDisplay: this.baseUrl,
        statusCode: 'NOT_CONFIGURED',
        reason: check.reason || 'URL do Ollama rejeitada pela política local.',
      };
    }

    const { signal: combinedSignal, cleanup } = buildCombinedSignal(3500, signal);
    try {
      const res = await this.fetchFn(`${this.baseUrl}/api/tags`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: combinedSignal,
      });
      if (!res.ok) {
        return {
          id: this.id,
          label: this.label,
          description: 'Execução 100% local e privada via Ollama (sem saída de código para a internet).',
          isLocal: true,
          requiresExternalConsent: false,
          configured: true,
          available: false,
          defaultModel: this.defaultModel,
          availableModels: [],
          supportsStreaming: true,
          supportsTools: true,
          maxContextTokens: this.maxContextTokens,
          endpointDisplay: this.baseUrl,
          statusCode: 'OFFLINE',
          reason: `Ollama respondeu HTTP ${res.status} em ${this.baseUrl}.`,
        };
      }
      const data = (await res.json()) as { models?: Array<{ name?: string }> };
      const models = Array.isArray(data.models)
        ? data.models.map((m) => String(m.name || '').trim()).filter(Boolean)
        : [];
      const activeDefault = models.includes(this.defaultModel)
        ? this.defaultModel
        : models[0] || this.defaultModel;

      if (models.length === 0) {
        return {
          id: this.id,
          label: this.label,
          description: 'Execução 100% local e privada via Ollama (sem saída de código para a internet).',
          isLocal: true,
          requiresExternalConsent: false,
          configured: true,
          available: false,
          defaultModel: activeDefault,
          availableModels: [],
          supportsStreaming: true,
          supportsTools: true,
          maxContextTokens: this.maxContextTokens,
          endpointDisplay: this.baseUrl,
          statusCode: 'NO_MODELS_INSTALLED',
          reason: 'Serviço Ollama acessível, mas nenhum modelo local está instalado. Baixe um modelo na aba abaixo.',
        };
      }

      return {
        id: this.id,
        label: this.label,
        description: 'Execução 100% local e privada via Ollama (sem saída de código para a internet).',
        isLocal: true,
        requiresExternalConsent: false,
        configured: true,
        available: true,
        defaultModel: activeDefault,
        availableModels: models,
        supportsStreaming: true,
        supportsTools: true,
        maxContextTokens: this.maxContextTokens,
        endpointDisplay: this.baseUrl,
        statusCode: 'READY',
        reason: `Ollama local operacional (${models.length} modelo(s) instalado(s)).`,
      };
    } catch (err) {
      return {
        id: this.id,
        label: this.label,
        description: 'Execução 100% local e privada via Ollama (sem saída de código para a internet).',
        isLocal: true,
        requiresExternalConsent: false,
        configured: true,
        available: false,
        defaultModel: this.defaultModel,
        availableModels: [],
        supportsStreaming: true,
        supportsTools: true,
        maxContextTokens: this.maxContextTokens,
        endpointDisplay: this.baseUrl,
        statusCode: 'OFFLINE',
        reason: redactSecretsInText(
          `Ollama local indisponível em ${this.baseUrl}: ${err instanceof Error ? err.message : 'sem conexão'}`
        ),
      };
    } finally {
      cleanup();
    }
  }

  public async complete(request: AIProviderCompletionRequest): Promise<AIProviderCompletionResult> {
    const startedAt = Date.now();
    const model = (request.model || this.defaultModel).trim();
    const timeoutMs = request.timeoutMs ?? 120_000;
    const hasTools = Boolean(request.tools && request.tools.length > 0);

    try {
      return await this.executeChatRequest(request, model, timeoutMs, hasTools, startedAt);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // Graceful fallback if local Ollama model does not support native function/tool calling
      if (hasTools && /does not support tools|tool.*not supported|invalid tools/i.test(msg)) {
        return await this.executeChatRequest(request, model, timeoutMs, false, startedAt);
      }
      throw err;
    }
  }

  private async parseOllamaJsonResponse(
    res: Response,
    request: AIProviderCompletionRequest,
    model: string,
    includeTools: boolean,
    startedAt: number,
  ): Promise<AIProviderCompletionResult> {
    const json = (await res.json()) as {
      message?: { content?: string; tool_calls?: unknown[] };
      prompt_eval_count?: number;
      eval_count?: number;
    };
    const content = String(json.message?.content ?? '');
    const toolCalls = parseOllamaToolCalls(json.message?.tool_calls);
    if (content && request.callbacks?.onToken && toolCalls.length === 0) {
      request.callbacks.onToken(content);
    }
    return {
      provider: this.id,
      model,
      content,
      toolCalls,
      finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
      usedToolCalling: includeTools,
      durationMs: Date.now() - startedAt,
      usage: { inputTokens: json.prompt_eval_count, outputTokens: json.eval_count },
    };
  }

  private processOllamaNdjsonLine(
    line: string,
    state: { fullText: string; toolCalls: AIChatToolCall[]; inputTokens?: number; outputTokens?: number },
    onToken?: (token: string) => void,
  ): void {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const evt = JSON.parse(trimmed) as {
        message?: { content?: string; tool_calls?: unknown[] };
        done?: boolean;
        prompt_eval_count?: number;
        eval_count?: number;
        error?: string;
      };
      if (evt.error) {
        throw new Error(`OLLAMA_STREAM_ERROR: ${redactSecretsInText(evt.error)}`);
      }
      if (evt.message?.content) {
        state.fullText += evt.message.content;
        onToken?.(evt.message.content);
      }
      if (evt.message?.tool_calls && evt.message.tool_calls.length > 0) {
        state.toolCalls = parseOllamaToolCalls(evt.message.tool_calls);
      }
      if (evt.done) {
        state.inputTokens = evt.prompt_eval_count;
        state.outputTokens = evt.eval_count;
      }
    } catch (parseErr) {
      if (parseErr instanceof Error && parseErr.message.startsWith('OLLAMA_STREAM_ERROR')) {
        throw parseErr;
      }
    }
  }

  private async readOllamaStreamResponse(
    body: ReadableStream<Uint8Array>,
    request: AIProviderCompletionRequest,
    model: string,
    includeTools: boolean,
    startedAt: number,
  ): Promise<AIProviderCompletionResult> {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    const state: { fullText: string; toolCalls: AIChatToolCall[]; inputTokens?: number; outputTokens?: number } = {
      fullText: '',
      toolCalls: [],
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const rawLine of lines) {
        this.processOllamaNdjsonLine(rawLine, state, request.callbacks?.onToken);
      }
    }

    if (buffer.trim()) {
      this.processOllamaNdjsonLine(buffer, state, request.callbacks?.onToken);
    }

    return {
      provider: this.id,
      model,
      content: state.fullText,
      toolCalls: state.toolCalls,
      finishReason: state.toolCalls.length > 0 ? 'tool_calls' : 'stop',
      usedToolCalling: includeTools,
      durationMs: Date.now() - startedAt,
      usage: { inputTokens: state.inputTokens, outputTokens: state.outputTokens },
    };
  }

  private async executeChatRequest(
    request: AIProviderCompletionRequest,
    model: string,
    timeoutMs: number,
    includeTools: boolean,
    startedAt: number,
  ): Promise<AIProviderCompletionResult> {
    const shouldStream = Boolean(request.stream) && !includeTools;
    const payload: Record<string, unknown> = {
      model,
      stream: shouldStream,
      messages: toOllamaMessages(request.messages),
      options: {
        temperature: request.temperature ?? 0.2,
        num_predict: request.maxOutputTokens ?? 1536,
      },
    };
    if (includeTools) {
      payload.tools = toOllamaTools(request.tools);
    }

    const { signal, cleanup } = buildCombinedSignal(timeoutMs, request.signal);
    try {
      const res = await this.fetchFn(`${this.baseUrl}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(payload),
        signal,
      });

      if (!res.ok) {
        const errBody = redactSecretsInText((await res.text().catch(() => '')).slice(0, 400));
        throw new Error(`OLLAMA_HTTP_${res.status}: ${errBody || 'Falha ao consultar Ollama local.'}`);
      }

      if (!shouldStream || !res.body) {
        return await this.parseOllamaJsonResponse(res, request, model, includeTools, startedAt);
      }
      return await this.readOllamaStreamResponse(res.body, request, model, includeTools, startedAt);
    } finally {
      cleanup();
    }
  }
}
