import { redactSecretsInText } from '../../../security/SecretRedactor';
import { DEEPSEEK_OFFICIAL_ENDPOINT } from '../AIProviderConfig';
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

export interface DeepSeekProviderOptions {
  apiKey: string;
  defaultModel: string;
  availableModels: string[];
  fetchFn?: FetchLike;
}

function buildCombinedSignal(timeoutMs: number, externalSignal?: AbortSignal): {
  signal: AbortSignal;
  cleanup: () => void;
} {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error(`DEEPSEEK_TIMEOUT: Tempo limite de ${timeoutMs}ms excedido.`));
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

function modelSupportsTools(model: string): boolean {
  return !/reasoner/i.test(model);
}

function toChatCompletionsMessages(messages: AIProviderChatMessage[]): Array<Record<string, unknown>> {
  return messages.map((msg) => {
    if (msg.role === 'tool') {
      return {
        role: 'tool',
        tool_call_id: msg.toolCallId || 'tool_call',
        content: msg.content,
      };
    }
    if (msg.role === 'assistant' && msg.toolCalls && msg.toolCalls.length > 0) {
      return {
        role: 'assistant',
        content: msg.content || null,
        tool_calls: msg.toolCalls.map((tc) => ({
          id: tc.id,
          type: 'function',
          function: {
            name: tc.name,
            arguments: JSON.stringify(tc.arguments ?? {}),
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

function toChatCompletionsTools(tools?: AIChatToolDefinition[]): Array<Record<string, unknown>> | undefined {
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

function safeParseArgs(raw: string): Record<string, unknown> {
  if (!raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return {};
  }
  return {};
}

export class DeepSeekProvider implements AIProviderAdapter {
  public readonly id = 'deepseek' as const;
  public readonly label = 'DeepSeek';
  public readonly isLocal = false;
  public readonly requiresExternalConsent = true;
  public readonly maxContextTokens = 64000;

  private readonly apiKey: string;
  private readonly defaultModel: string;
  private readonly availableModels: string[];
  private readonly fetchFn: FetchLike;

  public constructor(options: DeepSeekProviderOptions) {
    this.apiKey = options.apiKey.trim();
    this.defaultModel = options.defaultModel || 'deepseek-chat';
    this.availableModels = options.availableModels.length > 0
      ? options.availableModels
      : [this.defaultModel];
    this.fetchFn = options.fetchFn ?? fetch;
  }

  public async checkStatus(): Promise<AIProviderStatusInfo> {
    if (!this.apiKey) {
      return {
        id: this.id,
        label: this.label,
        description: 'API oficial DeepSeek Chat Completions (backend-only). Requer DEEPSEEK_API_KEY no servidor.',
        isLocal: false,
        requiresExternalConsent: true,
        configured: false,
        available: false,
        defaultModel: this.defaultModel,
        availableModels: this.availableModels,
        supportsStreaming: true,
        supportsTools: modelSupportsTools(this.defaultModel),
        maxContextTokens: this.maxContextTokens,
        endpointDisplay: DEEPSEEK_OFFICIAL_ENDPOINT,
        statusCode: 'NOT_CONFIGURED',
        reason: 'DEEPSEEK_API_KEY não configurada no backend. O WinHood continua operando normalmente com Ollama local.',
      };
    }

    return {
      id: this.id,
      label: this.label,
      description: 'API oficial DeepSeek Chat Completions (backend-only, streaming SSE e tool calling).',
      isLocal: false,
      requiresExternalConsent: true,
      configured: true,
      available: true,
      defaultModel: this.defaultModel,
      availableModels: this.availableModels,
      supportsStreaming: true,
      supportsTools: modelSupportsTools(this.defaultModel),
      maxContextTokens: this.maxContextTokens,
      endpointDisplay: DEEPSEEK_OFFICIAL_ENDPOINT,
      statusCode: 'READY',
      reason: `Credencial DeepSeek configurada no backend (modelo padrão: ${this.defaultModel}). Requer consentimento explícito antes de enviar dados externos.`,
    };
  }

  private async throwDeepSeekHttpError(res: Response): Promise<never> {
    const rawErr = await res.text().catch(() => '');
    const safeErr = redactSecretsInText(rawErr, [this.apiKey]).slice(0, 400);
    if (res.status === 401 || res.status === 403) {
      throw new Error('DEEPSEEK_AUTH_ERROR: Falha de autenticação na DeepSeek (verifique DEEPSEEK_API_KEY no backend).');
    }
    if (res.status === 429) {
      throw new Error('DEEPSEEK_RATE_LIMIT: Limite de taxa ou saldo da DeepSeek atingido. Tente novamente ou troque para Ollama local.');
    }
    throw new Error(`DEEPSEEK_HTTP_${res.status}: ${safeErr || 'Erro na API DeepSeek.'}`);
  }

  private async parseDeepSeekJsonResponse(
    res: Response,
    request: AIProviderCompletionRequest,
    model: string,
    allowTools: boolean,
    startedAt: number,
  ): Promise<AIProviderCompletionResult> {
    const json = (await res.json()) as {
      choices?: Array<{
        finish_reason?: string;
        message?: {
          content?: string | null;
          tool_calls?: Array<{ id?: string; function?: { name?: string; arguments?: string } }>;
        };
      }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const choice = json.choices?.[0];
    const content = String(choice?.message?.content ?? '');
    const toolCalls: AIChatToolCall[] = (choice?.message?.tool_calls ?? [])
      .filter((tc) => Boolean(tc.function?.name))
      .map((tc, idx) => ({
        id: tc.id || `ds_tc_${idx + 1}`,
        name: tc.function!.name!,
        arguments: safeParseArgs(tc.function?.arguments ?? ''),
      }));
    if (content && request.callbacks?.onToken && toolCalls.length === 0) {
      request.callbacks.onToken(content);
    }
    return {
      provider: this.id,
      model,
      content,
      toolCalls,
      finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
      usedToolCalling: allowTools,
      durationMs: Date.now() - startedAt,
      usage: { inputTokens: json.usage?.prompt_tokens, outputTokens: json.usage?.completion_tokens },
    };
  }

  private accumulateDeepSeekToolCalls(
    partialTools: Map<number, { id: string; name: string; argsRaw: string }>,
    toolCalls?: Array<{ index?: number; id?: string; function?: { name?: string; arguments?: string } }>,
  ): void {
    for (const tc of toolCalls ?? []) {
      const idx = tc.index ?? 0;
      const entry = partialTools.get(idx) ?? { id: tc.id || `ds_tc_${idx + 1}`, name: '', argsRaw: '' };
      if (tc.id) entry.id = tc.id;
      if (tc.function?.name) entry.name += tc.function.name;
      if (tc.function?.arguments) entry.argsRaw += tc.function.arguments;
      partialTools.set(idx, entry);
    }
  }

  private processDeepSeekSseLine(
    rawLine: string,
    state: {
      fullText: string;
      partialTools: Map<number, { id: string; name: string; argsRaw: string }>;
      inputTokens?: number;
      outputTokens?: number;
    },
    onToken?: (token: string) => void,
  ): void {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith('data:')) return;
    const payloadStr = trimmed.slice(5).trim();
    if (!payloadStr || payloadStr === '[DONE]') return;

    let evt: {
      choices?: Array<{
        delta?: {
          content?: string | null;
          tool_calls?: Array<{
            index?: number;
            id?: string;
            function?: { name?: string; arguments?: string };
          }>;
        };
      }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
      error?: { message?: string };
    };
    try {
      evt = JSON.parse(payloadStr) as typeof evt;
    } catch {
      return;
    }

    if (evt.error?.message) {
      throw new Error(`DEEPSEEK_STREAM_ERROR: ${redactSecretsInText(evt.error.message, [this.apiKey])}`);
    }
    const delta = evt.choices?.[0]?.delta;
    if (delta?.content) {
      state.fullText += delta.content;
      onToken?.(delta.content);
    }
    this.accumulateDeepSeekToolCalls(state.partialTools, delta?.tool_calls);
    if (evt.usage) {
      state.inputTokens = evt.usage.prompt_tokens;
      state.outputTokens = evt.usage.completion_tokens;
    }
  }

  private async readDeepSeekSseStream(
    body: ReadableStream<Uint8Array>,
    request: AIProviderCompletionRequest,
    model: string,
    allowTools: boolean,
    startedAt: number,
  ): Promise<AIProviderCompletionResult> {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    const state = {
      fullText: '',
      partialTools: new Map<number, { id: string; name: string; argsRaw: string }>(),
      inputTokens: undefined as number | undefined,
      outputTokens: undefined as number | undefined,
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const rawLine of lines) {
        this.processDeepSeekSseLine(rawLine, state, request.callbacks?.onToken);
      }
    }

    const toolCalls: AIChatToolCall[] = Array.from(state.partialTools.entries())
      .sort(([a], [b]) => a - b)
      .filter(([, tc]) => Boolean(tc.name))
      .map(([, tc]) => ({ id: tc.id, name: tc.name, arguments: safeParseArgs(tc.argsRaw) }));

    return {
      provider: this.id,
      model,
      content: state.fullText,
      toolCalls,
      finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
      usedToolCalling: allowTools,
      durationMs: Date.now() - startedAt,
      usage: { inputTokens: state.inputTokens, outputTokens: state.outputTokens },
    };
  }

  public async complete(request: AIProviderCompletionRequest): Promise<AIProviderCompletionResult> {
    if (!this.apiKey) {
      throw new Error('DEEPSEEK_NOT_CONFIGURED: Defina DEEPSEEK_API_KEY no backend para utilizar o provedor DeepSeek.');
    }

    const startedAt = Date.now();
    const model = (request.model || this.defaultModel).trim();
    const timeoutMs = request.timeoutMs ?? 90_000;
    const allowTools = Boolean(request.tools && request.tools.length > 0) && modelSupportsTools(model);
    const shouldStream = Boolean(request.stream);

    const body: Record<string, unknown> = {
      model,
      messages: toChatCompletionsMessages(request.messages),
      stream: shouldStream,
      max_tokens: request.maxOutputTokens ?? 2048,
    };
    if (request.temperature !== undefined && modelSupportsTools(model)) body.temperature = request.temperature;
    if (allowTools) {
      body.tools = toChatCompletionsTools(request.tools);
      body.tool_choice = 'auto';
    }

    const { signal, cleanup } = buildCombinedSignal(timeoutMs, request.signal);
    try {
      const res = await this.fetchFn(DEEPSEEK_OFFICIAL_ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: shouldStream ? 'text/event-stream' : 'application/json',
          Authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify(body),
        signal,
      });

      if (!res.ok) {
        await this.throwDeepSeekHttpError(res);
      }
      if (!shouldStream || !res.body) {
        return await this.parseDeepSeekJsonResponse(res, request, model, allowTools, startedAt);
      }
      return await this.readDeepSeekSseStream(res.body, request, model, allowTools, startedAt);
    } finally {
      cleanup();
    }
  }
}
