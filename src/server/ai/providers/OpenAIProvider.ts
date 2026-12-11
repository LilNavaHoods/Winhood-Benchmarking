import { redactSecretsInText } from '../../../security/SecretRedactor';
import { OPENAI_OFFICIAL_ENDPOINT } from '../AIProviderConfig';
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

export interface OpenAIProviderOptions {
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
    controller.abort(new Error(`OPENAI_TIMEOUT: Tempo limite de ${timeoutMs}ms excedido.`));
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

function toResponsesInput(messages: AIProviderChatMessage[]): {
  instructions: string;
  input: Array<Record<string, unknown>>;
} {
  const systemParts: string[] = [];
  const input: Array<Record<string, unknown>> = [];

  for (const msg of messages) {
    if (msg.role === 'system') {
      systemParts.push(msg.content);
      continue;
    }
    if (msg.role === 'user') {
      input.push({
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: msg.content }],
      });
      continue;
    }
    if (msg.role === 'assistant') {
      if (msg.content) {
        input.push({
          type: 'message',
          role: 'assistant',
          content: [{ type: 'output_text', text: msg.content }],
        });
      }
      if (msg.toolCalls && msg.toolCalls.length > 0) {
        for (const tc of msg.toolCalls) {
          input.push({
            type: 'function_call',
            call_id: tc.id,
            name: tc.name,
            arguments: JSON.stringify(tc.arguments ?? {}),
          });
        }
      }
      continue;
    }
    if (msg.role === 'tool' && msg.toolCallId) {
      input.push({
        type: 'function_call_output',
        call_id: msg.toolCallId,
        output: msg.content,
      });
    }
  }

  return {
    instructions: systemParts.join('\n\n'),
    input,
  };
}

function toResponsesTools(tools?: AIChatToolDefinition[]): Array<Record<string, unknown>> | undefined {
  if (!tools || tools.length === 0) return undefined;
  return tools.map((t) => ({
    type: 'function',
    name: t.name,
    description: t.description,
    parameters: t.parameters,
    strict: false,
  }));
}

function safeParseArgs(raw: unknown): Record<string, unknown> {
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return {};
    }
  }
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  return {};
}

export class OpenAIProvider implements AIProviderAdapter {
  public readonly id = 'openai' as const;
  public readonly label = 'OpenAI GPT';
  public readonly isLocal = false;
  public readonly requiresExternalConsent = true;
  public readonly maxContextTokens = 64000;

  private readonly apiKey: string;
  private readonly defaultModel: string;
  private readonly availableModels: string[];
  private readonly fetchFn: FetchLike;

  public constructor(options: OpenAIProviderOptions) {
    this.apiKey = options.apiKey.trim();
    this.defaultModel = options.defaultModel || 'gpt-4.1-mini';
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
        description: 'API oficial OpenAI Responses (backend-only). Requer OPENAI_API_KEY configurada no servidor.',
        isLocal: false,
        requiresExternalConsent: true,
        configured: false,
        available: false,
        defaultModel: this.defaultModel,
        availableModels: this.availableModels,
        supportsStreaming: true,
        supportsTools: true,
        maxContextTokens: this.maxContextTokens,
        endpointDisplay: OPENAI_OFFICIAL_ENDPOINT,
        statusCode: 'NOT_CONFIGURED',
        reason: 'OPENAI_API_KEY não configurada no backend. O WinHood continua operando normalmente com Ollama local.',
      };
    }

    return {
      id: this.id,
      label: this.label,
      description: 'API oficial OpenAI Responses (backend-only, streaming SSE e function calling).',
      isLocal: false,
      requiresExternalConsent: true,
      configured: true,
      available: true,
      defaultModel: this.defaultModel,
      availableModels: this.availableModels,
      supportsStreaming: true,
      supportsTools: true,
      maxContextTokens: this.maxContextTokens,
      endpointDisplay: OPENAI_OFFICIAL_ENDPOINT,
      statusCode: 'READY',
      reason: `Credencial OpenAI configurada no backend (modelo padrão: ${this.defaultModel}). Requer consentimento explícito antes de enviar dados externos.`,
    };
  }

  private async throwOpenAiHttpError(res: Response): Promise<never> {
    const rawErr = await res.text().catch(() => '');
    const safeErr = redactSecretsInText(rawErr, [this.apiKey]).slice(0, 400);
    if (res.status === 401 || res.status === 403) {
      throw new Error('OPENAI_AUTH_ERROR: Falha de autenticação na OpenAI (verifique OPENAI_API_KEY no backend).');
    }
    if (res.status === 429) {
      throw new Error('OPENAI_RATE_LIMIT: Limite de taxa ou cota da OpenAI atingido. Tente novamente ou troque para Ollama local.');
    }
    throw new Error(`OPENAI_HTTP_${res.status}: ${safeErr || 'Erro na OpenAI Responses API.'}`);
  }

  private async parseOpenAiJsonResponse(
    res: Response,
    request: AIProviderCompletionRequest,
    model: string,
    usedToolCalling: boolean,
    startedAt: number,
  ): Promise<AIProviderCompletionResult> {
    const json = (await res.json()) as {
      output_text?: string;
      output?: Array<{
        type?: string;
        call_id?: string;
        name?: string;
        arguments?: string;
        content?: Array<{ type?: string; text?: string }>;
      }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };

    let text = typeof json.output_text === 'string' ? json.output_text : '';
    const toolCalls: AIChatToolCall[] = [];
    for (const item of json.output ?? []) {
      if (item.type === 'function_call' && item.name) {
        toolCalls.push({
          id: item.call_id || `openai_tc_${toolCalls.length + 1}`,
          name: item.name,
          arguments: safeParseArgs(item.arguments),
        });
      } else if (!text && item.type === 'message' && Array.isArray(item.content)) {
        text += item.content.map((c) => (typeof c.text === 'string' ? c.text : '')).join('');
      }
    }
    if (text && request.callbacks?.onToken && toolCalls.length === 0) {
      request.callbacks.onToken(text);
    }
    return {
      provider: this.id,
      model,
      content: text,
      toolCalls,
      finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
      usedToolCalling,
      durationMs: Date.now() - startedAt,
      usage: { inputTokens: json.usage?.input_tokens, outputTokens: json.usage?.output_tokens },
    };
  }

  private applyOpenAiSseEvent(
    evt: {
      type?: string;
      delta?: string;
      item?: { type?: string; call_id?: string; name?: string; arguments?: string };
      response?: { usage?: { input_tokens?: number; output_tokens?: number } };
      error?: { message?: string };
    },
    state: { fullText: string; toolCalls: AIChatToolCall[]; inputTokens?: number; outputTokens?: number },
    onToken?: (token: string) => void,
  ): void {
    if (evt.type === 'response.output_text.delta' && typeof evt.delta === 'string') {
      state.fullText += evt.delta;
      onToken?.(evt.delta);
      return;
    }
    if (evt.type === 'response.output_item.done' && evt.item?.type === 'function_call' && evt.item.name) {
      state.toolCalls.push({
        id: evt.item.call_id || `openai_tc_${state.toolCalls.length + 1}`,
        name: evt.item.name,
        arguments: safeParseArgs(evt.item.arguments),
      });
      return;
    }
    if (evt.type === 'response.completed' && evt.response?.usage) {
      state.inputTokens = evt.response.usage.input_tokens;
      state.outputTokens = evt.response.usage.output_tokens;
      return;
    }
    if (evt.type === 'error' || evt.error?.message) {
      throw new Error(
        `OPENAI_STREAM_ERROR: ${redactSecretsInText(evt.error?.message || 'Erro no stream OpenAI.', [this.apiKey])}`
      );
    }
  }

  private processOpenAiSseBlock(
    block: string,
    state: { fullText: string; toolCalls: AIChatToolCall[]; inputTokens?: number; outputTokens?: number },
    onToken?: (token: string) => void,
  ): void {
    const dataLines = block
      .split(/\r?\n/)
      .filter((l) => l.startsWith('data:'))
      .map((l) => l.slice(5).trim());
    if (dataLines.length === 0) return;
    const payloadStr = dataLines.join('\n');
    if (payloadStr === '[DONE]') return;

    let evt: {
      type?: string;
      delta?: string;
      item?: { type?: string; call_id?: string; name?: string; arguments?: string };
      response?: { usage?: { input_tokens?: number; output_tokens?: number } };
      error?: { message?: string };
    };
    try {
      evt = JSON.parse(payloadStr) as typeof evt;
    } catch {
      return;
    }
    this.applyOpenAiSseEvent(evt, state, onToken);
  }

  private async readOpenAiSseStream(
    body: ReadableStream<Uint8Array>,
    request: AIProviderCompletionRequest,
    model: string,
    usedToolCalling: boolean,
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
      const events = buffer.split(/\r?\n\r?\n/);
      buffer = events.pop() ?? '';
      for (const block of events) {
        this.processOpenAiSseBlock(block, state, request.callbacks?.onToken);
      }
    }

    return {
      provider: this.id,
      model,
      content: state.fullText,
      toolCalls: state.toolCalls,
      finishReason: state.toolCalls.length > 0 ? 'tool_calls' : 'stop',
      usedToolCalling,
      durationMs: Date.now() - startedAt,
      usage: { inputTokens: state.inputTokens, outputTokens: state.outputTokens },
    };
  }

  public async complete(request: AIProviderCompletionRequest): Promise<AIProviderCompletionResult> {
    if (!this.apiKey) {
      throw new Error('OPENAI_NOT_CONFIGURED: Defina OPENAI_API_KEY no backend para utilizar o provedor OpenAI GPT.');
    }

    const startedAt = Date.now();
    const model = (request.model || this.defaultModel).trim();
    const timeoutMs = request.timeoutMs ?? 90_000;
    const { instructions, input } = toResponsesInput(request.messages);
    const tools = toResponsesTools(request.tools);
    const shouldStream = Boolean(request.stream);
    const usedToolCalling = Boolean(tools && tools.length > 0);

    const body: Record<string, unknown> = {
      model,
      input,
      stream: shouldStream,
      max_output_tokens: request.maxOutputTokens ?? 2048,
    };
    if (instructions) body.instructions = instructions;
    if (request.temperature !== undefined && !/^o\d/i.test(model)) body.temperature = request.temperature;
    if (usedToolCalling) {
      body.tools = tools;
      body.tool_choice = 'auto';
    }

    const { signal, cleanup } = buildCombinedSignal(timeoutMs, request.signal);
    try {
      const res = await this.fetchFn(OPENAI_OFFICIAL_ENDPOINT, {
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
        await this.throwOpenAiHttpError(res);
      }
      if (!shouldStream || !res.body) {
        return await this.parseOpenAiJsonResponse(res, request, model, usedToolCalling, startedAt);
      }
      return await this.readOpenAiSseStream(res.body, request, model, usedToolCalling, startedAt);
    } finally {
      cleanup();
    }
  }
}
