import type { AIProviderId } from '../../storage/AIConversationStore';

export type { AIProviderId };

export interface AIChatToolDefinition {
  name: string;
  description: string;
  parameters: {
    type: 'object';
    properties: Record<string, unknown>;
    required?: string[];
    additionalProperties?: boolean;
  };
}

export interface AIChatToolCall {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface AIProviderChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  toolCallId?: string;
  toolName?: string;
  toolCalls?: AIChatToolCall[];
}

export interface AIProviderStatusInfo {
  id: AIProviderId;
  label: string;
  description: string;
  isLocal: boolean;
  requiresExternalConsent: boolean;
  configured: boolean;
  available: boolean;
  defaultModel: string;
  availableModels: string[];
  supportsStreaming: boolean;
  supportsTools: boolean;
  maxContextTokens: number;
  endpointDisplay: string;
  statusCode: 'READY' | 'NOT_CONFIGURED' | 'OFFLINE' | 'AUTH_ERROR' | 'NO_MODELS_INSTALLED';
  reason: string;
}

export interface AIProviderStreamCallbacks {
  onToken?: (delta: string) => void;
}

export interface AIProviderCompletionRequest {
  model?: string;
  messages: AIProviderChatMessage[];
  tools?: AIChatToolDefinition[];
  stream?: boolean;
  temperature?: number;
  maxOutputTokens?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  callbacks?: AIProviderStreamCallbacks;
}

export interface AIProviderCompletionResult {
  provider: AIProviderId;
  model: string;
  content: string;
  toolCalls: AIChatToolCall[];
  finishReason: 'stop' | 'tool_calls' | 'length' | 'aborted' | 'error';
  usedToolCalling: boolean;
  durationMs: number;
  usage?: {
    inputTokens?: number;
    outputTokens?: number;
  };
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface AIProviderAdapter {
  readonly id: AIProviderId;
  readonly label: string;
  readonly isLocal: boolean;
  readonly requiresExternalConsent: boolean;
  readonly maxContextTokens: number;
  checkStatus(signal?: AbortSignal): Promise<AIProviderStatusInfo>;
  complete(request: AIProviderCompletionRequest): Promise<AIProviderCompletionResult>;
}
