import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Cloud,
  Database,
  Lock,
  MessageSquare,
  Plus,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
  Wrench,
  Zap,
} from 'lucide-react';
import type { BenchmarkRun, NormalizedFinding } from '../../types/benchmark';
import { csrfFetch as fetch } from '../../utils/csrfFetch';

export type AIProviderId = 'ollama' | 'openai' | 'deepseek';

interface AIProviderStatusDto {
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

interface AIEvidenceReferenceDto {
  kind: string;
  id: string;
  label: string;
  ruleId?: string;
  filePath?: string;
  lineNumber?: number;
  runId?: string;
  category?: string;
  severity?: string;
}

interface AIMessageToolTraceDto {
  toolName: string;
  arguments: Record<string, unknown>;
  ok: boolean;
  summary: string;
  durationMs: number;
}

interface AIMessageDto {
  messageId: string;
  conversationId: string;
  role: 'user' | 'assistant' | 'system' | 'tool';
  content: string;
  provider: AIProviderId | null;
  model: string | null;
  toolCalls: AIMessageToolTraceDto[];
  references: AIEvidenceReferenceDto[];
  metadata?: {
    mode?: string;
    contextTruncated?: boolean;
    truncationNotice?: string;
    durationMs?: number;
    externalDataTransmitted?: boolean;
    errorCode?: string;
  };
  timestamp: string;
}

interface AIConversationDto {
  conversationId: string;
  projectId: string | null;
  softwareId: string | null;
  runId: string | null;
  findingId: string | null;
  provider: AIProviderId;
  model: string;
  title: string;
  status: 'ACTIVE' | 'ARCHIVED';
  summaryText: string | null;
  messageCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface WinHoodConversationalAssistantPanelProps {
  selectedRun: BenchmarkRun | null;
  selectedSoftwareId: string;
  softwareFindings: NormalizedFinding[];
  selectedFindingId: string;
  onSelectFinding: (findingId: string) => void;
  onNotify: (msg: string, type?: 'success' | 'error' | 'info') => void;
  externalPromptTrigger?: { id: number; text: string } | null;
}

const STARTER_PROMPTS: Array<{ label: string; prompt: string }> = [
  {
    label: 'Resumo Executivo & Riscos',
    prompt: 'Faça um resumo executivo dos principais riscos encontrados nesta avaliação e priorize o que corrigir primeiro.',
  },
  {
    label: 'Explicar Quality Gate',
    prompt: 'Explique o veredito atual do Quality Gate e exatamente quais condições passaram ou falharam.',
  },
  {
    label: 'Hotspots & Taint Flow',
    prompt: 'Quais Security Hotspots e fluxos Taint exigem triagem imediata nesta avaliação?',
  },
  {
    label: 'SCA, CVEs & Supply Chain',
    prompt: 'Analise os achados de SCA/CVEs, SBOM e Supply Chain desta avaliação e indique riscos reais.',
  },
];

function providerStatusBadge(p: AIProviderStatusDto): { text: string; className: string } {
  if (p.available) {
    return {
      text: p.isLocal ? 'Local · Pronto' : 'Nuvem · Configurado',
      className:
        'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
    };
  }
  if (p.statusCode === 'NO_MODELS_INSTALLED') {
    return {
      text: 'Sem modelos',
      className: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
    };
  }
  if (p.statusCode === 'NOT_CONFIGURED') {
    return {
      text: 'Não configurado',
      className: 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-500/30',
    };
  }
  return {
    text: 'Indisponível',
    className: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30',
  };
}

interface AssistantSseDonePayload {
  conversation?: AIConversationDto;
  userMessage?: AIMessageDto;
  assistantMessage?: AIMessageDto;
}

interface AssistantSseHandlers {
  onContextNotice: (notice: string) => void;
  onToolStart: (toolName: string) => void;
  onToolResult: () => void;
  onToken: (delta: string) => void;
  onDone: (payload: AssistantSseDonePayload) => void;
}

function dispatchAssistantSseBlock(block: string, handlers: AssistantSseHandlers): boolean {
  const lines = block.split('\n');
  let eventName = 'message';
  const dataLines: string[] = [];
  for (const line of lines) {
    if (line.startsWith('event:')) {
      eventName = line.slice(6).trim();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trim());
    }
  }
  if (dataLines.length === 0) return false;

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(dataLines.join('\n')) as Record<string, unknown>;
  } catch {
    return false;
  }

  if (eventName === 'error') {
    throw new Error(typeof payload.message === 'string' ? payload.message : 'Erro durante o streaming da IA.');
  }
  if (eventName === 'meta' && typeof payload.truncationNotice === 'string') {
    handlers.onContextNotice(payload.truncationNotice);
  } else if (eventName === 'tool_start' && typeof payload.toolName === 'string') {
    handlers.onToolStart(payload.toolName);
  } else if (eventName === 'tool_result') {
    handlers.onToolResult();
  } else if (eventName === 'token' && typeof payload.delta === 'string') {
    handlers.onToken(payload.delta);
  } else if (eventName === 'done') {
    handlers.onDone({
      conversation: payload.conversation as AIConversationDto | undefined,
      userMessage: payload.userMessage as AIMessageDto | undefined,
      assistantMessage: payload.assistantMessage as AIMessageDto | undefined,
    });
    return true;
  }
  return false;
}

async function consumeAssistantSseStream(
  body: ReadableStream<Uint8Array>,
  handlers: AssistantSseHandlers
): Promise<boolean> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let receivedDone = false;

  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let sepIdx = buffer.indexOf('\n\n');
    while (sepIdx >= 0) {
      const block = buffer.slice(0, sepIdx);
      buffer = buffer.slice(sepIdx + 2);
      if (dispatchAssistantSseBlock(block, handlers)) {
        receivedDone = true;
      }
      sepIdx = buffer.indexOf('\n\n');
    }
  }

  return receivedDone;
}

const AssistantMessageBubble: React.FC<{
  message: AIMessageDto;
  fallbackProvider: AIProviderId;
}> = ({ message, fallbackProvider }) => {
  const isUser = message.role === 'user';
  const bubbleClasses = isUser
    ? 'bg-[#0e9f8e] text-white'
    : 'bg-slate-100 dark:bg-slate-900 text-slate-800 dark:text-slate-100 border border-slate-200 dark:border-slate-800';
  const providerLabel = message.provider || fallbackProvider;
  const modelLabel = message.model ? ` · ${message.model}` : '';

  return (
    <div className={`flex flex-col ${isUser ? 'items-end' : 'items-start'}`}>
      <div className={`max-w-[92%] rounded-xl px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-wrap ${bubbleClasses}`}>
        <div className="flex items-center justify-between gap-3 mb-1 text-[10px] opacity-80">
          <span className="font-semibold">
            {isUser ? 'Você' : `WinHood AI (${providerLabel}${modelLabel})`}
          </span>
          <span>
            {new Date(message.timestamp).toLocaleTimeString('pt-BR', {
              hour: '2-digit',
              minute: '2-digit',
            })}
          </span>
        </div>

        <div className="break-words">{message.content}</div>

        {!isUser && message.toolCalls.length > 0 && (
          <div className="mt-2 pt-2 border-t border-slate-200/70 dark:border-slate-700/70 space-y-1">
            <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400 flex items-center gap-1">
              <Wrench className="w-3 h-3" />
              <span>Consultas somente leitura executadas ({message.toolCalls.length})</span>
            </div>
            <div className="flex flex-wrap gap-1">
              {message.toolCalls.map((tc, idx) => (
                <span
                  key={`${tc.toolName}-${idx}`}
                  title={tc.summary}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-[10px] font-mono text-slate-700 dark:text-slate-300"
                >
                  {tc.toolName} ({tc.durationMs}ms)
                </span>
              ))}
            </div>
          </div>
        )}

        {!isUser && message.references.length > 0 && (
          <div className="mt-2 pt-2 border-t border-slate-200/70 dark:border-slate-700/70 space-y-1">
            <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
              Evidências referenciadas ({message.references.length})
            </div>
            <div className="flex flex-wrap gap-1">
              {message.references.slice(0, 8).map((ref, idx) => (
                <span
                  key={`${ref.kind}-${ref.id}-${idx}`}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#0e9f8e]/10 dark:bg-[#31d6c4]/15 text-[10px] text-[#0b7a6d] dark:text-[#6ee7d8]"
                >
                  {ref.label}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

const ProviderControlsToolbar: React.FC<{
  providers: AIProviderStatusDto[];
  selectedProvider: AIProviderId;
  activeProviderInfo: AIProviderStatusDto | null;
  selectedModel: string;
  loadingProviders: boolean;
  conversations: AIConversationDto[];
  activeConversationId: string | null;
  confirmDeleteId: string | null;
  onSwitchProvider: (pid: AIProviderId) => void;
  onSwitchModel: (model: string) => void;
  onRefreshProviders: () => void;
  onSelectConversation: (convId: string | null) => void;
  onCreateConversation: () => void;
  onResetConversation: () => void;
  onRequestDeleteConversation: (convId: string) => void;
  onConfirmDeleteConversation: (convId: string) => void;
}> = ({
  providers,
  selectedProvider,
  activeProviderInfo,
  selectedModel,
  loadingProviders,
  conversations,
  activeConversationId,
  confirmDeleteId,
  onSwitchProvider,
  onSwitchModel,
  onRefreshProviders,
  onSelectConversation,
  onCreateConversation,
  onResetConversation,
  onRequestDeleteConversation,
  onConfirmDeleteConversation,
}) => {
  const modelOptions = activeProviderInfo?.availableModels.length
    ? activeProviderInfo.availableModels
    : [selectedModel || activeProviderInfo?.defaultModel || 'qwen2.5-coder:7b'];

  return (
    <>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-1.5" role="radiogroup" aria-label="Provedor de IA">
        {(['ollama', 'openai', 'deepseek'] as AIProviderId[]).map((pid) => {
          const info = providers.find((p) => p.id === pid);
          const selected = selectedProvider === pid;
          const badge = info ? providerStatusBadge(info) : null;
          return (
            <button
              key={pid}
              type="button"
              role="radio"
              aria-checked={selected}
              onClick={() => onSwitchProvider(pid)}
              className={`flex flex-col items-start gap-1 px-2.5 py-2 rounded-lg border text-left transition cursor-pointer ${
                selected
                  ? 'border-[#0e9f8e] dark:border-[#31d6c4] bg-[#31d6c4]/10 text-slate-900 dark:text-white'
                  : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950/60 text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <span className="inline-flex items-center gap-1.5 w-full">
                {pid === 'ollama' ? (
                  <Lock className="w-3.5 h-3.5 shrink-0 text-emerald-500" />
                ) : (
                  <Cloud className="w-3.5 h-3.5 shrink-0 text-sky-500" />
                )}
                <span className="text-xs font-semibold whitespace-nowrap">
                  {pid === 'ollama' ? 'Ollama Local' : pid === 'openai' ? 'OpenAI GPT' : 'DeepSeek'}
                </span>
              </span>
              {badge && (
                <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${badge.className}`}>
                  {badge.text}
                </span>
              )}
            </button>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <div className="flex items-center gap-1.5">
          <label htmlFor="wh-ai-model-select" className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
            Modelo:
          </label>
          <select
            id="wh-ai-model-select"
            value={selectedModel}
            onChange={(e) => onSwitchModel(e.target.value)}
            className="px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 text-xs"
          >
            {modelOptions.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={onRefreshProviders}
            title="Atualizar disponibilidade dos provedores"
            aria-label="Atualizar provedores"
            className="p-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingProviders ? 'animate-spin' : ''}`} />
          </button>
        </div>

        <div className="flex items-center gap-1.5 flex-1 min-w-[200px]">
          <Database className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <select
            aria-label="Conversas salvas no SQLite"
            value={activeConversationId || ''}
            onChange={(e) => onSelectConversation(e.target.value || null)}
            className="flex-1 min-w-0 px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 text-xs truncate"
          >
            {conversations.length === 0 ? (
              <option value="">Nova conversa (será salva em SQLite)</option>
            ) : (
              conversations.map((c) => (
                <option key={c.conversationId} value={c.conversationId}>
                  {c.title} ({c.messageCount ?? 0} msgs · {c.provider})
                </option>
              ))
            )}
          </select>

          <button
            type="button"
            onClick={onCreateConversation}
            title="Nova Conversa"
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-semibold cursor-pointer"
          >
            <Plus className="w-3 h-3" />
            <span>Nova</span>
          </button>

          {activeConversationId && (
            <>
              <button
                type="button"
                onClick={onResetConversation}
                title="Resetar mensagens mantendo vínculo da avaliação"
                aria-label="Resetar conversa"
                className="p-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
              </button>

              {confirmDeleteId === activeConversationId ? (
                <button
                  type="button"
                  onClick={() => onConfirmDeleteConversation(activeConversationId)}
                  className="px-2 py-1 rounded-md bg-rose-600 text-white text-[11px] font-semibold hover:bg-rose-500 cursor-pointer"
                >
                  Confirmar Exclusão
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => onRequestDeleteConversation(activeConversationId)}
                  title="Excluir conversa do histórico SQLite"
                  aria-label="Excluir conversa"
                  className="p-1 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {activeProviderInfo && !activeProviderInfo.available && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-200">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
          <span>{activeProviderInfo.reason}</span>
        </div>
      )}
    </>
  );
};

const ExternalConsentDialog: React.FC<{
  selectedProvider: AIProviderId;
  onConfirm: () => void;
  onUseLocal: () => void;
}> = ({ selectedProvider, onConfirm, onUseLocal }) => {
  const providerName = selectedProvider === 'openai' ? 'OpenAI GPT' : 'DeepSeek';
  return (
    <div
      role="dialog"
      aria-label="Consentimento de Privacidade para Provedor Externo"
      className="m-3 p-3 rounded-xl border border-amber-500/40 bg-amber-50 dark:bg-amber-950/30 text-xs space-y-2 shrink-0"
    >
      <div className="flex items-start gap-2 text-amber-900 dark:text-amber-200">
        <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
        <div className="space-y-1">
          <p className="font-bold">Consentimento explícito exigido — Envio externo para {providerName}</p>
          <p>
            Diferente do <strong>Ollama Local</strong> (100% offline), este provedor transmite o resumo da avaliação, achados consultados e trechos mínimos sanitizados de código para a API oficial externa via backend. Nenhuma chave ou credencial é exposta no navegador.
          </p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <button
          type="button"
          onClick={onConfirm}
          className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
        >
          Confirmar e Enviar via {providerName}
        </button>
        <button
          type="button"
          onClick={onUseLocal}
          className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 font-semibold hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
        >
          Usar Ollama Local (100% Privado)
        </button>
      </div>
    </div>
  );
};

async function openAssistantMessageStream(params: {
  convId: string;
  text: string;
  provider: AIProviderId;
  model: string | undefined;
  externalProviderConsent: boolean;
  signal: AbortSignal;
}): Promise<ReadableStream<Uint8Array>> {
  const res = await fetch(`/api/ai/conversations/${encodeURIComponent(params.convId)}/messages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
    body: JSON.stringify({
      content: params.text,
      provider: params.provider,
      model: params.model,
      stream: true,
      externalProviderConsent: params.externalProviderConsent,
    }),
    signal: params.signal,
  });
  if (!res.ok || !res.body) {
    const errJson = (await res.json().catch(() => ({}))) as { message?: string; error?: string };
    throw new Error(errJson.message || errJson.error || `HTTP ${res.status}`);
  }
  return res.body;
}

const ConversationTimelineView: React.FC<{
  loadingHistory: boolean;
  displayedMessages: AIMessageDto[];
  isStreaming: boolean;
  selectedProvider: AIProviderId;
  activeToolName: string | null;
  streamingContent: string;
  lastError: { message: string; retryPrompt: string } | null;
  messagesEndRef: React.RefObject<HTMLDivElement | null>;
  onSendStarterPrompt: (prompt: string) => void;
  onRetryError: (retryPrompt: string) => void;
}> = ({
  loadingHistory,
  displayedMessages,
  isStreaming,
  selectedProvider,
  activeToolName,
  streamingContent,
  lastError,
  messagesEndRef,
  onSendStarterPrompt,
  onRetryError,
}) => (
  <div className="flex-1 min-h-0 overflow-y-auto df-hover-scroll p-3.5 space-y-3">
    {loadingHistory ? (
      <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-2 py-8 justify-center">
        <RefreshCw className="w-4 h-4 animate-spin" />
        <span>Carregando histórico persistente em SQLite...</span>
      </div>
    ) : displayedMessages.length === 0 && !isStreaming ? (
      <div className="py-6 px-3 space-y-4">
        <div className="text-center space-y-1.5">
          <MessageSquare className="w-7 h-7 mx-auto text-[#0e9f8e] dark:text-[#31d6c4]" />
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">
            Converse livremente sobre esta avaliação do WinHood
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 max-w-md mx-auto">
            Pergunte sobre vulnerabilidades, fluxos Taint, Quality Gate, CVEs/SCA, pontuação ou peça orientação de correção. O assistente consulta evidências reais em modo somente leitura e mantém a memória salva em SQLite.
          </p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {STARTER_PROMPTS.map((item) => (
            <button
              key={item.label}
              type="button"
              onClick={() => onSendStarterPrompt(item.prompt)}
              className="text-left p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 hover:border-[#0e9f8e] dark:hover:border-[#31d6c4] transition cursor-pointer"
            >
              <div className="text-xs font-semibold text-slate-900 dark:text-white">{item.label}</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 line-clamp-2 mt-0.5">
                {item.prompt}
              </div>
            </button>
          ))}
        </div>
      </div>
    ) : (
      <>
        {displayedMessages.map((m) => (
          <AssistantMessageBubble key={m.messageId} message={m} fallbackProvider={selectedProvider} />
        ))}

        {isStreaming && (
          <div className="flex flex-col items-start">
            <div className="max-w-[92%] rounded-xl px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-wrap bg-slate-100 dark:bg-slate-900 text-slate-800 dark:text-slate-100 border border-[#0e9f8e]/40 dark:border-[#31d6c4]/40">
              <div className="flex items-center gap-2 mb-1 text-[10px] font-semibold text-[#0e9f8e] dark:text-[#31d6c4]">
                <RefreshCw className="w-3 h-3 animate-spin" />
                <span>
                  {activeToolName
                    ? `Consultando evidências do WinHood (${activeToolName})...`
                    : `Gerando resposta via ${selectedProvider}...`}
                </span>
              </div>
              <div>{streamingContent || 'Analisando contexto da avaliação...'}</div>
            </div>
          </div>
        )}
      </>
    )}

    {lastError && (
      <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-800 dark:text-rose-200 flex items-center justify-between gap-2">
        <div className="flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{lastError.message}</span>
        </div>
        <button
          type="button"
          onClick={() => onRetryError(lastError.retryPrompt)}
          className="px-2.5 py-1 rounded-md bg-rose-600 hover:bg-rose-500 text-white text-[11px] font-semibold shrink-0 cursor-pointer"
        >
          Tentar novamente
        </button>
      </div>
    )}
    <div ref={messagesEndRef} />
  </div>
);

const AssistantComposerForm: React.FC<{
  promptInput: string;
  isStreaming: boolean;
  assistantEngineMode: 'conversational' | 'deterministic_fast';
  onChangePrompt: (value: string) => void;
  onSend: (text: string) => void;
  onCancel: () => void;
}> = ({
  promptInput,
  isStreaming,
  assistantEngineMode,
  onChangePrompt,
  onSend,
  onCancel,
}) => (
  <form
    onSubmit={(e) => {
      e.preventDefault();
      onSend(promptInput);
    }}
    className="p-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/40 shrink-0"
  >
    <div className="flex items-end gap-2">
      <textarea
        aria-label="Mensagem para o WinHood AI Assistant"
        value={promptInput}
        onChange={(e) => onChangePrompt(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            onSend(promptInput);
          }
        }}
        rows={2}
        placeholder={
          assistantEngineMode === 'deterministic_fast'
            ? 'Consulta estruturada offline (ex.: quais achados críticos existem?)...'
            : 'Pergunte qualquer coisa sobre esta avaliação, achados, Quality Gate ou peça um plano de correção...'
        }
        className="flex-1 resize-none rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#0e9f8e] dark:focus:ring-[#31d6c4]"
      />
      {isStreaming ? (
        <button
          type="button"
          onClick={onCancel}
          className="inline-flex items-center gap-1.5 px-3 py-2.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold cursor-pointer"
        >
          <Square className="w-3.5 h-3.5" />
          <span>Parar</span>
        </button>
      ) : (
        <button
          type="submit"
          disabled={!promptInput.trim()}
          className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg bg-[#0e9f8e] hover:bg-[#0b8476] disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
        >
          <Send className="w-3.5 h-3.5" />
          <span>Enviar</span>
        </button>
      )}
    </div>
  </form>
);

export const WinHoodConversationalAssistantPanel: React.FC<
  WinHoodConversationalAssistantPanelProps
> = ({
  selectedRun,
  selectedSoftwareId,
  softwareFindings,
  selectedFindingId,
  onSelectFinding,
  onNotify,
  externalPromptTrigger,
}) => {
  const [assistantEngineMode, setAssistantEngineMode] = useState<'conversational' | 'deterministic_fast'>(
    'conversational'
  );
  const [providers, setProviders] = useState<AIProviderStatusDto[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<AIProviderId>('ollama');
  const [selectedModel, setSelectedModel] = useState<string>('');
  const [loadingProviders, setLoadingProviders] = useState<boolean>(true);

  const [conversations, setConversations] = useState<AIConversationDto[]>([]);
  const [activeConversationId, setActiveConversationId] = useState<string | null>(null);
  const [messages, setMessages] = useState<AIMessageDto[]>([]);
  const [deterministicMessages, setDeterministicMessages] = useState<AIMessageDto[]>([]);
  const [loadingHistory, setLoadingHistory] = useState<boolean>(false);

  const [promptInput, setPromptInput] = useState<string>('');
  const [isStreaming, setIsStreaming] = useState<boolean>(false);
  const [streamingContent, setStreamingContent] = useState<string>('');
  const [activeToolName, setActiveToolName] = useState<string | null>(null);
  const [contextNotice, setContextNotice] = useState<string | null>(null);
  const [lastError, setLastError] = useState<{ message: string; retryPrompt: string } | null>(null);

  const [externalConsentGranted, setExternalConsentGranted] = useState<Record<AIProviderId, boolean>>({
    ollama: true,
    openai: false,
    deepseek: false,
  });
  const [pendingConsentPrompt, setPendingConsentPrompt] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const lastExternalTriggerIdRef = useRef<number>(0);

  const activeProviderInfo = useMemo(
    () => providers.find((p) => p.id === selectedProvider) || null,
    [providers, selectedProvider]
  );

  const loadProviders = useCallback(async () => {
    setLoadingProviders(true);
    try {
      const res = await fetch('/api/ai/providers', { cache: 'no-store' });
      if (!res.ok) return;
      const data = (await res.json()) as {
        defaultProvider?: AIProviderId;
        providers?: AIProviderStatusDto[];
      };
      const list = Array.isArray(data.providers) ? data.providers : [];
      setProviders(list);
      setSelectedProvider((prev) => {
        if (list.some((p) => p.id === prev)) return prev;
        return data.defaultProvider || 'ollama';
      });
    } catch {
      // Fail-open when offline
    } finally {
      setLoadingProviders(false);
    }
  }, []);

  useEffect(() => {
    void loadProviders();
  }, [loadProviders]);

  useEffect(() => {
    if (!activeProviderInfo) return;
    setSelectedModel((prev) => {
      if (prev && activeProviderInfo.availableModels.includes(prev)) return prev;
      return activeProviderInfo.defaultModel || activeProviderInfo.availableModels[0] || '';
    });
  }, [activeProviderInfo]);

  const loadConversationMessages = useCallback(async (conversationId: string) => {
    setLoadingHistory(true);
    try {
      const res = await fetch(`/api/ai/conversations/${encodeURIComponent(conversationId)}`, {
        cache: 'no-store',
      });
      if (!res.ok) return;
      const data = (await res.json()) as {
        conversation?: AIConversationDto;
        messages?: AIMessageDto[];
      };
      setMessages(Array.isArray(data.messages) ? data.messages : []);
      if (data.conversation) {
        setSelectedProvider(data.conversation.provider);
        if (data.conversation.model) setSelectedModel(data.conversation.model);
      }
    } catch {
      // ignore transient load failure
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  const loadConversationsForScope = useCallback(async () => {
    const params = new URLSearchParams();
    if (selectedRun?.id) params.set('runId', selectedRun.id);
    else if (selectedRun?.projectId) params.set('projectId', selectedRun.projectId);
    params.set('limit', '30');

    try {
      const res = await fetch(`/api/ai/conversations?${params.toString()}`, { cache: 'no-store' });
      if (!res.ok) return;
      const data = (await res.json()) as { conversations?: AIConversationDto[] };
      const list = Array.isArray(data.conversations) ? data.conversations : [];
      setConversations(list);
      if (list.length > 0) {
        const firstId = list[0]!.conversationId;
        setActiveConversationId((prev) =>
          prev && list.some((c) => c.conversationId === prev) ? prev : firstId
        );
      } else {
        setActiveConversationId(null);
        setMessages([]);
      }
    } catch {
      // ignore
    }
  }, [selectedRun?.id, selectedRun?.projectId]);

  useEffect(() => {
    void loadConversationsForScope();
  }, [loadConversationsForScope]);

  useEffect(() => {
    if (activeConversationId) {
      void loadConversationMessages(activeConversationId);
    } else {
      setMessages([]);
    }
  }, [activeConversationId, loadConversationMessages]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, [messages, streamingContent, deterministicMessages]);

  const ensureConversation = useCallback(async (): Promise<string> => {
    if (activeConversationId) return activeConversationId;
    const res = await fetch('/api/ai/conversations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        projectId: selectedRun?.projectId ?? null,
        softwareId: selectedSoftwareId || null,
        runId: selectedRun?.id ?? null,
        findingId: selectedFindingId || null,
        provider: selectedProvider,
        model: selectedModel || activeProviderInfo?.defaultModel || '',
      }),
    });
    if (!res.ok) {
      throw new Error('Não foi possível criar uma nova conversa persistente.');
    }
    const data = (await res.json()) as { conversation: AIConversationDto };
    setConversations((prev) => [data.conversation, ...prev]);
    setActiveConversationId(data.conversation.conversationId);
    return data.conversation.conversationId;
  }, [
    activeConversationId,
    selectedRun?.projectId,
    selectedRun?.id,
    selectedSoftwareId,
    selectedFindingId,
    selectedProvider,
    selectedModel,
    activeProviderInfo?.defaultModel,
  ]);

  const handleCreateNewConversation = useCallback(async () => {
    try {
      const res = await fetch('/api/ai/conversations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          projectId: selectedRun?.projectId ?? null,
          softwareId: selectedSoftwareId || null,
          runId: selectedRun?.id ?? null,
          findingId: selectedFindingId || null,
          provider: selectedProvider,
          model: selectedModel || activeProviderInfo?.defaultModel || '',
          title: 'Nova Conversa WinHood',
        }),
      });
      if (!res.ok) throw new Error('Falha ao criar conversa.');
      const data = (await res.json()) as { conversation: AIConversationDto };
      setConversations((prev) => [data.conversation, ...prev]);
      setActiveConversationId(data.conversation.conversationId);
      setMessages([]);
      setContextNotice(null);
      setLastError(null);
      onNotify('Nova conversa iniciada e salva em SQLite.', 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Erro ao criar conversa.', 'error');
    }
  }, [
    selectedRun?.projectId,
    selectedRun?.id,
    selectedSoftwareId,
    selectedFindingId,
    selectedProvider,
    selectedModel,
    activeProviderInfo?.defaultModel,
    onNotify,
  ]);

  const handleSwitchProvider = useCallback(
    async (nextProvider: AIProviderId) => {
      setSelectedProvider(nextProvider);
      setLastError(null);
      const info = providers.find((p) => p.id === nextProvider);
      const nextModel = info?.defaultModel || info?.availableModels[0] || '';
      setSelectedModel(nextModel);

      if (activeConversationId) {
        try {
          const res = await fetch(`/api/ai/conversations/${encodeURIComponent(activeConversationId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ provider: nextProvider, model: nextModel }),
          });
          if (res.ok) {
            const data = (await res.json()) as { conversation?: AIConversationDto };
            if (data.conversation) {
              setConversations((prev) =>
                prev.map((c) =>
                  c.conversationId === data.conversation!.conversationId ? data.conversation! : c
                )
              );
            }
          }
        } catch {
          // ignore
        }
      }
    },
    [providers, activeConversationId]
  );

  const handleSwitchModel = useCallback(
    async (nextModel: string) => {
      setSelectedModel(nextModel);
      if (activeConversationId) {
        try {
          await fetch(`/api/ai/conversations/${encodeURIComponent(activeConversationId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ provider: selectedProvider, model: nextModel }),
          });
        } catch {
          // ignore
        }
      }
    },
    [activeConversationId, selectedProvider]
  );

  const handleResetConversation = useCallback(async () => {
    if (!activeConversationId) {
      setMessages([]);
      setContextNotice(null);
      return;
    }
    try {
      const res = await fetch(
        `/api/ai/conversations/${encodeURIComponent(activeConversationId)}/reset`,
        { method: 'POST' }
      );
      if (!res.ok) throw new Error('Falha ao resetar conversa.');
      setMessages([]);
      setContextNotice(null);
      setLastError(null);
      onNotify('Histórico da conversa resetado mantendo o vínculo da avaliação.', 'info');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Erro ao resetar conversa.', 'error');
    }
  }, [activeConversationId, onNotify]);

  const handleDeleteConversation = useCallback(
    async (convId: string) => {
      try {
        const res = await fetch(`/api/ai/conversations/${encodeURIComponent(convId)}`, {
          method: 'DELETE',
        });
        if (!res.ok) throw new Error('Falha ao excluir conversa.');
        setConfirmDeleteId(null);
        setConversations((prev) => {
          const remaining = prev.filter((c) => c.conversationId !== convId);
          if (activeConversationId === convId) {
            setActiveConversationId(remaining[0]?.conversationId ?? null);
          }
          return remaining;
        });
        onNotify('Conversa removida do banco SQLite local.', 'info');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Erro ao excluir conversa.', 'error');
      }
    },
    [activeConversationId, onNotify]
  );

  const sendDeterministicFastMessage = useCallback(
    async (text: string) => {
      const userMsg: AIMessageDto = {
        messageId: `det-u-${Date.now()}`,
        conversationId: 'deterministic-local',
        role: 'user',
        content: text,
        provider: null,
        model: 'deterministico-offline',
        toolCalls: [],
        references: [],
        metadata: { mode: 'deterministic_fast_fallback' },
        timestamp: new Date().toISOString(),
      };
      setDeterministicMessages((prev) => [...prev, userMsg]);
      setIsStreaming(true);
      setLastError(null);

      try {
        const res = await fetch('/api/ollama/chatbot', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            runId: selectedRun?.id,
            softwareId: selectedSoftwareId || undefined,
            findingId: selectedFindingId || undefined,
            message: text,
            mode: 'free_chat',
          }),
        });
        const data = (await res.json()) as { answer?: string; error?: string; message?: string };
        if (!res.ok) {
          throw new Error(data.message || data.error || `HTTP ${res.status}`);
        }
        const assistantMsg: AIMessageDto = {
          messageId: `det-a-${Date.now()}`,
          conversationId: 'deterministic-local',
          role: 'assistant',
          content: data.answer || 'Sem resposta determinística para a consulta.',
          provider: null,
          model: 'Modo Rápido Offline Determinístico (sem IA generativa)',
          toolCalls: [],
          references: [],
          metadata: { mode: 'deterministic_fast_fallback' },
          timestamp: new Date().toISOString(),
        };
        setDeterministicMessages((prev) => [...prev, assistantMsg]);
      } catch (err) {
        setLastError({
          message: err instanceof Error ? err.message : 'Erro no modo determinístico offline.',
          retryPrompt: text,
        });
      } finally {
        setIsStreaming(false);
      }
    },
    [selectedRun?.id, selectedSoftwareId, selectedFindingId]
  );

  const sendConversationalMessage = useCallback(
    async (rawText: string, forceConsentGranted = false) => {
      const text = rawText.trim();
      if (!text || isStreaming) return;

      if (assistantEngineMode === 'deterministic_fast') {
        setPromptInput('');
        await sendDeterministicFastMessage(text);
        return;
      }

      const needsConsent =
        selectedProvider !== 'ollama' &&
        !externalConsentGranted[selectedProvider] &&
        !forceConsentGranted;

      if (needsConsent) {
        setPendingConsentPrompt(text);
        return;
      }

      setPromptInput('');
      setLastError(null);
      setContextNotice(null);
      setStreamingContent('');
      setActiveToolName(null);
      setIsStreaming(true);

      const controller = new AbortController();
      abortRef.current = controller;

      try {
        const convId = await ensureConversation();

        // Update pinned finding on conversation if user changed it
        if (selectedFindingId) {
          await fetch(`/api/ai/conversations/${encodeURIComponent(convId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ findingId: selectedFindingId }),
          }).catch(() => undefined);
        }

        // Optimistically display user message immediately
        const optimisticId = `tmp-u-${Date.now()}`;
        setMessages((prev) => [
          ...prev,
          {
            messageId: optimisticId,
            conversationId: convId,
            role: 'user',
            content: text,
            provider: selectedProvider,
            model: selectedModel || activeProviderInfo?.defaultModel || '',
            toolCalls: [],
            references: [],
            timestamp: new Date().toISOString(),
          },
        ]);

        const streamBody = await openAssistantMessageStream({
          convId,
          text,
          provider: selectedProvider,
          model: selectedModel || undefined,
          externalProviderConsent:
            selectedProvider === 'ollama' || forceConsentGranted || externalConsentGranted[selectedProvider],
          signal: controller.signal,
        });

        const receivedDone = await consumeAssistantSseStream(streamBody, {
          onContextNotice: setContextNotice,
          onToolStart: setActiveToolName,
          onToolResult: () => setActiveToolName(null),
          onToken: (delta) => setStreamingContent((prev) => prev + delta),
          onDone: ({ conversation: doneConv, userMessage: userMsg, assistantMessage: assistantMsg }) => {
            if (doneConv) {
              setConversations((prev) => {
                const exists = prev.some((c) => c.conversationId === doneConv.conversationId);
                return exists
                  ? prev.map((c) => (c.conversationId === doneConv.conversationId ? doneConv : c))
                  : [doneConv, ...prev];
              });
            }
            setMessages((prev) => {
              const next = prev.filter((m) => m.messageId !== optimisticId);
              if (userMsg) next.push(userMsg);
              if (assistantMsg) next.push(assistantMsg);
              return next;
            });
            setStreamingContent('');
            setActiveToolName(null);
          },
        });

        if (!receivedDone && convId) {
          await loadConversationMessages(convId);
        }
      } catch (err) {
        if (controller.signal.aborted) {
          onNotify('Geração cancelada pelo usuário.', 'info');
        } else {
          const msg = err instanceof Error ? err.message : 'Falha na comunicação com o provedor de IA.';
          setLastError({ message: msg, retryPrompt: text });
        }
      } finally {
        abortRef.current = null;
        setIsStreaming(false);
        setActiveToolName(null);
        setStreamingContent('');
      }
    },
    [
      isStreaming,
      assistantEngineMode,
      sendDeterministicFastMessage,
      selectedProvider,
      externalConsentGranted,
      ensureConversation,
      selectedFindingId,
      selectedModel,
      activeProviderInfo?.defaultModel,
      loadConversationMessages,
      onNotify,
    ]
  );

  useEffect(() => {
    if (
      externalPromptTrigger &&
      externalPromptTrigger.id > 0 &&
      externalPromptTrigger.id !== lastExternalTriggerIdRef.current
    ) {
      lastExternalTriggerIdRef.current = externalPromptTrigger.id;
      void sendConversationalMessage(externalPromptTrigger.text);
    }
  }, [externalPromptTrigger, sendConversationalMessage]);

  const handleCancelGeneration = useCallback(() => {
    abortRef.current?.abort();
  }, []);

  const displayedMessages =
    assistantEngineMode === 'deterministic_fast' ? deterministicMessages : messages;

  return (
    <section
      aria-label="WinHood AI Assistant Conversacional"
      className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d121a] flex flex-col h-[640px] overflow-hidden"
    >
      {/* Top Bar: Mode Switcher + Multi-Provider Selector */}
      <div className="p-3 border-b border-slate-200 dark:border-slate-800 space-y-2.5 shrink-0 bg-slate-50/70 dark:bg-slate-900/50">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
              <Sparkles className="w-4 h-4 text-[#0e9f8e] dark:text-[#31d6c4]" />
              WinHood AI Assistant
            </span>
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25">
              <ShieldCheck className="w-3 h-3" />
              Somente Leitura · Não Normativo
            </span>
          </div>

          <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-white dark:bg-slate-950">
            <button
              type="button"
              onClick={() => setAssistantEngineMode('conversational')}
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-semibold transition cursor-pointer ${
                assistantEngineMode === 'conversational'
                  ? 'bg-[#0e9f8e] text-white dark:bg-[#31d6c4] dark:text-slate-950'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              <Bot className="w-3 h-3" />
              <span>IA Conversacional</span>
            </button>
            <button
              type="button"
              onClick={() => setAssistantEngineMode('deterministic_fast')}
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-semibold transition cursor-pointer ${
                assistantEngineMode === 'deterministic_fast'
                  ? 'bg-slate-800 text-white dark:bg-slate-200 dark:text-slate-950'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              <Zap className="w-3 h-3" />
              <span>Offline Determinístico</span>
            </button>
          </div>
        </div>

        {assistantEngineMode === 'conversational' ? (
          <ProviderControlsToolbar
            providers={providers}
            selectedProvider={selectedProvider}
            activeProviderInfo={activeProviderInfo}
            selectedModel={selectedModel}
            loadingProviders={loadingProviders}
            conversations={conversations}
            activeConversationId={activeConversationId}
            confirmDeleteId={confirmDeleteId}
            onSwitchProvider={(pid) => {
              void handleSwitchProvider(pid);
            }}
            onSwitchModel={(model) => {
              void handleSwitchModel(model);
            }}
            onRefreshProviders={() => {
              void loadProviders();
            }}
            onSelectConversation={setActiveConversationId}
            onCreateConversation={() => {
              void handleCreateNewConversation();
            }}
            onResetConversation={() => {
              void handleResetConversation();
            }}
            onRequestDeleteConversation={setConfirmDeleteId}
            onConfirmDeleteConversation={(cid) => {
              void handleDeleteConversation(cid);
            }}
          />
        ) : (
          <div className="flex items-start gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-700 dark:text-slate-300">
            <Zap className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-500" />
            <span>
              <strong>Modo Rápido Offline Determinístico (sem IA generativa):</strong> responde consultas estruturadas diretamente do motor local sem chamar nenhum LLM. Para raciocínio conversacional real, volte para <strong>IA Conversacional</strong>.
            </span>
          </div>
        )}

        {/* Optional Pinned Finding Selector */}
        {softwareFindings.length > 0 && (
          <div className="flex items-center gap-2 text-xs">
            <label htmlFor="wh-ai-finding-pin" className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 shrink-0">
              Foco em achado:
            </label>
            <select
              id="wh-ai-finding-pin"
              value={selectedFindingId}
              onChange={(e) => onSelectFinding(e.target.value)}
              className="flex-1 min-w-0 px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 text-xs truncate"
            >
              <option value="">Todos os achados da avaliação ativa ({softwareFindings.length})</option>
              {softwareFindings.slice(0, 60).map((f) => (
                <option key={f.id} value={f.id}>
                  [{f.severity}] {f.originalRuleId} — {f.filePath}:{f.lineNumber ?? 1}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* External Provider Privacy Consent Banner */}
      {pendingConsentPrompt && selectedProvider !== 'ollama' && (
        <ExternalConsentDialog
          selectedProvider={selectedProvider}
          onConfirm={() => {
            const promptToRun = pendingConsentPrompt;
            setExternalConsentGranted((prev) => ({ ...prev, [selectedProvider]: true }));
            setPendingConsentPrompt(null);
            void sendConversationalMessage(promptToRun, true);
          }}
          onUseLocal={() => {
            setPendingConsentPrompt(null);
            void handleSwitchProvider('ollama');
          }}
        />
      )}

      {/* Context Truncation Notice */}
      {contextNotice && (
        <div className="mx-3 mt-2 px-2.5 py-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 text-[11px] text-sky-800 dark:text-sky-200 shrink-0">
          {contextNotice}
        </div>
      )}

      {/* Conversation Timeline */}
      <ConversationTimelineView
        loadingHistory={loadingHistory}
        displayedMessages={displayedMessages}
        isStreaming={isStreaming}
        selectedProvider={selectedProvider}
        activeToolName={activeToolName}
        streamingContent={streamingContent}
        lastError={lastError}
        messagesEndRef={messagesEndRef}
        onSendStarterPrompt={(prompt) => {
          void sendConversationalMessage(prompt);
        }}
        onRetryError={(retry) => {
          setLastError(null);
          void sendConversationalMessage(retry);
        }}
      />

      {/* Composer */}
      <AssistantComposerForm
        promptInput={promptInput}
        isStreaming={isStreaming}
        assistantEngineMode={assistantEngineMode}
        onChangePrompt={setPromptInput}
        onSend={(text) => {
          void sendConversationalMessage(text);
        }}
        onCancel={handleCancelGeneration}
      />
    </section>
  );
};
