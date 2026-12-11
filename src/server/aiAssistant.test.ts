import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import express from 'express';
import { SqliteDatabaseAdapter } from '../storage/SqliteDatabaseAdapter';
import { AIConversationStore } from '../storage/AIConversationStore';
import { resolveAIProviderConfig } from './ai/AIProviderConfig';
import { AIProviderRegistry } from './ai/AIProviderRegistry';
import { OllamaProvider } from './ai/providers/OllamaProvider';
import { OpenAIProvider } from './ai/providers/OpenAIProvider';
import { DeepSeekProvider } from './ai/providers/DeepSeekProvider';
import {
  AI_EVALUATION_TOOL_DEFINITIONS,
  executeReadOnlyEvaluationTool,
} from './ai/AIEvaluationTools';
import { AIConversationService } from './ai/AIConversationService';
import { registerAIAssistantRoutes } from './routes/aiAssistantRoutes';
import { createInitialRealWorkspaceState, createWinHoodServerContext } from './serverContext';
import type {
  AIProviderAdapter,
  AIProviderCompletionRequest,
  AIProviderCompletionResult,
  AIProviderStatusInfo,
} from './ai/AIProviderTypes';

function makeTmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'winhood-ai-test-'));
}

function makeSseResponse(chunks: string[], status = 200, contentType = 'text/event-stream'): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status,
    headers: { 'Content-Type': contentType },
  });
}

test('AIProviderConfig never blocks startup on missing external keys and never leaks secrets in status DTOs', async () => {
  const cfg = resolveAIProviderConfig({
    WINHOOD_AI_PROVIDER: 'ollama',
    WINHOOD_OLLAMA_URL: 'http://127.0.0.1:11434',
    OPENAI_API_KEY: '',
    DEEPSEEK_API_KEY: 'replace-with-placeholder',
  });
  assert.equal(cfg.defaultProvider, 'ollama');
  assert.equal(cfg.openai.configured, false);
  assert.equal(cfg.deepseek.configured, false);

  const openaiSecret = 'sk-proj-TestSecretKeyValue1234567890ABCDEF';
  const deepseekSecret = 'sk-deepseek-SecretValue1234567890ABCDEF';
  const registry = new AIProviderRegistry({
    env: {
      WINHOOD_AI_PROVIDER: 'ollama',
      WINHOOD_OLLAMA_URL: 'http://127.0.0.1:11434',
      OPENAI_API_KEY: openaiSecret,
      OPENAI_MODEL: 'gpt-4.1-mini',
      DEEPSEEK_API_KEY: deepseekSecret,
      DEEPSEEK_MODEL: 'deepseek-chat',
    },
    fetchFn: async () => new Response(JSON.stringify({ models: [{ name: 'qwen2.5-coder:7b' }] }), { status: 200 }),
  });

  const statuses = await registry.listProviderStatuses();
  const serialized = JSON.stringify(statuses);
  assert.equal(serialized.includes(openaiSecret), false, 'OpenAI API key must never appear in status DTO');
  assert.equal(serialized.includes(deepseekSecret), false, 'DeepSeek API key must never appear in status DTO');
  assert.equal(statuses.providers.length, 3);
  assert.equal(statuses.providers.find((p) => p.id === 'ollama')?.available, true);
  assert.equal(statuses.providers.find((p) => p.id === 'openai')?.configured, true);
  assert.equal(statuses.providers.find((p) => p.id === 'deepseek')?.configured, true);
});

test('OpenAIProvider (Responses API), DeepSeekProvider (Chat Completions), and OllamaProvider handle streaming, tool calls, fallbacks, and redacted auth errors', async () => {
  // 1. OpenAI Responses API SSE streaming + function call parsing
  const openAiSecret = 'sk-proj-FakeOpenAIKeyForUnitTest1234567890';
  let openAiHeaders: Record<string, string> = {};
  const openAi = new OpenAIProvider({
    apiKey: openAiSecret,
    defaultModel: 'gpt-4.1-mini',
    availableModels: ['gpt-4.1-mini'],
    fetchFn: async (_url, init) => {
      openAiHeaders = (init?.headers as Record<string, string>) || {};
      return makeSseResponse([
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"Evidência "}\n\n',
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"confirmada."}\n\n',
        'event: response.completed\ndata: {"type":"response.completed","response":{"usage":{"input_tokens":120,"output_tokens":18}}}\n\n',
      ]);
    },
  });
  const tokens: string[] = [];
  const oaRes = await openAi.complete({
    messages: [
      { role: 'system', content: 'System rules' },
      { role: 'user', content: 'Resuma os riscos' },
    ],
    stream: true,
    callbacks: { onToken: (d) => tokens.push(d) },
  });
  assert.equal(openAiHeaders.Authorization, `Bearer ${openAiSecret}`);
  assert.equal(oaRes.content, 'Evidência confirmada.');
  assert.deepEqual(tokens, ['Evidência ', 'confirmada.']);
  assert.equal(oaRes.usage?.inputTokens, 120);

  // OpenAI auth error redacts key
  const openAiAuthFail = new OpenAIProvider({
    apiKey: openAiSecret,
    defaultModel: 'gpt-4.1-mini',
    availableModels: ['gpt-4.1-mini'],
    fetchFn: async () => new Response(`Invalid API key ${openAiSecret}`, { status: 401 }),
  });
  await assert.rejects(
    () => openAiAuthFail.complete({ messages: [{ role: 'user', content: 'hi' }] }),
    (err: Error) => {
      assert.match(err.message, /OPENAI_AUTH_ERROR/);
      assert.equal(err.message.includes(openAiSecret), false);
      return true;
    }
  );

  // 2. DeepSeek Chat Completions SSE streaming + tool call assembly
  const dsSecret = 'sk-deepseek-UnitTestKey12345678901234';
  const deepseek = new DeepSeekProvider({
    apiKey: dsSecret,
    defaultModel: 'deepseek-chat',
    availableModels: ['deepseek-chat', 'deepseek-reasoner'],
    fetchFn: async () =>
      makeSseResponse([
        'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"list_findings","arguments":"{\\"limit\\":"}}]}}]}\n',
        'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"5}"}}]}}]}\n',
        'data: [DONE]\n',
      ]),
  });
  const dsRes = await deepseek.complete({
    messages: [{ role: 'user', content: 'Liste os achados' }],
    tools: AI_EVALUATION_TOOL_DEFINITIONS,
    stream: true,
  });
  assert.equal(dsRes.finishReason, 'tool_calls');
  assert.equal(dsRes.toolCalls.length, 1);
  assert.equal(dsRes.toolCalls[0]?.name, 'list_findings');
  assert.deepEqual(dsRes.toolCalls[0]?.arguments, { limit: 5 });

  // DeepSeek reasoner omits tools cleanly
  let dsReasonerBody: Record<string, unknown> = {};
  const deepseekReasoner = new DeepSeekProvider({
    apiKey: dsSecret,
    defaultModel: 'deepseek-reasoner',
    availableModels: ['deepseek-reasoner'],
    fetchFn: async (_url, init) => {
      dsReasonerBody = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
      return new Response(
        JSON.stringify({ choices: [{ message: { content: 'Análise reasoner concluída.' } }] }),
        { status: 200 }
      );
    },
  });
  const dsReasonerRes = await deepseekReasoner.complete({
    model: 'deepseek-reasoner',
    messages: [{ role: 'user', content: 'Explique o risco' }],
    tools: AI_EVALUATION_TOOL_DEFINITIONS,
    stream: false,
  });
  assert.equal(dsReasonerBody.tools, undefined);
  assert.equal(dsReasonerRes.content, 'Análise reasoner concluída.');

  // 3. Ollama local adapter falls back automatically when model rejects tools
  let ollamaAttempts = 0;
  const ollama = new OllamaProvider({
    baseUrl: 'http://127.0.0.1:11434',
    defaultModel: 'qwen2.5-coder:3b',
    fetchFn: async (_url, init) => {
      ollamaAttempts += 1;
      const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
      if (body.tools) {
        return new Response('registry model does not support tools', { status: 400 });
      }
      return makeSseResponse(
        [
          '{"message":{"content":"Resposta "},"done":false}\n',
          '{"message":{"content":"local Ollama."},"done":true,"prompt_eval_count":50,"eval_count":10}\n',
        ],
        200,
        'application/x-ndjson'
      );
    },
  });
  const olRes = await ollama.complete({
    messages: [{ role: 'user', content: 'Explique os achados' }],
    tools: AI_EVALUATION_TOOL_DEFINITIONS,
    stream: true,
  });
  assert.equal(ollamaAttempts, 2);
  assert.equal(olRes.content, 'Resposta local Ollama.');
  assert.equal(olRes.usedToolCalling, false);
});

test('All 13 read-only evaluation tools return real data, isolate scopes, and encapsulate untrusted snippets', () => {
  const tmpDir = makeTmpDir();
  try {
    const db = createInitialRealWorkspaceState(tmpDir);
    const activeRun = db.runs[0]!;
    const scope = {
      projectId: activeRun.projectId,
      softwareId: null,
      runId: activeRun.id,
      findingId: activeRun.findings[0]?.id ?? null,
    };

    const toolNames = AI_EVALUATION_TOOL_DEFINITIONS.map((t) => t.name);
    assert.equal(toolNames.length, 13);

    for (const toolName of toolNames) {
      const args: Record<string, unknown> =
        toolName === 'get_finding_details'
          ? { findingId: activeRun.findings[0]?.id || 'missing' }
          : toolName === 'get_rule_explanation'
            ? { ruleId: 'ts:S3649' }
            : {};
      const res = executeReadOnlyEvaluationTool(db, scope, toolName, args);
      assert.equal(res.ok, true, `Tool ${toolName} should succeed`);
      assert.ok(res.summary.length > 0);
    }

    // Strict scope isolation: comparing against a run from another project is rejected
    const outOfScopeCompare = executeReadOnlyEvaluationTool(db, scope, 'compare_evaluations', {
      compareRunId: 'run-from-foreign-project',
    });
    assert.equal(outOfScopeCompare.ok, false);
    assert.equal(outOfScopeCompare.data.error, 'COMPARE_RUN_OUT_OF_SCOPE');

    // Finding snippet must be encapsulated inside <UNTRUSTED_CODE_SNIPPET>
    if (activeRun.findings[0]) {
      const details = executeReadOnlyEvaluationTool(db, scope, 'get_finding_details', {
        findingId: activeRun.findings[0].id,
      });
      const snippetField = String(details.data.snippetUntrusted || '');
      if (snippetField) {
        assert.ok(snippetField.includes('<UNTRUSTED_CODE_SNIPPET>'));
        assert.ok(snippetField.includes('</UNTRUSTED_CODE_SNIPPET>'));
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AIConversationService & SQLite store persist multi-turn memory, isolate evaluations, enforce external consent, switch providers, execute tool loops, and handle long-history summarization', async () => {
  const tmpDir = makeTmpDir();
  try {
    const db = createInitialRealWorkspaceState(tmpDir);
    const runA = db.runs[0]!;
    const adapter = SqliteDatabaseAdapter.getOrCreate(tmpDir);
    const store = new AIConversationStore(adapter);

    let capturedRequests: AIProviderCompletionRequest[] = [];
    const mockLocalAdapter: AIProviderAdapter = {
      id: 'ollama',
      label: 'Ollama Local',
      isLocal: true,
      requiresExternalConsent: false,
      maxContextTokens: 4000,
      checkStatus: async (): Promise<AIProviderStatusInfo> => ({
        id: 'ollama',
        label: 'Ollama Local',
        description: 'Local',
        isLocal: true,
        requiresExternalConsent: false,
        configured: true,
        available: true,
        defaultModel: 'qwen2.5-coder:7b',
        availableModels: ['qwen2.5-coder:7b'],
        supportsStreaming: true,
        supportsTools: true,
        maxContextTokens: 4000,
        endpointDisplay: 'http://127.0.0.1:11434',
        statusCode: 'READY',
        reason: 'OK',
      }),
      complete: async (req): Promise<AIProviderCompletionResult> => {
        capturedRequests.push(req);
        const alreadyHasToolResult = req.messages.some((m) => m.role === 'tool');
        if (!alreadyHasToolResult && req.tools && req.tools.length > 0) {
          return {
            provider: 'ollama',
            model: req.model || 'qwen2.5-coder:7b',
            content: '',
            toolCalls: [{ id: 'tc-1', name: 'get_quality_gate', arguments: {} }],
            finishReason: 'tool_calls',
            usedToolCalling: true,
            durationMs: 5,
          };
        }
        const reply = 'Evidência do WinHood: Quality Gate consultado em modo somente leitura.';
        req.callbacks?.onToken?.(reply);
        return {
          provider: 'ollama',
          model: req.model || 'qwen2.5-coder:7b',
          content: reply,
          toolCalls: [],
          finishReason: 'stop',
          usedToolCalling: true,
          durationMs: 12,
        };
      },
    };

    const mockOpenAiAdapter: AIProviderAdapter = {
      ...mockLocalAdapter,
      id: 'openai',
      label: 'OpenAI GPT',
      isLocal: false,
      requiresExternalConsent: true,
      maxContextTokens: 64000,
      checkStatus: async (): Promise<AIProviderStatusInfo> => ({
        id: 'openai',
        label: 'OpenAI GPT',
        description: 'OpenAI',
        isLocal: false,
        requiresExternalConsent: true,
        configured: true,
        available: true,
        defaultModel: 'gpt-4.1-mini',
        availableModels: ['gpt-4.1-mini'],
        supportsStreaming: true,
        supportsTools: true,
        maxContextTokens: 64000,
        endpointDisplay: 'https://api.openai.com/v1/responses',
        statusCode: 'READY',
        reason: 'OK',
      }),
      complete: async (req): Promise<AIProviderCompletionResult> => {
        capturedRequests.push(req);
        const reply = 'Resposta OpenAI GPT mantendo histórico da conversa.';
        req.callbacks?.onToken?.(reply);
        return {
          provider: 'openai',
          model: req.model || 'gpt-4.1-mini',
          content: reply,
          toolCalls: [],
          finishReason: 'stop',
          usedToolCalling: false,
          durationMs: 15,
        };
      },
    };

    const registry = new AIProviderRegistry({
      providersOverride: {
        ollama: mockLocalAdapter,
        openai: mockOpenAiAdapter,
      },
    });

    const service = new AIConversationService({
      store,
      registry,
      getDb: () => db,
    });

    // 1. Create conversation bound to Run A and send Turn 1 (triggers read-only tool call)
    const convA = store.createConversation({
      projectId: runA.projectId,
      runId: runA.id,
      provider: 'ollama',
      model: 'qwen2.5-coder:7b',
    });

    const turn1 = await service.sendMessage({
      conversationId: convA.conversationId,
      content: 'Qual é o status do Quality Gate desta avaliação?',
    });
    assert.equal(turn1.assistantMessage.toolCalls.length, 1);
    assert.equal(turn1.assistantMessage.toolCalls[0]?.toolName, 'get_quality_gate');
    assert.ok(turn1.assistantMessage.references.some((r) => r.kind === 'quality_gate'));
    assert.ok(turn1.conversation.title.includes('Quality Gate'));

    // 2. Enforce privacy consent when switching to external provider (OpenAI)
    await assert.rejects(
      () =>
        service.sendMessage({
          conversationId: convA.conversationId,
          content: 'Agora detalhe as prioridades de correção.',
          provider: 'openai',
          externalProviderConsent: false,
        }),
      /EXTERNAL_CONSENT_REQUIRED/
    );

    // 3. Switch provider mid-conversation WITH explicit consent — verify Turn 1 history is preserved!
    capturedRequests = [];
    const turn2 = await service.sendMessage({
      conversationId: convA.conversationId,
      content: 'Agora detalhe as prioridades de correção.',
      provider: 'openai',
      model: 'gpt-4.1-mini',
      externalProviderConsent: true,
    });
    assert.equal(turn2.conversation.provider, 'openai');
    assert.equal(turn2.assistantMessage.provider, 'openai');
    assert.equal(turn2.assistantMessage.metadata.externalDataTransmitted, true);
    assert.ok(
      capturedRequests[0]?.messages.some((m) =>
        m.content.includes('Qual é o status do Quality Gate desta avaliação?')
      ),
      'History from Ollama turn must be preserved when switching to OpenAI mid-conversation'
    );

    // 4. Verify strict evaluation isolation: Conversation B bound to another runId does NOT appear in Run A list
    const convB = store.createConversation({
      projectId: 'proj-other',
      runId: 'run-other-B',
      provider: 'ollama',
    });
    const listForRunA = store.listConversations({ runId: runA.id });
    assert.equal(listForRunA.some((c) => c.conversationId === convA.conversationId), true);
    assert.equal(listForRunA.some((c) => c.conversationId === convB.conversationId), false);

    // 5. Simulate server restart by opening a fresh AIConversationStore on the same SQLite adapter
    const reloadedStore = new AIConversationStore(SqliteDatabaseAdapter.getOrCreate(tmpDir));
    const reloadedMessages = reloadedStore.listMessages(convA.conversationId);
    assert.equal(reloadedMessages.length, 4, 'Both user and assistant messages from 2 turns must persist in SQLite');

    // 6. Long conversation triggers automatic summarization & truncation notice
    for (let i = 0; i < 8; i += 1) {
      store.appendMessage({
        conversationId: convA.conversationId,
        role: i % 2 === 0 ? 'user' : 'assistant',
        content: `Turno longo #${i}: análise detalhada de segurança e qualidade.`,
      });
    }
    let receivedTruncationNotice = '';
    const turnLong = await service.sendMessage({
      conversationId: convA.conversationId,
      content: 'Resuma o que já discutimos.',
      provider: 'ollama',
      callbacks: {
        onContextNotice: (n) => {
          receivedTruncationNotice = n;
        },
      },
    });
    assert.ok(receivedTruncationNotice.length > 0);
    assert.equal(turnLong.assistantMessage.metadata.contextTruncated, true);
    assert.ok((reloadedStore.getConversation(convA.conversationId)?.summaryText || '').length > 0);

    // 7. Reset & Delete
    const reset = store.resetConversation(convA.conversationId);
    assert.equal(reset?.summaryText, null);
    assert.equal(store.listMessages(convA.conversationId).length, 0);
    assert.equal(store.deleteConversation(convA.conversationId), true);
    assert.equal(store.getConversation(convA.conversationId), null);
  } finally {
    SqliteDatabaseAdapter.getOrCreate(tmpDir).close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('HTTP Express /api/ai/* routes support provider status, conversation CRUD, SSE streaming, and reset/delete', async () => {
  const tmpDir = makeTmpDir();
  const app = express();
  const ctx = createWinHoodServerContext(app, { dataDir: tmpDir });

  const mockAdapter: AIProviderAdapter = {
    id: 'ollama',
    label: 'Ollama Local',
    isLocal: true,
    requiresExternalConsent: false,
    maxContextTokens: 8000,
    checkStatus: async () => ({
      id: 'ollama',
      label: 'Ollama Local',
      description: 'Local',
      isLocal: true,
      requiresExternalConsent: false,
      configured: true,
      available: true,
      defaultModel: 'qwen2.5-coder:3b',
      availableModels: ['qwen2.5-coder:3b'],
      supportsStreaming: true,
      supportsTools: false,
      maxContextTokens: 8000,
      endpointDisplay: 'http://127.0.0.1:11434',
      statusCode: 'READY',
      reason: 'OK',
    }),
    complete: async (req) => {
      req.callbacks?.onToken?.('Olá do ');
      req.callbacks?.onToken?.('WinHood AI Assistant!');
      return {
        provider: 'ollama',
        model: 'qwen2.5-coder:3b',
        content: 'Olá do WinHood AI Assistant!',
        toolCalls: [],
        finishReason: 'stop',
        usedToolCalling: false,
        durationMs: 10,
      };
    },
  };

  const registry = new AIProviderRegistry({
    providersOverride: { ollama: mockAdapter },
  });
  registerAIAssistantRoutes(app, ctx, { registry });

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. GET /api/ai/providers
    const provRes = await fetch(`${baseUrl}/api/ai/providers`);
    assert.equal(provRes.status, 200);
    const provJson = (await provRes.json()) as { nonNormativeMode: boolean; providers: Array<{ id: string }> };
    assert.equal(provJson.nonNormativeMode, true);
    assert.equal(provJson.providers.length, 3);

    // 2. POST /api/ai/conversations
    const createRes = await fetch(`${baseUrl}/api/ai/conversations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'ollama', title: 'Teste HTTP SSE' }),
    });
    assert.equal(createRes.status, 201);
    const { conversation } = (await createRes.json()) as { conversation: { conversationId: string } };

    // 3. POST /api/ai/conversations/:id/messages with SSE streaming
    const msgRes = await fetch(`${baseUrl}/api/ai/conversations/${conversation.conversationId}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      },
      body: JSON.stringify({ content: 'Quais vulnerabilidades existem?', stream: true }),
    });
    assert.equal(msgRes.status, 200);
    const sseText = await msgRes.text();
    assert.ok(sseText.includes('event: meta'));
    assert.ok(sseText.includes('event: token'));
    assert.ok(sseText.includes('WinHood AI Assistant!'));
    assert.ok(sseText.includes('event: done'));

    // 4. GET /api/ai/conversations/:id returns persisted messages
    const getRes = await fetch(`${baseUrl}/api/ai/conversations/${conversation.conversationId}`);
    assert.equal(getRes.status, 200);
    const getJson = (await getRes.json()) as { messages: Array<{ role: string; content: string }> };
    assert.equal(getJson.messages.length, 2);

    // 5. POST /reset and DELETE
    const resetRes = await fetch(`${baseUrl}/api/ai/conversations/${conversation.conversationId}/reset`, {
      method: 'POST',
    });
    assert.equal(resetRes.status, 200);
    const delRes = await fetch(`${baseUrl}/api/ai/conversations/${conversation.conversationId}`, {
      method: 'DELETE',
    });
    assert.equal(delRes.status, 200);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    SqliteDatabaseAdapter.getOrCreate(tmpDir).close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
