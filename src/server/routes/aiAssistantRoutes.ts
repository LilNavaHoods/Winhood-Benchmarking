import type express from 'express';
import { sanitizeErrorForClient } from '../../security/SecretRedactor';
import {
  AIConversationStore,
  type AIProviderId,
} from '../../storage/AIConversationStore';
import { AIConversationService } from '../ai/AIConversationService';
import { AIProviderRegistry } from '../ai/AIProviderRegistry';
import type { WinHoodServerContext } from '../serverContext';

function parseOptionalProvider(raw: unknown): AIProviderId | undefined {
  if (raw === 'ollama' || raw === 'openai' || raw === 'deepseek') return raw;
  return undefined;
}

function writeSseEvent(res: express.Response, event: string, data: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  res.write(`event: ${event}\n`);
  res.write(`data: ${JSON.stringify(data)}\n\n`);
}

function classifyErrorStatus(errMsg: string): { status: number; code: string } {
  if (errMsg.startsWith('CONVERSATION_NOT_FOUND')) return { status: 404, code: 'CONVERSATION_NOT_FOUND' };
  if (errMsg.startsWith('EMPTY_MESSAGE') || errMsg.startsWith('MESSAGE_TOO_LARGE')) {
    return { status: 400, code: 'INVALID_MESSAGE' };
  }
  if (errMsg.startsWith('EXTERNAL_CONSENT_REQUIRED')) {
    return { status: 403, code: 'EXTERNAL_CONSENT_REQUIRED' };
  }
  if (errMsg.startsWith('PROVIDER_NOT_CONFIGURED') || errMsg.includes('_NOT_CONFIGURED')) {
    return { status: 503, code: 'PROVIDER_NOT_CONFIGURED' };
  }
  if (errMsg.includes('_AUTH_ERROR')) {
    return { status: 502, code: 'PROVIDER_AUTH_ERROR' };
  }
  if (errMsg.includes('_RATE_LIMIT')) {
    return { status: 429, code: 'PROVIDER_RATE_LIMIT' };
  }
  if (errMsg.includes('_TIMEOUT')) {
    return { status: 504, code: 'PROVIDER_TIMEOUT' };
  }
  return { status: 502, code: 'AI_PROVIDER_ERROR' };
}

export function registerAIAssistantRoutes(
  app: express.Express,
  ctx: WinHoodServerContext,
  options?: { registry?: AIProviderRegistry },
): void {
  const registry = options?.registry ?? new AIProviderRegistry();
  const getStore = (): AIConversationStore => {
    const adapter = ctx.dbManager.getSqliteAdapter(ctx.dataDir);
    return new AIConversationStore(adapter);
  };
  const getService = (): AIConversationService =>
    new AIConversationService({
      store: getStore(),
      registry,
      getDb: () => ctx.db,
    });

  // 1. List available AI providers and their live availability (NEVER exposes API keys)
  app.get('/api/ai/providers', async (_req, res) => {
    try {
      const result = await registry.listProviderStatuses();
      return res.json({
        nonNormativeMode: true,
        readOnly: true,
        ...result,
      });
    } catch (err) {
      return res.status(500).json({
        error: 'AI_PROVIDERS_STATUS_ERROR',
        message: sanitizeErrorForClient(err, 'Falha ao consultar status dos provedores de IA.'),
      });
    }
  });

  // 2. List persisted conversations (scoped optionally by runId / projectId / softwareId)
  app.get('/api/ai/conversations', (req, res) => {
    try {
      const store = getStore();
      const runId = typeof req.query.runId === 'string' && req.query.runId.trim() ? req.query.runId.trim() : undefined;
      const projectId =
        typeof req.query.projectId === 'string' && req.query.projectId.trim() ? req.query.projectId.trim() : undefined;
      const softwareId =
        typeof req.query.softwareId === 'string' && req.query.softwareId.trim()
          ? req.query.softwareId.trim()
          : undefined;
      const limit = Number.parseInt(String(req.query.limit ?? '50'), 10);

      const conversations = store.listConversations({
        runId,
        projectId,
        softwareId,
        limit: Number.isFinite(limit) ? limit : 50,
      });
      return res.json({ conversations });
    } catch (err) {
      return res.status(500).json({
        error: 'AI_CONVERSATIONS_LIST_ERROR',
        message: sanitizeErrorForClient(err),
      });
    }
  });

  // 3. Create new persisted conversation bound to an evaluation
  app.post('/api/ai/conversations', ctx.defaultJsonParser, async (req, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const provider = parseOptionalProvider(body.provider) ?? registry.getDefaultProviderId();
      const status = await registry.getAdapter(provider).checkStatus();
      const model =
        typeof body.model === 'string' && body.model.trim()
          ? body.model.trim()
          : status.defaultModel;

      const store = getStore();
      const conversation = store.createConversation({
        projectId: typeof body.projectId === 'string' && body.projectId.trim() ? body.projectId.trim() : null,
        softwareId: typeof body.softwareId === 'string' && body.softwareId.trim() ? body.softwareId.trim() : null,
        runId: typeof body.runId === 'string' && body.runId.trim() ? body.runId.trim() : null,
        findingId: typeof body.findingId === 'string' && body.findingId.trim() ? body.findingId.trim() : null,
        provider,
        model,
        title: typeof body.title === 'string' && body.title.trim() ? body.title.trim() : 'Nova Conversa WinHood',
      });
      store.pruneRetention();
      return res.status(201).json({ conversation });
    } catch (err) {
      return res.status(500).json({
        error: 'AI_CONVERSATION_CREATE_ERROR',
        message: sanitizeErrorForClient(err),
      });
    }
  });

  // 4. Get single conversation and its full persisted message history
  app.get('/api/ai/conversations/:id', (req, res) => {
    try {
      const store = getStore();
      const conversation = store.getConversation(req.params.id);
      if (!conversation) {
        return res.status(404).json({
          error: 'CONVERSATION_NOT_FOUND',
          message: 'Conversa não encontrada.',
        });
      }
      const messages = store.listMessages(conversation.conversationId, 200);
      return res.json({ conversation, messages });
    } catch (err) {
      return res.status(500).json({
        error: 'AI_CONVERSATION_GET_ERROR',
        message: sanitizeErrorForClient(err),
      });
    }
  });

  // 5. Update conversation provider/model/title/finding without losing history
  app.patch('/api/ai/conversations/:id', ctx.defaultJsonParser, (req, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const store = getStore();
      const updated = store.updateConversation(req.params.id, {
        provider: parseOptionalProvider(body.provider),
        model: typeof body.model === 'string' ? body.model : undefined,
        title: typeof body.title === 'string' ? body.title : undefined,
        findingId:
          body.findingId === null
            ? null
            : typeof body.findingId === 'string'
              ? body.findingId
              : undefined,
      });
      if (!updated) {
        return res.status(404).json({
          error: 'CONVERSATION_NOT_FOUND',
          message: 'Conversa não encontrada.',
        });
      }
      return res.json({ conversation: updated });
    } catch (err) {
      return res.status(500).json({
        error: 'AI_CONVERSATION_UPDATE_ERROR',
        message: sanitizeErrorForClient(err),
      });
    }
  });

  // 6. Reset messages/summary of a conversation while keeping its evaluation binding
  app.post('/api/ai/conversations/:id/reset', (_req, res) => {
    try {
      const store = getStore();
      const conversation = store.resetConversation(_req.params.id);
      if (!conversation) {
        return res.status(404).json({
          error: 'CONVERSATION_NOT_FOUND',
          message: 'Conversa não encontrada.',
        });
      }
      return res.json({ conversation, messages: [] });
    } catch (err) {
      return res.status(500).json({
        error: 'AI_CONVERSATION_RESET_ERROR',
        message: sanitizeErrorForClient(err),
      });
    }
  });

  // 7. Delete conversation permanently
  app.delete('/api/ai/conversations/:id', (req, res) => {
    try {
      const store = getStore();
      const deleted = store.deleteConversation(req.params.id);
      if (!deleted) {
        return res.status(404).json({
          error: 'CONVERSATION_NOT_FOUND',
          message: 'Conversa não encontrada.',
        });
      }
      return res.json({ deleted: true, conversationId: req.params.id });
    } catch (err) {
      return res.status(500).json({
        error: 'AI_CONVERSATION_DELETE_ERROR',
        message: sanitizeErrorForClient(err),
      });
    }
  });

  // 8. Send message in a conversation (supports real SSE streaming + cancellation + JSON mode)
  app.post('/api/ai/conversations/:id/messages', ctx.defaultJsonParser, async (req, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const content = typeof body.content === 'string' ? body.content : '';
    const provider = parseOptionalProvider(body.provider);
    const model = typeof body.model === 'string' && body.model.trim() ? body.model.trim() : undefined;
    const externalProviderConsent = body.externalProviderConsent === true;
    const wantsSse =
      req.query.stream !== 'false' &&
      body.stream !== false &&
      (req.headers.accept?.includes('text/event-stream') || body.stream === true);

    const abortController = new AbortController();
    req.on('close', () => {
      if (!res.writableEnded) {
        abortController.abort(new Error('CLIENT_DISCONNECTED'));
      }
    });

    const service = getService();

    if (!wantsSse) {
      try {
        const result = await service.sendMessage({
          conversationId: req.params.id,
          content,
          provider,
          model,
          externalProviderConsent,
          signal: abortController.signal,
        });
        return res.status(201).json(result);
      } catch (err) {
        const safeMsg = sanitizeErrorForClient(err);
        const { status, code } = classifyErrorStatus(safeMsg);
        return res.status(status).json({ error: code, message: safeMsg });
      }
    }

    // SSE Streaming response
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    try {
      const result = await service.sendMessage({
        conversationId: req.params.id,
        content,
        provider,
        model,
        externalProviderConsent,
        signal: abortController.signal,
        callbacks: {
          onMeta: (meta) => writeSseEvent(res, 'meta', meta),
          onContextNotice: (notice) => writeSseEvent(res, 'context_notice', { notice }),
          onToolStart: (toolName, args) => writeSseEvent(res, 'tool_start', { toolName, args }),
          onToolResult: (trace) => writeSseEvent(res, 'tool_result', trace),
          onToken: (delta) => writeSseEvent(res, 'token', { delta }),
          onReferences: (references) => writeSseEvent(res, 'references', { references }),
        },
      });
      writeSseEvent(res, 'done', {
        conversation: result.conversation,
        userMessage: result.userMessage,
        assistantMessage: result.assistantMessage,
      });
      res.end();
    } catch (err) {
      const safeMsg = sanitizeErrorForClient(err);
      const { code } = classifyErrorStatus(safeMsg);
      writeSseEvent(res, 'error', { error: code, message: safeMsg });
      res.end();
    }
  });
}
