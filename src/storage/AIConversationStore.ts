import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { redactSecretsInText } from '../security/SecretRedactor';
import type { SqliteDatabaseAdapter } from './SqliteDatabaseAdapter';

export type AIProviderId = 'ollama' | 'openai' | 'deepseek';
export type AIConversationStatus = 'ACTIVE' | 'ARCHIVED';
export type AIMessageRole = 'user' | 'assistant' | 'system' | 'tool';

export interface AIEvidenceReference {
  kind: 'finding' | 'rule' | 'hotspot' | 'sca' | 'sbom' | 'supply_chain' | 'quality_gate' | 'run' | 'taint_flow';
  id: string;
  label: string;
  ruleId?: string;
  filePath?: string;
  lineNumber?: number;
  runId?: string;
  category?: string;
  severity?: string;
}

export interface AIMessageToolTrace {
  toolName: string;
  arguments: Record<string, unknown>;
  ok: boolean;
  summary: string;
  durationMs: number;
}

export interface AIMessageMetadata {
  mode?: 'conversational' | 'deterministic_fast_fallback';
  contextTruncated?: boolean;
  truncationNotice?: string;
  usedFallbackRetrieval?: boolean;
  durationMs?: number;
  aborted?: boolean;
  errorCode?: string;
  externalDataTransmitted?: boolean;
  tokenEstimate?: number;
}

export interface AIConversationRecord {
  conversationId: string;
  projectId: string | null;
  softwareId: string | null;
  runId: string | null;
  findingId: string | null;
  provider: AIProviderId;
  model: string;
  title: string;
  status: AIConversationStatus;
  summaryText: string | null;
  messageCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface AIMessageRecord {
  messageId: string;
  conversationId: string;
  role: AIMessageRole;
  content: string;
  provider: AIProviderId | null;
  model: string | null;
  toolCalls: AIMessageToolTrace[];
  references: AIEvidenceReference[];
  metadata: AIMessageMetadata;
  timestamp: string;
}

export interface AIRetentionPolicy {
  maxConversations?: number;
  maxMessagesPerConversation?: number;
  maxAgeDays?: number;
}

function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function normalizeProvider(raw: unknown): AIProviderId {
  if (raw === 'openai' || raw === 'deepseek' || raw === 'ollama') return raw;
  return 'ollama';
}

function normalizeStatus(raw: unknown): AIConversationStatus {
  return raw === 'ARCHIVED' ? 'ARCHIVED' : 'ACTIVE';
}

function normalizeRole(raw: unknown): AIMessageRole {
  if (raw === 'user' || raw === 'assistant' || raw === 'system' || raw === 'tool') return raw;
  return 'assistant';
}

export class AIConversationStore {
  private readonly db: DatabaseSync;

  public constructor(adapterOrDb: SqliteDatabaseAdapter | DatabaseSync) {
    this.db =
      'getDatabaseHandle' in adapterOrDb
        ? adapterOrDb.getDatabaseHandle()
        : adapterOrDb;
  }

  public createConversation(input: {
    conversationId?: string;
    projectId?: string | null;
    softwareId?: string | null;
    runId?: string | null;
    findingId?: string | null;
    provider?: AIProviderId;
    model?: string;
    title?: string;
  }): AIConversationRecord {
    const nowIso = new Date().toISOString();
    const id = input.conversationId || `conv-${crypto.randomUUID()}`;
    const provider = normalizeProvider(input.provider);
    const model = (input.model || '').trim();
    const title = redactSecretsInText((input.title || 'Nova Conversa WinHood').trim()).slice(0, 160);

    this.db
      .prepare(
        `INSERT INTO ai_conversations (
          id, project_id, software_id, run_id, finding_id, provider, model, title, status, summary_text, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', NULL, ?, ?)`
      )
      .run(
        id,
        input.projectId ?? null,
        input.softwareId ?? null,
        input.runId ?? null,
        input.findingId ?? null,
        provider,
        model,
        title || 'Nova Conversa WinHood',
        nowIso,
        nowIso
      );

    return {
      conversationId: id,
      projectId: input.projectId ?? null,
      softwareId: input.softwareId ?? null,
      runId: input.runId ?? null,
      findingId: input.findingId ?? null,
      provider,
      model,
      title: title || 'Nova Conversa WinHood',
      status: 'ACTIVE',
      summaryText: null,
      messageCount: 0,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  }

  public getConversation(conversationId: string): AIConversationRecord | null {
    const row = this.db
      .prepare(
        `SELECT c.id, c.project_id, c.software_id, c.run_id, c.finding_id, c.provider, c.model, c.title,
                c.status, c.summary_text, c.created_at, c.updated_at,
                (SELECT COUNT(*) FROM ai_messages m WHERE m.conversation_id = c.id) AS message_count
         FROM ai_conversations c
         WHERE c.id = ?`
      )
      .get(conversationId) as Record<string, unknown> | undefined;

    if (!row) return null;
    return this.mapConversationRow(row);
  }

  public listConversations(filter?: {
    projectId?: string | null;
    softwareId?: string | null;
    runId?: string | null;
    limit?: number;
  }): AIConversationRecord[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filter?.runId) {
      clauses.push('c.run_id = ?');
      params.push(filter.runId);
    }
    if (filter?.projectId) {
      clauses.push('c.project_id = ?');
      params.push(filter.projectId);
    }
    if (filter?.softwareId) {
      clauses.push('c.software_id = ?');
      params.push(filter.softwareId);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(200, filter?.limit ?? 50));
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT c.id, c.project_id, c.software_id, c.run_id, c.finding_id, c.provider, c.model, c.title,
                c.status, c.summary_text, c.created_at, c.updated_at,
                (SELECT COUNT(*) FROM ai_messages m WHERE m.conversation_id = c.id) AS message_count
         FROM ai_conversations c
         ${whereSql}
         ORDER BY c.updated_at DESC
         LIMIT ?`
      )
      .all(...params) as Array<Record<string, unknown>>;

    return rows.map((r) => this.mapConversationRow(r));
  }

  public updateConversation(
    conversationId: string,
    patch: {
      provider?: AIProviderId;
      model?: string;
      title?: string;
      status?: AIConversationStatus;
      summaryText?: string | null;
      findingId?: string | null;
    }
  ): AIConversationRecord | null {
    const existing = this.getConversation(conversationId);
    if (!existing) return null;

    const nowIso = new Date().toISOString();
    const nextProvider = patch.provider ? normalizeProvider(patch.provider) : existing.provider;
    const nextModel = patch.model !== undefined ? patch.model.trim() : existing.model;
    const nextTitle =
      patch.title !== undefined
        ? redactSecretsInText(patch.title.trim()).slice(0, 160) || existing.title
        : existing.title;
    const nextStatus = patch.status ? normalizeStatus(patch.status) : existing.status;
    const nextSummary =
      patch.summaryText !== undefined
        ? patch.summaryText === null
          ? null
          : redactSecretsInText(patch.summaryText).slice(0, 8000)
        : existing.summaryText;
    const nextFindingId = patch.findingId !== undefined ? patch.findingId : existing.findingId;

    this.db
      .prepare(
        `UPDATE ai_conversations
         SET provider = ?, model = ?, title = ?, status = ?, summary_text = ?, finding_id = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(
        nextProvider,
        nextModel,
        nextTitle,
        nextStatus,
        nextSummary,
        nextFindingId,
        nowIso,
        conversationId
      );

    return this.getConversation(conversationId);
  }

  public deleteConversation(conversationId: string): boolean {
    const res = this.db.prepare('DELETE FROM ai_conversations WHERE id = ?').run(conversationId);
    return Number(res.changes || 0) > 0;
  }

  public resetConversation(conversationId: string): AIConversationRecord | null {
    const existing = this.getConversation(conversationId);
    if (!existing) return null;
    const nowIso = new Date().toISOString();
    this.db.prepare('DELETE FROM ai_messages WHERE conversation_id = ?').run(conversationId);
    this.db
      .prepare('UPDATE ai_conversations SET summary_text = NULL, updated_at = ? WHERE id = ?')
      .run(nowIso, conversationId);
    return this.getConversation(conversationId);
  }

  public appendMessage(input: {
    messageId?: string;
    conversationId: string;
    role: AIMessageRole;
    content: string;
    provider?: AIProviderId | null;
    model?: string | null;
    toolCalls?: AIMessageToolTrace[];
    references?: AIEvidenceReference[];
    metadata?: AIMessageMetadata;
  }): AIMessageRecord {
    const nowIso = new Date().toISOString();
    const id = input.messageId || `msg-${crypto.randomUUID()}`;
    const safeContent = redactSecretsInText(input.content);
    const toolCalls = input.toolCalls ?? [];
    const references = input.references ?? [];
    const metadata = input.metadata ?? {};

    this.db
      .prepare(
        `INSERT INTO ai_messages (
          id, conversation_id, role, content, provider, model, tool_calls_json, references_json, metadata_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.conversationId,
        normalizeRole(input.role),
        safeContent,
        input.provider ?? null,
        input.model ?? null,
        JSON.stringify(toolCalls),
        JSON.stringify(references),
        JSON.stringify(metadata),
        nowIso
      );

    this.db
      .prepare('UPDATE ai_conversations SET updated_at = ? WHERE id = ?')
      .run(nowIso, input.conversationId);

    return {
      messageId: id,
      conversationId: input.conversationId,
      role: normalizeRole(input.role),
      content: safeContent,
      provider: input.provider ?? null,
      model: input.model ?? null,
      toolCalls,
      references,
      metadata,
      timestamp: nowIso,
    };
  }

  public listMessages(conversationId: string, limit = 200): AIMessageRecord[] {
    const safeLimit = Math.max(1, Math.min(500, limit));
    const rows = this.db
      .prepare(
        `SELECT id, conversation_id, role, content, provider, model, tool_calls_json, references_json, metadata_json, created_at
         FROM ai_messages
         WHERE conversation_id = ?
         ORDER BY created_at ASC, rowid ASC
         LIMIT ?`
      )
      .all(conversationId, safeLimit) as Array<Record<string, unknown>>;

    return rows.map((row) => ({
      messageId: String(row.id),
      conversationId: String(row.conversation_id),
      role: normalizeRole(row.role),
      content: String(row.content || ''),
      provider: row.provider ? normalizeProvider(row.provider) : null,
      model: typeof row.model === 'string' && row.model ? row.model : null,
      toolCalls: safeParseJson<AIMessageToolTrace[]>(row.tool_calls_json, []),
      references: safeParseJson<AIEvidenceReference[]>(row.references_json, []),
      metadata: safeParseJson<AIMessageMetadata>(row.metadata_json, {}),
      timestamp: String(row.created_at),
    }));
  }

  public pruneRetention(policy?: AIRetentionPolicy): {
    deletedConversations: number;
    deletedMessages: number;
  } {
    const maxConversations = Math.max(5, policy?.maxConversations ?? 200);
    const maxMessagesPerConversation = Math.max(20, policy?.maxMessagesPerConversation ?? 200);
    const maxAgeDays = Math.max(1, policy?.maxAgeDays ?? 90);
    let deletedConversations = 0;
    let deletedMessages = 0;

    const cutoffIso = new Date(Date.now() - maxAgeDays * 86_400_000).toISOString();
    const ageRes = this.db
      .prepare('DELETE FROM ai_conversations WHERE updated_at < ?')
      .run(cutoffIso);
    deletedConversations += Number(ageRes.changes || 0);

    const overflowRows = this.db
      .prepare(
        `SELECT id FROM ai_conversations ORDER BY updated_at DESC LIMIT -1 OFFSET ?`
      )
      .all(maxConversations) as Array<{ id: string }>;
    for (const row of overflowRows) {
      const r = this.db.prepare('DELETE FROM ai_conversations WHERE id = ?').run(row.id);
      deletedConversations += Number(r.changes || 0);
    }

    const convRows = this.db.prepare('SELECT id FROM ai_conversations').all() as Array<{ id: string }>;
    for (const conv of convRows) {
      const msgOverflow = this.db
        .prepare(
          `SELECT id FROM ai_messages WHERE conversation_id = ? ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?`
        )
        .all(conv.id, maxMessagesPerConversation) as Array<{ id: string }>;
      for (const m of msgOverflow) {
        const r = this.db.prepare('DELETE FROM ai_messages WHERE id = ?').run(m.id);
        deletedMessages += Number(r.changes || 0);
      }
    }

    return { deletedConversations, deletedMessages };
  }

  private mapConversationRow(row: Record<string, unknown>): AIConversationRecord {
    return {
      conversationId: String(row.id),
      projectId: typeof row.project_id === 'string' && row.project_id ? row.project_id : null,
      softwareId: typeof row.software_id === 'string' && row.software_id ? row.software_id : null,
      runId: typeof row.run_id === 'string' && row.run_id ? row.run_id : null,
      findingId: typeof row.finding_id === 'string' && row.finding_id ? row.finding_id : null,
      provider: normalizeProvider(row.provider),
      model: String(row.model || ''),
      title: String(row.title || 'Nova Conversa WinHood'),
      status: normalizeStatus(row.status),
      summaryText: typeof row.summary_text === 'string' && row.summary_text ? row.summary_text : null,
      messageCount: typeof row.message_count === 'number' ? row.message_count : Number(row.message_count || 0),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }
}
