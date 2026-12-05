import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';
import { KeyManagementService } from '../security/KeyManagementService';
import type {
  FindingValidationLifecycleState,
  NormalizedFinding,
} from '../types/benchmark';
import { WINHOOD_SQLITE_SCHEMA_SQL } from './SqliteMigrationPlan';

export const WHDB_ENVELOPE_PREFIX = 'whdb:enc:v2:';

export function encryptSourceFilesEnvelopeMap(
  filesMap: Record<string, string> | undefined | null
): string {
  const safeMap = filesMap && typeof filesMap === 'object' ? filesMap : {};
  const rawJson = JSON.stringify(safeMap);
  const compressed = zlib.deflateSync(Buffer.from(rawJson, 'utf8'));
  const { keyId, keyBuffer } = KeyManagementService.getActiveVaultAesKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${WHDB_ENVELOPE_PREFIX}${keyId}:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('base64')}`;
}

export function decryptSourceFilesEnvelopeMap(
  envelopeOrMap: string | Record<string, string> | undefined | null,
  explicitKeyBuffer?: Buffer
): Record<string, string> {
  if (envelopeOrMap === undefined || envelopeOrMap === null || envelopeOrMap === '') {
    return {};
  }
  if (typeof envelopeOrMap === 'object' && !Array.isArray(envelopeOrMap)) {
    return envelopeOrMap;
  }
  if (typeof envelopeOrMap !== 'string') {
    throw new Error('DECRYPTION_FORMAT_INVALID: Formato de sourceFilesMap inválido.');
  }
  if (!envelopeOrMap.startsWith(WHDB_ENVELOPE_PREFIX)) {
    const parsed: unknown = JSON.parse(envelopeOrMap);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, string>)
      : {};
  }
  const parts = envelopeOrMap.slice(WHDB_ENVELOPE_PREFIX.length).split(':');
  if (parts.length !== 4) {
    throw new Error('DECRYPTION_FORMAT_INVALID: Envelope criptográfico whdb:enc:v2 malformado.');
  }
  const [keyId, ivHex, authTagHex, cipherBase64] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const ciphertext = Buffer.from(cipherBase64, 'base64');
  const keyBuffer =
    explicitKeyBuffer ||
    KeyManagementService.getVaultKeyBufferByKeyId(keyId) ||
    KeyManagementService.getActiveVaultAesKey().keyBuffer;
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuffer, iv);
  decipher.setAuthTag(authTag);
  const compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const inflated = zlib.inflateSync(compressed).toString('utf8');
  return JSON.parse(inflated) as Record<string, string>;
}

export interface IssueTriageDecisionRecord {
  projectId: string;
  fingerprint: string;
  lifecycleState: FindingValidationLifecycleState;
  validationStatus: FindingValidationLifecycleState;
  rationale: string;
  reviewedBy: string;
  reviewedAt: string;
  expiresAt: string | null;
  sourceRunId: string | null;
  ruleId: string | null;
}

export interface LegacyJsonMigrationReport {
  migrated: boolean;
  alreadyMigrated: boolean;
  sqliteDbPath: string;
  legacyJsonPath: string;
  migratedBackupPath: string | null;
  projectsImported: number;
  softwaresImported: number;
  runsImported: number;
  findingsImported: number;
  triageDecisionsImported: number;
  auditLogsImported: number;
}

export interface ProjectTriageEvaluationSnapshot {
  activeByFingerprint: Map<string, IssueTriageDecisionRecord>;
  expiredByFingerprint: Map<string, IssueTriageDecisionRecord>;
  all: IssueTriageDecisionRecord[];
}

const TRIAGED_EXEMPT_STATES = new Set<string>([
  'FALSE_POSITIVE',
  'FALSE_POSITIVE_REVIEWED',
  'ACCEPTED_RISK',
  'ACCEPTED',
  'WONT_FIX',
  'NOT_REPRODUCIBLE',
  'VERIFIED_RESOLVED',
]);

const WORKSPACE_KV_PLAIN_KEYS = [
  'profiles',
  'adapters',
  'toolsDb',
  'authorizedTargets',
  'telemetry',
  'customQualityGates',
] as const;

const WORKSPACE_KV_ENCRYPTED_KEYS = ['savedSonarProjects'] as const;

/**
 * Computes a deterministic, run-independent SHA-256 fingerprint for a finding
 * so triage decisions (FALSE_POSITIVE, ACCEPTED_RISK, WONT_FIX) persist across
 * consecutive benchmark runs of the same project.
 */
export function computeCanonicalFindingFingerprint(
  finding: Partial<NormalizedFinding> & {
    filePath?: string;
    lineNumber?: number;
    originalRuleId?: string;
    category?: string;
    cve?: string;
    cwe?: string;
    fingerprint?: string;
  }
): string {
  if (typeof finding.fingerprint === 'string' && finding.fingerprint.trim().length >= 16) {
    return finding.fingerprint.trim();
  }
  const normalizedPath = String(finding.filePath || 'unknown')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .trim()
    .toLowerCase();
  const lineNumber = Number.isFinite(finding.lineNumber) ? Number(finding.lineNumber) : 0;
  const ruleKey = String(finding.originalRuleId || 'rule')
    .trim()
    .toLowerCase();
  const cveKey = String(finding.cve || '')
    .trim()
    .toUpperCase();
  const cweKey = String(finding.cwe || '')
    .trim()
    .toUpperCase();
  const categoryKey = String(finding.category || 'CODE_QUALITY')
    .trim()
    .toUpperCase();
  const discriminator = cveKey || cweKey || `${categoryKey}:${ruleKey}`;
  const canonicalPayload = JSON.stringify({
    filePath: normalizedPath,
    lineNumber,
    ruleId: ruleKey,
    discriminator,
  });
  return crypto.createHash('sha256').update(canonicalPayload, 'utf8').digest('hex').slice(0, 32);
}

export function isTriagedExemptState(state: string | undefined | null): boolean {
  if (!state) return false;
  return TRIAGED_EXEMPT_STATES.has(state);
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw || typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function encryptSensitiveText(plainText: string | undefined | null): string | null {
  if (!plainText) return null;
  return encryptSourceFilesEnvelopeMap({ __val: plainText });
}

function decryptSensitiveText(envelope: string | undefined | null): string {
  if (!envelope) return '';
  try {
    const map = decryptSourceFilesEnvelopeMap(envelope);
    return typeof map.__val === 'string' ? map.__val : '';
  } catch {
    return '';
  }
}

export class SqliteDatabaseAdapter {
  public static readonly DEFAULT_SQLITE_FILENAME = 'winhood.sqlite';
  public static readonly MIGRATION_MARKER_KEY = 'legacy_json_migration_v1';

  private static readonly activeAdaptersByPath = new Map<string, SqliteDatabaseAdapter>();
  private static readonly inMemoryTriageCache = new Map<
    string,
    Map<string, IssueTriageDecisionRecord>
  >();

  public readonly sqliteDbPath: string;
  public readonly dataDir: string;
  private readonly db: DatabaseSync;
  private closed = false;

  public constructor(sqlitePathOrDataDir: string) {
    const resolved = path.resolve(sqlitePathOrDataDir);
    if (resolved.endsWith('.sqlite') || resolved.endsWith('.db')) {
      this.sqliteDbPath = resolved;
      this.dataDir = path.dirname(resolved);
    } else {
      this.dataDir = resolved;
      this.sqliteDbPath = path.join(resolved, SqliteDatabaseAdapter.DEFAULT_SQLITE_FILENAME);
    }

    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }

    this.db = new DatabaseSync(this.sqliteDbPath);
    this.initializeSchema();
    SqliteDatabaseAdapter.activeAdaptersByPath.set(this.sqliteDbPath, this);
  }

  public static getOrCreate(sqlitePathOrDataDir: string): SqliteDatabaseAdapter {
    const resolved = path.resolve(sqlitePathOrDataDir);
    const dbPath =
      resolved.endsWith('.sqlite') || resolved.endsWith('.db')
        ? resolved
        : path.join(resolved, SqliteDatabaseAdapter.DEFAULT_SQLITE_FILENAME);
    const existing = SqliteDatabaseAdapter.activeAdaptersByPath.get(dbPath);
    if (existing && !existing.isClosed()) {
      return existing;
    }
    return new SqliteDatabaseAdapter(dbPath);
  }

  public isClosed(): boolean {
    return this.closed;
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    SqliteDatabaseAdapter.activeAdaptersByPath.delete(this.sqliteDbPath);
    try {
      this.db.close();
    } catch {
      // ignore close errors
    }
  }

  private initializeSchema(): void {
    this.db.exec(WINHOOD_SQLITE_SCHEMA_SQL);
    this.ensureSchemaColumns();
    this.warmTriageCacheFromSqlite();
  }

  private ensureSchemaColumns(): void {
    const alterStatements = [
      'ALTER TABLE projects ADD COLUMN payload_json TEXT',
      'ALTER TABLE softwares ADD COLUMN payload_json TEXT',
      'ALTER TABLE benchmark_runs ADD COLUMN payload_json TEXT',
      'ALTER TABLE findings ADD COLUMN inherited_from_run_id TEXT',
      'ALTER TABLE findings ADD COLUMN payload_json TEXT',
      'ALTER TABLE audit_logs ADD COLUMN payload_json TEXT',
    ];
    for (const sql of alterStatements) {
      try {
        this.db.exec(sql);
      } catch {
        // Column already exists
      }
    }
  }

  private warmTriageCacheFromSqlite(): void {
    try {
      const stmt = this.db.prepare(`
        SELECT
          project_id,
          fingerprint,
          lifecycle_state,
          validation_status,
          rationale,
          reviewed_by,
          reviewed_at,
          expires_at,
          source_run_id,
          rule_id
        FROM issue_triage_decisions
      `);
      const rows = stmt.all() as Array<Record<string, unknown>>;
      for (const row of rows) {
        const record = this.mapRowToTriageDecision(row);
        SqliteDatabaseAdapter.cacheTriageDecisionInMemory(record);
      }
    } catch {
      // ignore if table not ready
    }
  }

  private static cacheTriageDecisionInMemory(record: IssueTriageDecisionRecord): void {
    let projectMap = SqliteDatabaseAdapter.inMemoryTriageCache.get(record.projectId);
    if (!projectMap) {
      projectMap = new Map<string, IssueTriageDecisionRecord>();
      SqliteDatabaseAdapter.inMemoryTriageCache.set(record.projectId, projectMap);
    }
    projectMap.set(record.fingerprint, record);
  }

  private mapRowToTriageDecision(row: Record<string, unknown>): IssueTriageDecisionRecord {
    const lifecycleState = String(
      row.lifecycle_state || 'VALIDATED'
    ) as FindingValidationLifecycleState;
    const validationStatus = String(
      row.validation_status || lifecycleState
    ) as FindingValidationLifecycleState;
    return {
      projectId: String(row.project_id || ''),
      fingerprint: String(row.fingerprint || ''),
      lifecycleState,
      validationStatus,
      rationale: String(row.rationale || ''),
      reviewedBy: String(row.reviewed_by || 'local-operator'),
      reviewedAt: String(row.reviewed_at || new Date().toISOString()),
      expiresAt: typeof row.expires_at === 'string' && row.expires_at ? row.expires_at : null,
      sourceRunId:
        typeof row.source_run_id === 'string' && row.source_run_id ? row.source_run_id : null,
      ruleId: typeof row.rule_id === 'string' && row.rule_id ? row.rule_id : null,
    };
  }

  public getJournalMode(): string {
    const row = this.db.prepare('PRAGMA journal_mode').get() as
      | { journal_mode?: string }
      | undefined;
    return String(row?.journal_mode || '').toLowerCase();
  }

  /**
   * Idempotent automatic migration from `winhood_persistent_db.json` to `winhood.sqlite`.
   * Preserves `winhood_persistent_db.json.migrated.bak` and encrypts sensitive fields at rest.
   */
  public migrateFromLegacyJsonIfNeeded(explicitLegacyJsonPath?: string): LegacyJsonMigrationReport {
    const legacyJsonPath = explicitLegacyJsonPath
      ? path.resolve(explicitLegacyJsonPath)
      : path.join(this.dataDir, 'winhood_persistent_db.json');
    const migratedBackupPath = `${legacyJsonPath}.migrated.bak`;

    const existingMarker = this.db
      .prepare('SELECT plain_json FROM workspace_kv_store WHERE key = ?')
      .get(SqliteDatabaseAdapter.MIGRATION_MARKER_KEY) as { plain_json?: string } | undefined;

    if (existingMarker?.plain_json) {
      if (fs.existsSync(legacyJsonPath) && !fs.existsSync(migratedBackupPath)) {
        fs.copyFileSync(legacyJsonPath, migratedBackupPath);
        try {
          fs.chmodSync(migratedBackupPath, 0o600);
        } catch {
          // ignore on Windows
        }
      }
      return {
        migrated: false,
        alreadyMigrated: true,
        sqliteDbPath: this.sqliteDbPath,
        legacyJsonPath,
        migratedBackupPath: fs.existsSync(migratedBackupPath) ? migratedBackupPath : null,
        projectsImported: 0,
        softwaresImported: 0,
        runsImported: 0,
        findingsImported: 0,
        triageDecisionsImported: 0,
        auditLogsImported: 0,
      };
    }

    if (!fs.existsSync(legacyJsonPath)) {
      return {
        migrated: false,
        alreadyMigrated: false,
        sqliteDbPath: this.sqliteDbPath,
        legacyJsonPath,
        migratedBackupPath: null,
        projectsImported: 0,
        softwaresImported: 0,
        runsImported: 0,
        findingsImported: 0,
        triageDecisionsImported: 0,
        auditLogsImported: 0,
      };
    }

    let legacyData: Record<string, unknown> | null = null;
    try {
      const rawJson = fs.readFileSync(legacyJsonPath, 'utf8');
      const parsed: unknown = JSON.parse(rawJson);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        legacyData = parsed as Record<string, unknown>;
      }
    } catch {
      try {
        const bakRaw = fs.readFileSync(`${legacyJsonPath}.bak`, 'utf8');
        const parsedBak: unknown = JSON.parse(bakRaw);
        if (parsedBak && typeof parsedBak === 'object' && !Array.isArray(parsedBak)) {
          legacyData = parsedBak as Record<string, unknown>;
        }
      } catch {
        legacyData = null;
      }
    }
    if (!legacyData) {
      return {
        migrated: false,
        alreadyMigrated: false,
        sqliteDbPath: this.sqliteDbPath,
        legacyJsonPath,
        migratedBackupPath: null,
        projectsImported: 0,
        softwaresImported: 0,
        runsImported: 0,
        findingsImported: 0,
        triageDecisionsImported: 0,
        auditLogsImported: 0,
      };
    }

    const counts = this.saveFullWorkspaceState(legacyData, {
      recordMigrationMarker: true,
      legacyJsonPath,
    });

    fs.copyFileSync(legacyJsonPath, migratedBackupPath);
    try {
      fs.chmodSync(migratedBackupPath, 0o600);
    } catch {
      // ignore chmod on Windows
    }

    return {
      migrated: true,
      alreadyMigrated: false,
      sqliteDbPath: this.sqliteDbPath,
      legacyJsonPath,
      migratedBackupPath,
      ...counts,
    };
  }

  public upsertTriageDecision(
    input: Omit<IssueTriageDecisionRecord, 'reviewedAt' | 'expiresAt' | 'sourceRunId' | 'ruleId'> & {
      reviewedAt?: string;
      expiresAt?: string | null;
      sourceRunId?: string | null;
      ruleId?: string | null;
    }
  ): IssueTriageDecisionRecord {
    const record: IssueTriageDecisionRecord = {
      projectId: input.projectId,
      fingerprint: input.fingerprint,
      lifecycleState: input.lifecycleState,
      validationStatus: input.validationStatus || input.lifecycleState,
      rationale: input.rationale || '',
      reviewedBy: input.reviewedBy || 'local-operator',
      reviewedAt: input.reviewedAt || new Date().toISOString(),
      expiresAt: input.expiresAt ?? null,
      sourceRunId: input.sourceRunId ?? null,
      ruleId: input.ruleId ?? null,
    };

    const stmt = this.db.prepare(`
      INSERT INTO issue_triage_decisions (
        project_id,
        fingerprint,
        lifecycle_state,
        validation_status,
        rationale,
        reviewed_by,
        reviewed_at,
        expires_at,
        source_run_id,
        rule_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(project_id, fingerprint) DO UPDATE SET
        lifecycle_state = excluded.lifecycle_state,
        validation_status = excluded.validation_status,
        rationale = excluded.rationale,
        reviewed_by = excluded.reviewed_by,
        reviewed_at = excluded.reviewed_at,
        expires_at = excluded.expires_at,
        source_run_id = excluded.source_run_id,
        rule_id = excluded.rule_id
    `);

    stmt.run(
      record.projectId,
      record.fingerprint,
      record.lifecycleState,
      record.validationStatus,
      record.rationale,
      record.reviewedBy,
      record.reviewedAt,
      record.expiresAt,
      record.sourceRunId,
      record.ruleId
    );

    SqliteDatabaseAdapter.cacheTriageDecisionInMemory(record);
    return record;
  }

  public listTriageDecisionsForProject(projectId: string): IssueTriageDecisionRecord[] {
    if (!projectId) return [];
    const stmt = this.db.prepare(`
      SELECT
        project_id,
        fingerprint,
        lifecycle_state,
        validation_status,
        rationale,
        reviewed_by,
        reviewed_at,
        expires_at,
        source_run_id,
        rule_id
      FROM issue_triage_decisions
      WHERE project_id = ?
      ORDER BY reviewed_at DESC
    `);
    const rows = stmt.all(projectId) as Array<Record<string, unknown>>;
    const results = rows.map((row) => this.mapRowToTriageDecision(row));
    for (const item of results) {
      SqliteDatabaseAdapter.cacheTriageDecisionInMemory(item);
    }
    return results;
  }

  public evaluateTriageDecisionsForProject(
    projectId: string,
    referenceTimestampIso?: string
  ): ProjectTriageEvaluationSnapshot {
    const decisions = this.listTriageDecisionsForProject(projectId);
    return SqliteDatabaseAdapter.classifyTriageDecisions(decisions, referenceTimestampIso);
  }

  public static classifyTriageDecisions(
    decisions: IssueTriageDecisionRecord[],
    referenceTimestampIso?: string
  ): ProjectTriageEvaluationSnapshot {
    const nowMs = referenceTimestampIso ? Date.parse(referenceTimestampIso) : Date.now();
    const effectiveNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
    const activeByFingerprint = new Map<string, IssueTriageDecisionRecord>();
    const expiredByFingerprint = new Map<string, IssueTriageDecisionRecord>();

    for (const dec of decisions) {
      if (!dec.fingerprint) continue;
      if (dec.expiresAt) {
        const expMs = Date.parse(dec.expiresAt);
        if (Number.isFinite(expMs) && expMs < effectiveNowMs) {
          expiredByFingerprint.set(dec.fingerprint, dec);
          continue;
        }
      }
      activeByFingerprint.set(dec.fingerprint, dec);
    }

    return {
      activeByFingerprint,
      expiredByFingerprint,
      all: decisions,
    };
  }

  /**
   * Resolves all triage decisions for `projectId` across active SQLite adapters
   * and the in-memory triage index. Used by `benchmarkOrchestrator` before
   * scoring and QualityGateEngine evaluation.
   */
  public static resolveProjectTriageDecisions(
    projectId: string,
    referenceTimestampIso?: string,
    explicitDataDir?: string
  ): ProjectTriageEvaluationSnapshot {
    if (!projectId) {
      return {
        activeByFingerprint: new Map(),
        expiredByFingerprint: new Map(),
        all: [],
      };
    }

    const mergedByFingerprint = new Map<string, IssueTriageDecisionRecord>();

    const cachedMap = SqliteDatabaseAdapter.inMemoryTriageCache.get(projectId);
    if (cachedMap) {
      for (const [fp, rec] of cachedMap.entries()) {
        mergedByFingerprint.set(fp, rec);
      }
    }

    if (explicitDataDir) {
      try {
        const adapter = SqliteDatabaseAdapter.getOrCreate(explicitDataDir);
        for (const rec of adapter.listTriageDecisionsForProject(projectId)) {
          mergedByFingerprint.set(rec.fingerprint, rec);
        }
      } catch {
        // ignore if explicit dir cannot be opened
      }
    }

    for (const adapter of SqliteDatabaseAdapter.activeAdaptersByPath.values()) {
      if (adapter.isClosed()) continue;
      try {
        for (const rec of adapter.listTriageDecisionsForProject(projectId)) {
          mergedByFingerprint.set(rec.fingerprint, rec);
        }
      } catch {
        // ignore closed adapter errors
      }
    }

    return SqliteDatabaseAdapter.classifyTriageDecisions(
      Array.from(mergedByFingerprint.values()),
      referenceTimestampIso
    );
  }

  public static clearInMemoryTriageCacheForProject(projectId?: string): void {
    if (projectId) {
      SqliteDatabaseAdapter.inMemoryTriageCache.delete(projectId);
    } else {
      SqliteDatabaseAdapter.inMemoryTriageCache.clear();
    }
  }

  private persistProjectsTx(
    projects: Array<Record<string, unknown>>,
    projectIdsSet: Set<string>,
    nowIso: string
  ): number {
    const insertProjectStmt = this.db.prepare(`
      INSERT INTO projects (
        id, name, category, objective, default_quality_gate_id, payload_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    let count = 0;
    for (const proj of projects) {
      if (!proj || typeof proj !== 'object') continue;
      const id = String(proj.id || `proj-${count + 1}`);
      projectIdsSet.add(id);
      insertProjectStmt.run(
        id,
        String(proj.name || 'Projeto Sem Nome'),
        proj.category ? String(proj.category) : null,
        proj.objective ? String(proj.objective) : null,
        proj.defaultQualityGateId ? String(proj.defaultQualityGateId) : null,
        JSON.stringify(proj),
        String(proj.createdAt || nowIso),
        String(proj.updatedAt || proj.createdAt || nowIso)
      );
      count += 1;
    }
    return count;
  }

  private ensureFallbackProjectTx(
    projectId: string,
    projectIdsSet: Set<string>,
    nowIso: string
  ): string {
    const effectiveId = projectId || 'proj-default';
    if (!projectIdsSet.has(effectiveId)) {
      projectIdsSet.add(effectiveId);
      this.db
        .prepare(`
          INSERT INTO projects (
            id, name, category, objective, default_quality_gate_id, payload_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          effectiveId,
          effectiveId,
          null,
          null,
          null,
          JSON.stringify({
            id: effectiveId,
            name: effectiveId,
            objective: '',
            description: '',
            owner: 'local-operator',
            createdAt: nowIso,
            updatedAt: nowIso,
            history: [],
            __syntheticPlaceholder: true,
          }),
          nowIso,
          nowIso
        );
    }
    return effectiveId;
  }

  private persistSoftwaresTx(
    softwares: Array<Record<string, unknown>>,
    projectIdsSet: Set<string>,
    keyId: string,
    nowIso: string
  ): number {
    const insertSoftwareStmt = this.db.prepare(`
      INSERT INTO softwares (
        id, project_id, name, version, encrypted_source_envelope, encryption_key_id, payload_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    let count = 0;
    for (const sw of softwares) {
      if (!sw || typeof sw !== 'object') continue;
      const id = String(sw.id || `sw-${count + 1}`);
      const projectId = this.ensureFallbackProjectTx(
        String(sw.projectId || 'proj-default'),
        projectIdsSet,
        nowIso
      );

      const rawMap = sw.sourceFilesContent;
      const hasInMemoryMap =
        rawMap &&
        typeof rawMap === 'object' &&
        !Array.isArray(rawMap) &&
        Object.keys(rawMap as Record<string, string>).length > 0;
      const existingEnvelope =
        typeof sw.encryptedSourceFilesEnvelope === 'string'
          ? sw.encryptedSourceFilesEnvelope
          : '';
      const inMemoryFiles: Record<string, string> = hasInMemoryMap
        ? (rawMap as Record<string, string>)
        : existingEnvelope
          ? decryptSourceFilesEnvelopeMap(existingEnvelope)
          : {};

      const encryptedEnvelope =
        existingEnvelope.startsWith(WHDB_ENVELOPE_PREFIX) && !hasInMemoryMap
          ? existingEnvelope
          : encryptSourceFilesEnvelopeMap(inMemoryFiles);

      const sanitizedSwPayload = {
        ...sw,
        sourceFilesContent: {},
        encryptedSourceFilesEnvelope: encryptedEnvelope,
        sourceFilesEncryptedAtRest: true,
        sourceFilesEncryptionKeyId: keyId,
      };

      insertSoftwareStmt.run(
        id,
        projectId,
        String(sw.name || 'Software'),
        sw.version ? String(sw.version) : null,
        encryptedEnvelope,
        keyId,
        JSON.stringify(sanitizedSwPayload),
        String(sw.createdAt || sw.releaseDate || nowIso)
      );
      count += 1;
    }
    return count;
  }

  private persistMigratedTriageFromFinding(
    rawFinding: Record<string, unknown>,
    projectId: string,
    fingerprint: string,
    triageStatus: FindingValidationLifecycleState,
    inheritedFromRunId: string | null,
    runId: string,
    nowIso: string
  ): void {
    const retestHistory = Array.isArray(rawFinding.retestHistory)
      ? (rawFinding.retestHistory as Array<Record<string, unknown>>)
      : [];
    const lastHistory =
      retestHistory.length > 0 ? retestHistory[retestHistory.length - 1] : undefined;
    this.upsertTriageDecision({
      projectId,
      fingerprint,
      lifecycleState: triageStatus,
      validationStatus:
        (rawFinding.validationStatus as FindingValidationLifecycleState) || triageStatus,
      rationale: String(lastHistory?.notes || 'Migrated triage decision'),
      reviewedBy: String(lastHistory?.actor || 'local-operator'),
      reviewedAt: String(lastHistory?.timestamp || rawFinding.collectedAt || nowIso),
      expiresAt: typeof rawFinding.triageExpiresAt === 'string' ? rawFinding.triageExpiresAt : null,
      sourceRunId: inheritedFromRunId || runId,
      ruleId: String(rawFinding.originalRuleId || 'rule'),
    });
  }

  private persistSingleFindingTx(
    insertFindingStmt: ReturnType<DatabaseSync['prepare']>,
    rawFinding: Record<string, unknown>,
    runId: string,
    projectId: string,
    findingIndex: number,
    fallbackCreatedAt: string,
    nowIso: string
  ): { triageImported: number } {
    const findingId = String(rawFinding.id || `${runId}-fnd-${findingIndex}`);
    const fingerprint = computeCanonicalFindingFingerprint(
      rawFinding as Partial<NormalizedFinding>
    );
    const encryptedSnippet = encryptSensitiveText(
      typeof rawFinding.snippet === 'string' ? rawFinding.snippet : ''
    );
    const triageStatus = String(
      rawFinding.lifecycleState || rawFinding.validationStatus || 'OPEN'
    ) as FindingValidationLifecycleState;
    const inheritedFromRunId =
      typeof rawFinding.inheritedFromRunId === 'string' ? rawFinding.inheritedFromRunId : null;

    insertFindingStmt.run(
      findingId,
      runId,
      projectId,
      fingerprint,
      String(rawFinding.originalRuleId || 'rule'),
      rawFinding.cwe ? String(rawFinding.cwe) : null,
      String(rawFinding.category || 'CODE_QUALITY'),
      String(rawFinding.severity || 'MEDIUM'),
      String(rawFinding.filePath || 'unknown'),
      Number(rawFinding.lineNumber || 0),
      rawFinding.isNewCode === false ? 0 : 1,
      triageStatus,
      encryptedSnippet,
      inheritedFromRunId,
      JSON.stringify({ ...rawFinding, fingerprint, snippet: '[ENCRYPTED_AT_REST]' }),
      String(rawFinding.collectedAt || fallbackCreatedAt)
    );

    if (!isTriagedExemptState(triageStatus)) {
      return { triageImported: 0 };
    }

    this.persistMigratedTriageFromFinding(
      rawFinding,
      projectId,
      fingerprint,
      triageStatus,
      inheritedFromRunId,
      runId,
      nowIso
    );
    return { triageImported: 1 };
  }

  private persistRunsAndFindingsTx(
    runs: Array<Record<string, unknown>>,
    projectIdsSet: Set<string>,
    nowIso: string
  ): { runsImported: number; findingsImported: number; triageDecisionsImported: number } {
    const insertRunStmt = this.db.prepare(`
      INSERT INTO benchmark_runs (
        id, project_id, branch_name, commit_sha, status, quality_gate_passed, new_code_gate_passed,
        signed_manifest_json, payload_json, started_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertFindingStmt = this.db.prepare(`
      INSERT OR REPLACE INTO findings (
        id, run_id, project_id, fingerprint, rule_id, cwe_id, category, severity,
        file_path, line_number, is_new_code, triage_status, encrypted_snippet,
        inherited_from_run_id, payload_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    let runsImported = 0;
    let findingsImported = 0;
    let triageDecisionsImported = 0;

    for (const run of runs) {
      if (!run || typeof run !== 'object') continue;
      const runId = String(run.id || `run-${runsImported + 1}`);
      const projectId = this.ensureFallbackProjectTx(
        String(run.projectId || 'proj-default'),
        projectIdsSet,
        nowIso
      );
      const runFindings = Array.isArray(run.findings)
        ? (run.findings as Array<Record<string, unknown>>)
        : [];
      const scoreCards = Array.isArray(run.scoreCards)
        ? (run.scoreCards as Array<Record<string, unknown>>)
        : [];
      const qgPassed =
        scoreCards.length > 0 &&
        scoreCards.every(
          (sc) => sc?.qualityGateStatus === 'PASSED' || sc?.qualityGateStatus === 'WARN'
        )
          ? 1
          : 0;

      insertRunStmt.run(
        runId,
        projectId,
        run.branchName ? String(run.branchName) : 'main',
        run.commitSha ? String(run.commitSha) : null,
        String(run.status || 'COMPLETED'),
        qgPassed,
        null,
        run.signedManifest ? JSON.stringify(run.signedManifest) : null,
        JSON.stringify({ ...run, findings: [] }),
        String(run.startedAt || nowIso),
        run.completedAt ? String(run.completedAt) : null
      );
      runsImported += 1;

      for (const rawFinding of runFindings) {
        if (!rawFinding || typeof rawFinding !== 'object') continue;
        findingsImported += 1;
        const { triageImported } = this.persistSingleFindingTx(
          insertFindingStmt,
          rawFinding,
          runId,
          projectId,
          findingsImported,
          String(run.startedAt || nowIso),
          nowIso
        );
        triageDecisionsImported += triageImported;
      }
    }

    return { runsImported, findingsImported, triageDecisionsImported };
  }

  private pickFirstString(
    record: Record<string, unknown>,
    keys: string[],
    fallback = ''
  ): string {
    for (const k of keys) {
      const val = record[k];
      if (typeof val === 'string' && val.length > 0) return val;
    }
    return fallback;
  }

  private normalizeExplicitTriageDecisionRow(
    rawDecision: Record<string, unknown>,
    nowIso: string
  ): IssueTriageDecisionRecord | null {
    const projectId = this.pickFirstString(rawDecision, ['projectId', 'project_id']);
    const fingerprint = this.pickFirstString(rawDecision, ['fingerprint']);
    if (!projectId || !fingerprint) return null;
    const lifecycleState = this.pickFirstString(
      rawDecision,
      ['lifecycleState', 'lifecycle_state'],
      'FALSE_POSITIVE'
    ) as FindingValidationLifecycleState;
    const validationStatus = this.pickFirstString(
      rawDecision,
      ['validationStatus', 'validation_status'],
      lifecycleState
    ) as FindingValidationLifecycleState;
    const expiresAt = this.pickFirstString(rawDecision, ['expiresAt', 'expires_at']);
    const sourceRunId = this.pickFirstString(rawDecision, ['sourceRunId', 'source_run_id']);
    const ruleId = this.pickFirstString(rawDecision, ['ruleId', 'rule_id']);
    return {
      projectId,
      fingerprint,
      lifecycleState,
      validationStatus,
      rationale: this.pickFirstString(rawDecision, ['rationale']),
      reviewedBy: this.pickFirstString(
        rawDecision,
        ['reviewedBy', 'reviewed_by'],
        'local-operator'
      ),
      reviewedAt: this.pickFirstString(rawDecision, ['reviewedAt', 'reviewed_at'], nowIso),
      expiresAt: expiresAt || null,
      sourceRunId: sourceRunId || null,
      ruleId: ruleId || null,
    };
  }

  private persistExplicitTriageDecisionsTx(
    explicitTriageDecisions: Array<Record<string, unknown>>,
    nowIso: string
  ): number {
    let count = 0;
    for (const rawDecision of explicitTriageDecisions) {
      if (!rawDecision || typeof rawDecision !== 'object') continue;
      const normalized = this.normalizeExplicitTriageDecisionRow(rawDecision, nowIso);
      if (!normalized) continue;
      this.upsertTriageDecision(normalized);
      count += 1;
    }
    return count;
  }

  private persistAuditLogsAndKvTx(
    state: Record<string, unknown>,
    auditLogs: Array<Record<string, unknown>>,
    nowIso: string,
    migrationMeta?: Record<string, unknown>
  ): number {
    const insertAuditStmt = this.db.prepare(`
      INSERT INTO audit_logs (
        timestamp, action, domain, actor_id, target, details, payload_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    let auditLogsImported = 0;
    for (const log of auditLogs) {
      if (!log || typeof log !== 'object') continue;
      insertAuditStmt.run(
        String(log.timestamp || nowIso),
        String(log.action || 'EVENT'),
        String(log.domain || 'SYSTEM'),
        log.actor ? String(log.actor) : null,
        log.projectId ? String(log.projectId) : null,
        log.details ? String(log.details) : null,
        JSON.stringify(log)
      );
      auditLogsImported += 1;
    }

    const upsertKvStmt = this.db.prepare(`
      INSERT INTO workspace_kv_store (key, encrypted_envelope, plain_json, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET
        encrypted_envelope = excluded.encrypted_envelope,
        plain_json = excluded.plain_json,
        updated_at = excluded.updated_at
    `);

    for (const key of WORKSPACE_KV_PLAIN_KEYS) {
      if (state[key] !== undefined) {
        upsertKvStmt.run(key, null, JSON.stringify(state[key]), nowIso);
      }
    }

    for (const key of WORKSPACE_KV_ENCRYPTED_KEYS) {
      if (state[key] !== undefined) {
        const encrypted = encryptSensitiveText(JSON.stringify(state[key]));
        upsertKvStmt.run(key, encrypted, null, nowIso);
      }
    }

    if (migrationMeta) {
      upsertKvStmt.run(
        SqliteDatabaseAdapter.MIGRATION_MARKER_KEY,
        null,
        JSON.stringify(migrationMeta),
        nowIso
      );
    }

    return auditLogsImported;
  }

  /**
   * Saves the full workspace state atomically inside a SQLite WAL transaction,
   * encrypting source code envelopes, finding snippets, and sensitive KV entries via KMS.
   */
  public saveFullWorkspaceState(
    state: Record<string, unknown>,
    options?: { recordMigrationMarker?: boolean; legacyJsonPath?: string }
  ): {
    projectsImported: number;
    softwaresImported: number;
    runsImported: number;
    findingsImported: number;
    triageDecisionsImported: number;
    auditLogsImported: number;
  } {
    const projects = Array.isArray(state.projects)
      ? (state.projects as Array<Record<string, unknown>>)
      : [];
    const softwares = Array.isArray(state.softwares)
      ? (state.softwares as Array<Record<string, unknown>>)
      : [];
    const runs = Array.isArray(state.runs) ? (state.runs as Array<Record<string, unknown>>) : [];
    const auditLogs = Array.isArray(state.auditLogs)
      ? (state.auditLogs as Array<Record<string, unknown>>)
      : [];
    const explicitTriageDecisions = Array.isArray(state.triageDecisions)
      ? (state.triageDecisions as Array<Record<string, unknown>>)
      : [];

    const { keyId } = KeyManagementService.getActiveVaultAesKey();
    const nowIso = new Date().toISOString();
    const projectIdsSet = new Set<string>();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.exec('DELETE FROM findings');
      this.db.exec('DELETE FROM benchmark_runs');
      this.db.exec('DELETE FROM softwares');
      this.db.exec('DELETE FROM projects');
      this.db.exec('DELETE FROM audit_logs');

      const projectsImported = this.persistProjectsTx(projects, projectIdsSet, nowIso);
      const softwaresImported = this.persistSoftwaresTx(softwares, projectIdsSet, keyId, nowIso);
      const runResult = this.persistRunsAndFindingsTx(runs, projectIdsSet, nowIso);
      const runsImported = runResult.runsImported;
      const findingsImported = runResult.findingsImported;
      const triageDecisionsImported =
        runResult.triageDecisionsImported +
        this.persistExplicitTriageDecisionsTx(explicitTriageDecisions, nowIso);

      const auditLogsImported = this.persistAuditLogsAndKvTx(
        state,
        auditLogs,
        nowIso,
        options?.recordMigrationMarker
          ? {
              migratedAt: nowIso,
              legacyJsonPath: options.legacyJsonPath || null,
              projectsImported,
              softwaresImported,
              runsImported,
              findingsImported,
              triageDecisionsImported,
              auditLogsImported: auditLogs.length,
            }
          : undefined
      );

      this.db.exec('COMMIT');
      return {
        projectsImported,
        softwaresImported,
        runsImported,
        findingsImported,
        triageDecisionsImported,
        auditLogsImported,
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  private hydrateSoftwaresFromRows(
    softwareRows: Array<Record<string, unknown>>
  ): Array<Record<string, unknown>> {
    const softwares: Array<Record<string, unknown>> = [];
    for (const row of softwareRows) {
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: row.id,
        projectId: row.project_id,
        name: row.name,
        version: row.version || '1.0.0',
      });
      const envelope =
        typeof row.encrypted_source_envelope === 'string' && row.encrypted_source_envelope
          ? row.encrypted_source_envelope
          : typeof parsed.encryptedSourceFilesEnvelope === 'string'
            ? parsed.encryptedSourceFilesEnvelope
            : '';
      const decryptedFiles = envelope
        ? decryptSourceFilesEnvelopeMap(envelope)
        : {};
      softwares.push({
        ...parsed,
        sourceFilesContent: decryptedFiles,
        encryptedSourceFilesEnvelope: envelope || undefined,
        sourceFilesEncryptedAtRest: true,
        sourceFilesEncryptionKeyId:
          typeof row.encryption_key_id === 'string' ? row.encryption_key_id : undefined,
      });
    }
    return softwares;
  }

  private hydrateFindingsByRunIdFromRows(
    findingRows: Array<Record<string, unknown>>
  ): Map<string, Array<Record<string, unknown>>> {
    const findingsByRunId = new Map<string, Array<Record<string, unknown>>>();
    for (const row of findingRows) {
      const runId = String(row.run_id || '');
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: row.id,
        runId,
      });
      const decryptedSnippet = decryptSensitiveText(
        typeof row.encrypted_snippet === 'string' ? row.encrypted_snippet : null
      );
      const triageStatus = String(row.triage_status || parsed.validationStatus || 'VALIDATED');
      const hydratedFinding: Record<string, unknown> = {
        ...parsed,
        fingerprint: String(row.fingerprint || parsed.fingerprint || ''),
        snippet:
          decryptedSnippet ||
          (parsed.snippet !== '[ENCRYPTED_AT_REST]' ? String(parsed.snippet || '') : ''),
        validationStatus: parsed.validationStatus || triageStatus,
        ...(parsed.lifecycleState || isTriagedExemptState(triageStatus)
          ? { lifecycleState: parsed.lifecycleState || triageStatus }
          : {}),
        ...(typeof row.inherited_from_run_id === 'string' && row.inherited_from_run_id
          ? { inheritedFromRunId: row.inherited_from_run_id }
          : {}),
      };
      let list = findingsByRunId.get(runId);
      if (!list) {
        list = [];
        findingsByRunId.set(runId, list);
      }
      list.push(hydratedFinding);
    }
    return findingsByRunId;
  }

  private hydrateProjectsFromRows(
    projectRows: Array<Record<string, unknown>>
  ): Array<Record<string, unknown>> {
    const projects: Array<Record<string, unknown>> = [];
    for (const row of projectRows) {
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: row.id,
        name: row.name,
        category: row.category || undefined,
        objective: row.objective || '',
        description: '',
        owner: 'local-operator',
        defaultQualityGateId: row.default_quality_gate_id || undefined,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        history: [],
      });
      if (parsed.__syntheticPlaceholder) continue;
      projects.push(parsed);
    }
    return projects;
  }

  /**
   * Loads and decrypts the full workspace state from `winhood.sqlite`.
   * Returns `null` if the database has no persisted state yet.
   */
  public loadFullWorkspaceState<T = Record<string, unknown>>(): T | null {
    const projectRows = this.db
      .prepare('SELECT id, name, category, objective, default_quality_gate_id, payload_json, created_at, updated_at FROM projects ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;

    const softwareRows = this.db
      .prepare('SELECT id, project_id, name, version, encrypted_source_envelope, encryption_key_id, payload_json, created_at FROM softwares ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;

    const runRows = this.db
      .prepare('SELECT id, project_id, status, signed_manifest_json, payload_json, started_at, completed_at FROM benchmark_runs ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;

    const kvRows = this.db
      .prepare('SELECT key, encrypted_envelope, plain_json FROM workspace_kv_store')
      .all() as Array<Record<string, unknown>>;

    if (
      projectRows.length === 0 &&
      softwareRows.length === 0 &&
      runRows.length === 0 &&
      kvRows.length === 0
    ) {
      return null;
    }

    const projects = this.hydrateProjectsFromRows(projectRows);
    const softwares = this.hydrateSoftwaresFromRows(softwareRows);

    const findingRows = this.db
      .prepare('SELECT id, run_id, project_id, fingerprint, triage_status, encrypted_snippet, inherited_from_run_id, payload_json FROM findings ORDER BY rowid ASC')
      .all() as Array<Record<string, unknown>>;
    const findingsByRunId = this.hydrateFindingsByRunIdFromRows(findingRows);

    const runs: Array<Record<string, unknown>> = [];
    for (const row of runRows) {
      const runId = String(row.id || '');
      const parsed = safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: runId,
        projectId: row.project_id,
        status: row.status,
        startedAt: row.started_at,
        completedAt: row.completed_at,
      });
      runs.push({
        ...parsed,
        findings: findingsByRunId.get(runId) || [],
      });
    }

    const auditRows = this.db
      .prepare('SELECT timestamp, action, domain, actor_id, target, details, payload_json FROM audit_logs ORDER BY id ASC')
      .all() as Array<Record<string, unknown>>;

    const auditLogs: Array<Record<string, unknown>> = auditRows.map((row, idx) =>
      safeJsonParse<Record<string, unknown>>(String(row.payload_json || ''), {
        id: `aud-${idx + 1}`,
        timestamp: row.timestamp,
        actor: row.actor_id || 'system',
        action: row.action,
        domain: row.domain,
        projectId: row.target || undefined,
        details: row.details || '',
      })
    );

    const state: Record<string, unknown> = {
      projects,
      softwares,
      runs,
      auditLogs,
    };

    for (const kv of kvRows) {
      const key = String(kv.key || '');
      if (!key || key === SqliteDatabaseAdapter.MIGRATION_MARKER_KEY) continue;
      if (typeof kv.encrypted_envelope === 'string' && kv.encrypted_envelope) {
        const plain = decryptSensitiveText(kv.encrypted_envelope);
        state[key] = safeJsonParse(plain, []);
      } else if (typeof kv.plain_json === 'string' && kv.plain_json) {
        state[key] = safeJsonParse(kv.plain_json, null);
      }
    }

    return state as unknown as T;
  }
}
