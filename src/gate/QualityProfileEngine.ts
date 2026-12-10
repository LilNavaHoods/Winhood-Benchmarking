import crypto from 'node:crypto';
import type {
  RuleDefinition,
  SoftwareQuality,
  SoftwareQualitySeverity,
  SupportedAstLanguage,
} from '../analyzers/types';

export type BuiltinQualityProfileId =
  | 'winhood-core'
  | 'winhood-extended'
  | 'winhood-forensic'
  | 'winhood-ai-code';

export type QualitySeverityThresholdMap = Partial<
  Record<SoftwareQuality, SoftwareQualitySeverity>
>;

export interface QualityProfileDefinition {
  profileId: string;
  name: string;
  version: string;
  description: string;
  parentProfileId?: string | null;
  builtin?: boolean;
  qualityThresholds: QualitySeverityThresholdMap;
  includeSecurityHotspots: boolean;
  includeArchitecturalAudit?: boolean;
  activateAllRules?: boolean;
  requiredStandards?: string[];
  requiredTags?: string[];
  includedRuleIds?: string[];
  excludedRuleIds?: string[];
}

export interface ExportedQualityProfileEnvelope {
  schemaVersion: '1.0.0';
  format: 'WINHOOD_QUALITY_PROFILE_JSON';
  exportedAt: string;
  profile: QualityProfileDefinition;
  checksumSha256: string;
}

const SEVERITY_RANK: Record<SoftwareQualitySeverity, number> = {
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  BLOCKER: 5,
};

const VALID_SOFTWARE_QUALITIES = new Set<SoftwareQuality>([
  'SECURITY',
  'RELIABILITY',
  'MAINTAINABILITY',
]);

const VALID_SEVERITIES = new Set<SoftwareQualitySeverity>([
  'BLOCKER',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
]);

const ALLOWED_PROFILE_KEYS = new Set<string>([
  'profileId',
  'name',
  'version',
  'description',
  'parentProfileId',
  'builtin',
  'qualityThresholds',
  'includeSecurityHotspots',
  'includeArchitecturalAudit',
  'activateAllRules',
  'requiredStandards',
  'requiredTags',
  'includedRuleIds',
  'excludedRuleIds',
]);

export const BUILTIN_QUALITY_PROFILES: QualityProfileDefinition[] = [
  {
    profileId: 'winhood-core',
    name: 'WinHood Core (Balanced MQR)',
    version: '1.0.0',
    description:
      'Perfil padrão equilibrado MQR: ativa Security >= INFO, Reliability >= MEDIUM e Maintainability >= BLOCKER para minimizar ruído operacional.',
    parentProfileId: null,
    builtin: true,
    qualityThresholds: {
      SECURITY: 'INFO',
      RELIABILITY: 'MEDIUM',
      MAINTAINABILITY: 'BLOCKER',
    },
    includeSecurityHotspots: false,
    includeArchitecturalAudit: false,
    activateAllRules: false,
    requiredStandards: [],
    requiredTags: [],
    includedRuleIds: [],
    excludedRuleIds: [],
  },
  {
    profileId: 'winhood-extended',
    name: 'WinHood Extended (Engineering Rigor)',
    version: '1.0.0',
    description:
      'Herda de winhood-core e expande a cobertura de qualidade ativando Reliability >= LOW e Maintainability >= MEDIUM.',
    parentProfileId: 'winhood-core',
    builtin: true,
    qualityThresholds: {
      RELIABILITY: 'LOW',
      MAINTAINABILITY: 'MEDIUM',
    },
    includeSecurityHotspots: false,
    includeArchitecturalAudit: true,
    activateAllRules: false,
    requiredStandards: [],
    requiredTags: [],
    includedRuleIds: [],
    excludedRuleIds: [],
  },
  {
    profileId: 'winhood-forensic',
    name: 'WinHood Forensic (Maximum Audit Rigor)',
    version: '1.0.0',
    description:
      'Perfil de rigor máximo para auditoria forense e due diligence: ativa todas as regras do catálogo, todos os Security Hotspots e auditoria arquitetural completa.',
    parentProfileId: 'winhood-extended',
    builtin: true,
    qualityThresholds: {
      SECURITY: 'INFO',
      RELIABILITY: 'INFO',
      MAINTAINABILITY: 'INFO',
    },
    includeSecurityHotspots: true,
    includeArchitecturalAudit: true,
    activateAllRules: true,
    requiredStandards: [],
    requiredTags: ['architecture'],
    includedRuleIds: [],
    excludedRuleIds: [],
  },
  {
    profileId: 'winhood-ai-code',
    name: 'WinHood AI Code Assurance',
    version: '1.0.0',
    description:
      'Perfil especializado para bases com código gerado por IA: ativa todas as regras de Security (>= INFO), Reliability (>= INFO), Security Hotspots, OWASP LLM e verificação de sinks/alucinações.',
    parentProfileId: 'winhood-core',
    builtin: true,
    qualityThresholds: {
      SECURITY: 'INFO',
      RELIABILITY: 'INFO',
    },
    includeSecurityHotspots: true,
    includeArchitecturalAudit: false,
    activateAllRules: false,
    requiredStandards: ['owaspLlm', 'owasp2025'],
    requiredTags: [
      'owasp-llm',
      'ai-code',
      'hallucination',
      'sink',
      'taint',
      'injection',
      'deserialization',
      'supply-chain',
    ],
    includedRuleIds: [],
    excludedRuleIds: [],
  },
];

function computeCanonicalProfileChecksum(profile: QualityProfileDefinition): string {
  const canonical = {
    profileId: profile.profileId,
    name: profile.name,
    version: profile.version,
    description: profile.description,
    parentProfileId: profile.parentProfileId ?? null,
    qualityThresholds: profile.qualityThresholds,
    includeSecurityHotspots: profile.includeSecurityHotspots,
    includeArchitecturalAudit: Boolean(profile.includeArchitecturalAudit),
    activateAllRules: Boolean(profile.activateAllRules),
    requiredStandards: [...(profile.requiredStandards || [])].sort((a, b) => a.localeCompare(b)),
    requiredTags: [...(profile.requiredTags || [])].sort((a, b) => a.localeCompare(b)),
    includedRuleIds: [...(profile.includedRuleIds || [])].sort((a, b) => a.localeCompare(b)),
    excludedRuleIds: [...(profile.excludedRuleIds || [])].sort((a, b) => a.localeCompare(b)),
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

function ruleMatchesStandardToken(rule: RuleDefinition, token: string): boolean {
  const q = token.trim().toLowerCase();
  if (!q) return false;
  if (rule.owaspTop10 && rule.owaspTop10.toLowerCase().includes(q)) return true;
  if (rule.cwe && rule.cwe.toLowerCase().includes(q)) return true;
  const st = rule.standards;
  if (!st) return false;
  if (st.cweTop25 && (q === 'cwetop25' || q === 'cwe-top-25')) return true;
  const standardGroups: Array<[string[], string[] | undefined]> = [
    [['owasp2025', 'owasp-2025'], st.owasp2025],
    [['owaspllm', 'owasp-llm'], st.owaspLlm],
    [['owaspmobile2024', 'owasp-mobile-2024'], st.owaspMobile2024],
    [['asvs'], st.asvs],
    [['pcidss', 'pci-dss'], st.pciDss],
    [['nistssdf', 'nist-ssdf'], st.nistSsdf],
    [['disastig', 'disa-stig'], st.disaStig],
  ];
  for (const [aliases, list] of standardGroups) {
    if (!list || list.length === 0) continue;
    if (aliases.includes(q)) return true;
    if (list.some((item) => item.toLowerCase().includes(q))) return true;
  }
  return false;
}

function validateStringArrayField(
  raw: unknown,
  fieldName: string
): string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    throw new Error(`INVALID_PROFILE_SCHEMA: Campo "${fieldName}" deve ser um array de strings.`);
  }
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new Error(
        `INVALID_PROFILE_SCHEMA: Todos os elementos de "${fieldName}" devem ser strings não vazias.`
      );
    }
    out.push(item.trim());
  }
  return out;
}

function validateQualityThresholds(raw: unknown): QualitySeverityThresholdMap {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('INVALID_PROFILE_SCHEMA: "qualityThresholds" deve ser um objeto válido.');
  }
  const result: QualitySeverityThresholdMap = {};
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!VALID_SOFTWARE_QUALITIES.has(key as SoftwareQuality)) {
      throw new Error(
        `INVALID_PROFILE_SCHEMA: SoftwareQuality desconhecida em qualityThresholds: "${key}".`
      );
    }
    if (typeof value !== 'string' || !VALID_SEVERITIES.has(value as SoftwareQualitySeverity)) {
      throw new Error(
        `INVALID_PROFILE_SCHEMA: Severidade inválida para "${key}": "${String(value)}".`
      );
    }
    result[key as SoftwareQuality] = value as SoftwareQualitySeverity;
  }
  return result;
}

function mergeThresholds(
  parent: QualitySeverityThresholdMap,
  child: QualitySeverityThresholdMap
): QualitySeverityThresholdMap {
  const merged: QualitySeverityThresholdMap = { ...parent };
  for (const quality of ['SECURITY', 'RELIABILITY', 'MAINTAINABILITY'] as const) {
    const pVal = parent[quality];
    const cVal = child[quality];
    if (cVal && !pVal) {
      merged[quality] = cVal;
    } else if (cVal && pVal) {
      // Child can broaden activation (lower severity threshold) or keep stricter parent floor
      merged[quality] = SEVERITY_RANK[cVal] <= SEVERITY_RANK[pVal] ? cVal : pVal;
    }
  }
  return merged;
}

export class QualityProfileEngine {
  private static readonly customProfiles = new Map<string, QualityProfileDefinition>();

  public static listProfiles(): QualityProfileDefinition[] {
    return [
      ...BUILTIN_QUALITY_PROFILES.map((p) => ({ ...p })),
      ...Array.from(QualityProfileEngine.customProfiles.values()).map((p) => ({ ...p })),
    ];
  }

  public static getProfile(profileId: string): QualityProfileDefinition | undefined {
    const builtin = BUILTIN_QUALITY_PROFILES.find((p) => p.profileId === profileId);
    if (builtin) return { ...builtin };
    const custom = QualityProfileEngine.customProfiles.get(profileId);
    return custom ? { ...custom } : undefined;
  }

  public static resetCustomProfiles(): void {
    QualityProfileEngine.customProfiles.clear();
  }

  public static registerProfile(profile: QualityProfileDefinition): QualityProfileDefinition {
    const validated = QualityProfileEngine.validateProfileObject(profile);
    if (BUILTIN_QUALITY_PROFILES.some((b) => b.profileId === validated.profileId)) {
      throw new Error(
        `BUILTIN_PROFILE_IMMUTABLE: Perfil embutido "${validated.profileId}" não pode ser sobrescrito.`
      );
    }
    QualityProfileEngine.assertNoInheritanceCycle(validated.profileId, validated.parentProfileId ?? null);
    QualityProfileEngine.customProfiles.set(validated.profileId, {
      ...validated,
      builtin: false,
    });
    return { ...validated, builtin: false };
  }

  private static assertNoInheritanceCycle(profileId: string, parentProfileId: string | null): void {
    const visited = new Set<string>([profileId]);
    let cursor = parentProfileId;
    while (cursor) {
      if (visited.has(cursor)) {
        throw new Error(
          `PROFILE_INHERITANCE_CYCLE: Ciclo detectado na herança de perfis envolvendo "${cursor}".`
        );
      }
      visited.add(cursor);
      const parent = QualityProfileEngine.getProfile(cursor);
      if (!parent) {
        throw new Error(
          `UNKNOWN_PARENT_PROFILE: Perfil pai "${cursor}" não existe no catálogo.`
        );
      }
      cursor = parent.parentProfileId ?? null;
    }
  }

  private static resolveInheritanceChain(profileId: string): QualityProfileDefinition[] {
    const chain: QualityProfileDefinition[] = [];
    const visited = new Set<string>();
    let cursorId: string | null | undefined = profileId;

    while (cursorId) {
      if (visited.has(cursorId)) {
        throw new Error(
          `PROFILE_INHERITANCE_CYCLE: Ciclo detectado ao resolver perfil "${profileId}".`
        );
      }
      visited.add(cursorId);
      const profile = QualityProfileEngine.getProfile(cursorId);
      if (!profile) {
        throw new Error(`UNKNOWN_QUALITY_PROFILE: Perfil de qualidade "${cursorId}" não encontrado.`);
      }
      chain.unshift(profile);
      cursorId = profile.parentProfileId ?? null;
    }

    return chain;
  }

  private static computeEffectiveProfile(profileId: string): QualityProfileDefinition {
    const chain = QualityProfileEngine.resolveInheritanceChain(profileId);
    let thresholds: QualitySeverityThresholdMap = {};
    let includeSecurityHotspots = false;
    let includeArchitecturalAudit = false;
    let activateAllRules = false;
    const requiredStandards = new Set<string>();
    const requiredTags = new Set<string>();
    const includedRuleIds = new Set<string>();
    const excludedRuleIds = new Set<string>();

    for (const node of chain) {
      thresholds = mergeThresholds(thresholds, node.qualityThresholds || {});
      includeSecurityHotspots = includeSecurityHotspots || Boolean(node.includeSecurityHotspots);
      includeArchitecturalAudit =
        includeArchitecturalAudit || Boolean(node.includeArchitecturalAudit);
      activateAllRules = activateAllRules || Boolean(node.activateAllRules);
      for (const s of node.requiredStandards || []) requiredStandards.add(s);
      for (const t of node.requiredTags || []) requiredTags.add(t.toLowerCase());
      for (const id of node.includedRuleIds || []) {
        includedRuleIds.add(id);
        excludedRuleIds.delete(id);
      }
      for (const id of node.excludedRuleIds || []) {
        excludedRuleIds.add(id);
        includedRuleIds.delete(id);
      }
    }

    const leaf = chain[chain.length - 1]!;
    return {
      ...leaf,
      qualityThresholds: thresholds,
      includeSecurityHotspots,
      includeArchitecturalAudit,
      activateAllRules,
      requiredStandards: Array.from(requiredStandards),
      requiredTags: Array.from(requiredTags),
      includedRuleIds: Array.from(includedRuleIds),
      excludedRuleIds: Array.from(excludedRuleIds),
    };
  }

  private static matchesProfileImpacts(
    rule: RuleDefinition,
    thresholds: QualitySeverityThresholdMap
  ): boolean {
    const impacts = rule.impacts || [];
    return impacts.some((imp) => {
      const threshold = thresholds[imp.softwareQuality];
      return Boolean(threshold && SEVERITY_RANK[imp.severity] >= SEVERITY_RANK[threshold]);
    });
  }

  private static matchesProfileCriteria(
    rule: RuleDefinition,
    effective: QualityProfileDefinition,
    requiredStandards: string[],
    requiredTags: string[]
  ): boolean {
    if (effective.activateAllRules) return true;
    if ((rule.issueKind ?? 'ISSUE') === 'SECURITY_HOTSPOT') {
      return effective.includeSecurityHotspots;
    }
    const isArchRule =
      rule.category === 'ARCHITECTURE' ||
      (rule.tags || []).some((t) => t.toLowerCase() === 'architecture');
    if (effective.includeArchitecturalAudit && isArchRule) return true;
    if (requiredStandards.some((std) => ruleMatchesStandardToken(rule, std))) return true;
    if (
      requiredTags.length > 0 &&
      (rule.tags || []).some((t) => requiredTags.includes(t.toLowerCase()))
    ) {
      return true;
    }
    return QualityProfileEngine.matchesProfileImpacts(rule, effective.qualityThresholds);
  }

  public static resolveActiveRules(
    profileId: string,
    allRules: RuleDefinition[],
    language?: SupportedAstLanguage
  ): RuleDefinition[] {
    const effective = QualityProfileEngine.computeEffectiveProfile(profileId);
    const includedSet = new Set(effective.includedRuleIds || []);
    const excludedSet = new Set(effective.excludedRuleIds || []);
    const requiredTags = effective.requiredTags || [];
    const requiredStandards = effective.requiredStandards || [];

    return allRules.filter((rule) => {
      if (rule.deprecated) return false;
      if (language && !rule.languages.includes(language)) return false;
      if (excludedSet.has(rule.ruleId)) return false;
      if (includedSet.has(rule.ruleId)) return true;
      return QualityProfileEngine.matchesProfileCriteria(
        rule,
        effective,
        requiredStandards,
        requiredTags
      );
    });
  }

  public static exportProfileJson(profileId: string): string {
    const profile = QualityProfileEngine.getProfile(profileId);
    if (!profile) {
      throw new Error(`UNKNOWN_QUALITY_PROFILE: Perfil de qualidade "${profileId}" não encontrado.`);
    }
    const sanitizedProfile: QualityProfileDefinition = {
      profileId: profile.profileId,
      name: profile.name,
      version: profile.version,
      description: profile.description,
      parentProfileId: profile.parentProfileId ?? null,
      qualityThresholds: { ...profile.qualityThresholds },
      includeSecurityHotspots: Boolean(profile.includeSecurityHotspots),
      includeArchitecturalAudit: Boolean(profile.includeArchitecturalAudit),
      activateAllRules: Boolean(profile.activateAllRules),
      requiredStandards: [...(profile.requiredStandards || [])],
      requiredTags: [...(profile.requiredTags || [])],
      includedRuleIds: [...(profile.includedRuleIds || [])],
      excludedRuleIds: [...(profile.excludedRuleIds || [])],
    };

    const envelope: ExportedQualityProfileEnvelope = {
      schemaVersion: '1.0.0',
      format: 'WINHOOD_QUALITY_PROFILE_JSON',
      exportedAt: new Date().toISOString(),
      profile: sanitizedProfile,
      checksumSha256: computeCanonicalProfileChecksum(sanitizedProfile),
    };
    return JSON.stringify(envelope, null, 2);
  }

  private static validateProfileIdentityFields(obj: Record<string, unknown>): {
    profileId: string;
    name: string;
    version: string;
    description: string;
    parentProfileId: string | null;
  } {
    const profileId = typeof obj.profileId === 'string' ? obj.profileId.trim() : '';
    if (!profileId || !/^[a-z0-9][a-z0-9._-]{1,63}$/i.test(profileId)) {
      throw new Error(
        'INVALID_PROFILE_SCHEMA: "profileId" obrigatório (2-64 caracteres alfanuméricos, hífen, ponto ou underscore).'
      );
    }
    const name = typeof obj.name === 'string' ? obj.name.trim() : '';
    if (!name || name.length > 120) {
      throw new Error('INVALID_PROFILE_SCHEMA: "name" obrigatório (máximo 120 caracteres).');
    }
    const version = typeof obj.version === 'string' ? obj.version.trim() : '';
    if (!version || !/^\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?$/i.test(version)) {
      throw new Error('INVALID_PROFILE_SCHEMA: "version" deve seguir SemVer (ex.: 1.0.0).');
    }
    const description = typeof obj.description === 'string' ? obj.description.trim() : '';
    if (!description) {
      throw new Error('INVALID_PROFILE_SCHEMA: "description" é obrigatório.');
    }
    if (
      obj.parentProfileId !== undefined &&
      obj.parentProfileId !== null &&
      typeof obj.parentProfileId !== 'string'
    ) {
      throw new Error('INVALID_PROFILE_SCHEMA: "parentProfileId" deve ser string ou null.');
    }
    const parentProfileId =
      typeof obj.parentProfileId === 'string' && obj.parentProfileId.trim().length > 0
        ? obj.parentProfileId.trim()
        : null;
    return { profileId, name, version, description, parentProfileId };
  }

  private static validateProfileBooleanFlags(obj: Record<string, unknown>): {
    includeSecurityHotspots: boolean;
    includeArchitecturalAudit: boolean;
    activateAllRules: boolean;
  } {
    if (typeof obj.includeSecurityHotspots !== 'boolean') {
      throw new Error('INVALID_PROFILE_SCHEMA: "includeSecurityHotspots" deve ser booleano.');
    }
    if (
      obj.includeArchitecturalAudit !== undefined &&
      typeof obj.includeArchitecturalAudit !== 'boolean'
    ) {
      throw new Error('INVALID_PROFILE_SCHEMA: "includeArchitecturalAudit" deve ser booleano.');
    }
    if (obj.activateAllRules !== undefined && typeof obj.activateAllRules !== 'boolean') {
      throw new Error('INVALID_PROFILE_SCHEMA: "activateAllRules" deve ser booleano.');
    }
    return {
      includeSecurityHotspots: obj.includeSecurityHotspots,
      includeArchitecturalAudit: Boolean(obj.includeArchitecturalAudit),
      activateAllRules: Boolean(obj.activateAllRules),
    };
  }

  private static validateProfileObject(raw: unknown): QualityProfileDefinition {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('INVALID_PROFILE_SCHEMA: Payload de perfil deve ser um objeto JSON.');
    }
    const obj = raw as Record<string, unknown>;
    for (const key of Object.keys(obj)) {
      if (!ALLOWED_PROFILE_KEYS.has(key)) {
        throw new Error(`INVALID_PROFILE_SCHEMA: Campo não permitido no perfil: "${key}".`);
      }
    }

    const identity = QualityProfileEngine.validateProfileIdentityFields(obj);
    const flags = QualityProfileEngine.validateProfileBooleanFlags(obj);

    return {
      ...identity,
      ...flags,
      qualityThresholds: validateQualityThresholds(obj.qualityThresholds),
      requiredStandards: validateStringArrayField(obj.requiredStandards, 'requiredStandards'),
      requiredTags: validateStringArrayField(obj.requiredTags, 'requiredTags'),
      includedRuleIds: validateStringArrayField(obj.includedRuleIds, 'includedRuleIds'),
      excludedRuleIds: validateStringArrayField(obj.excludedRuleIds, 'excludedRuleIds'),
    };
  }

  public static importProfileJson(
    payload: string | Record<string, unknown>,
    options?: { register?: boolean }
  ): QualityProfileDefinition {
    let parsed: unknown;
    if (typeof payload === 'string') {
      try {
        parsed = JSON.parse(payload);
      } catch (err) {
        throw new Error(
          `INVALID_PROFILE_JSON: JSON malformado (${err instanceof Error ? err.message : 'parse error'}).`,
          { cause: err }
        );
      }
    } else if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
      parsed = payload;
    } else {
      throw new Error('INVALID_PROFILE_JSON: Payload deve ser string JSON ou objeto.');
    }

    const envelope = parsed as Record<string, unknown>;
    let rawProfile: unknown;
    let expectedChecksum: string | null = null;

    if ('profile' in envelope) {
      if (envelope.format !== 'WINHOOD_QUALITY_PROFILE_JSON') {
        throw new Error(
          `INVALID_PROFILE_SCHEMA: Formato inválido "${String(envelope.format)}". Esperado "WINHOOD_QUALITY_PROFILE_JSON".`
        );
      }
      if (envelope.schemaVersion !== '1.0.0') {
        throw new Error(
          `INVALID_PROFILE_SCHEMA: schemaVersion "${String(envelope.schemaVersion)}" não suportada.`
        );
      }
      if (typeof envelope.checksumSha256 === 'string' && envelope.checksumSha256.trim()) {
        expectedChecksum = envelope.checksumSha256.trim().toLowerCase();
      }
      rawProfile = envelope.profile;
    } else {
      rawProfile = envelope;
    }

    const validated = QualityProfileEngine.validateProfileObject(rawProfile);

    if (expectedChecksum !== null) {
      const actualChecksum = computeCanonicalProfileChecksum(validated);
      if (actualChecksum !== expectedChecksum) {
        throw new Error(
          'PROFILE_CHECKSUM_MISMATCH: Checksum SHA-256 do perfil importado não confere com o payload.'
        );
      }
    }

    QualityProfileEngine.assertNoInheritanceCycle(
      validated.profileId,
      validated.parentProfileId ?? null
    );

    const shouldRegister = options?.register !== false;
    if (
      shouldRegister &&
      !BUILTIN_QUALITY_PROFILES.some((b) => b.profileId === validated.profileId)
    ) {
      QualityProfileEngine.customProfiles.set(validated.profileId, {
        ...validated,
        builtin: false,
      });
    }

    return validated;
  }
}
