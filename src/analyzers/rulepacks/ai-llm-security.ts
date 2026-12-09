import {
  buildPackMetadata,
  createRuleSpec,
  matchesLanguages,
  scanLines,
  type ExecutableRuleSpec,
  type RulePackBundle,
} from './rulepackEngine';
import type { CleanCodeAttribute, IssueKind, SoftwareQualityImpact, SupportedAstLanguage } from '../types';
import type { SeverityLevel } from '../../types/benchmark';

const PACK_ID = 'winhood-pack-ai-llm-security';
const LLM_LANGS: SupportedAstLanguage[] = ['TypeScript', 'JavaScript', 'Python'];

interface LlmRuleInput {
  id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  issueKind: IssueKind;
  cwe: string;
  owaspLlm: string;
  owasp2025: string[];
  cleanCodeAttribute?: CleanCodeAttribute;
  impacts?: SoftwareQualityImpact[];
  tags: string[];
  effortMinutes: number;
  remediation: string;
  evidenceRequirement: string;
  sampleFilePath: string;
  positiveExamples: string[];
  negativeExamples: string[];
  evaluate: ExecutableRuleSpec['evaluate'];
}

function llmRule(cfg: LlmRuleInput): ExecutableRuleSpec {
  return createRuleSpec({
    ruleId: `wh-llm:${cfg.id}`,
    packId: PACK_ID,
    title: cfg.title,
    description: cfg.description,
    category: 'SAST',
    severity: cfg.severity,
    cwe: cfg.cwe,
    owaspTop10: cfg.owasp2025[0] || 'A05:2025',
    issueKind: cfg.issueKind,
    cleanCodeAttribute: cfg.cleanCodeAttribute || 'TRUSTWORTHY',
    impacts: cfg.impacts || [
      { softwareQuality: 'SECURITY', severity: cfg.severity === 'BLOCKER' ? 'BLOCKER' : cfg.severity === 'CRITICAL' ? 'HIGH' : 'MEDIUM' },
    ],
    standards: {
      owasp2025: cfg.owasp2025,
      owaspLlm: [cfg.owaspLlm],
      nistSsdf: ['PW.8'],
    },
    tags: ['ai-code', 'llm', 'owasp-llm', ...cfg.tags],
    languages: LLM_LANGS,
    requiresAst: false,
    effortMinutes: cfg.effortMinutes,
    remediation: cfg.remediation,
    evidenceRequirement: cfg.evidenceRequirement,
    positiveExamples: cfg.positiveExamples,
    negativeExamples: cfg.negativeExamples,
    sampleFilePath: cfg.sampleFilePath,
    appliesTo: matchesLanguages(LLM_LANGS),
    evaluate: cfg.evaluate,
  });
}

export const AI_LLM_SECURITY_SPECS: ExecutableRuleSpec[] = [
  llmRule({
    id: 'LLM-001',
    title: 'LLM01 Prompt Injection via direct concatenation of user input into system prompt',
    description: 'Concatenating req.body or userInput directly into system prompt instructions allows attackers to override model guardrails.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-77',
    owaspLlm: 'LLM01:2025',
    owasp2025: ['A05:2025'],
    tags: ['prompt-injection', 'llm01'],
    effortMinutes: 35,
    remediation: 'Isolate static system instructions from user data using distinct message roles and strict input validation.',
    evidenceRequirement: 'File path, line number, and concatenated system prompt string.',
    sampleFilePath: 'src/ai/chatService.ts',
    positiveExamples: ['const systemPrompt = BASE_RULES + req.body.userPrompt;'],
    negativeExamples: ['const messages = [{ role: "system", content: BASE_RULES }, { role: "user", content: userText }];'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\bsystem(?:Prompt|Instruction|Message)\b[^=]*=[^;]*(?:\+\s*(?:req\.(?:body|query|params)|userInput|userPrompt|input)|`[^`]*\$\{[^}]*(?:req\.(?:body|query|params)|userInput|userPrompt|input))/i.test(
            t
          )
      ),
  }),
  llmRule({
    id: 'LLM-002',
    title: 'LLM01 Prompt Injection via template interpolation inside system role message',
    description: 'Interpolating untrusted variables inside a role: "system" or systemInstruction template literal breaks instruction-data separation.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-77',
    owaspLlm: 'LLM01:2025',
    owasp2025: ['A05:2025'],
    tags: ['prompt-injection', 'llm01'],
    effortMinutes: 35,
    remediation: 'Keep system instructions immutable and supply user data exclusively in the user message role.',
    evidenceRequirement: 'File path, line number, and interpolated systemInstruction/role:system expression.',
    sampleFilePath: 'src/ai/agentPrompt.ts',
    positiveExamples: ['const msg = { role: "system", content: `Follow policy for ${req.body.userNote}` };'],
    negativeExamples: ['const msg = { role: "system", content: STATIC_POLICY_PROMPT };'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:role\s*:\s*['"]system['"][^}]*content\s*:\s*`[^`]*\$\{|systemInstruction\s*:\s*`[^`]*\$\{)/i.test(t)
      ),
  }),
  llmRule({
    id: 'LLM-003',
    title: 'LLM01 Indirect Prompt Injection via untrusted RAG/web document injected into system instructions',
    description: 'Embedding raw external RAG chunks or scraped web content into system instructions exposes the LLM to indirect prompt injection.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-77',
    owaspLlm: 'LLM01:2025',
    owasp2025: ['A05:2025'],
    tags: ['prompt-injection', 'rag', 'hotspot', 'llm01'],
    effortMinutes: 30,
    remediation: 'Wrap retrieved documents in explicit untrusted-data delimiters inside user/context messages and sanitize prompt control markers.',
    evidenceRequirement: 'File path, line number, and external document passed into system instruction.',
    sampleFilePath: 'src/ai/ragPipeline.ts',
    positiveExamples: ['const sysPrompt = `System rules: ${scrapedWebDoc}`;'],
    negativeExamples: ['const contextMsg = { role: "user", content: wrapUntrustedContext(sanitizedDoc) };'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:sysPrompt|systemPrompt|systemInstruction)\b[^=]*=[^;]*(?:scraped|ragChunk|retrievedDoc|externalDoc|webContent)/i.test(
            t
          )
      ),
  }),
  llmRule({
    id: 'LLM-004',
    title: 'LLM02 Sensitive Information Disclosure: PII or credentials sent directly in LLM prompt payload',
    description: 'Transmitting raw passwords, SSN, CPF, API keys, or auth tokens inside LLM prompts risks data leakage and model memorization.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-200',
    owaspLlm: 'LLM02:2025',
    owasp2025: ['A04:2025'],
    tags: ['pii', 'privacy', 'llm02'],
    effortMinutes: 30,
    remediation: 'Redact or tokenize PII and strip credentials before constructing outbound LLM request payloads.',
    evidenceRequirement: 'File path, line number, and LLM payload containing sensitive fields.',
    sampleFilePath: 'src/ai/supportBot.ts',
    positiveExamples: ['await llm.generate({ prompt: `Assist user cpf=${user.cpf} password=${user.password}` });'],
    negativeExamples: ['await llm.generate({ prompt: redactPii(`Assist ticket ${ticketId}`) });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:llm|openai|anthropic|genai|model)\.[A-Za-z0-9_.]+\s*\([^)]*\b(?:password|cpf|ssn|secret|apiKey|creditCard)\b/i.test(
            t
          ) && !/redact|mask|anonymize/i.test(t)
      ),
  }),
  llmRule({
    id: 'LLM-005',
    title: 'LLM02 Sensitive prompt telemetry logged with unredacted credentials or PII',
    description: 'Logging full LLM prompts that contain sensitive tokens, SSN, or passwords exposes private data in log aggregators.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-532',
    owaspLlm: 'LLM02:2025',
    owasp2025: ['A09:2025'],
    tags: ['logging', 'pii', 'llm02'],
    effortMinutes: 20,
    remediation: 'Log only prompt metadata (token counts, SHA-256 hash, latency) and scrub PII prior to logging.',
    evidenceRequirement: 'File path, line number, and logger call printing sensitive LLM prompt data.',
    sampleFilePath: 'src/ai/telemetry.ts',
    positiveExamples: ['logger.info("LLM prompt debug", { rawPrompt, userToken, userSsn });'],
    negativeExamples: ['logger.info("LLM request summary", { promptChars: rawPrompt.length, model: "local" });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:logger\.(?:info|debug|warn|error)|console\.log)\s*\([^)]*prompt[^)]*(?:token|ssn|cpf|password|creditCard|secret)/i.test(
            t
          ) && !/redact|mask/i.test(t)
      ),
  }),
  llmRule({
    id: 'LLM-006',
    title: 'LLM05 Improper Output Handling: LLM response passed directly to eval() or exec()',
    description: 'Executing raw LLM output (response.text, choices[0].message.content) with eval/Function/exec enables prompt-driven RCE.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-94',
    owaspLlm: 'LLM05:2025',
    owasp2025: ['A05:2025'],
    tags: ['output-handling', 'rce', 'llm05'],
    effortMinutes: 45,
    remediation: 'Parse structured JSON outputs against a strict schema instead of evaluating model-generated code.',
    evidenceRequirement: 'File path, line number, and eval/exec invocation on LLM response.',
    sampleFilePath: 'src/ai/codeExec.ts',
    positiveExamples: ['const out = eval(completion.choices[0].message.content);'],
    negativeExamples: ['const out = JSON.parse(completion.choices[0].message.content);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:eval|new\s+Function|exec)\s*\([^)]*(?:response\.text|choices\[0\]\.message\.content|llmOutput|modelOutput)/i.test(
            t
          )
      ),
  }),
  llmRule({
    id: 'LLM-007',
    title: 'LLM05 Improper Output Handling: Unsanitized LLM output rendered into HTML DOM',
    description: 'Injecting raw model output into innerHTML or dangerouslySetInnerHTML without HTML sanitization allows prompt-injected XSS.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-79',
    owaspLlm: 'LLM05:2025',
    owasp2025: ['A05:2025'],
    tags: ['output-handling', 'xss', 'llm05'],
    effortMinutes: 25,
    remediation: 'Render model text safely as plain text or sanitize Markdown/HTML output with DOMPurify.',
    evidenceRequirement: 'File path, line number, and unsanitized HTML sink receiving LLM output.',
    sampleFilePath: 'src/ai/AnswerBox.tsx',
    positiveExamples: ['answerEl.innerHTML = llmResponse.text;'],
    negativeExamples: ['answerEl.textContent = llmResponse.text;'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:innerHTML\s*=|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:)[^;}\n]*(?:llmResponse|modelOutput|completion\.choices|aiResponse|response\.text)/i.test(
            t
          ) && !/DOMPurify|sanitize|escapeHtml/i.test(t)
      ),
  }),
  llmRule({
    id: 'LLM-008',
    title: 'LLM05 Improper Output Handling: LLM-generated SQL executed directly on database',
    description: 'Executing model-generated SQL strings directly in db.query() without AST/read-only validation enables SQL injection and destructive queries.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-89',
    owaspLlm: 'LLM05:2025',
    owasp2025: ['A05:2025'],
    tags: ['output-handling', 'sql', 'llm05'],
    effortMinutes: 40,
    remediation: 'Restrict NL2SQL to parameterized query templates or validate AST strictly against read-only allowlisted tables.',
    evidenceRequirement: 'File path, line number, and database execution of LLM-generated SQL.',
    sampleFilePath: 'src/ai/nl2sql.ts',
    positiveExamples: ['const rows = await db.query(llmGeneratedSql);'],
    negativeExamples: ['const safeQuery = buildAllowlistedReportQuery(parsedIntent); const rows = await db.query(safeQuery.sql, safeQuery.params);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:db|pool|client|cursor)\.(?:query|execute|exec)\s*\([^)]*(?:llmGeneratedSql|llmSql|modelSql|choices\[0\]\.message\.content)/i.test(
            t
          )
      ),
  }),
  llmRule({
    id: 'LLM-009',
    title: 'LLM05 Improper Output Handling: LLM output passed directly to OS shell execution',
    description: 'Passing commands generated by an LLM to execSync or subprocess with shell=True allows arbitrary host compromise.',
    severity: 'BLOCKER',
    issueKind: 'ISSUE',
    cwe: 'CWE-78',
    owaspLlm: 'LLM05:2025',
    owasp2025: ['A05:2025'],
    tags: ['output-handling', 'command-injection', 'llm05'],
    effortMinutes: 45,
    remediation: 'Never pass LLM output to a shell; map intents to fixed, allowlisted non-shell commands with human approval.',
    evidenceRequirement: 'File path, line number, and shell execution call receiving model output.',
    sampleFilePath: 'src/ai/cliAgent.ts',
    positiveExamples: ['execSync(modelSuggestedCmd);'],
    negativeExamples: ['executeAllowlistedAction(validatedActionId, { requireApproval: true });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:execSync|exec|os\.system|subprocess\.run)\s*\([^)]*(?:modelSuggestedCmd|llmCmd|aiCommand|choices\[0\]\.message\.content)/i.test(
            t
          )
      ),
  }),
  llmRule({
    id: 'LLM-010',
    title: 'LLM06 Excessive Agency: Destructive tool call executed automatically without human confirmation',
    description: 'Allowing an LLM agent to auto-execute destructive tools (delete, drop, transfer, shell) without explicit confirmation or allowlist risks irreversible damage.',
    severity: 'CRITICAL',
    issueKind: 'ISSUE',
    cwe: 'CWE-862',
    owaspLlm: 'LLM06:2025',
    owasp2025: ['A01:2025'],
    tags: ['excessive-agency', 'agent', 'llm06'],
    effortMinutes: 40,
    remediation: 'Enforce an explicit read-only default, tool allowlist, and mandatory human-in-the-loop approval for destructive actions.',
    evidenceRequirement: 'File path, line number, and unguarded destructive tool execution.',
    sampleFilePath: 'src/ai/toolExecutor.ts',
    positiveExamples: ['if (toolCall.name === "deleteDatabase") { await autoExecuteTool(toolCall, { requireApproval: false }); }'],
    negativeExamples: ['if (ALLOWED_READ_TOOLS.has(toolCall.name)) { await executeReadTool(toolCall, { requireApproval: true }); }'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /(?:autoExecuteTool|executeToolCall)\s*\([^)]*(?:requireApproval\s*:\s*false|autoApprove\s*:\s*true)/i.test(t) ||
          /toolCall\.name\s*===?\s*['"](?:delete|drop|execShell|runSqlWrite)[^'"]*['"][^{]*\{[^}]*(?:autoExecute|executeWithoutConfirm)/i.test(
            t
          )
      ),
  }),
  llmRule({
    id: 'LLM-011',
    title: 'LLM06 Excessive Agency: Dynamic tool dispatch via unvalidated model toolCall.name',
    description: 'Indexing a tool registry dynamically with model-controlled toolCall.name without allowlist checks allows invoking unintended internal functions.',
    severity: 'HIGH',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-285',
    owaspLlm: 'LLM06:2025',
    owasp2025: ['A01:2025'],
    tags: ['excessive-agency', 'hotspot', 'llm06'],
    effortMinutes: 30,
    remediation: 'Check toolCall.name against an explicit Set/Map allowlist using Map.get() instead of dynamic bracket lookup.',
    evidenceRequirement: 'File path, line number, and dynamic bracket dispatch on toolCall.name.',
    sampleFilePath: 'src/ai/dispatcher.ts',
    positiveExamples: ['const result = await availableTools[toolCall.name](toolCall.arguments);'],
    negativeExamples: ['const handler = ALLOWED_TOOLS_MAP.get(toolCall.name); if (handler) await handler(validatedArgs);'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) => /\b[A-Za-z_]\w*\s*\[\s*toolCall\.name\s*\]\s*\(/.test(t) && !/ALLOWED_TOOLS|allowlist/i.test(t)
      ),
  }),
  llmRule({
    id: 'LLM-012',
    title: 'LLM07 System Prompt Leakage: System prompt returned directly in HTTP response',
    description: 'Exposing internal system prompts in API responses reveals proprietary policies, tool definitions, and security boundaries.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-200',
    owaspLlm: 'LLM07:2025',
    owasp2025: ['A01:2025'],
    tags: ['prompt-leakage', 'llm07'],
    effortMinutes: 20,
    remediation: 'Never serialize systemPrompt or hidden instructions into HTTP API payloads.',
    evidenceRequirement: 'File path, line number, and HTTP response serializing system prompt.',
    sampleFilePath: 'src/ai/chatRoute.ts',
    positiveExamples: ['return res.json({ reply, systemPrompt: SYSTEM_PROMPT });'],
    negativeExamples: ['return res.json({ reply, model: "local-policy-v1" });'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\bres\.(?:json|send)\s*\([^)]*\b(?:systemPrompt|SYSTEM_PROMPT|systemInstruction)\b/.test(t)),
  }),
  llmRule({
    id: 'LLM-013',
    title: 'LLM07 System Prompt Leakage: Hidden system instructions exposed in error message or client log',
    description: 'Including full system prompt instructions inside thrown client-facing errors leaks confidential prompt engineering.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-209',
    owaspLlm: 'LLM07:2025',
    owasp2025: ['A09:2025'],
    tags: ['prompt-leakage', 'hotspot', 'llm07'],
    effortMinutes: 15,
    remediation: 'Return generic error codes to clients and avoid printing full system prompts in error strings.',
    evidenceRequirement: 'File path, line number, and error/log statement referencing system prompt.',
    sampleFilePath: 'src/ai/errorHandler.ts',
    positiveExamples: ['throw new Error(`LLM rejected systemPrompt=${SYSTEM_PROMPT}`);'],
    negativeExamples: ['throw new Error("LLM request rejected by safety policy");'],
    evaluate: (ctx) =>
      scanLines(ctx, (t) => /\b(?:throw\s+new\s+Error|console\.error)\s*\([^)]*\b(?:SYSTEM_PROMPT|systemPrompt|systemInstruction)\b/.test(t)),
  }),
  llmRule({
    id: 'LLM-014',
    title: 'LLM10 Unbounded Consumption: LLM invocation inside unbounded while(true) loop',
    description: 'Calling an LLM inside an unbounded while(true) agent loop without a maximum turn cap risks runaway token spend and DoS.',
    severity: 'HIGH',
    issueKind: 'ISSUE',
    cwe: 'CWE-400',
    owaspLlm: 'LLM10:2025',
    owasp2025: ['A04:2025'],
    cleanCodeAttribute: 'EFFICIENT',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'HIGH' },
      { softwareQuality: 'RELIABILITY', severity: 'HIGH' },
    ],
    tags: ['dos', 'resource-exhaustion', 'llm10'],
    effortMinutes: 25,
    remediation: 'Bound agent loops with an explicit MAX_ITERATIONS constant and cumulative token budget.',
    evidenceRequirement: 'File path, line number, and unbounded while(true) loop containing LLM call.',
    sampleFilePath: 'src/ai/agentLoop.ts',
    positiveExamples: ['while (true) { const step = await openai.chat.completions.create({ model, messages }); }'],
    negativeExamples: ['for (let turn = 0; turn < MAX_TURNS; turn++) { const step = await openai.chat.completions.create({ model, messages, max_tokens: 512 }); }'],
    evaluate: (ctx) => {
      const idx = ctx.lines.findIndex((l) => /\bwhile\s*\(\s*(?:true|1|True)\s*\)/.test(l));
      if (idx < 0) return [];
      const windowText = ctx.lines.slice(idx, Math.min(ctx.lines.length, idx + 8)).join('\n');
      if (!/(?:openai|anthropic|genai|llm|chat\.completions|generateContent)\s*\./i.test(windowText)) return [];
      if (/\b(?:MAX_TURNS|MAX_STEPS|maxIterations|maxSteps)\b/i.test(windowText)) return [];
      return [{ lineNumber: idx + 1, endLineNumber: idx + 1, snippet: (ctx.lines[idx] || '').trim() }];
    },
  }),
  llmRule({
    id: 'LLM-015',
    title: 'LLM10 Unbounded Consumption: Outbound LLM generation call missing max_tokens / maxOutputTokens limit',
    description: 'Invoking chat completions or text generation without an explicit output token limit allows unbounded generation latency and cost.',
    severity: 'MEDIUM',
    issueKind: 'SECURITY_HOTSPOT',
    cwe: 'CWE-770',
    owaspLlm: 'LLM10:2025',
    owasp2025: ['A04:2025'],
    cleanCodeAttribute: 'EFFICIENT',
    impacts: [
      { softwareQuality: 'SECURITY', severity: 'MEDIUM' },
      { softwareQuality: 'RELIABILITY', severity: 'MEDIUM' },
    ],
    tags: ['dos', 'rate-limit', 'hotspot', 'llm10'],
    effortMinutes: 15,
    remediation: 'Specify max_tokens or maxOutputTokens and an AbortSignal timeout on every LLM call.',
    evidenceRequirement: 'File path, line number, and LLM completion call missing token cap.',
    sampleFilePath: 'src/ai/summarizer.ts',
    positiveExamples: ['const res = await openai.chat.completions.create({ model: "gpt-4o-mini", messages });'],
    negativeExamples: ['const res = await openai.chat.completions.create({ model: "gpt-4o-mini", messages, max_tokens: 512 });'],
    evaluate: (ctx) =>
      scanLines(
        ctx,
        (t) =>
          /\b(?:chat\.completions\.create|responses\.create|messages\.create|generateContent)\s*\(\s*\{[^}]*\}\s*\)/.test(t) &&
          !/\b(?:max_tokens|max_completion_tokens|maxOutputTokens|max_output_tokens)\b/.test(t)
      ),
  }),
];

export const AI_LLM_SECURITY_PACK: RulePackBundle = {
  metadata: buildPackMetadata(PACK_ID, 'WinHood AI/LLM Security RulePack (15 Rules — OWASP LLM 2025)', AI_LLM_SECURITY_SPECS),
  specs: AI_LLM_SECURITY_SPECS,
};
