import type { NormalizedFinding } from '../types/benchmark';

export type ComplianceFrameworkKey =
  | 'OWASP_TOP_10_2021'
  | 'CWE_TOP_25'
  | 'PCI_DSS_V4'
  | 'ISO_27001_2022'
  | 'OWASP_TOP_10_2025'
  | 'OWASP_LLM_2025_2026'
  | 'OWASP_MOBILE_2024'
  | 'OWASP_ASVS_5'
  | 'CWE_TOP_25_2024'
  | 'NIST_SSDF'
  | 'DISA_STIG_V6';

export const ALL_COMPLIANCE_FRAMEWORKS: readonly ComplianceFrameworkKey[] = [
  'OWASP_TOP_10_2021',
  'CWE_TOP_25',
  'PCI_DSS_V4',
  'ISO_27001_2022',
  'OWASP_TOP_10_2025',
  'OWASP_LLM_2025_2026',
  'OWASP_MOBILE_2024',
  'OWASP_ASVS_5',
  'CWE_TOP_25_2024',
  'NIST_SSDF',
  'DISA_STIG_V6',
];

export interface ComplianceControlMappingEntry {
  framework: ComplianceFrameworkKey;
  controlId: string;
  controlTitle: string;
  status: 'FINDINGS_DETECTED' | 'NO_FINDINGS_IN_ANALYZED_SCOPE';
  findingsCount: number;
  criticalOrBlockerCount: number;
  matchedCwes: string[];
  evidenceFindingIds: string[];
}

export interface ComplianceTraceabilityMatrix {
  generatedAt: string;
  runId: string;
  disclaimer: string;
  scopeNotes: string[];
  totalFindingsMapped: number;
  byFramework: Record<ComplianceFrameworkKey, ComplianceControlMappingEntry[]>;
}

interface ControlDescriptor {
  framework: ComplianceFrameworkKey;
  controlId: string;
  controlTitle: string;
  cwes: string[];
  categories?: NormalizedFinding['category'][];
  ruleIdPrefixes?: string[];
  keywordHints?: string[];
}

const TRACEABILITY_CATALOG: ControlDescriptor[] = [
  // 1. Legacy OWASP Top 10:2021 (preserved for backward compatibility)
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A01:2021',
    controlTitle: 'Broken Access Control (incl. Path Traversal)',
    cwes: ['CWE-22', 'CWE-284', 'CWE-200', 'CWE-639', 'CWE-862'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A02:2021',
    controlTitle: 'Cryptographic Failures',
    cwes: ['CWE-328', 'CWE-338', 'CWE-311', 'CWE-256', 'CWE-327', 'CWE-916'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A03:2021',
    controlTitle: 'Injection (SQLi, Command Injection, Code Injection, XSS)',
    cwes: ['CWE-89', 'CWE-78', 'CWE-95', 'CWE-94', 'CWE-79'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A05:2021',
    controlTitle: 'Security Misconfiguration (incl. IaC / Container Privileges)',
    cwes: ['CWE-250', 'CWE-284', 'CWE-16'],
    categories: ['IAC'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A06:2021',
    controlTitle: 'Vulnerable and Outdated Components (SCA / SBOM)',
    cwes: ['CWE-1395', 'CWE-1104', 'CWE-502'],
    categories: ['SCA'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A07:2021',
    controlTitle: 'Identification and Authentication Failures (incl. Hardcoded Secrets)',
    cwes: ['CWE-798', 'CWE-259', 'CWE-347', 'CWE-287'],
    categories: ['SECRETS'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A08:2021',
    controlTitle: 'Software and Data Integrity Failures (CI/CD & Deserialization)',
    cwes: ['CWE-502', 'CWE-94'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A09:2021',
    controlTitle: 'Security Logging and Monitoring Failures',
    cwes: ['CWE-390', 'CWE-778'],
  },
  {
    framework: 'OWASP_TOP_10_2021',
    controlId: 'A10:2021',
    controlTitle: 'Server-Side Request Forgery (SSRF)',
    cwes: ['CWE-918'],
  },

  // 2. Legacy CWE Top 25 (preserved for backward compatibility)
  { framework: 'CWE_TOP_25', controlId: 'CWE-79', controlTitle: 'Improper Neutralization of Input During Web Page Generation (XSS)', cwes: ['CWE-79'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-89', controlTitle: 'SQL Injection', cwes: ['CWE-89'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-22', controlTitle: 'Path Traversal', cwes: ['CWE-22'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-78', controlTitle: 'OS Command Injection', cwes: ['CWE-78'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-94', controlTitle: 'Improper Control of Generation of Code (Code Injection)', cwes: ['CWE-94', 'CWE-95'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-798', controlTitle: 'Use of Hard-coded Credentials', cwes: ['CWE-798'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-502', controlTitle: 'Deserialization of Untrusted Data', cwes: ['CWE-502'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-918', controlTitle: 'Server-Side Request Forgery (SSRF)', cwes: ['CWE-918'] },
  { framework: 'CWE_TOP_25', controlId: 'CWE-250', controlTitle: 'Execution with Unnecessary Privileges', cwes: ['CWE-250'] },

  // 3. PCI DSS v4.0
  {
    framework: 'PCI_DSS_V4',
    controlId: 'PCI-Req-3.5',
    controlTitle: 'Req 3.5: Proteção de dados e algoritmos criptográficos fortes',
    cwes: ['CWE-328', 'CWE-338', 'CWE-311', 'CWE-256'],
  },
  {
    framework: 'PCI_DSS_V4',
    controlId: 'PCI-Req-6.2.4',
    controlTitle: 'Req 6.2.4: Prevenção de ataques comuns (Injection, XSS, Path Traversal, SSRF)',
    cwes: ['CWE-89', 'CWE-78', 'CWE-94', 'CWE-95', 'CWE-79', 'CWE-22', 'CWE-918'],
  },
  {
    framework: 'PCI_DSS_V4',
    controlId: 'PCI-Req-6.3.2',
    controlTitle: 'Req 6.3.2: Inventário de software e componentes terceiros (SBOM / SCA)',
    cwes: ['CWE-1395', 'CWE-1104'],
    categories: ['SCA'],
  },
  {
    framework: 'PCI_DSS_V4',
    controlId: 'PCI-Req-8.3',
    controlTitle: 'Req 8.3: Gestão forte de credenciais e proibição de segredos hardcoded',
    cwes: ['CWE-798', 'CWE-259', 'CWE-347'],
    categories: ['SECRETS'],
  },

  // 4. ISO/IEC 27001:2022 Annex A
  {
    framework: 'ISO_27001_2022',
    controlId: 'ISO-A.8.8',
    controlTitle: 'A.8.8: Gestão de vulnerabilidades técnicas',
    cwes: ['CWE-1395', 'CWE-1104', 'CWE-502'],
    categories: ['SCA'],
  },
  {
    framework: 'ISO_27001_2022',
    controlId: 'ISO-A.8.24',
    controlTitle: 'A.8.24: Uso de criptografia',
    cwes: ['CWE-328', 'CWE-338', 'CWE-311', 'CWE-256', 'CWE-916'],
  },
  {
    framework: 'ISO_27001_2022',
    controlId: 'ISO-A.8.25',
    controlTitle: 'A.8.25 / A.8.28: Ciclo de vida e codificação segura',
    cwes: ['CWE-89', 'CWE-78', 'CWE-94', 'CWE-95', 'CWE-79', 'CWE-22', 'CWE-918', 'CWE-390'],
  },
  {
    framework: 'ISO_27001_2022',
    controlId: 'ISO-A.5.17',
    controlTitle: 'A.5.17: Informações de autenticação e proteção de segredos',
    cwes: ['CWE-798', 'CWE-259'],
    categories: ['SECRETS'],
  },

  // 5. OWASP Top 10:2025 (A01:2025 to A10:2025)
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A01:2025',
    controlTitle: 'Broken Access Control (Path Traversal, Missing AuthZ, IDOR & SSRF)',
    cwes: ['CWE-22', 'CWE-284', 'CWE-285', 'CWE-200', 'CWE-352', 'CWE-639', 'CWE-862', 'CWE-863', 'CWE-918'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A02:2025',
    controlTitle: 'Security Misconfiguration (IaC, Container Root Privileges, XXE & CORS/TLS)',
    cwes: ['CWE-16', 'CWE-250', 'CWE-269', 'CWE-611', 'CWE-614', 'CWE-942', 'CWE-1004'],
    categories: ['IAC'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A03:2025',
    controlTitle: 'Software Supply Chain Failures (SCA, SBOM, Unpinned CI/CD Actions & Dependency Integrity)',
    cwes: ['CWE-1395', 'CWE-1104', 'CWE-829', 'CWE-494', 'CWE-506', 'CWE-1357'],
    categories: ['SCA'],
    ruleIdPrefixes: ['WH-SUPPLY-', 'WH-CICD-', 'githubactions:', 'sca:', 'winhood:SC-TAKEOVER-'],
    keywordHints: [
      'supply chain',
      'sbom',
      'unpinned',
      'dependency',
      'takeover',
      'repojacking',
      'dangling reference',
      'endereço livre',
    ],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A04:2025',
    controlTitle: 'Cryptographic Failures (Weak Hashes, Insecure PRNG, ECB/CBC & Missing TLS Verification)',
    cwes: ['CWE-326', 'CWE-327', 'CWE-328', 'CWE-338', 'CWE-311', 'CWE-256', 'CWE-295', 'CWE-916'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A05:2025',
    controlTitle: 'Injection (SQLi, NoSQLi, OS Command Injection, Code Injection, XSS & SSTI)',
    cwes: ['CWE-89', 'CWE-78', 'CWE-79', 'CWE-94', 'CWE-95', 'CWE-77', 'CWE-90', 'CWE-91', 'CWE-943', 'CWE-1336'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A06:2025',
    controlTitle: 'Insecure Design & Missing Guardrails',
    cwes: ['CWE-209', 'CWE-312', 'CWE-434', 'CWE-601', 'CWE-799', 'CWE-840'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A07:2025',
    controlTitle: 'Authentication Failures (Hardcoded Secrets, JWT Misuse & Missing AuthN)',
    cwes: ['CWE-287', 'CWE-306', 'CWE-798', 'CWE-259', 'CWE-347', 'CWE-384', 'CWE-521'],
    categories: ['SECRETS'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A08:2025',
    controlTitle: 'Software or Data Integrity Failures (Insecure Deserialization & Prototype Pollution)',
    cwes: ['CWE-502', 'CWE-1321', 'CWE-915', 'CWE-345', 'CWE-353'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A09:2025',
    controlTitle: 'Security Logging and Alerting Failures',
    cwes: ['CWE-778', 'CWE-117', 'CWE-532', 'CWE-223'],
  },
  {
    framework: 'OWASP_TOP_10_2025',
    controlId: 'A10:2025',
    controlTitle: 'Mishandling of Exceptional Conditions (Swallowed Exceptions, Unhandled Promises & Fail-Open Errors)',
    cwes: ['CWE-390', 'CWE-391', 'CWE-703', 'CWE-754', 'CWE-755', 'CWE-248', 'CWE-460', 'CWE-252', 'CWE-400', 'CWE-476'],
    ruleIdPrefixes: ['ts:S2486', 'typescript:S9383', 'WH-REL-', 'WH-ERR-'],
    keywordHints: ['empty catch', 'exception', 'floating promise', 'unhandled error', 'exceptional condition'],
  },

  // 6. OWASP Top 10 for LLM Applications 2025/2026
  {
    framework: 'OWASP_LLM_2025_2026',
    controlId: 'LLM01:2025',
    controlTitle: 'Prompt Injection (Direct & Indirect Untrusted Input in LLM Prompts)',
    cwes: ['CWE-74', 'CWE-77', 'CWE-1427'],
    ruleIdPrefixes: ['WH-AI-001', 'WH-AI-002', 'WH-LLM-01', 'semgrep:wh-ai-prompt'],
    keywordHints: ['prompt injection', 'untrusted prompt', 'llm prompt'],
  },
  {
    framework: 'OWASP_LLM_2025_2026',
    controlId: 'LLM02:2025',
    controlTitle: 'Sensitive Information Disclosure (PII, Credentials & Confidential Context Sent to LLMs)',
    cwes: ['CWE-200', 'CWE-359', 'CWE-532', 'CWE-798'],
    ruleIdPrefixes: ['WH-AI-003', 'WH-AI-004', 'WH-LLM-02'],
    keywordHints: ['llm sensitive', 'pii to llm', 'openai api key', 'anthropic api key'],
  },
  {
    framework: 'OWASP_LLM_2025_2026',
    controlId: 'LLM05:2025',
    controlTitle: 'Improper Output Handling (Executing or Rendering Unsanitized LLM Output in Sinks)',
    cwes: ['CWE-79', 'CWE-89', 'CWE-78', 'CWE-94', 'CWE-95'],
    ruleIdPrefixes: ['WH-AI-005', 'WH-AI-006', 'WH-LLM-05'],
    keywordHints: ['llm output', 'model output', 'improper output handling'],
  },
  {
    framework: 'OWASP_LLM_2025_2026',
    controlId: 'LLM06:2025',
    controlTitle: 'Excessive Agency (Unrestricted Tool Execution, Shell/Filesystem Access & Autonomous Actions)',
    cwes: ['CWE-250', 'CWE-269', 'CWE-284', 'CWE-862'],
    ruleIdPrefixes: ['WH-AI-007', 'WH-AI-008', 'WH-LLM-06'],
    keywordHints: ['excessive agency', 'autonomous tool', 'llm tool execution'],
  },
  {
    framework: 'OWASP_LLM_2025_2026',
    controlId: 'LLM07:2025',
    controlTitle: 'System Prompt Leakage (Hardcoded System Prompts & Internal Guardrail Exposure)',
    cwes: ['CWE-200', 'CWE-497', 'CWE-540'],
    ruleIdPrefixes: ['WH-AI-009', 'WH-LLM-07'],
    keywordHints: ['system prompt', 'prompt leakage'],
  },
  {
    framework: 'OWASP_LLM_2025_2026',
    controlId: 'LLM10:2025',
    controlTitle: 'Unbounded Consumption (Missing max_tokens, Timeout, Rate Limits or Cost Caps)',
    cwes: ['CWE-400', 'CWE-770', 'CWE-799'],
    ruleIdPrefixes: ['WH-AI-010', 'WH-LLM-10'],
    keywordHints: ['unbounded consumption', 'max_tokens', 'llm timeout'],
  },

  // 7. OWASP Mobile Top 10:2024 (M1 to M9 for Kotlin, Swift, Dart & Java)
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M1:2024',
    controlTitle: 'Improper Credential Usage (Hardcoded Mobile API Keys & Tokens)',
    cwes: ['CWE-798', 'CWE-259', 'CWE-321'],
    categories: ['SECRETS'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M2:2024',
    controlTitle: 'Inadequate Supply Chain Security (Vulnerable Mobile SDKs & Third-Party Packages)',
    cwes: ['CWE-1395', 'CWE-1104', 'CWE-829'],
    categories: ['SCA'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M3:2024',
    controlTitle: 'Insecure Authentication and Authorization',
    cwes: ['CWE-287', 'CWE-306', 'CWE-862', 'CWE-863', 'CWE-347'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M4:2024',
    controlTitle: 'Insufficient Input/Output Validation (SQLi, XSS, WebView & DeepLink Injection)',
    cwes: ['CWE-20', 'CWE-79', 'CWE-89', 'CWE-78', 'CWE-94', 'CWE-926'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M5:2024',
    controlTitle: 'Insecure Communication (Cleartext HTTP Traffic & Disabled TLS Verification)',
    cwes: ['CWE-295', 'CWE-319', 'CWE-311'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M6:2024',
    controlTitle: 'Inadequate Privacy Controls (PII Exposure in Logs & Device Identifiers)',
    cwes: ['CWE-359', 'CWE-532', 'CWE-200'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M7:2024',
    controlTitle: 'Insufficient Binary Protections & Debuggable Builds',
    cwes: ['CWE-489', 'CWE-215', 'CWE-693'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M8:2024',
    controlTitle: 'Security Misconfiguration (Exported Android Components & WebView JavaScript Enabled)',
    cwes: ['CWE-16', 'CWE-250', 'CWE-276', 'CWE-926'],
  },
  {
    framework: 'OWASP_MOBILE_2024',
    controlId: 'M9:2024',
    controlTitle: 'Insecure Data Storage (Unencrypted SharedPreferences, UserDefaults, SQLite & External Storage)',
    cwes: ['CWE-312', 'CWE-311', 'CWE-922', 'CWE-256'],
  },

  // 8. OWASP ASVS 5.0 (Levels 1, 2 and 3 mapped by CWE)
  {
    framework: 'OWASP_ASVS_5',
    controlId: 'ASVS-5.0-L1',
    controlTitle: 'Level 1 Baseline Controls (Injection, AuthN/AuthZ, Secrets, Path Traversal & Known CVEs)',
    cwes: ['CWE-89', 'CWE-78', 'CWE-79', 'CWE-22', 'CWE-798', 'CWE-287', 'CWE-306', 'CWE-862', 'CWE-1395', 'CWE-319', 'CWE-295'],
  },
  {
    framework: 'OWASP_ASVS_5',
    controlId: 'ASVS-5.0-L2',
    controlTitle: 'Level 2 Standard Defense (Cryptography, Deserialization, SSRF, XXE, Error Handling & Audit Logging)',
    cwes: ['CWE-327', 'CWE-328', 'CWE-338', 'CWE-502', 'CWE-918', 'CWE-611', 'CWE-390', 'CWE-703', 'CWE-755', 'CWE-778', 'CWE-352', 'CWE-434', 'CWE-1321'],
  },
  {
    framework: 'OWASP_ASVS_5',
    controlId: 'ASVS-5.0-L3',
    controlTitle: 'Level 3 High-Assurance Controls (Memory Safety, Supply Chain Pinning, Zero-Trust IaC & Resource Bounds)',
    cwes: ['CWE-787', 'CWE-125', 'CWE-416', 'CWE-119', 'CWE-190', 'CWE-476', 'CWE-250', 'CWE-829', 'CWE-400', 'CWE-1333'],
  },

  // 9. Official CWE Top 25 Most Dangerous Software Weaknesses (2024 Edition)
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-79', controlTitle: 'Rank #1: Improper Neutralization of Input During Web Page Generation (XSS)', cwes: ['CWE-79'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-787', controlTitle: 'Rank #2: Out-of-bounds Write', cwes: ['CWE-787'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-89', controlTitle: 'Rank #3: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)', cwes: ['CWE-89'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-352', controlTitle: 'Rank #4: Cross-Site Request Forgery (CSRF)', cwes: ['CWE-352'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-22', controlTitle: 'Rank #5: Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)', cwes: ['CWE-22'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-125', controlTitle: 'Rank #6: Out-of-bounds Read', cwes: ['CWE-125'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-78', controlTitle: 'Rank #7: Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)', cwes: ['CWE-78'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-416', controlTitle: 'Rank #8: Use After Free', cwes: ['CWE-416'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-862', controlTitle: 'Rank #9: Missing Authorization', cwes: ['CWE-862'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-434', controlTitle: 'Rank #10: Unrestricted Upload of File with Dangerous Type', cwes: ['CWE-434'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-94', controlTitle: 'Rank #11: Improper Control of Generation of Code (Code Injection)', cwes: ['CWE-94', 'CWE-95'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-20', controlTitle: 'Rank #12: Improper Input Validation', cwes: ['CWE-20'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-77', controlTitle: 'Rank #13: Improper Neutralization of Special Elements used in a Command (Command Injection)', cwes: ['CWE-77'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-287', controlTitle: 'Rank #14: Improper Authentication', cwes: ['CWE-287'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-269', controlTitle: 'Rank #15: Improper Privilege Management', cwes: ['CWE-269', 'CWE-250'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-502', controlTitle: 'Rank #16: Deserialization of Untrusted Data', cwes: ['CWE-502'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-200', controlTitle: 'Rank #17: Exposure of Sensitive Information to an Unauthorized Actor', cwes: ['CWE-200'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-863', controlTitle: 'Rank #18: Incorrect Authorization', cwes: ['CWE-863'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-918', controlTitle: 'Rank #19: Server-Side Request Forgery (SSRF)', cwes: ['CWE-918'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-119', controlTitle: 'Rank #20: Improper Restriction of Operations within the Bounds of a Memory Buffer', cwes: ['CWE-119'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-476', controlTitle: 'Rank #21: NULL Pointer Dereference', cwes: ['CWE-476'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-798', controlTitle: 'Rank #22: Use of Hard-coded Credentials', cwes: ['CWE-798'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-190', controlTitle: 'Rank #23: Integer Overflow or Wraparound', cwes: ['CWE-190'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-400', controlTitle: 'Rank #24: Uncontrolled Resource Consumption', cwes: ['CWE-400'] },
  { framework: 'CWE_TOP_25_2024', controlId: 'CWE-306', controlTitle: 'Rank #25: Missing Authentication for Critical Function', cwes: ['CWE-306'] },

  // 10. NIST SSDF (SP 800-218 v1.1)
  {
    framework: 'NIST_SSDF',
    controlId: 'PW.5',
    controlTitle: 'PW.5: Create Source Code by Adhering to Secure Coding Practices',
    cwes: ['CWE-89', 'CWE-78', 'CWE-79', 'CWE-22', 'CWE-94', 'CWE-95', 'CWE-502', 'CWE-918', 'CWE-327', 'CWE-328', 'CWE-338', 'CWE-390', 'CWE-703', 'CWE-755'],
  },
  {
    framework: 'NIST_SSDF',
    controlId: 'PW.6',
    controlTitle: 'PW.6: Configure Build, Container, and IaC Environments to Improve Executable Security',
    cwes: ['CWE-16', 'CWE-250', 'CWE-489', 'CWE-829'],
    categories: ['IAC'],
  },
  {
    framework: 'NIST_SSDF',
    controlId: 'PW.7',
    controlTitle: 'PW.7: Review and Analyze Human-Readable Code to Identify Vulnerabilities (SAST & Secrets)',
    cwes: ['CWE-798', 'CWE-287', 'CWE-306', 'CWE-862', 'CWE-863', 'CWE-200'],
    categories: ['SAST', 'SECRETS'],
  },
  {
    framework: 'NIST_SSDF',
    controlId: 'PW.8',
    controlTitle: 'PW.8: Test and Verify Software for Memory, Concurrency, and Resource Exhaustion Defects',
    cwes: ['CWE-787', 'CWE-125', 'CWE-416', 'CWE-476', 'CWE-400', 'CWE-190'],
  },
  {
    framework: 'NIST_SSDF',
    controlId: 'RV.1',
    controlTitle: 'RV.1: Identify and Confirm Third-Party Vulnerabilities on an Ongoing Basis (SBOM & SCA)',
    cwes: ['CWE-1395', 'CWE-1104', 'CWE-829'],
    categories: ['SCA'],
  },

  // 11. DISA Application Security & Development STIG V6
  {
    framework: 'DISA_STIG_V6',
    controlId: 'APSC-DV-001460',
    controlTitle: 'CAT I (APSC-DV-001460): Protect application from SQLi, Command Injection, XSS & Code Injection',
    cwes: ['CWE-89', 'CWE-78', 'CWE-77', 'CWE-79', 'CWE-94', 'CWE-95'],
  },
  {
    framework: 'DISA_STIG_V6',
    controlId: 'APSC-DV-002010',
    controlTitle: 'CAT I (APSC-DV-002010): Enforce FIPS 140-3 approved cryptography and strict TLS certificate validation',
    cwes: ['CWE-327', 'CWE-328', 'CWE-338', 'CWE-295', 'CWE-311', 'CWE-319'],
  },
  {
    framework: 'DISA_STIG_V6',
    controlId: 'APSC-DV-002510',
    controlTitle: 'CAT I (APSC-DV-002510): Prohibit embedded or hardcoded credentials, keys, and tokens',
    cwes: ['CWE-798', 'CWE-259', 'CWE-321'],
    categories: ['SECRETS'],
  },
  {
    framework: 'DISA_STIG_V6',
    controlId: 'APSC-DV-003110',
    controlTitle: 'CAT II (APSC-DV-003110): Enforce least privilege and non-root execution in runtime and IaC',
    cwes: ['CWE-250', 'CWE-269', 'CWE-284', 'CWE-862'],
    categories: ['IAC'],
  },
  {
    framework: 'DISA_STIG_V6',
    controlId: 'APSC-DV-003215',
    controlTitle: 'CAT II (APSC-DV-003215): Maintain third-party component hygiene (SCA/SBOM) and safe exception handling',
    cwes: ['CWE-1395', 'CWE-1104', 'CWE-390', 'CWE-703', 'CWE-755'],
    categories: ['SCA'],
  },
];

function isActiveComplianceFinding(f: NormalizedFinding): boolean {
  const st = f.lifecycleState || f.validationStatus;
  return (
    st !== 'FALSE_POSITIVE' &&
    st !== 'FALSE_POSITIVE_REVIEWED' &&
    st !== 'VERIFIED_RESOLVED' &&
    st !== 'NOT_REPRODUCIBLE'
  );
}

function matchesRulePrefix(ruleId: string, prefixes?: string[]): boolean {
  if (!prefixes || prefixes.length === 0) return false;
  const upperRule = ruleId.toUpperCase();
  return prefixes.some((p) => upperRule.startsWith(p.toUpperCase()));
}

function matchesKeywordHints(f: NormalizedFinding, hints?: string[]): boolean {
  if (!hints || hints.length === 0) return false;
  const haystack = `${f.title} ${f.description || ''} ${f.whyItIsAnIssue || ''}`.toLowerCase();
  return hints.some((h) => haystack.includes(h.toLowerCase()));
}

function matchesControlDescriptor(f: NormalizedFinding, ctrl: ControlDescriptor): boolean {
  if (f.cwe && ctrl.cwes.includes(f.cwe)) return true;
  if (ctrl.categories && ctrl.categories.includes(f.category)) return true;
  if (matchesRulePrefix(f.originalRuleId || '', ctrl.ruleIdPrefixes)) return true;
  return matchesKeywordHints(f, ctrl.keywordHints);
}

function createEmptyFrameworkMap(): Record<ComplianceFrameworkKey, ComplianceControlMappingEntry[]> {
  return {
    OWASP_TOP_10_2021: [],
    CWE_TOP_25: [],
    PCI_DSS_V4: [],
    ISO_27001_2022: [],
    OWASP_TOP_10_2025: [],
    OWASP_LLM_2025_2026: [],
    OWASP_MOBILE_2024: [],
    OWASP_ASVS_5: [],
    CWE_TOP_25_2024: [],
    NIST_SSDF: [],
    DISA_STIG_V6: [],
  };
}

export class ComplianceMapper {
  public static buildTraceabilityMatrix(params: {
    runId: string;
    findings: NormalizedFinding[];
    deterministicTimestamp?: string;
  }): ComplianceTraceabilityMatrix {
    const activeFindings = params.findings.filter(isActiveComplianceFinding);
    const byFramework = createEmptyFrameworkMap();
    const mappedFindingIds = new Set<string>();

    for (const ctrl of TRACEABILITY_CATALOG) {
      const matched = activeFindings.filter((f) => matchesControlDescriptor(f, ctrl));
      for (const f of matched) {
        mappedFindingIds.add(f.id);
      }

      const criticalOrBlockerCount = matched.filter(
        (f) => f.severity === 'BLOCKER' || f.severity === 'CRITICAL'
      ).length;

      const matchedCwes = Array.from(
        new Set(matched.map((m) => m.cwe).filter((c): c is string => Boolean(c)))
      ).sort((a, b) => a.localeCompare(b));

      byFramework[ctrl.framework].push({
        framework: ctrl.framework,
        controlId: ctrl.controlId,
        controlTitle: ctrl.controlTitle,
        status: matched.length > 0 ? 'FINDINGS_DETECTED' : 'NO_FINDINGS_IN_ANALYZED_SCOPE',
        findingsCount: matched.length,
        criticalOrBlockerCount,
        matchedCwes,
        evidenceFindingIds: matched.map((m) => m.id),
      });
    }

    return {
      generatedAt: params.deterministicTimestamp || new Date().toISOString(),
      runId: params.runId,
      disclaimer:
        'TRACEABILITY_ONLY_NOT_CERTIFICATION: Este mapeamento associa achados técnicos aos controles aplicáveis de OWASP Top 10 (2021/2025), OWASP LLM 2025/2026, OWASP Mobile 2024, OWASP ASVS 5.0, CWE Top 25 (2024), NIST SSDF, DISA STIG V6, PCI DSS v4.0 e ISO/IEC 27001:2022 apenas para rastreabilidade de engenharia e auditoria. Não representa nem substitui certificação ou auditoria formal.',
      scopeNotes: [
        'Ausência de achados em um controle indica apenas ausência de detecção no escopo estático/SCA/IaC analisado — não equivale a conformidade integral organizacional.',
        'Controles físicos, organizacionais e processuais fora do código-fonte não são mensurados pelo WinHood.',
      ],
      totalFindingsMapped: mappedFindingIds.size,
      byFramework,
    };
  }

  public static renderMarkdown(matrix: ComplianceTraceabilityMatrix): string {
    const lines: string[] = [
      `# WinHood Regulatory & Normative Traceability Matrix (2025/2026)`,
      ``,
      `- **Run ID:** \`${matrix.runId}\``,
      `- **Generated At:** \`${matrix.generatedAt}\``,
      `- **Total Unique Findings Mapped:** \`${matrix.totalFindingsMapped}\``,
      ``,
      `> **Disclaimer:** ${matrix.disclaimer}`,
      ``,
    ];

    for (const fw of ALL_COMPLIANCE_FRAMEWORKS) {
      const entries = matrix.byFramework[fw] || [];
      lines.push(`## ${fw}`);
      lines.push(`| Control ID | Title | Status | Findings | Critical/Blocker | Matched CWEs |`);
      lines.push(`| :--- | :--- | :--- | :---: | :---: | :--- |`);
      for (const entry of entries) {
        const cwes = entry.matchedCwes.length > 0 ? entry.matchedCwes.join(', ') : '-';
        lines.push(
          `| \`${entry.controlId}\` | ${entry.controlTitle} | \`${entry.status}\` | ${entry.findingsCount} | ${entry.criticalOrBlockerCount} | ${cwes} |`
        );
      }
      lines.push(``);
    }

    return lines.join('\n');
  }
}
