# Referência de Contratos de API do WinHood (`API_REFERENCE.md`)

Este documento descreve exclusivamente os contratos HTTP REST e formatos de intercâmbio do **WinHood Benchmarking** (`OpenAPI 3.0.3`, `SARIF 2.1.0`, `CycloneDX 1.5`, `SPDX 2.3`).

---

## 1. Especificação OpenAPI 3.0.3

- **Endpoint Público:** `GET /api/openapi.json`
- **Health Check Determinístico:** `GET /api/health`
- **Autenticação:** Cookie de sessão `HttpOnly` + cabeçalho `X-WinHood-CSRF` para operações mutáveis na interface web, ou `Authorization: Bearer <token>` para integrações de IDE e CI/CD.

---

## 2. Endpoints Principais de Análise, Quality Gate e Evidências

| Método e Rota | Descrição Técnica | Padrão Aberto / Contrato |
| :--- | :--- | :--- |
| `POST /api/analyze/sarif` | Executa o pipeline nativo AST + Taint + Segredos + IaC + SCA sobre um mapa de arquivos e retorna o relatório SARIF e a avaliação do gate. | `SARIF 2.1.0` |
| `GET /api/rules/catalog` | Retorna o catálogo versionado de regras com mapeamentos `CWE`, `OWASP Top 10 (2021)` e `CVSS v3.1`. | `CWE / OWASP / CVSS` |
| `GET /api/secrets/catalog` | Retorna o catálogo versionado de detecção de segredos e regras de entropia de Shannon. | Catálogo WinHood |
| `GET /api/quality-gates` | Lista os perfis versionados de Quality Gate (`winhood-standard-v2`, `winhood-zero-trust-v2`). | Gate Engine v2 |
| `POST /api/quality-gates/evaluate` | Avalia uma execução (`runId`) contra um Quality Gate versionado e retorna `gateHash` SHA-256. | Gate Engine v2 |
| `GET /api/runs/:runId/sbom` | Exporta a árvore de dependências assinada criptograficamente (`?format=cyclonedx\|spdx`). | `CycloneDX 1.5` / `SPDX 2.3` |
| `GET /api/reports/:runId/export` | Exporta relatórios auditáveis e assinados (`?format=pdf\|html\|sarif\|json\|md\|csv`). | `PDF 1.4` / `HTML` / `SARIF 2.1.0` / `JSON` |
| `GET /api/compliance/:runId/matrix` | Matriz de rastreabilidade técnica (não certificadora) para OWASP Top 10, CWE Top 25, PCI DSS v4.0 e ISO/IEC 27001. | Rastreabilidade Técnica |
| `POST /api/webhooks/sign-test` | Gera ou dispara webhook assinado via `HMAC-SHA256` protegido contra SSRF (`SsrfGuard`). | Webhook `X-WinHood-Signature` |
| `POST /api/integrations/pr-decoration` | Gera comentário estruturado de PR/MR com delta de apontamentos e decisão do Quality Gate. | GitHub / GitLab / Jenkins |

---

## 3. Contrato de Importação e Exportação SARIF 2.1.0

O WinHood importa e exporta relatórios estritamente em conformidade com o esquema **OASIS SARIF 2.1.0**:

- **Exportação:** Cada apontamento (`NormalizedFinding`) inclui `ruleId`, `level`, `message`, `locations` (arquivo, linha inicial/final, coluna), `codeFlows` (para caminhos Source-to-Sink de Taint Analysis) e `properties` (`cwe`, `owasp`, `cvssBaseScore`, `mqrImpacts`, `confidence`).
- **Importação:** O WinHood aceita relatórios gerados por quaisquer ferramentas que exportam SARIF 2.1.0 via `POST /api/external-reports/import` ou `winhood sarif-import --input <arquivo.sarif>`, preservando a proveniência (`EXTERNAL_TEST_REPORT_IMPORTED`) e o hash SHA-256 do artefato original.

---

## 4. Endpoints do WinHood AI Assistant (Multi-Provedor, Memória SQLite e SSE)

Todas as operações de IA do WinHood são estritamente **somente leitura e não normativas** (não alteram pontuações oficiais, severidades ou decisões do Quality Gate) e mantêm credenciais de provedores exclusivamente no backend (`OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `WINHOOD_OLLAMA_URL`).

| Método e Rota | Descrição Técnica | Contrato |
| :--- | :--- | :--- |
| `GET /api/ai/providers` | Lista status real de disponibilidade, modelos e política de privacidade para `ollama` (padrão local), `openai` (Responses API) e `deepseek` (Chat Completions API). | `JSON` (nunca expõe segredos) |
| `GET /api/ai/conversations` | Lista conversas persistentes em SQLite filtradas opcionalmente por `runId`, `softwareId` e `projectId`. | `SQLite ai_conversations` |
| `POST /api/ai/conversations` | Cria nova conversa vinculada ao escopo da avaliação (`projectId`, `softwareId`, `runId`, `findingId`), provedor e modelo. | `201 Created` |
| `GET /api/ai/conversations/:id` | Retorna metadados da conversa e histórico completo de mensagens (`ai_messages`) com traces de ferramentas e referências de evidência. | `JSON` |
| `PATCH /api/ai/conversations/:id` | Atualiza título, provedor, modelo ou achado focado (`findingId`) da conversa. | `JSON` |
| `POST /api/ai/conversations/:id/reset` | Limpa o histórico de mensagens mantendo o vínculo com a avaliação ativa. | `JSON` |
| `DELETE /api/ai/conversations/:id` | Exclui permanentemente a conversa e suas mensagens do SQLite local. | `JSON` |
| `POST /api/ai/conversations/:id/messages` | Envia mensagem ao assistente com 13 ferramentas de consulta somente leitura, isolamento `<UNTRUSTED_CODE_SNIPPET>` e consentimento explícito obrigatório (`externalProviderConsent: true`) para provedores externos (`openai`/`deepseek`). Suporta `Accept: text/event-stream` (`SSE`) e resposta JSON. | `SSE` (`meta`, `tool_start`, `tool_result`, `token`, `references`, `done`, `error`) / `JSON` |
| `POST /api/ollama/chatbot` | **Compatibilidade / Modo Secundário:** Modo Rápido Offline Determinístico (sem IA generativa), preservado para consultas estruturadas sem LLM. | `JSON` (legado) |

