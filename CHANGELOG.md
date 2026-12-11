# Changelog — WinHood Benchmarking (`CHANGELOG.md`)

Todas as mudanças notáveis da plataforma **WinHood Benchmarking** seguem **Versionamento Semântico (SemVer 2.0.0)** sem quebra dos contratos públicos existentes.

---

## [Unreleased — Evolução v4.4.0] - 2026-12-11 — WinHood AI Assistant Multi-Provedor, Hardening de Segredos/Docker, Checksums Tree-sitter WASM e Paridade por Ocorrência

- **WinHood AI Assistant Multi-Provedor (`src/server/ai/*`, `src/storage/AIConversationStore.ts`, `src/components/ai/WinHoodConversationalAssistantPanel.tsx`):** Transformação do chatbot em assistente conversacional real com streaming SSE, memória persistente em SQLite (`ai_conversations`, `ai_messages`), 13 ferramentas de consulta estritamente somente leitura sobre a avaliação ativa, isolamento anti-prompt-injection (`<UNTRUSTED_CODE_SNIPPET>`), modo estritamente não normativo e suporte a **Ollama Local** (padrão), **OpenAI GPT (Responses API)** e **DeepSeek (Chat Completions API)** com chaves apenas no backend e consentimento explícito para provedores externos. Preservação retrocompatível de `/api/ollama/chatbot` como modo secundário *Offline Determinístico (sem IA generativa)*.
- **Higiene de Segredos, Auditoria Docker Separada e Fonte Única de Versão (`src/security/SecretRedactor.ts`, `src/security/StartupSecretGuard.ts`, `src/security/DockerProductionAudit.ts`, `src/shared/versionInfo.ts`, `.env.docker.example`):** Proteção contra empacotamento de `.env*`, validação de segredos obrigatórios no boot sem auto-rotação de chave mestra, redação universal de segredos, auditoria Docker distinguindo controles estáticos (com SHA-256 dos manifestos reais e auditoria por serviço incluindo `ollama`) de execução runtime (`NOT_EXECUTED` quando daemon Docker está indisponível) e fonte única de versionamento (`4.4.0` plataforma/motor, `5.0.0-m3` catálogo).
- **Verificação SHA-256 de Gramáticas Tree-sitter WASM (`src/analyzers/treeSitterWasmManifest.ts`, `src/analyzers/ParserRegistry.ts`):** Validação fail-closed de integridade SHA-256 das gramáticas WASM com declaração honesta de profundidade (`FULL_AST`, `TREE_SITTER_AST`, `STRUCTURAL_AST`, `IAC_STRUCTURAL`).
- **Paridade Real por Ocorrência (`src/integrations/mqr-bridge/SonarParityComparator.ts`):** Correspondência individual de achados por regra equivalente, arquivo, linha, coluna, proximidade (±3 linhas) e tipo (evitando colapso de ocorrências repetidas no mesmo arquivo), além de métricas comparativas `Precision`, `Recall`, `F1-Score`, `FPR`, `FNR`, cobertura de regras equivalentes e suporte a comparação de mesmo commit e duração de execução.

---

## [4.4.1] - 2026-12-07 — Benchmark Independente de Precisão, Auditoria de Catálogo (36 Regras), Paridade SonarCloud (12 Métricas), Auditoria Docker e Relatório de Reprodutibilidade

- **Catálogo de Regras v4.4.1 e Auditoria de Scanners (`src/analyzers/RuleRegistry.ts`, `src/analyzers/plugins/AnalyzerPluginSystem.ts`, `src/analyzers/precisionAudit.test.ts`):** Expansão para 36 regras com 100% de metadados obrigatórios auditados via `RuleRegistry.auditCatalogCompleteness()` (`taint:S5135` CWE-502, `iac:GHA-002` CWE-829, criptografia desabilitada em `iac:TF-002`, suporte a `Dockerfile.*` e redução de falsos positivos em `iac:GHA-001`), além de validação automatizada nas 12 classes de vulnerabilidade.
- **Benchmark Independente de Precisão (`src/validation/PrecisionBenchmarkSuite.ts`, `npm run benchmark:precision`):** Corpus de 29 casos com separação explícita entre proveniência real externa, padrão adaptado e sintético interno, métricas exatas `TP`/`FP`/`TN`/`FN`/`Precision`/`Recall`/`F1-Score`/`Accuracy` (retornando `NOT_MEASURED` em denominadores nulos), IC 95% de Wilson, digests SHA-256 e relatórios JSON + HTML5.
- **Comparador de Paridade SonarCloud (`src/integrations/mqr-bridge/SonarParityComparator.ts`):** Comparação estruturada das 12 métricas obrigatórias e achados via mapeamento explícito `WINHOOD_TO_SONAR_RULE_MAP`, marcando regras não mapeadas como `NOT_COMPARABLE` e bloqueando alegações de equivalência quando o SonarCloud não for executado.
- **Auditoria de Produção Docker e Relatório de Reprodutibilidade (`src/security/DockerProductionAudit.ts`, `src/reports/ReproducibilityValidationReport.ts`, `npm run verify:docker-audit`, `npm run report:validation`):** Verificação estática dos 11 controles de segurança Docker, testes reais de carga/concorrência/queda-recuperação/persistência nos bundles de produção (`dist-server/`) e relatório externo reproduzível (JSON, HTML5, Markdown) com taxonomia estrita de 6 estados.

---

## [4.4.0] - 2026-11-29 — Estabilização Docker-First (4 Módulos), Scanners v2.7.1/v10.15.0, Gate Rigoroso nos 13 Domínios e Prontidão para Release

### Módulo 1 & Módulo 2 — Docker-First, Worker Isolado e Qualidade Analítica
- **Correção crítica de download e integridade no `Dockerfile.scanner-worker`:** Atualização do OSV-Scanner para `2.7.1` com checksum oficial `osv-scanner_SHA256SUMS` (corrigindo erro 404 na versão anterior), ESLint offline `10.15.0`, alinhamento de `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/data/scanner-cache/osv` e verificação `--version` dos 8 scanners no build; todos os 12 assets de release (`amd64` + `arm64` + SHA-256) validados via `scripts/verify-scanner-assets.mjs`.
- **Bootstrap automático e atualização atômica das bases offline SCA (`scripts/docker-up.{sh,ps1}`, `scripts/docker-update-scanner-dbs.{sh,ps1}`):** Layout `osv-scalibr/<ecossistema>/all.zip`, resolução dinâmica de volume Compose, `--check-only`/`-CheckOnly`, `--skip-db-update`/`-SkipDbUpdate`, auto-teste offline pré-swap, rollback automático, diagnóstico específico de erros Docker/porta e compatibilidade com diretórios contendo espaços.
- **Validação rigorosa dos scanners (`src/worker/scannersValidation.test.ts`):** Catálogo unificado (`SCANNER_TOOL_CATALOG`), validação fail-closed de manifesto (`validateOfflineDbManifest` com 17 códigos), parsers positivos/negativos/malformados dos 8 scanners, execução real ao vivo do ESLint `10.15.0`, cancelamento real de process-group em timeout e geração/correlação SBOM/SCA nos 9 ecossistemas (CycloneDX 1.5/1.7, SPDX 2.3/3.0.1, SARIF 2.1.0).

### Módulo 3 & Módulo 4 — Gate 13/13 de Cobertura, Budget ESLint, Prontidão UX e Auditoria Real em Browser
- **Gate bloqueante nos 13 domínios oficiais (`scripts/run-coverage-gate.mjs` & `src/components/componentsInteractive.test.ts`):** Todos os 13 domínios agora falham o gate se abaixo dos pisos oficiais; suíte interativa React 19 + `happy-dom` acoplada ao backend Express real elevou `src/components/` para `81.11% L / 70.19% F / 81.66% B`, levando o monorepo a **13/13 domínios aprovados** (`85.38% L / 84.30% F / 89.61% B`, **175/175 testes**).
- **Redução real de warnings ESLint sem supressões:** Redução de `349` para `252` warnings (`0` erros, `0` `no-unused-vars`, `0` `react-hooks/exhaustive-deps`) e teto bloqueante `--max-warnings 252` em `package.json`.
- **Painel de Prontidão Operacional (`src/components/ScannerReadinessPanel.tsx`) e correções reais de UI:** Exibido acima da dobra no `DashboardModule`, reportando estado honesto do backend, worker isolado e bases offline SCA; correção de crash defensivo em `ReferenceIntelligenceModule.tsx` e correção de sobreposição de texto (`Quality Gate: INCONCLUSIVE` vs `Dívida Técnica`) descoberta durante inspeção visual em Chromium headless.
- **E2E ampliado & Relatório de Prontidão (`scripts/verify-docker-local-web.mjs`, `scripts/verify-doc-links.mjs`, `RELEASE_READINESS_REPORT.md`):** 10/10 verificações E2E self-hosted, 38/38 links internos Markdown válidos e relatório consolidado transparente com marcação explícita de itens `NOT_EXECUTED`.

---

## [4.4.0-rc1] - 2026-11-18 — Remediação Pós-Auditoria CI (`44141919950`), Governança NPM, Cobertura `c8` + `v8-to-istanbul`, Keystore Fail-Closed e UI Honesta

### Desbloqueio Multiplataforma de CI/CD e Governança de Dependências (Fases 1, 2 & 8)
- **Resolução do erro Windows `@typescript/typescript-win32-x64`:** Padronização em `typescript@5.9.3` (JavaScript puro multiplataforma) e `npm ci --ignore-scripts` com `package-lock.json` v3 único (zero `bun.lock`).
- **Verificador Semântico de Posicionamento Independente (`scripts/verify-independent-positioning.mjs`):** Permite referências técnicas legítimas e avisos de consentimento do usuário (`PrivacyAndTermsModal.tsx`), bloqueando apenas alegações falsas de parceria comercial, certificação oficial ou propriedade de terceiros (5/5 cenários de autoteste verificados).
- **Governança de Vulnerabilidades NPM (`scripts/verify-npm-audit.mjs` & `security/npm-audit-exceptions.json`):** Eliminação permanente de 6 advisories na cadeia `electron-builder`/`node-gyp` e governança formal com prazo de validade (`2027-02-17`) e controles compensatórios para os 5 advisories build-time remanescentes de `picomatch <= 4.0.7` (`GHSA-fc5q-39xc-vjpf`).
- **Agregador Causal de CI (`scripts/ci-summary.mjs`) & Actions Node 24:** Pinagem por SHA de 40 caracteres (`actions/checkout@3d3c42e...`, `actions/setup-node@949feb2...`, `actions/upload-artifact@cf430e0...`), guarda `hashFiles(...) != ''` nos uploads e sumário multi-job validado em 7 cenários.

### Cobertura Convencional `c8` + `v8-to-istanbul` (`all: true`) (Fase 4)
- **Motor Oficial `c8@10.1.3` (`scripts/coverage-runner-core.mjs` & `scripts/run-coverage-gate.mjs`):** Conversão AST real V8 -> Istanbul com `all: true` e validação estrita de `SourceMap` derivada de uma única fonte (`OFFICIAL_13_COVERAGE_DOMAINS` em `src/execution/CoverageDomainInventory.ts`).
- **Calibração Matemática (`src/execution/coverageEngine.test.ts`):** Validada contra 11 microprojetos de referência (100%, 0% não importado, ~50% linhas, `if/else`, ternário, switch, curto-circuito `&&`/`||`/`??`, funções declaradas vs invocadas, tipos TS, SourceMap corrompido e múltiplos domínios).

### Keystore `PRODUCTION_SECURE` Fail-Closed, Quality Gate Unificado e Comparabilidade (Fases 3, 5, 6 & 10)
- **Keystore `WINHOOD-ENVELOPE-V2` Fail-Closed (`src/security/KeyManagementService.ts`):** Exige Windows DPAPI, macOS Keychain, Linux Secret Service ou `WINHOOD_KEYSTORE_MASTER_SECRET` em `PRODUCTION_SECURE`, bloqueando fallback para arquivo `.kek` local; separa `trust-store.json` de `keystore.json` e impede reutilização de `SONAR_SECRET_SALT`.
- **Quality Gate sem Fudge Factor (`src/gate/QualityGateEngine.ts` & `src/engine/scoringEngine.ts`):** Remoção da supressão de achados em changesets `< 20` linhas e unificação da lógica de decisão entre motor de score e Quality Gate (9 cenários validados).
- **Comparabilidade A/B com Manifesto Verificável (`src/comparability/index.ts`):** Rejeição de flags booleanas soltas sem `ComparabilityManifest` completo e hashes SHA-256 verificados.
- **Matriz Auth/TOTP/Scrypt (`src/security/security.test.ts`):** Validação E2E de QR Code PNG offline, persistência em restart, disable/reconfiguração TOTP, migração `N=16384 -> N=32768` e proteção contra downgrade.

### Split de 3 Conjuntos no Golden Dataset e Honestidade da UI (Fases 7, 11 & 12)
- **Golden Dataset em 3 Conjuntos (`DEVELOPMENT`, `REGRESSION`, `INTERNAL_HOLDOUT`):** Cobertura das 8 linguagens declaradas, IC 95% de Wilson, alerta operacional `n < 30` e declaração explícita de autoria interna.
- **UI Honesta & Suíte E2E de 10 Fluxos (`src/components/uiAndE2e.test.ts`):** Remoção de fallbacks numéricos fabricados em `DashboardModule.tsx`, `SonarDockerCloudHubModule.tsx`, `ToolsAndIntegrationsModule.tsx` e `HardwareAndDisplayBenchmarkModule.tsx` em favor de `NOT_MEASURED` / `N/A`, validada por auditoria DOM SSR e 10 fluxos HTTP reais.
