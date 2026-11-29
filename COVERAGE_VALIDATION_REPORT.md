# Relatório de Validação de Cobertura Real (`c8` + `v8-to-istanbul`) (`COVERAGE_VALIDATION_REPORT.md`)

- **Versão do WinHood:** `4.4.0`
- **Ambiente:** Linux x64, `Node.js v22`
- **Ferramentas utilizadas:** `c8@10.1.3` + `v8-to-istanbul` + `happy-dom@21.0.4` (testes interativos React 19) + `CoverageDomainInventory.ts` + `scripts/run-coverage-gate.mjs` + `scripts/coverage-runner-core.mjs`
- **Comando executado:** `npm run test:coverage`
- **Estado de validação:** **`VALIDATED (13/13 DOMÍNIOS OFICIAIS APROVADOS EM GATE RIGOROSO)`** *(zero déficits remanescentes, zero exclusões artificiais, zero redução de thresholds)*

---

## 1. Metodologia Convencional (`all: true` & SourceMap Estrito)

1. **Fonte Única de Verdade:** O catálogo `OFFICIAL_13_COVERAGE_DOMAINS` (`src/execution/CoverageDomainInventory.ts`) define os 13 domínios oficiais, seus diretórios e padrões de exclusão (`*.test.ts`, `*.test.tsx`, `types.ts`, `*.d.ts`). Tanto `scripts/run-coverage-gate.mjs` quanto o relatório consomem exatamente essa mesma lista.
2. **Gate Bloqueante nos 13 Domínios:** `scripts/run-coverage-gate.mjs` reprova (`exit code 1`) se **qualquer** um dos 13 domínios oficiais ficar abaixo do seu piso de linhas, funções ou branches — incluindo `src/components/`, `src/security/`, `src/execution/`, `src/desktop/` e `packages/vscode-extension/`.
3. **Instrumentação Real:** `c8` coleta cobertura V8 nativa durante a execução das **22 suítes de testes** (**175 testes aprovados, 0 falhas, 0 pulados**) com `all: true` — arquivos elegíveis não executados permanecem no denominador com `0%`.
4. **Validação de SourceMaps:** 86/86 arquivos elegíveis foram instrumentados e validados (`uninstrumentedFilesCount = 0`).
5. **Artefatos Gerados em Disco:** `coverage/coverage-summary.json`, `coverage/lcov.info` (caminhos relativos `^SF:src/`, zero `^SF:/`) e `coverage/index.html`.

---

## 2. Separação Estrita dos 3 Indicadores (`separatedIndicators`)

| Indicador | Medição Real (`npm run test:coverage`) | Estado | Significado |
|---|---|---|---|
| **1. `ingestionCoverage`** | **86 / 86** arquivos elegíveis ingeridos (102 descobertos, 16 excluídos por padrão de teste/tipo) = **`100.00%`** | `COMPLETE` | Escopo do inventário lido sem falhas. |
| **2. `analysisCoverage`** | **86 / 86** arquivos elegíveis mapeados por SourceMap/`FULL_AST` nos testes = **`100.00%`** (`0` não instrumentados) | `COMPLETE` | Cobertura estrutural total do código elegível. |
| **3. `testCoverage` (Núcleo 6 Domínios)** | **19 arquivos** (`src/analyzers/`, `src/scoring/`, `src/evidence/`, `src/comparability/`, `src/gate/`, `src/reports/`): **`88.90%` Linhas (`11.055/12.435`) · `94.77%` Funções (`145/153`) · `95.00%` Branches (`2.756/2.901`)** | `PASSED` | Thresholds globais do gate: `80% / 80% / 75%`. |
| **3b. `testCoverage` (Todos 13 Domínios)** | **86 arquivos** (100% dos 13 domínios oficiais sem exclusões): **`85.38%` Linhas (`52.806/61.849`) · `84.30%` Funções (`741/879`) · `89.61%` Branches (`8.815/9.837`)** | `PASSED (13/13)` | Todos os 13 domínios acima de seus pisos oficiais. |

---

## 3. Resultados nos Motores Críticos (Meta >= 95%)

| Motor Crítico | Arquivos | Lines (%) | Functions (%) | Branches (%) | Meta (>=95%) | Estado |
|---|---|---|---|---|---|---|
| `src/scoring/` | 1 | **100.00%** | **100.00%** | **100.00%** | Atingida | `VALIDATED` |
| `src/evidence/` | 2 | **100.00%** | **100.00%** | **100.00%** | Atingida | `VALIDATED` |
| `src/comparability/` | 1 | **100.00%** | **100.00%** | **98.08%** | Atingida | `VALIDATED` |

---

## 4. Detalhamento Completo dos 13 Domínios Oficiais

| # | Domínio (`domainId`) | Tier | Elegíveis | Excluídos | Executados | Lines % | Functions % | Branches % | Gate do Domínio |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `src/analyzers/` | `CORE_SECURITY_ENGINE` | 11 | 4 | 11 | **87.32%** | **93.14%** | **94.67%** | `PASSED` |
| 2 | `src/engine/` | `CORE_SECURITY_ENGINE` | 10 | 2 | 10 | **93.59%** | **96.30%** | **85.10%** | `PASSED` |
| 3 | `src/scoring/` | `CRITICAL_MOTOR` | 1 | 1 | 1 | **100.00%** | **100.00%** | **100.00%** | `PASSED` |
| 4 | `src/evidence/` | `CRITICAL_MOTOR` | 2 | 0 | 2 | **100.00%** | **100.00%** | **100.00%** | `PASSED` |
| 5 | `src/comparability/` | `CRITICAL_MOTOR` | 1 | 0 | 1 | **100.00%** | **100.00%** | **98.08%** | `PASSED` |
| 6 | `src/gate/` | `CORE_SECURITY_ENGINE` | 2 | 1 | 2 | **88.68%** | **95.24%** | **91.47%** | `PASSED` |
| 7 | `src/security/` | `CORE_SECURITY_ENGINE` | 2 | 3 | 2 | **82.03%** | **93.24%** | **95.23%** | `PASSED` |
| 8 | `src/execution/` | `CORE_SECURITY_ENGINE` | 6 | 1 | 6 | **81.10%** | **96.36%** | **94.98%** | `PASSED` |
| 9 | `src/integrations/` | `INTEGRATION_AND_UI` | 18 | 1 | 18 | **86.29%** | **91.30%** | **97.84%** | `PASSED` |
| 10 | `src/reports/` | `CORE_SECURITY_ENGINE` | 2 | 0 | 2 | **93.74%** | **100.00%** | **98.51%** | `PASSED` |
| 11 | `src/components/` | `INTEGRATION_AND_UI` | 26 | 2 | 26 | **81.11%** | **70.19%** | **81.66%** | `PASSED` |
| 12 | `src/desktop/` | `INTEGRATION_AND_UI` | 4 | 1 | 4 | **83.99%** | **97.30%** | **89.83%** | `PASSED` |
| 13 | `packages/vscode-extension/` | `INTEGRATION_AND_UI` | 1 | 0 | 1 | **97.44%** | **100.00%** | **86.32%** | `PASSED` |

**Nota de Integridade:** A elevação de `src/components/` (`27.62% L / 17.05% F` -> `81.11% L / 70.19% F / 81.66% B`) foi obtida exclusivamente com testes interativos reais em React 19 + `happy-dom` acoplados a um servidor Express real (`src/components/componentsInteractive.test.ts`), sem exclusão de nenhum componente do denominador e revelando inclusive um bug real de produção em `ReferenceIntelligenceModule.tsx` corrigido durante o processo.
