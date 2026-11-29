# Relatório Consolidado de Prontidão para Release — WinHood Benchmarking v4.4.0

- **Produto:** WinHood Benchmarking (`v4.4.0`) — Plataforma independente Docker-First, Local-First e Local-Web de auditoria de segurança (SAST, Taint Interprocedural, Segredos, IaC, SCA/SBOM), qualidade MQR, Quality Gates versionados, evidências criptográficas e benchmarking comparativo A/B.
- **Data da auditoria (Estabilização P0):** `2026-11-29` (base auditada: commit `86e94efa6ce09fe47a841f6a3da2009952136d62`)
- **Ambiente de verificação executado:** Container Linux x64 (`Node.js v22.23.5`, `npm 10.9.9`, `Chromium` headless via `playwright-cli` validado na rodada anterior). **Ausentes neste sandbox:** daemon `docker`, `pwsh`, repositório `.git` e credenciais `SONAR_TOKEN`.
- **Veredicto consolidado:** **`PARCIAL` (`PARTIAL`)**
  - **100% das verificações reproduzíveis localmente após a estabilização P0 (instalação limpa `npm ci --ignore-scripts`, `npm ci --omit=dev --ignore-scripts`, `npm ls --depth=0`, `176/176` testes, `44/44` testes de segurança, `13/13` domínios de cobertura, `0` erros TS/ESLint, `0` vulnerabilidades npm, `12/12` assets de release HTTP 200, `10/10` checks E2E self-hosted, `40/40` links Markdown, testes comportamentais de `scripts/docker-up.sh` e `7/7` cenários `ci-summary`):** **`PASS`**
  - **Build/execução ao vivo dos containers Docker (`docker compose config/build/up`), PowerShell Windows e execução remota no GitHub Actions / SonarCloud Quality Gate:** **`NOT_EXECUTED`** *(por indisponibilidade de daemon Docker, `pwsh`, `.git` e `SONAR_TOKEN` no ambiente sandbox — nunca presumidos como aprovados; o modo `--self-hosted` NÃO substitui a validação em Docker Engine real)*.

---

## 1. Intervenção Corretiva P0 (29/11/2026) — Bloqueadores Críticos Resolvidos

| Bloqueador P0 Auditado | Causa Raiz Confirmada | Correção Aplicada e Evidência | Estado Local |
|---|---|---|---|
| **Falha 1 & 2 — Dessincronização `package.json` / `package-lock.json` (`EUSAGE` no `npm ci`)** | `happy-dom@^21.0.4` e 6 dependências transitivas (`@types/whatwg-mimetype`, `@types/ws`, `buffer-image-size`, `entities`, `whatwg-mimetype`, `ws`) estavam ausentes do `package-lock.json`; adicionalmente, `172` entradas do lockfile antigo não possuíam URL `resolved`/hash `integrity` e existia um `bun.lock` conflitante na raiz. | Removido `bun.lock` conflitante e regenerado `package-lock.json` limpo (`lockfileVersion: 3`, `660` pacotes auditados, `0` vulnerabilidades, `0` pacotes não-bundled sem `resolved`/`integrity` SHA-512). Provado em diretório isolado (`npm ci --ignore-scripts`, `npm ci --omit=dev --ignore-scripts`, `npm ls --depth=0`). | **`PASS`** |
| **Falha 3 — Ausência de `.env.docker.example` na branch `main` (HTTP 404)** | Arquivo `.env.docker.example` não constava no último push remoto embora exista localmente e esteja liberado em `.gitignore` (`!.env.docker.example`). | Verificado conteúdo completo sem segredos reais (`replace-with-64-hex-chars-...`), alinhado a `docker-compose.yml`, `scripts/docker-up.{sh,ps1}`, `README.md` e `backendHardening.test.ts`; adicionada checagem bloqueante de presença nos dois workflows CI e instrução explícita de `git add .env.docker.example` para o commit de release. | **`PASS`** *(local; push remoto `NOT_EXECUTED`)* |
| **Recuperação dos Workflows GitHub Actions (`build.yml` & `ci-multiplatform.yml`)** | Falha na etapa inicial `npm ci --ignore-scripts` impedia todo o pipeline e não havia guarda de paridade direta `package.json <-> package-lock.json` + `.env.docker.example` antes do build Docker. | Endurecidos `.github/workflows/build.yml` e `.github/workflows/ci-multiplatform.yml` com verificação fail-fast de paridade do lockfile + `.env.docker.example`, `npm ls --depth=0`, `npm run test:security`, `node scripts/verify-npm-audit.mjs`, `node scripts/verify-scanner-assets.mjs` e `docker compose --env-file .env.docker.example config -q`; mantido relato transparente `NOT_EXECUTED` se `SONAR_TOKEN` ausente. | **`PASS`** *(estático; execução remota `NOT_EXECUTED`)* |
| **Proteção Anti-Regressão Permanente** | Ausência de teste automatizado garantindo paridade completa `package.json <-> package-lock.json` + hashes SHA e guarda de `.env.docker.example`/CI. | Novo teste `P0 Stabilization Regression` adicionado em `src/security/backendHardening.test.ts` (44/44 testes de segurança passando). | **`PASS`** |

---

## 2. Preservação da Arquitetura Docker-First & Local-First

| Propriedade Arquitetural | Implementação Verificada | Estado |
|---|---|---|
| Separação `winhood` vs `winhood-scanner-worker` | `Dockerfile`, `Dockerfile.scanner-worker`, `docker-compose.yml` | **`PASS`** *(estático + self-hosted; Docker ao vivo `NOT_EXECUTED`)* |
| Usuário não-root (`winhood`, UID/GID `1001`) | Ambos Dockerfiles e serviços Compose | **`PASS`** |
| `cap_drop: [ALL]` e `no-new-privileges:true` | Ambos serviços Compose | **`PASS`** |
| Ausência total de `/var/run/docker.sock` | Validado por `backendHardening.test.ts` | **`PASS`** |
| Rede isolada sem internet no worker (`internal: true`) | `winhood_scanner_internal` no `docker-compose.yml` | **`PASS`** |
| Filesystem raiz somente leitura (`read_only: true`) + `tmpfs` (`noexec,nosuid`) | Worker com `/tmp`, `/tmp/winhood-workspaces`, `/home/winhood/.semgrep`, `/home/winhood/.cache` | **`PASS`** |
| Cache offline montado somente leitura (`:ro`) | `winhood_scanner_cache:/data/scanner-cache:ro` + `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` | **`PASS`** |
| Autenticação Bearer em tempo constante (`timingSafeEqual`) | Rejeita HTTP `401` sem token e com token inválido (`verify-docker-local-web.mjs`) | **`PASS`** |
| Local-Web livre de login obrigatório / GitHub OAuth / Windows Hello | Acesso direto em `http://127.0.0.1:3000` (TOTP 2FA opcional) | **`PASS`** |
| Criptografia em repouso (`AES-256-GCM`) e auditoria de disco | `auditPersistentDataDir` limpo (`clean=true`, 2 bundles cifrados, 10 diretórios auditados) | **`PASS`** |

---

## 3. Auditoria de Instalação Limpa, Scripts e Assets de Release

- **Instalação limpa determinística (pós-sincronização P0):**
  - Diretório isolado (somente `package.json` + `package-lock.json`): `npm ci --ignore-scripts` + `npm ls --depth=0` -> **`PASS`** (`660` pacotes, `0` vulnerabilidades).
  - Estágio de produção isolado (equivalente a `Dockerfile` `deps` e `Dockerfile.scanner-worker` `worker-deps`): `npm ci --omit=dev --ignore-scripts` + `npm ls --omit=dev --depth=0` -> **`PASS`** (`112` pacotes, `0` vulnerabilidades).
  - Workspace completo: `npm ci --ignore-scripts` + `npm ls --depth=0` -> **`PASS`** (`0` pacotes faltantes/extrâneos).
- **Verificação ao vivo de assets (`node scripts/verify-scanner-assets.mjs`):** **`PASS`** — `12/12` URLs oficiais (Gitleaks `8.24.0`, OSV-Scanner `2.7.1` com `osv-scanner_SHA256SUMS`, Syft `1.20.0`, Grype `0.89.0` para `amd64`, `arm64` e arquivos de checksum) retornaram HTTP `200`.
- **Scripts de ciclo de vida (`scripts/docker-up.{sh,ps1}`, `scripts/docker-down.{sh,ps1}`, `scripts/docker-update-scanner-dbs.{sh,ps1}`):**
  - `bash -n scripts/docker-up.sh scripts/docker-down.sh scripts/docker-update-scanner-dbs.sh`: **`PASS`** (zero CRLF em `.sh`).
  - Validação comportamental não-destrutiva em diretório temporário com espaços: `--help` (`exit 0`), argumento inválido (`exit 2`), diagnóstico `DOCKER_CLI_MISSING` (`exit 1`), geração automática de `.env.docker` (`chmod 600`, segredos hex de 64 chars), substituição automática de placeholders `replace-with-*` copiados de `.env.docker.example`, e preservação intacta de `WINHOOD_PORT` e segredos customizados: **`PASS`**.

---

## 4. Matriz de Scanners Empacotados (8) vs Opcionais (5)

| Scanner | Versão Pinada | Empacotamento | Estado Honestidade | Validação Executada |
|---|---|---|---|---|
| **Ruff** | `0.9.6` | Worker venv | `OPERATIONAL` | Parser positivo/negativo/malformado (`PASS`); container ao vivo (`NOT_EXECUTED`) |
| **Bandit** | `1.8.3` | Worker venv | `OPERATIONAL` | Parser positivo/negativo/malformado (`PASS`); container ao vivo (`NOT_EXECUTED`) |
| **Semgrep** | `1.109.0` | Worker venv + regras offline | `OPERATIONAL` | Parser + env sanitizado + regras `winhood-core.yaml` (`PASS`); container ao vivo (`NOT_EXECUTED`) |
| **Gitleaks** | `8.24.0` | Binário + SHA-256 (`amd64`/`arm64`) | `OPERATIONAL` (`--redact`) | Release HTTP 200 + parser + redação PEM/tokens (`PASS`); container ao vivo (`NOT_EXECUTED`) |
| **ESLint** | `10.15.0` | npm pinado + flat config offline | `OPERATIONAL` | **Execução real ao vivo** via `runIsolatedScannerTool` (código limpo vs vulnerável + limpeza de workspace) (**`PASS`**) |
| **Syft** | `1.20.0` | Binário + SHA-256 (`amd64`/`arm64`) | `OPERATIONAL` | Release HTTP 200 + parser CycloneDX (`PASS`); container ao vivo (`NOT_EXECUTED`) |
| **Grype** | `0.89.0` | Binário + SHA-256 + cache `:ro` | `DATABASE_UNAVAILABLE` sem cache íntegro | Release HTTP 200 + parser + `validateOfflineDbManifest` (`PASS`); container ao vivo (`NOT_EXECUTED`) |
| **OSV-Scanner** | `2.7.1` | Binário + `osv-scanner_SHA256SUMS` + `osv-scalibr` `:ro` | `DATABASE_UNAVAILABLE` sem cache íntegro | Release HTTP 200 + parser + `validateOfflineDbManifest` (`PASS`); container ao vivo (`NOT_EXECUTED`) |
| **CodeQL, Roslyn, SpotBugs, Checkstyle, Trivy** | Opcionais | Não empacotados na imagem slim | `NOT_INSTALLED` (importação via SARIF 2.1.0) | Catálogo + veredicto `INCONCLUSIVE` (`PASS`) |

---

## 5. Resultados Consolidados dos Testes Automatizados (Pós-`npm ci`)

| Suíte / Comando | Estado | Evidência Exata |
|---|---|---|
| `npm test` / `npm run test:coverage` (22 suítes) | **`PASS`** | **176 / 176** testes aprovados (`0` falhas, `0` pulados, `0` cancelados) |
| `npm run test:security` | **`PASS`** | **44 / 44** aprovados (incluindo guarda P0 de paridade `package-lock.json`, hashes SHA-512, `.env.docker.example` e workflows CI) |
| `npm run check:browser-imports` & `test:browser-imports` | **`PASS`** | **5 / 5** aprovados (`39` módulos frontend/shared, `0` imports Node proibidos) |
| `src/worker/scannersValidation.test.ts` | **`PASS`** | **7 / 7** aprovados (catálogo, 8 parsers, ESLint ao vivo, kill timeout, scripts Bash, 9 ecossistemas SBOM, `osv-scalibr`) |
| `src/components/componentsInteractive.test.ts` | **`PASS`** | Todos os 26 componentes React 19 exercitados com backend Express real via `happy-dom@21.0.4` |

---

## 6. Cobertura de Código Real (`c8` + `v8-to-istanbul`, `all: true`) — Gate 13/13 Aprovado

- **Núcleo Auditado (6 domínios, 19 arquivos):** **`88.90%` Linhas · `94.77%` Funções · `95.00%` Branches** (Meta `80% / 80% / 75%` -> **`PASS`**)
- **Todos os 13 Domínios Oficiais (86 arquivos elegíveis, `0` não instrumentados, `0` déficits):** **`85.18%` Linhas · `84.41%` Funções · `89.67%` Branches** (**`13/13 PASS`**)
- **Artefatos LCOV para SonarCloud:** `coverage/lcov.info`, `coverage/coverage-summary.json` e `coverage/index.html` gerados e não vazios; caminhos relativos `^SF:src/` verificados e zero caminhos absolutos `^SF:/` (**`PASS`**).

---

## 7. Qualidade Estática, Builds, Auditoria e Verificação E2E Self-Hosted

| Verificação | Estado | Evidência Exata |
|---|---|---|
| `npm run typecheck` (`tsc --noEmit`) | **`PASS`** | `0` erros |
| `npm run lint` (`eslint . --max-warnings 252`) | **`PASS`** | `0` erros, `252` warnings (dentro do teto anti-regressão; `0` `NOSONAR`/`@ts-ignore`/`eslint-disable`) |
| `npm run build` (Vite `v8.4.0`) | **`PASS`** | `1.694` módulos transformados em `915ms`, `dist/index.html` gerado |
| `npm run build:server` (esbuild ESM) | **`PASS`** | `dist-server/server.mjs` (`1738.3 KB`) e `dist-server/scanner-worker.mjs` (`167.7 KB`) |
| `node scripts/verify-npm-audit.mjs` | **`PASS`** | `ZERO_VULNERABILITIES` (`0` Critical, `0` High, `0` Moderate, `0` Low, `0` exceções) |
| `node scripts/verify-independent-positioning.mjs` | **`PASS`** | `164` arquivos varridos, `5/5` auto-testes, `0` declarações enganosas |
| `node scripts/verify-doc-links.mjs` | **`PASS`** | `40` links internos verificados em `56` arquivos Markdown, `0` quebrados |
| `node scripts/verify-scanner-assets.mjs` | **`PASS`** | `12/12` URLs oficiais (`amd64` + `arm64` + SHA-256) retornaram HTTP `200` |
| `node scripts/ci-summary.mjs --self-test` | **`PASS`** | `7/7` cenários de propagação verificados |
| `node scripts/verify-docker-local-web.mjs --self-hosted` | **`PASS`** | **`10/10`** checks aprovados (SPA, Health, Local-First sem login, ZIP Traversal/Bomb, CORS, SSRF, Exports assinados JSON/HTML/SARIF/SBOM, Storage cifrado `clean=true`, Worker auth HTTP 401 + orquestração honesta, Persistência após restart). *Nota: executa os bundles standalone fora de containers Docker.* |

---

## 8. Itens Explicitamente `NOT_EXECUTED` (Transparência Obrigatória)

| Verificação | Estado | Motivo Real | Comando para Conclusão no Host/CI |
|---|---|---|---|
| `docker compose --env-file .env.docker.example config -q` | **`NOT_EXECUTED`** | Binário `docker` ausente no sandbox | Executar em host Linux/Docker Desktop ou GitHub Actions |
| `docker compose build` / `bash ./scripts/docker-up.sh` (build + boot real das 2 imagens + bootstrap SCA) | **`NOT_EXECUTED`** | Daemon Docker ausente no sandbox | Executar em host com Docker Engine / Docker Desktop ou runner `ubuntu-latest` |
| Execução ao vivo dos 7 binários extras dentro de `winhood-scanner-worker` (Ruff, Bandit, Semgrep, Gitleaks, Syft, Grype, OSV-Scanner) | **`NOT_EXECUTED`** | Container worker não construído no sandbox | Executar `node scripts/verify-docker-local-web.mjs --base-url http://127.0.0.1:3000` após `docker-up.sh` |
| Scripts PowerShell (`.ps1`) em Windows PowerShell / `pwsh` | **`NOT_EXECUTED`** | `pwsh` ausente no sandbox Linux | Executar `.\scripts\docker-up.ps1` e `.\scripts\docker-update-scanner-dbs.ps1 -CheckOnly` no Windows |
| Commit Git, execução remota de GitHub Actions (`build.yml` + `ci-multiplatform.yml`) e Quality Gate no SonarCloud | **`NOT_EXECUTED`** | Sem `.git` / `SONAR_TOKEN` no sandbox | Fazer `git add` (incluindo `.env.docker.example` e `package-lock.json`), commit, push para `main` e acompanhar os 2 workflows + SonarCloud |

---

## 9. Riscos Remanescentes e Checklist para Promoção a `APROVADO`

1. **Rastreamento Git de `.env.docker.example`:** Como o ambiente sandbox não possui repositório `.git`, antes do push confirme explicitamente `git ls-files .env.docker.example` (usando `git add -f .env.docker.example` se qualquer regra global do usuário ignorar `.env.*`) para eliminar definitivamente o HTTP 404 na branch `main`.
2. **Validação em Docker Engine real:** Executar `docker compose --env-file .env.docker.example config -q`, `bash ./scripts/docker-up.sh` (ou `.\scripts\docker-up.ps1`) e `node scripts/verify-docker-local-web.mjs --base-url http://127.0.0.1:3000` em máquina com Docker ou no job `docker-first-validation` do GitHub Actions, confirmando os 8 scanners empacotados via `GET /api/scanner-worker/capabilities`.
3. **Workflows Remotos e SonarCloud:** Após o push do commit `fix(release): restore clean installs and Docker CI`, validar conclusão verde de **Build & SonarCloud Quality Gate** (`.github/workflows/build.yml`) e **WinHood Docker-First CI** (`.github/workflows/ci-multiplatform.yml`), bem como Quality Gate `OK` no SonarCloud.
4. **Warnings ESLint pré-existentes (`252`):** Mantidos sob teto bloqueante `--max-warnings 252` sem regressão; eliminação gradual de `no-explicit-any` e `complexity` permanece como melhoria contínua.

---

## 10. Integridade Metodológica (Política Zero Fraude) & Decisão Final

- Zero testes removidos ou desabilitados (`176/176` ativos).
- Zero redução de thresholds ou manipulação do denominador de cobertura (`86/86` arquivos elegíveis nos 13 domínios oficiais).
- Zero substituição de `npm ci` por `npm install` nos pipelines ou Dockerfiles.
- Zero supressões (`NOSONAR`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`).
- Zero relatos falsos de "0 vulnerabilidades" quando worker ou bases SCA estão indisponíveis.
- **Estado Final:** **`PARCIAL` (`PARTIAL`)** — Todos os bloqueadores P0 reproduzíveis no código/lockfile/workflows estão corrigidos e verificados localmente (`PASS`); a promoção para `APROVADO` depende exclusivamente do commit/push em repositório Git e da execução dos jobs reais de Docker e SonarCloud no GitHub Actions (`NOT_EXECUTED` neste sandbox).

