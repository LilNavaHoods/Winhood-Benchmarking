# WinHood Benchmarking — Guia Técnico Docker Local-Web & Scanner Worker Isolado

Execute a plataforma completa do **WinHood Benchmarking v4.4.0** (frontend React 19 + backend Express + cofre cifrado `AES-256-GCM` + armazenamento persistente auditável + **container dedicado `winhood-scanner-worker`** + motores nativos SAST/Taint/SCA/IaC/SBOM/Benchmarking + TOTP 2FA opcional) diretamente no navegador em **`http://localhost:3000`**.

---

## 1. Requisitos

- **Docker Desktop** (Windows/macOS) ou **Docker Engine + Docker Compose v2** (Linux).
- Nenhuma conta externa, login obrigatório, OAuth ou senha inicial é exigida — o workspace abre diretamente em modo **Local-First irrestrito** (com TOTP 2FA opcional na barra superior).

---

## 2. Topologia de Containers e Isolamento (Zero tags mutáveis, Zero `docker.sock`)

O `docker-compose.yml` provisiona três serviços principais (mais o serviço opcional `sonar-local` no perfil `--profile sonar`):

1. **`winhood` (`Dockerfile`, base fixada `node:22.21.1-bookworm-slim`):**
   - Publicado exclusivamente em `127.0.0.1:${WINHOOD_PORT:-3000}:3000` (loopback local).
   - Usuário não-root `winhood` (`UID/GID 1001`), `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`, `init: true`, `stop_grace_period: 20s`.
   - Volume persistente `/data/winhood` (`winhood_data`, `0700`) com artefatos cifrados (`vault_bundle.whenc`, `scanner_jobs_payloads.whenc`), banco SQLite local (`winhood.sqlite` incluindo memória conversacional `ai_conversations` / `ai_messages`) e metadados não confidenciais auditáveis em `GET /api/storage/plaintext-audit`.
   - Diretório efêmero `/tmp/winhood-workspaces` montado em **`tmpfs`** (`noexec,nosuid`).
2. **`winhood-scanner-worker` (`Dockerfile.scanner-worker`, base fixada `node:22.21.1-bookworm-slim`):**
   - Estágio dedicado `worker-deps` para `node_modules` de produção (`express`) + autoteste em build (`import('express')` e checagem `--version` de todos os 8 scanners).
   - Ferramentas com **versões explicitamente fixadas e verificação `sha256sum -c` (HTTPS/TLS 1.2)**: Ruff `0.9.6`, Bandit `1.8.3`, Semgrep `1.109.0` (em `/opt/winhood-pytools/bin` + 133 regras offline em `/opt/winhood-scanner-rules/` com `rules-manifest.sha256`), ESLint `10.15.0` (config flat offline zero-dependência `/opt/winhood-scanner-rules/eslint.config.mjs`), Gitleaks `8.24.0`, OSV-Scanner `2.7.1` (`osv-scanner_SHA256SUMS`), Syft `1.20.0`, Grype `0.122.1` (em `/usr/local/bin`).
   - **Sem portas expostas no host**, conectado apenas à rede interna `winhood_scanner_internal` (`internal: true`, sem internet).
   - **Filesystem raiz somente leitura (`read_only: true`)**, `cap_drop: ["ALL"]`, `no-new-privileges:true`, limites explícitos (`mem_limit: 1536m`, `cpus: "2.0"`, `pids_limit: 128`), workspaces e caches Semgrep efêmeros em `tmpfs` (`/tmp`, `/tmp/winhood-workspaces`, `/home/winhood/.semgrep`, `/home/winhood/.cache` com `uid=1001,gid=1001`) e volume **`winhood_scanner_cache:/data/scanner-cache:ro`** (somente leitura) para bases offline do Grype e OSV-Scanner (`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/data/scanner-cache/osv`).
   - Autenticação mútua interna obrigatória via Bearer token (`WINHOOD_SCANNER_WORKER_TOKEN`, comparado com `crypto.timingSafeEqual`).
   - Execução assíncrona com grupos de processos destacáveis e cancelamento real via `POST /worker/jobs/:jobId/cancel` (`SIGTERM` → `SIGKILL` + limpeza do workspace).
   - **Sem montagem de `/var/run/docker.sock`** e **sem fallback silencioso no host**: se o worker estiver indisponível, jobs retornam `BLOCKED`.
3. **`ollama` (`ollama/ollama:0.6.2`, provedor local padrão do WinHood AI Assistant):**
   - Publicado em `127.0.0.1:${WINHOOD_OLLAMA_PORT:-11434}:11434` com volume persistente `ollama_models:/root/.ollama`, limites dedicados (`mem_limit: 8g`, `pids_limit: 512`), `no-new-privileges:true` e healthcheck operacional (`/api/tags`).
   - Isolado da rede interna `winhood_scanner_internal`: o `winhood-scanner-worker` permanece 100% air-gapped.

---

## 3. Comandos Oficiais de Ciclo de Vida

### Iniciar (primeiro build ou atualização)

- **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File .\scripts\docker-up.ps1`
- **Linux / macOS (Bash):** `./scripts/docker-up.sh`

Opções:
- `--no-build` / `-NoBuild`: sobe rapidamente sem reconstruir imagens.
- `--skip-db-update` / `-SkipDbUpdate`: ignora o bootstrap/atualização automática das bases offline SCA (Grype + OSV-Scanner).
- `--with-sonar` / `-WithSonar`: inicia também o SonarQube Community local (`http://localhost:9000`).

### Atualizar e validar bases offline SCA (Grype + OSV-Scanner)

Por padrão (`WINHOOD_AUTO_UPDATE_SCANNER_DATABASES=true` em `.env.docker`), os scripts `docker-up` verificam se o volume `winhood_scanner_cache` contém bases íntegras e dentro do TTL (`WINHOOD_SCANNER_DB_MAX_AGE_DAYS=30`) e executam a atualização atômica fora de banda via container efêmero quando ausentes ou expiradas (preservando o worker offline sem internet).

Você também pode atualizar ou apenas auditar manualmente:

- **Linux / macOS:** `./scripts/docker-update-scanner-dbs.sh` (ou `--check-only`)
- **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File .\scripts\docker-update-scanner-dbs.ps1` (ou `-CheckOnly`)

O layout do cache OSV segue o formato oficial v2.7.1 (`osv-scalibr/<ecossistema>/all.zip`), com validação de integridade ZIP, auto-teste offline pré-swap, escrita de `manifest.json` com SHA-256 + TTL e rollback automático em caso de falha. Enquanto o cache offline estiver ausente, corrompido ou expirado, Grype e OSV-Scanner reportam explicitamente **`DATABASE_UNAVAILABLE`** (nunca "0 vulnerabilidades").

### Encerrar (preservando dados por padrão)

- **Linux / macOS:** `./scripts/docker-down.sh`
- **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File .\scripts\docker-down.ps1`

### Remoção destrutiva de volumes (apaga projetos, keystore e cache)

- **Linux / macOS:** `./scripts/docker-down.sh --purge-volumes --confirm-data-loss`
- **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File .\scripts\docker-down.ps1 -PurgeVolumes -ConfirmDataLoss`

### Diagnóstico direto com Docker Compose

```bash
docker compose ps
docker compose logs -f winhood winhood-scanner-worker
docker compose restart
```

---

## 4. Verificação E2E Automatizada

- **Contra containers Docker em execução:**
  ```bash
  node scripts/verify-docker-local-web.mjs --base-url http://127.0.0.1:3000
  ```
- **Simulação standalone de produção (sobe `dist-server/server.mjs` + `dist-server/scanner-worker.mjs` com token Bearer, sem daemon Docker):**
  ```bash
  node scripts/verify-docker-local-web.mjs --self-hosted
  ```
- **Auditoria completa de hardening estático (por serviço + hashes SHA-256 dos manifestos) + validação runtime separada:**
  ```bash
  npm run verify:docker-audit
  ```
  Gera `reports/docker-production-audit.json` distinguindo explicitamente **auditoria estática** (digests SHA-256 de `Dockerfile`, `Dockerfile.scanner-worker`, `docker-compose.yml`, `.dockerignore`, `.env.docker.example` e verificação por serviço `winhood`, `winhood-scanner-worker` e `ollama`) de **auditoria de execução** (marcando `NOT_EXECUTED` quando o daemon Docker não estiver disponível no host, sem reaproveitar resultados históricos).


