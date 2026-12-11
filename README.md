<div align="center">

# WinHood Benchmarking

**Plataforma independente, Local-First e Docker-First para auditoria estática de segurança e qualidade (Modelo MQR Multidimensional), dissecação forense de projetos, detecção de sequestro de destinos na cadeia de suprimentos, geração de SBOM assinado, conformidade 2025/2026, Assistente Ollama local e benchmarking comparativo A/B de software.**

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=LilNavaHoods_Winhood-Benchmarking&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=LilNavaHoods_Winhood-Benchmarking)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=LilNavaHoods_Winhood-Benchmarking&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=LilNavaHoods_Winhood-Benchmarking)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=LilNavaHoods_Winhood-Benchmarking&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=LilNavaHoods_Winhood-Benchmarking)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=LilNavaHoods_Winhood-Benchmarking&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=LilNavaHoods_Winhood-Benchmarking)
[![Duplicated Lines (%)](https://sonarcloud.io/api/project_badges/measure?project=LilNavaHoods_Winhood-Benchmarking&metric=duplicated_lines_density)](https://sonarcloud.io/summary/new_code?id=LilNavaHoods_Winhood-Benchmarking)

![Versão](https://img.shields.io/badge/plataforma-4.4.0-0ea5e9?style=for-the-badge)
![Catálogo](https://img.shields.io/badge/cat%C3%A1logo-5.0.0--m3-0e9f8e?style=for-the-badge)
![Distribuição](https://img.shields.io/badge/Docker--First-Local--Web-2563eb?style=for-the-badge&logo=docker&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-22.x%20LTS-16a34a?style=for-the-badge&logo=node.js&logoColor=white)
![Padrões Abertos](https://img.shields.io/badge/SARIF%202.1.0%20%7C%20CycloneDX%20%7C%20SPDX-4f46e5?style=for-the-badge)
![Licença](https://img.shields.io/badge/Licen%C3%A7a-MIT-334155?style=for-the-badge)

[Capacidades v5.0](#visão-geral-das-capacidades-v50) ·
[Início Rápido com Docker](#1-início-rápido-com-docker) ·
[Guia de Instalação do Docker](#2-guia-de-instalação-do-docker-windows-linux-e-macos) ·
[Arquitetura](#3-arquitetura-docker-first) ·
[Relatórios e CI/CD](#4-relatórios-padrões-abertos-e-integrações-cicd) ·
[Segurança e Privacidade](#5-segurança-privacidade-e-criptografia) ·
[Documentação Complementar](#6-documentação-complementar-e-desenvolvimento-local)

</div>

---

> **Posicionamento Independente:** O WinHood Benchmarking é uma plataforma autônoma baseada em padrões abertos (**SARIF 2.1.0**, **CWE**, **OWASP Top 10 2025**, **CVSS**, **CycloneDX 1.5/1.7**, **SPDX 2.3/3.0.1**). Ele não é afiliado nem representa resultados oficiais de fornecedores externos, embora suporte importação/exportação SARIF e integração opcional autorizada pelo usuário com instâncias compatíveis de SonarQube/SonarCloud ou GitHub.

---

## Visão Geral das Capacidades (v5.0)

O WinHood Benchmarking v5.0 executa integralmente na sua máquina por meio de **Docker**, acessível em **`http://127.0.0.1:3000`** (`http://localhost:3000`), sem exigir instalação manual de Node.js, Python ou ferramentas de análise no sistema operacional hospedeiro — e **sem cadastro, conta em nuvem ou login obrigatório** (política **Local-First**).

| Pilar v5.0 | Capacidade Real Entregue Fora da Caixa |
| :--- | :--- |
| **Catálogo de 389+ Regras Auditáveis** | **256+ regras nativas** (36 base + 220 em 7 Rule Packs modulares sob `src/analyzers/rulepacks/` validados com pares TP/TN + 2 regras de Supply Chain Takeover) + **133 regras Semgrep offline** particionadas por linguagem com manifesto `rules-manifest.sha256` + **ESLint**, **Ruff**, **Bandit**, **Gitleaks**, **Syft**, **Grype `0.122.1`**\* e **OSV-Scanner**\*. |
| **24+ Linguagens e Formatos IaC em 3 Níveis Transparentes** | **Nível A (`FULL_AST` + Taint interprocedural):** TypeScript, JavaScript e Python. **Nível B (`TREE_SITTER_AST` / `STRUCTURAL_AST` + Semgrep offline):** Java, C#, Go, Rust, PHP, C, C++, Kotlin, Ruby, Swift, Dart e SQL. **Nível C (`IAC_STRUCTURAL` + Secrets):** Terraform, Dockerfile, Kubernetes, Helm, GitHub Actions, GitLab CI, Ansible, CloudFormation, Shell, PowerShell, HTML e CSS. |
| **Modelo MQR Multidimensional & Governança** | **14 Atributos de Código** (Clean Code), impactos independentes por Qualidade de Software (*Security*, *Reliability*, *Maintainability*), separação formal entre **Issues** e **Security Hotspots** (`security_review_rating` A–E), **4 Perfis de Qualidade progressivos** (`winhood-core`, `winhood-extended`, `winhood-forensic`, `winhood-ai-code`), histórico temporal de Quality Gates (`Previous Version`) e gate **`winhood-ai-assurance-v1`** (AI Code Assurance). |
| **Raio-X Forense (`ForensicDissector`)** | Dissecação estrutural automática do projeto com mapa de superfície de ataque (`Entrypoints → Sinks` + fluxos Taint confirmados), grafo de dependências e ciclos, motor de **clones calibrados por linguagem** + dívida **SQALE**, e classificação determinística de **Reachability de CVEs** (`DIRECT_REACHABLE`, `IMPORTED`, `TRANSITIVE_UNREACHED`) enriquecida com CISA KEV e EPSS. |
| **Endereços Livres & Sequestro de Destinos (`SupplyChainTakeoverAnalyzer`)** | Extração estática 100% offline de imagens Docker sem digest `@sha256`, scripts remotos `curl\|sh` / `irm\|iex`, repositórios GitHub/GitLab, actions sem SHA e pacotes em READMEs, Dockerfiles, workflows e scripts — com verificação opt-in de destinos não registrados (DNS NXDOMAIN / HTTP 404), prevenindo backdoors por domínio livre, **RepoJacking**, **Image Takeover** e **Dependency Confusion**. |
| **Conformidade 2025/2026 & Dossiê `.zip`** | Mapeamento normativo para **OWASP Top 10 2025**, **OWASP LLM Top 10 2025/2026**, **OWASP Mobile 2024**, **OWASP ASVS 5.0**, **CWE Top 25 2024**, **PCI DSS v4**, **NIST SSDF** e **DISA STIG v6**, com exportação de **Dossiê Regulatório `.zip`** assinado por `MANIFEST.sha256` + SBOM em **CycloneDX 1.5/1.7** e **SPDX 2.3/3.0.1**. |
| **WinHood AI Assistant (Multi-Provedor · Ollama Padrão)** | Assistente conversacional real com **streaming SSE**, memória persistente em **SQLite (`ai_conversations` / `ai_messages`)**, **13 ferramentas somente leitura** sobre a avaliação ativa e modo **não normativo** (nunca altera notas, severidades, Quality Gates ou código). Usa **Ollama Local** por padrão (100% privado, com download de modelos via UI) e suporta **OpenAI GPT (Responses API)** e **DeepSeek (Chat Completions API)** via backend com chaves apenas no servidor e consentimento explícito antes de envio externo. Preserva o modo secundário **Offline Determinístico (sem IA generativa)** e os 6 fluxos práticos (AI CodeFix diff, Taint, Hotspots, testes TP/TN, Esforço × Impacto e Script p/ Agente). |

*\*Grype `0.122.1` e OSV-Scanner vêm instalados no worker e requerem população prévia do cache offline (`winhood_scanner_cache`, montado em somente leitura `:ro`) via `scripts/docker-update-scanner-dbs.sh` / `.ps1` (com verificação de integridade SHA-256 em streaming e TTL via `manifest.json`). Sem base local íntegra e válida, retornam explicitamente `DATABASE_UNAVAILABLE` — nunca simulam "0 vulnerabilidades".*

---

## 1. Início Rápido com Docker

### Pré-requisitos
- **Git** instalado.
- **Docker Desktop** (Windows 10/11 ou macOS) ou **Docker Engine + Docker Compose v2** (Linux).
- **Recursos recomendados:** 4 GB de RAM livres para o motor determinístico (8 GB+ de RAM recomendados ao baixar modelos locais como `qwen2.5-coder:3b` ou `qwen2.5-coder:7b` no Assistente Ollama; 6 GB+ extras se ativar o perfil opcional `--with-sonar`) e 6 GB de espaço em disco.

> Não é necessário instalar Node.js, npm, Python, Ruff, Semgrep, Gitleaks ou Ollama manualmente no seu computador.

### Passo 1 — Clonar o repositório

```bash
git clone https://github.com/LilNavaHoods/Winhood-Benchmarking.git
cd Winhood-Benchmarking
```

### Passo 2 — Subir toda a stack com um único comando

Um único comando `docker compose up -d --build` (ou os scripts automatizados abaixo) já inicia simultaneamente:
1. **`winhood`** (`http://127.0.0.1:3000` — acesso local irrestrito sem login).
2. **`winhood-scanner-worker`** (rede interna `internal: true`, 100% air-gapped com 8 scanners operacionais).
3. **`ollama`** (`http://127.0.0.1:11434` — Assistente Ollama local com volume persistente `ollama_models` e download de modelos direto pela interface).

Os scripts de inicialização verificam o Docker e o Compose v2, geram automaticamente o `.env.docker` a partir de [`.env.docker.example`](./.env.docker.example) com segredos criptográficos aleatórios de 32 bytes, constroem as imagens fixadas, aguardam os healthchecks e validam a comunicação autenticada com o worker isolado:

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\docker-up.ps1
```

**Linux / macOS (Bash):**
```bash
./scripts/docker-up.sh
```

Ou diretamente via Docker Compose (após gerar/preencher `.env.docker`):
```bash
docker compose up -d --build
```

> **Tempo esperado no primeiro build:** 2 a 6 minutos (instalação de Python + Ruff + Bandit + Semgrep + 133 regras offline + ESLint + binários fixados e verificados por SHA-256 de Gitleaks, Syft, Grype `0.122.1` e OSV-Scanner no worker). Inicializações seguintes com cache levam poucos segundos.

### Passo 3 — Acessar a plataforma e baixar um modelo local (opcional)

Abra no navegador:

```text
http://127.0.0.1:3000
```

- A interface abre imediatamente em modo **Local-First** (sem login ou conta).
- Para ativar o **WinHood AI Assistant (Ollama Local padrão)**, abra a aba **Assistente Ollama** no menu lateral e clique em **"Baixar Modelo Agora"** (ex.: `qwen2.5-coder:3b` ~2 GB ou `qwen2.5-coder:7b` ~4.7 GB) acompanhando a barra de progresso em tempo real — sem precisar digitar comandos no terminal. Para habilitar opcionalmente **OpenAI GPT** ou **DeepSeek** (apenas no backend, nunca no navegador), configure `OPENAI_API_KEY` ou `DEEPSEEK_API_KEY` no `.env.docker` e confirme o consentimento explícito na interface antes de qualquer envio externo.
- **Usando Ollama nativo com GPU no Windows/macOS (opcional):** caso você prefira usar uma instalação nativa do Ollama no host para aproveitar aceleração GPU direta, basta definir no seu `.env.docker`:
  ```env
  WINHOOD_OLLAMA_URL=http://host.docker.internal:11434
  ```
  e reiniciar o serviço `winhood` (`docker compose up -d winhood`). O WinHood opera em modo **fail-open**: mesmo se o Ollama estiver desligado ou sem modelos baixados, todo o motor determinístico, o Raio-X Forense, o Fluxograma Taint SVG, o gerador determinístico de Script p/ Agente e o modo secundário *Offline Determinístico (sem IA generativa)* funcionam normalmente.

---

## 2. Guia de Instalação do Docker (Windows, Linux e macOS)

Se você ainda não possui o Docker instalado, expanda o guia do seu sistema operacional:

<details>
<summary><strong>Windows 10 / 11 (Docker Desktop + WSL 2)</strong></summary>

1. **Habilite o WSL 2** abrindo o PowerShell como Administrador:
   ```powershell
   wsl --install
   ```
   Reinicie o computador se solicitado.
2. **Baixe e instale o Docker Desktop for Windows:**
   - Acesse [https://www.docker.com/products/docker-desktop/](https://www.docker.com/products/docker-desktop/) e execute o instalador mantendo a opção **Use WSL 2 instead of Hyper-V** marcada.
3. **Inicie o Docker Desktop** e aguarde o ícone na bandeja indicar *Engine running*.
4. **Valide no PowerShell:**
   ```powershell
   docker --version
   docker compose version
   ```
5. Execute o WinHood na pasta do repositório:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\docker-up.ps1
   ```
6. **Bootstrap e verificação de bases offline no Windows (PowerShell 5.1 / 7.x):**
   - O atualizador (`scripts/docker-update-scanner-dbs.ps1`) gera arquivos temporários em UTF-8 sem BOM com quebras de linha LF (`.cjs` para `-CheckOnly` e `.sh` para atualização) e os monta em modo somente leitura (`:ro`) dentro do container efêmero do worker, evitando problemas de escape inline no `docker.exe`.
   - O código de saída e as mensagens de erro reais do Docker são inspecionados explicitamente, e o diretório temporário é removido automaticamente ao final (em sucesso ou falha).
   - **Recuperação / inicialização sem atualização de bases:** se houver restrição de rede, proxy ou indisponibilidade temporária ao baixar as bases SCA, você pode iniciar a aplicação imediatamente com:
     ```powershell
     .\scripts\docker-up.ps1 -SkipDbUpdate
     ```
     Nesse modo a plataforma inicia normalmente com o motor nativo e demais scanners operacionais, enquanto **Grype** e **OSV-Scanner** reportam explicitamente **`DATABASE_UNAVAILABLE`** até que o cache seja populado com `.\scripts\docker-update-scanner-dbs.ps1`.

</details>

<details>
<summary><strong>Linux — Ubuntu / Debian (Docker Engine + Compose Plugin)</strong></summary>

1. Instale os pacotes oficiais do Docker Engine e do plugin Compose v2:
   ```bash
   sudo apt-get update
   sudo apt-get install -y ca-certificates curl gnupg
   sudo install -m 0755 -d /etc/apt/keyrings
   curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
   sudo chmod a+r /etc/apt/keyrings/docker.gpg
   echo \
     "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
     $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
     sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
   sudo apt-get update
   sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
   ```
2. Permita executar o Docker sem `sudo` (faça logout/login após o comando):
   ```bash
   sudo usermod -aG docker "$USER"
   newgrp docker
   ```
3. Valide e inicie o WinHood:
   ```bash
   docker --version && docker compose version
   ./scripts/docker-up.sh
   ```

</details>

<details>
<summary><strong>macOS — Apple Silicon (M1/M2/M3/M4) e Intel (Docker Desktop)</strong></summary>

1. Baixe o **Docker Desktop for Mac** (selecione *Apple Chip* ou *Intel Chip*) em [https://www.docker.com/products/docker-desktop/](https://www.docker.com/products/docker-desktop/), ou instale via Homebrew:
   ```bash
   brew install --cask docker
   ```
2. Abra o aplicativo **Docker** em `/Applications` e aguarde o status ficar verde.
3. Valide no Terminal e inicie o WinHood:
   ```bash
   docker --version && docker compose version
   ./scripts/docker-up.sh
   ```

</details>

<details>
<summary><strong>Operações do Dia a Dia, Cache Offline SCA, SonarQube Local e Backup/Restauração</strong></summary>

### Comandos Diários

| Operação | Linux / macOS | Windows (PowerShell) |
| :--- | :--- | :--- |
| **Iniciar rápido (sem rebuild)** | `./scripts/docker-up.sh --no-build` | `.\scripts\docker-up.ps1 -NoBuild` |
| **Iniciar sem atualizar bases SCA** | `./scripts/docker-up.sh --skip-db-update` | `.\scripts\docker-up.ps1 -SkipDbUpdate` |
| **Subir com SonarQube local (`:9000`)** | `./scripts/docker-up.sh --with-sonar` | `.\scripts\docker-up.ps1 -WithSonar` |
| **Atualizar bases offline (Grype + OSV-Scanner)** | `./scripts/docker-update-scanner-dbs.sh` | `.\scripts\docker-update-scanner-dbs.ps1` |
| **Verificar integridade das bases offline** | `./scripts/docker-update-scanner-dbs.sh --check-only` | `.\scripts\docker-update-scanner-dbs.ps1 -CheckOnly` |
| **Status e healthchecks** | `docker compose ps` | `docker compose ps` |
| **Logs em tempo real** | `docker compose logs -f` | `docker compose logs -f` |
| **Encerrar preservando dados** | `./scripts/docker-down.sh` | `.\scripts\docker-down.ps1` |
| **Apagar todos os volumes (destrutivo)** | `./scripts/docker-down.sh --purge-volumes --confirm-data-loss` | `.\scripts\docker-down.ps1 -PurgeVolumes -ConfirmDataLoss` |

### Backup e Restauração do Volume Persistente

> **Importante:** salve também uma cópia segura de `.env.docker`. Sem `WINHOOD_KEYSTORE_MASTER_SECRET`, os artefatos cifrados (`vault_bundle.whenc`, banco e payloads) não podem ser decifrados.

```bash
# Backup (confirme o nome do volume com: docker volume ls | grep winhood_data)
docker run --rm \
  -v winhood-benchmarking_winhood_data:/data:ro \
  -v "$(pwd)":/backup \
  alpine:3.21.3 \
  tar czf /backup/winhood-data-backup.tar.gz -C /data .

# Restauração
./scripts/docker-down.sh
docker run --rm \
  -v winhood-benchmarking_winhood_data:/data \
  -v "$(pwd)":/backup:ro \
  alpine:3.21.3 \
  tar xzf /backup/winhood-data-backup.tar.gz -C /data
./scripts/docker-up.sh --no-build
```

</details>

---

## 3. Arquitetura Docker-First

```mermaid
flowchart LR
    Browser["Navegador Local<br/>http://127.0.0.1:3000"]

    subgraph HostLoopback["Host Local (somente loopback 127.0.0.1)"]
        Port3000["127.0.0.1:3000"]
        Port11434["127.0.0.1:11434 (Ollama)"]
        Port9000["127.0.0.1:9000 (Sonar opcional)"]
    end

    subgraph PublicNet["Rede: winhood_public (bridge)"]
        WinHood["Container: winhood<br/>React 19 + Express API + Motor Nativo v5.0 (256+ regras)<br/>ForensicDissector · SupplyChainTakeover · Compliance 2025/2026<br/>uid 1001 · cap_drop ALL · no-new-privileges"]
        Ollama["Container automático: ollama<br/>Assistente Forense Local (Somente Leitura · Não Normativo)<br/>Download de modelos via UI (SSE) · Fail-Open"]
        Sonar["Container opcional: sonar-local<br/>profile: sonar · imagem fixada"]
    end

    subgraph InternalNet["Rede: winhood_scanner_internal (internal: true · SEM INTERNET)"]
        Worker["Container: winhood-scanner-worker<br/>Ruff · Bandit · Semgrep (133 regras offline) · Gitleaks · ESLint · Syft · Grype 0.122.1 · OSV<br/>read_only · uid 1001 · cap_drop ALL"]
    end

    VolData[("Volume: winhood_data<br/>/data/winhood<br/>Cofre AES-256-GCM + SQLite WAL + Evidências")]
    VolOllama[("Volume: ollama_models<br/>/root/.ollama<br/>Modelos locais persistidos")]
    TmpApi[("tmpfs: /tmp/winhood-workspaces<br/>noexec · nosuid · efêmero")]
    TmpWorker[("tmpfs: /tmp + /tmp/winhood-workspaces + ~/.semgrep + ~/.cache<br/>noexec · nosuid · limpo por job")]
    VolCache[("Volume: winhood_scanner_cache (:ro)<br/>/data/scanner-cache<br/>Bases offline Grype + OSV (manifest.json SHA-256)")]

    Browser --> Port3000 --> WinHood
    Port11434 --> Ollama
    Browser -. perfil sonar .-> Port9000 -.-> Sonar
    WinHood -->|HTTP interno + Bearer Token<br/>comparação em tempo constante| Worker
    WinHood -->|HTTP local allowlist anti-SSRF<br/>Somente leitura · Fail-Open| Ollama
    WinHood --> VolData
    WinHood --> TmpApi
    Ollama --> VolOllama
    Worker --> TmpWorker
    Worker --> VolCache
```

### Garantias de Isolamento e Hardening
- **Imagens e versões pinadas:** `node:22.21.1-bookworm-slim`, `ollama/ollama:0.5.7` e versões explícitas de todos os binários com download HTTPS/TLS 1.2 + verificação `sha256sum -c` (zero tags `:latest`).
- **Sem exposição em rede externa por padrão:** todas as portas (`3000`, `11434` e `9000` opcional) são publicadas exclusivamente em `127.0.0.1`.
- **Sem `docker.sock`:** nenhum container acessa o daemon Docker do host.
- **Privilégio mínimo:** usuário não-root `winhood` (`1001:1001`), `cap_drop: [ALL]`, `no-new-privileges:true`, `init: true`, `stop_grace_period: 20s`, limites de CPU, memória e PIDs.
- **Worker estritamente sem internet (`internal: true`):** `winhood-scanner-worker` permanece conectado exclusivamente à `winhood_scanner_internal` com filesystem raiz somente leitura (`read_only: true`), cache offline montado em `:ro` (`winhood_scanner_cache`), e workspaces/cache efêmeros em `tmpfs` (`noexec,nosuid`).
- **Assistente Ollama blindado:** rotas `/api/ollama/*` impõem allowlist estrita de hosts (`127.0.0.1`, `localhost`, `host.docker.internal`, `ollama`), validação estrita do nome de modelo em `/api/ollama/models/pull`, isolamento de snippets em `<UNTRUSTED_CODE_SNIPPET>` contra prompt injection e separação absoluta entre respostas consultivas da IA e pontuações determinísticas.

---

## 4. Relatórios, Padrões Abertos e Integrações CI/CD

- **Exportação Multiformato & Dossiê Regulatório `.zip`:** `JSON`, `SARIF 2.1.0` (compatível com GitHub Code Scanning, GitLab e Azure DevOps), `HTML5` autocontido (zero chamadas externas), `PDF (%PDF-1.4)` com cabeçalhos `Report-SHA256` / `Report-HMAC-SHA256`, **Dossiê Regulatório `.zip`** com `MANIFEST.sha256` (matriz OWASP 2025, OWASP LLM 2025/2026, ASVS 5.0, CWE Top 25 2024, NIST SSDF e DISA STIG v6), e SBOM em **CycloneDX 1.5/1.7** e **SPDX 2.3/3.0.1**. Exemplos em [`examples/reports/`](./examples/reports/).
- **CLI Determinística:** `cli/winhood-cli.ts` para análise em pipelines com Quality Gate versionado e exit codes padronizados (`0` aprovado, `1` bloqueado/rejeitado).
- **Conectores CI/CD e IDE:**
  - GitHub Action: [`integrations/github-action/action.yml`](./integrations/github-action/action.yml)
  - GitLab CI: [`templates/winhood.gitlab-ci.yml`](./templates/winhood.gitlab-ci.yml) e [`integrations/gitlab/`](./integrations/gitlab/)
  - Jenkins Shared Library: [`integrations/jenkins/`](./integrations/jenkins/)
  - Extensão VS Code (MVP): [`packages/vscode-extension/`](./packages/vscode-extension/)
  - Referência da API REST e OpenAPI: [`API_REFERENCE.md`](./API_REFERENCE.md) · [`docs/OPENAPI_AND_CLI.md`](./docs/OPENAPI_AND_CLI.md)

---

## 5. Segurança, Privacidade e Criptografia

- **Zero telemetria ou conta obrigatória:** no modo padrão (`LOCAL_WEB`), nenhum arquivo ou metadado sai da máquina. Integrações externas (Git, SonarQube/SonarCloud, verificação opt-in de endereços livres ou webhooks) exigem ação/configuração explícita do usuário e passam por proteção anti-SSRF (`SsrfGuard`).
- **Criptografia em repouso (`AES-256-GCM` + `ZLIB`):** código-fonte ingerido (`vault_bundle.whenc`), payloads normalizados dos scanners (`scanner_jobs_payloads.whenc`) e segredos de integrações são cifrados com derivação a partir de `WINHOOD_KEYSTORE_MASTER_SECRET`.
- **Proteção opcional local com TOTP 2FA:** desabilitada por padrão para manter a fluidez Local-First; pode ser ativada na barra superior para proteger ações administrativas locais.
- **Variáveis de ambiente (`.env.docker`):** criadas automaticamente a partir de [`.env.docker.example`](./.env.docker.example) e protegidas no `.gitignore` e `.dockerignore`. Nunca faça commit de `.env.docker`.
- **Modo remoto (`REMOTE_DEPLOYMENT`):** se você optar por expor o serviço fora de `127.0.0.1`, utilize proxy reverso TLS e configure `WINHOOD_REMOTE_API_TOKEN` (>= 32 caracteres).

Consulte [`SECURITY.md`](./SECURITY.md), [`SECURITY_ARCHITECTURE.md`](./SECURITY_ARCHITECTURE.md) e [`PRIVACY.md`](./PRIVACY.md) para o modelo de ameaças completo.

---

## 6. Documentação Complementar e Desenvolvimento Local

| Documento | Conteúdo |
| :--- | :--- |
| [`DOCKER_LOCAL_WEB.md`](./DOCKER_LOCAL_WEB.md) | Topologia Docker, volumes, healthchecks, auditoria de hardening e validação E2E |
| [`docs/LIMITATIONS.md`](./docs/LIMITATIONS.md) | Limitações conhecidas, escopo real de scanners e transparência metodológica |
| [`docs/BIASES.md`](./docs/BIASES.md) | Análise de vieses, mitigação de falsos positivos e separação de proveniência |
| [`docs/CONFIDENCE_MODEL.md`](./docs/CONFIDENCE_MODEL.md) | Modelo de confiança estatística, evidências SHA-256 e IC 95% de Wilson |
| [`docs/MIGRATION.md`](./docs/MIGRATION.md) | Guia de migração entre versões e engine SQLite WAL |
| [`ARCHITECTURE.md`](./ARCHITECTURE.md) | Arquitetura de backend, analisadores, storage, worker e camada de validação |
| [`API_REFERENCE.md`](./API_REFERENCE.md) | Contratos de endpoints REST |
| [`MQR_METHODOLOGY.md`](./MQR_METHODOLOGY.md) | Metodologia MQR, 14 Atributos de Código, Hotspots e ratings |
| [`RULE_CATALOG.md`](./RULE_CATALOG.md) | Catálogo versionado de regras estáticas |
| [`GLOSSARY.md`](./GLOSSARY.md) | Glossário técnico (MQR, Veracidade, Quality Gates) |
| [`docs/CI_INTEGRATION.md`](./docs/CI_INTEGRATION.md) | Pipelines GitHub Actions, GitLab CI e Jenkins |
| [`CHANGELOG.md`](./CHANGELOG.md) | Histórico de versões |

<details>
<summary><strong>Desenvolvimento Local e Validação de Qualidade (Contribuidores — Node.js 22+)</strong></summary>

```bash
npm ci --ignore-scripts
npm run check:browser-imports
npm run typecheck
npm run lint
npm test
npm run test:coverage
npm run build && npm run build:server
npm run benchmark:precision
npm run verify:docker-audit
npm run report:validation
node scripts/verify-doc-links.mjs
node scripts/verify-independent-positioning.mjs
node scripts/ci-summary.mjs --self-test
node scripts/verify-docker-local-web.mjs --self-hosted
./node_modules/.bin/tsx cli/winhood-cli.ts analyze --path ./src --name WinHoodSelfAudit
```

</details>
