# WinHood External Validation & Reproducibility Report (v4.4.0)

- **Generated At:** 2026-12-10T17:10:22.262Z
- **Commit / Workspace SHA-256:** `f6870c2aaf7faeada5614edee52352b10f8d9c126c4f65c04cf95e2ff5729a75`
- **Report SHA-256:** `ba4a53c71b0ba972ac7f189f0a85b92c3d032e15a86a3f883a6c3e629f5b41a1`
- **Environment:** linux 4.19.0-gvisor (x64) | Node v22.23.5 | 4 CPUs | 12288 MB RAM
- **Project / Rule Catalog:** WinHood Benchmarking Precision Corpus + Production Manifests (29 files) | Catalog v5.0.0-m3 (258 rules)

## 1. Precision Benchmark Summary

| Metric | Value |
| --- | --- |
| State | PASSED |
| Total Cases | 29 (Real External: 0, Adapted Reference: 12, Internal Synthetic: 17) |
| TP / FP / TN / FN | 15 / 0 / 14 / 0 |
| Precision | 100.00% |
| Recall | 100.00% |
| F1-Score | 100.00% |
| Accuracy | 100.00% |

## 2. SonarCloud Metric Parity Summary

- **State:** NOT_EXECUTED
- **Metrics Compared:** 0/12
- **Equivalence Claim Allowed:** NO
- **Not Comparable Findings:** 0

## 3. Docker Production Audit Summary

- **Static Security Hardening:** PASSED (11/11 controls)
- **Docker Daemon Execution:** NOT_EXECUTED
- **Self-Hosted Runtime Stress/Resilience:** PASSED
- **Runtime Failure Rate:** 0.00%

## 4. Scanners & Vulnerability Databases

| Scanner | Version | State | Notes |
| --- | --- | --- | --- |
| WinHood Native AST/Taint/Secrets/IaC | 5.0.0-m3 | EXECUTED | 258 regras nativas auditadas (100% catálogo completo). |
| WinHood Native SCA & SBOM Correlator | 4.4.0 | EXECUTED | Correlação offline determinística sobre package.json / lockfiles. |
| ESLint (External Worker) | 10.15.0 | NOT_EXECUTED | Disponível no container winhood-scanner-worker (execução em container Docker não realizada neste host). |
| Ruff (External Worker) | 0.9.6 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| Bandit (External Worker) | 1.8.3 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| Semgrep (External Worker) | 1.109.0 | NOT_EXECUTED | Disponível no container winhood-scanner-worker com 125+ regras offline. |
| Gitleaks (External Worker) | 8.24.0 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| OSV-Scanner (External Worker) | 2.7.1 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| Syft + Grype (External Worker) | 1.20.0 / 0.122.1 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |

| Vulnerability DB | Version | State | Freshness / Limitations |
| --- | --- | --- | --- |
| winhood-builtin-sca-advisories | 4.4.0 | EXECUTED | Base offline embutida para correlação SCA determinística; não substitui feeds NVD/OSV atualizados. |
| grype-offline-db | NOT_MEASURED | NOT_EXECUTED | Atualizada via scripts/docker-update-scanner-dbs.sh no volume winhood_scanner_cache. |
| osv-local-db | NOT_MEASURED | NOT_EXECUTED | Atualizada via scripts/docker-update-scanner-dbs.sh no volume winhood_scanner_cache. |

## 5. Non-Executed Items (Explicitly Disclosed)

- **[NOT_EXECUTED] Corpus externo real (OWASP Benchmark / Juliet / repos OSS completos):** Nenhum caso REAL_EXTERNAL_BENCHMARK foi carregado nesta execução; apenas padrões adaptados de referência e casos sintéticos internos foram medidos.
- **[NOT_EXECUTED] Execução ao vivo contra API remota do SonarCloud:** Sem token/snapshot remoto do SonarCloud configurado; nenhuma equivalência com SonarCloud pode ser afirmada.
- **[NOT_EXECUTED] Build e boot ao vivo de containers via Docker daemon:** Docker CLI/daemon não disponível neste ambiente; execução de containers não realizada (registrada honestamente como NOT_EXECUTED).
- **[NOT_EXECUTED] Scanner externo ESLint (External Worker):** Disponível no container winhood-scanner-worker (execução em container Docker não realizada neste host).
- **[NOT_EXECUTED] Scanner externo Ruff (External Worker):** Disponível no container winhood-scanner-worker.
- **[NOT_EXECUTED] Scanner externo Bandit (External Worker):** Disponível no container winhood-scanner-worker.
- **[NOT_EXECUTED] Scanner externo Semgrep (External Worker):** Disponível no container winhood-scanner-worker com 125+ regras offline.
- **[NOT_EXECUTED] Scanner externo Gitleaks (External Worker):** Disponível no container winhood-scanner-worker.
- **[NOT_EXECUTED] Scanner externo OSV-Scanner (External Worker):** Disponível no container winhood-scanner-worker.
- **[NOT_EXECUTED] Scanner externo Syft + Grype (External Worker):** Disponível no container winhood-scanner-worker.

## 6. Known Limitations

- A precisão nativa medida sobre corpus de referência/sintético não substitui validação contra projetos open-source reais completos.
- Regras nativas sem equivalente explícito no registro WINHOOD_TO_SONAR_RULE_MAP permanecem marcadas como NOT_COMPARABLE.
- Scanners externos (ruff, bandit, semgrep, gitleaks, osv-scanner, syft, grype) exigem o container winhood-scanner-worker com bases offline atualizadas.

## 7. SHA-256 Evidence Digests

- `ruleCatalog`: `488378cce511b8f468d8ca3c32f46ae31a5c856ee56c1b39ea0b83913d7e5a23`
- `precisionBenchmarkReport`: `d26ca90ec35a66d5cfbb5b71ac0f1181d2350ec29a795657ff86a4578b4a90ad`
- `sonarParityReport`: `09e89071f012a74f78863c2a26740960f27782d7c942b8ced3e8a7690e23a2b0`
- `dockerProductionAudit`: `436893c60fabc9a243919ee1199e59db44b404a0936b0cd62206c6f10ecd70a9`

