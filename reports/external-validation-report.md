# WinHood External Validation & Reproducibility Report (v4.4.0)

- **Generated At:** 2026-12-07T17:20:59.954Z
- **Commit / Workspace SHA-256:** `f6870c2aaf7faeada5614edee52352b10f8d9c126c4f65c04cf95e2ff5729a75`
- **Report SHA-256:** `43e61dafc72952c36638d8fa7583c9f7fb3d08bffe67cafe6548e234d1a825e3`
- **Environment:** linux 4.19.0-gvisor (x64) | Node v22.23.5 | 4 CPUs | 12288 MB RAM
- **Project / Rule Catalog:** WinHood Benchmarking Precision Corpus + Production Manifests (29 files) | Catalog v4.4.1 (36 rules)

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
| WinHood Native AST/Taint/Secrets/IaC | 4.4.1 | EXECUTED | 36 regras nativas auditadas (100% catálogo completo). |
| WinHood Native SCA & SBOM Correlator | 4.4.0 | EXECUTED | Correlação offline determinística sobre package.json / lockfiles. |
| ESLint (External Worker) | 10.15.0 | NOT_EXECUTED | Disponível no container winhood-scanner-worker (execução em container Docker não realizada neste host). |
| Ruff (External Worker) | 0.9.6 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| Bandit (External Worker) | 1.8.3 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| Semgrep (External Worker) | 1.109.0 | NOT_EXECUTED | Disponível no container winhood-scanner-worker com regras offline. |
| Gitleaks (External Worker) | 8.24.0 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| OSV-Scanner (External Worker) | 2.7.1 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |
| Syft + Grype (External Worker) | 1.20.0 / 0.89.0 | NOT_EXECUTED | Disponível no container winhood-scanner-worker. |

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
- **[NOT_EXECUTED] Scanner externo Semgrep (External Worker):** Disponível no container winhood-scanner-worker com regras offline.
- **[NOT_EXECUTED] Scanner externo Gitleaks (External Worker):** Disponível no container winhood-scanner-worker.
- **[NOT_EXECUTED] Scanner externo OSV-Scanner (External Worker):** Disponível no container winhood-scanner-worker.
- **[NOT_EXECUTED] Scanner externo Syft + Grype (External Worker):** Disponível no container winhood-scanner-worker.

## 6. Known Limitations

- A precisão nativa medida sobre corpus de referência/sintético não substitui validação contra projetos open-source reais completos.
- Regras nativas sem equivalente explícito no registro WINHOOD_TO_SONAR_RULE_MAP permanecem marcadas como NOT_COMPARABLE.
- Scanners externos (ruff, bandit, semgrep, gitleaks, osv-scanner, syft, grype) exigem o container winhood-scanner-worker com bases offline atualizadas.

## 7. SHA-256 Evidence Digests

- `ruleCatalog`: `bc6e218e73de281af04e58b937f7672981e7d7b3298679d01fb803455a9e063f`
- `precisionBenchmarkReport`: `a0a8de816d360d84f702022f844b1fe1c8cff94f3edeefd965af3c9a8fbdb917`
- `sonarParityReport`: `26703e54974136d707d764f256a16310631611b988836f84459d38dea6a344b3`
- `dockerProductionAudit`: `4a0ef7b8f50276968d133b3bd9afea04552d2e38458edb28e251bcb27116a8d4`

