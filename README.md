<a name="en"></a>
<div align="right">
  <strong>🇺🇸 English</strong> · <a href="#pt-br">🇧🇷 Português</a>
</div>

<div align="center">

# Navodka

**Cross-Platform AppSec, Purple Team & Mini-ASPM Engineering Hub**

`Python 3.11+` · `SQLite WAL` · `OWASP ASVS` · `SARIF 2.1.0` · `OSV / EPSS / CISA KEV` · `Docker`

</div>

---

> **Showcase Repository:** Source code is hosted in a private repository. This showcase documents the security architecture, defensive guardrails, prioritization model, and CLI workflows.  
> **Authorized Testing Only:** Navodka is built exclusively for defensive posture reviews and authorized security assessments under explicit Rules of Engagement (`profile.yaml` scope enforcement).

---

## Overview

Application Security and Purple Team workflows frequently suffer from fragmented tooling: HTTP/TLS posture checks, secret scans, dependency audits, external SAST/DAST reports, and manual findings end up scattered across disconnected files. Proving exposure without persisting raw credentials in databases or reports adds further risk, and retesting across Windows and Linux often breaks deduplication hashes.

**Navodka** unifies these capabilities in a self-contained, CLI-first Python engine backed by embedded **SQLite (`WAL` mode)** — running identically on **Windows**, **Kali Linux / Ubuntu**, **WSL**, and **Docker** with zero external database or queue infrastructure.

---

## Architecture

```mermaid
flowchart LR
    subgraph Collectors ["Collectors & Ingestors"]
        C1["HTTP / TLS Posture & Passive Recon\n(OWASP ASVS, DNS, Frontend Audit)"]
        C2["Secret Scanner\n(Keywords -> Regex -> Shannon Entropy)"]
        C3["Lockfile-First SCA\n(OSV.dev + EPSS + CISA KEV)"]
        C4["SARIF 2.1.0 & Manual\n(Gitleaks, Trivy, Semgrep, OWASP ZAP)"]
    end

    subgraph Kernel ["Security Kernel (SQLite WAL)"]
        GRD["Guardrails\nScopeEnforcer + Anti-ReDoS"]
        RED["Mandatory Redactor\nPre-Storage Masking"]
        DED["POSIX Deduplication\nPurePosixPath + Systemic Grouping"]
        PRIO["Priority Score (0-100)\nCVSS + EPSS + KEV + Confidence"]
    end

    subgraph Reporting ["Verification & Deliverables"]
        RET["Scoped Retesting\nPer-Collector & Scope Diff"]
        REP["Hardened Reports (PDF / HTML / MD)\nEXIF/XMP Strip + SHA-256 + Strict CSP"]
    end

    C1 & C2 --> GRD --> RED
    C3 & C4 --> RED
    RED --> DED --> PRIO
    PRIO --> RET --> REP
```

---

## Core Security Controls & Engineering Decisions

| Layer | Implementation |
| :--- | :--- |
| **Mandatory Pre-Storage Redaction** | All findings from native scanners, SARIF imports, and manual entries pass through `redactor.py` (`redact_text`) before reaching SQLite — proving exposure without storing raw secrets. |
| **Hop-by-Hop Scope Guardrails** | HTTP collection disables automatic redirects (`follow_redirects=False`), validates every resolved host/IP against `allowed_hosts`, blocks link-local ranges (`169.254.0.0/16`, `fe80::/10`), and strips `Cookie`/`Authorization` headers on host changes or HTTPS downgrades. |
| **Anti-ReDoS & OOM File Safety** | Skips build/vendor directories and binaries (null-byte inspection in the first 8 KB), enforces configurable max file size (`2 MB` default), and truncates lines above `4096` chars prior to regex evaluation. |
| **Lockfile-First SCA & Batch Intel** | Audits exact dependency versions from lockfiles via `OSV.dev` batch queries, enriched with **FIRST EPSS** and **CISA KEV** cached in SQLite (24h TTL with full `--offline` support). |
| **Auditable Priority Score (`0–100`)** | Combines CVSS severity (`0–40`), exploitation likelihood (`0–35` via EPSS/exposure), active-threat/high-confidence bonus (`+25` for CISA KEV or high-confidence secrets), and scanner confidence factor. |
| **Cross-OS Deduplication & Scoped Retest** | Normalizes relative paths with `PurePosixPath` for identical Windows/Linux fingerprints, groups systemic findings, and scopes retest diffs strictly to completed runs matching both `collector_id` and `scope_signature`. |
| **Sanitized Evidence & Hardened Reports** | Strips `EXIF`/`tEXt`/`XMP` metadata from evidence screenshots with `SHA-256` verification. Renders deterministic zero-LLM synthesis (`cwe_knowledge.yaml`) into `Jinja2(autoescape=True)` HTML with strict CSP and cross-platform PDF (`pentest`, `finding`, `executive`, `technical`, and anonymized `portfolio` themes). |

---

## CLI Workflow

```bash
# 1. Verify runtime environment (Python, SQLite WAL, PDF engine)
navodka doctor

# 2. Initialize isolated project workspace and run offline/redacted scan
navodka init acme-portal --url https://portal.acme.example --repo ./target
navodka scan acme-portal --dry-run
navodka scan acme-portal --offline --redact-pii

# 3. Consolidate external SARIF 2.1.0 outputs (Gitleaks, Trivy, Semgrep, ZAP)
navodka import acme-portal ./gitleaks.sarif --redact-pii

# 4. Record manual findings from YAML templates & attach sanitized visual evidence
navodka finding skeleton --template sql-injection --output ./finding.yaml
navodka finding add acme-portal --from-file ./finding.yaml --mask-mode editorial
navodka evidence add acme-portal NVK-0001 ./poc.png --caption "Input validation PoC" --sanitized

# 5. Manage retest cycles, track OWASP ASVS compliance, and export reports
navodka cycle new acme-portal cycle-02-retest
navodka retest acme-portal --apply
navodka compliance acme-portal
navodka report acme-portal --theme pentest --format pdf
navodka report acme-portal --theme portfolio --alias Evaluated-Target
```

---

<a name="pt-br"></a>
<div align="right">
  <a href="#en">🇺🇸 English</a> · <strong>🇧🇷 Português</strong>
</div>

## 🇧🇷 Português (PT-BR)

### Visão Geral

Fluxos de AppSec e Purple Team frequentemente sofrem com ferramentas desconectadas: análise HTTP/TLS, busca de segredos, auditoria de dependências, relatórios SARIF e achados manuais ficam espalhados em arquivos isolados. Além disso, comprovar exposição sem gravar credenciais puras no banco e manter hashes consistentes entre Windows e Linux durante retestes exige controles rigorosos.

O **Navodka** centraliza essas frentes em um motor Python CLI-first embarcado com **SQLite (`WAL`)**, operando de forma idêntica em **Windows**, **Kali Linux / Ubuntu**, **WSL** e **Docker**.

### Principais Controles

- **Mascaramento Obrigatório Pré-Banco:** o middleware `Redactor` oculta segredos antes da gravação no SQLite em coletores nativos, importações SARIF e achados manuais.
- **Guardrails de Escopo e Anti-ReDoS:** validação salto-a-salto em redirecionamentos HTTP (bloqueando ranges link-local e removendo headers sensíveis em troca de host), leitura segura que descarta binários/bundles e limites de linha contra ReDoS/OOM.
- **SCA Lockfile-First + Inteligência de Ameaças:** consultas em lote no `OSV.dev` cruzadas com **EPSS** e **CISA KEV** (com cache offline de 24h) para gerar um **Priority Score (0–100)** transparente e auditável.
- **Ingestor SARIF 2.1.0 & Reteste Escopado:** consolida saídas de `Gitleaks`, `Trivy`, `Semgrep` e `OWASP ZAP` com deduplicação `PurePosixPath` portátil e diff de reteste restrito ao mesmo coletor e escopo.
- **Evidências Sanitizadas & Relatórios Blindados:** remoção de metadados `EXIF`/`tEXt`/`XMP` + checagem `SHA-256` em capturas, síntese editorial determinística sem LLM e exportação HTML/PDF com `autoescape=True` e CSP estrita.
