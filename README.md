# DevSecOps Lab 4 – Intelligent Security Gate (devsecops-lab4-security-gate)

An automated, multi-layered DevSecOps CI/CD security pipeline built with **GitHub Actions**, **OPA / Conftest (Policy as Code)**, **Python-based Anomaly Detection**, **Contextual Vulnerability Prioritization**, and **AI-Assisted Security Triage**.

## Architecture & Security Gates

Every Pull Request and push to main is evaluated by **6 automated security gates** defined in .github/workflows/security-gate.yml:

1. **Application Tests (pytest)** – Verifies core payment calculation and threshold logic (pp/app.py, 	ests/test_app.py).
2. **OPA Policy Gate (Conftest + Rego)** – Enforces Kubernetes hardening rules (policy/security.rego): non-root execution (unAsUser > 0), privileged: false, llowPrivilegeEscalation: false, eadOnlyRootFilesystem: true, no :latest image tags, >= 2 replicas, and CPU/memory requests and limits.
3. **Pipeline Anomaly Detection (Python)** – Audits CI/CD build logs (data/pipeline_events.csv) against baseline metrics for off-hours execution, external source IPs, >3x build duration, and excessive secret reads (security/anomaly_detector.py).
4. **Trivy Vulnerability Scan** – Scans the repository filesystem for HIGH and CRITICAL CVEs and fails the build on findings.
5. **Gitleaks Secret Detection** – Scans full Git history (etch-depth: 0) for exposed credentials, tokens, and API keys.
6. **Semgrep SAST Scan** – Performs static code analysis on pp/ to catch insecure coding patterns.

## Contextual Triage & Governance
- **Contextual Risk Scoring (security/triage.py):** Prioritizes CVEs using CVSS, EPSS, CISA KEV status, reachability, internet exposure, data sensitivity, and fix availability (data/findings.json).
- **AI-Assisted Triage (eports/triage_report.md):** Structured LLM triage workflow demonstrating prompt-injection defense and mandatory human verification.
- **7-Step Troubleshooting Log (eports/troubleshooting_log.md):** Documented root-cause analysis and resolutions for CI/CD policy, tool, and configuration failures.
- **Branch Protection (production-security-protection):** Enforces Pull Request reviews, required status checks across all 6 gates, and blocks force pushes/deletions on main.
