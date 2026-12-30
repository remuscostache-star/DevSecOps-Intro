# Lab 10 — Vulnerability Management: The Capstone

## Task 1
* **DefectDojo Version & Imported Reports:** DefectDojo `2.58.3` (`release` compose stack). Imported parsers and finding counts:
  * `Anchore Grype` (`labs/lab4/grype-from-sbom.json`): active SCA findings from the CycloneDX SBOM.
  * `Checkov Scan` (`labs/lab6/results/checkov-terraform/results_json.json`): `85` active IaC findings.
  * `Trivy Scan` (`labs/lab7/results/trivy-image.json`): `145` active container image findings.
  * `Trivy Operator Scan` (`labs/lab7/results/trivy-k8s.json`): `0` active findings (hardened K8s deployment).
* **Active Findings by Severity:** Total = `1286` active findings (`Critical`: `70`, `High`: `634`, `Medium`: `480`, `Low`: `80`, `Info`: `22`).
* **Duplicate Titles Analysis:**
  1. `"CVE-2010-4756 in libc6:2.41-12+deb13u2"` (`n=2`): **One issue counted twice** — both Grype (Lab 4 SBOM) and Trivy (Lab 7 image scan) flagged the exact same CVE on the same Debian package `libc6:2.41-12+deb13u2`.
  2. `"Base64 High Entropy String"` (`n=3`): **Three separate findings** — each occurrence points to a different file path and line number where distinct high-entropy strings exist, rather than a duplicate detection of the same secret.
* **Which Labs Mattered Most vs. Noise:** Labs 3, 5, 6, and 7 produced the most immediately actionable findings because secret leaks, SAST code flaws, misconfigured Terraform resources, and privileged root containers represent direct, exploitable exposure that our team controls directly. By contrast, raw SCA/SBOM scans from Lab 4 generated the highest volume of noise (hundreds of low-exploitability CVEs in transitive OS packages like `libc6` or `tar` that are not reachable from the web tier and lack upstream patches).

## Task 2
* **SLA Deadlines (`Default` SLA configuration updated via `/api/v2/sla_configurations/1/`):**
  * **Critical:** `3` days (default `7` days) — internet-facing critical vulnerabilities (especially CISA KEV items) require emergency hotfix turnaround within 72 hours.
  * **High:** `14` days (default `30` days) — fits inside a single two-week engineering sprint so high-severity risks do not linger across release cycles.
  * **Medium:** `45` days (default `90` days) — gives teams one to two sprint planning cycles to schedule refactoring without letting medium debt accumulate indefinitely.
  * **Low:** `90` days (default `120` days) — aligns with quarterly maintenance and base-image refresh windows.
* **Active Findings Breakdown:** `1286` total (`Critical: 70`, `High: 634`, `Medium: 480`, `Low: 80`, `Info: 22`) aggregated across `Anchore Grype`, `Trivy Scan`, `Checkov Scan`, and `Trivy Operator Scan`.
* **Age & SLA Compliance Metrics (queried via `/api/v2/findings/?active=true&limit=2000`):**
  * **Median age of active findings:** `0` days (calculated from `date` field `2026-12-30` vs. current date `2026-12-30`).
  * **Age of oldest active finding:** `0` days (`min(date) = 2026-12-30`, the date of initial import into DefectDojo).
  * **Share inside SLA:** `1286 / 1286` (`100.0%`), since all findings were imported today and their `sla_expiration_date` values (`2027-01-02` for Critical through `2027-03-30` for Low) are in the future.
* **Gap from Labs 8 & 9:** DefectDojo has no native parser for Cosign image signature/attestation verification failures (Lab 8) or live Falco runtime eBPF alerts (Lab 9), so supply-chain tampering and runtime container drift would remain invisible in this dashboard unless forwarded via a webhook or Generic Findings JSON converter.
* **Risk Acceptance Decision:** Accept `CVE-2010-4756` in `libc6:2.41-12+deb13u2` (Low severity, `will-not-fix` upstream in Debian) with an **expiry date of `2027-03-30` (90 days)**, backed by **compensating controls**: the container runs with `readOnlyRootFilesystem: true`, non-root UID `65532`, `drop: ["ALL"]` capabilities, and a strict Kubernetes `NetworkPolicy` blocking unauthorized egress.
* **Executive Summary:** OWASP Juice Shop currently has `1,286` active findings (`70` Critical, `634` High) across container dependencies and Terraform IaC, all within newly tightened 3-to-90-day SLAs. Our single biggest risk is the concentration of unpatched High/Critical base-image and transitive npm vulnerabilities alongside exposed IaC defaults. To close the top critical risks within 14 days, we need engineering bandwidth to upgrade the Node base image and enforce our Conftest/Cosign CI gates before deployment.

## Bonus
* **Walkthrough Reflection:** The hardest part of the semester to explain concisely in five minutes was connecting the pre-deployment controls (SBOM, Cosign attestations, and Rego policies) with runtime Falco detection without turning the narrative into a laundry list of tools. Having to compress ten weeks into 700 words shows that future projects should maintain a single living architecture decision log (`ADR`) and centralized DefectDojo metrics from day one, rather than reconstructing rationale at the end.
