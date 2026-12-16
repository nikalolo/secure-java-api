# secure-java-api

A small Spring Boot API that I harden step by step while learning DevSecOps.
Each phase adds a security practice and records the before/after evidence.

## Endpoints

| Method | Path | Response |
|---|---|---|
| GET | `/health` | `{"status":"UP"}` |
| any | anything else | 403 (deny by default) |

## Progress

| Phase | Practice | Status |
|---|---|---|
| 1 | Baseline: naive container + first Trivy scan | Done locally: 391 findings (8 CRITICAL, 134 HIGH), Spring Boot 3.5.7 |
| 2 | Container hardening | Done locally: 113 findings (8 CRITICAL, 19 HIGH), non-root, read-only FS, Spring Boot 3.5.7 |
| 3 | SAST (Semgrep), dependency and secret scanning | Done: app JAR 59 to 21 to 0 findings (Spring Boot 3.5.7 to 3.5.16 to 4.1.2), 0 secrets in history |
| 4 | CI/CD security gates | Done: actions and images pinned, protected `main` with 6 required checks, Dependabot, merge-blocking gates (Trivy, Semgrep, gitleaks, image, workflow lint); Scorecard 3.8 to 5.5, zizmor 17 to 0 |
| 5 | DAST (OWASP ZAP) | Done: 2 Low findings (missing `nosniff`, error disclosure) fixed by deny by default and security headers; `dast` gate on every PR, 7 required checks |
| 6 | Cloud and IaC security | Done: Terraform for AWS with GitHub OIDC (no stored AWS keys), `iac-scan` gate on every PR (8 required checks), read-only plans on PRs, applies from `main` only after approval; red tests blocked by the gate, plan role denied writes to the state |
| 7 | SBOM, signing, supply chain | Done: hardened image published to GHCR from `main` only, CycloneDX SBOM, keyless signing with GitHub artifact attestations, verify gate pinned to this repo's publish workflow on `main`; red tests (unsigned image, image signed by another workflow) refused |

## Run locally

No Maven install needed: the Maven Wrapper downloads a pinned Maven 3.10.2
(checked against a SHA-256 in `.mvn/wrapper/maven-wrapper.properties`).
Use `./mvnw` on Linux/macOS/Git Bash and `.\mvnw.cmd` on Windows.

```bash
# Tests
./mvnw verify            # Windows: .\mvnw.cmd verify
python -m pip install --require-hashes -r tests/requirements.txt
python -m pytest tests

# Hardened image (builds the JAR inside Docker), run locked down
docker build -t secure-java-api:hardened -f Dockerfile.hardened .
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges:true secure-java-api:hardened
curl http://localhost:8080/health

# Baseline image (for comparison; needs the JAR from ./mvnw package)
docker build -t secure-java-api:baseline .

# Code scan: Semgrep + Trivy on pom.xml and app.jar
# (needs Docker, jq, Python and ~/.m2 filled by this build)
./mvnw -B -ntp package -DskipTests
scripts/code-scan.sh

# One-off secret scan of the full local git history (gitleaks)
scripts/history-scan.sh

# DAST: ZAP against the hardened image on an internal Docker network (needs Docker, jq)
docker build -t secure-java-api:hardened -f Dockerfile.hardened .
scripts/dast-scan.sh secure-java-api:hardened

# IaC: checker, offline Terraform plan and Trivy on infra/ (needs Docker, Python, git; no AWS credentials)
IAC_ACCOUNT_ID=<12-digit account id> scripts/iac-scan.sh

# Verify a published image's signature (needs gh logged in, jq, Docker)
scripts/verify-image.sh ghcr.io/nikalolo/secure-java-api@sha256:<digest>
```

## CI workflows

Every change to `main` goes through a pull request. The jobs marked required must pass before it can
be merged (ruleset `protect-main`). The gate scripts exit with 10 on a security finding and with 1 on a
tool or network error, so the exit code of a red gate step shows which of the two it is.

| Workflow | Runs on | Job | Required | What it does | Fails on |
|---|---|---|---|---|---|
| `ci.yml` | pull requests, push to `main` | `java-tests` | yes | `./mvnw verify` | a failing test |
| | | `script-tests` | yes | pytest for the IaC checker, the infra plan and apply helpers, the Trivy report script and the image verify gate in `scripts/`, installed from a hashed requirements file | a failing test |
| `code-scan.yml` | pull requests, push to `main`, daily, by hand | `scan` | yes | `scripts/code-scan.sh`: Semgrep, Trivy on `pom.xml`, `tests/requirements.txt` and `app.jar`, Trivy secret scan, canary checks | Trivy CRITICAL or HIGH; a secret; a Semgrep ERROR finding that is new since the base commit (not on the daily run, which has no new commit to compare) |
| | | `secrets` | yes | `scripts/history-scan.sh`: gitleaks over the full git history, with a built-in positive control | any leak |
| `hardened-scan.yml` | pull requests, push to `main`, daily, by hand | `compare` | yes | builds both images, runs the hardened one locked down (non-root, read-only filesystem), compares their Trivy results, then `scripts/image-gate.sh` | the hardened container running as root or with a writable filesystem; a CRITICAL with a fixed version in the hardened image |
| `workflow-lint.yml` | pull requests, push to `main`, by hand | `workflow-lint` | yes | `scripts/workflow-lint.sh`: actionlint (with ShellCheck) over the workflows, zizmor over the workflows and `dependabot.yml` | any actionlint problem; any zizmor finding at the default level (the stricter pedantic level is only printed) |
| `dast.yml` | pull requests, push to `main`, by hand | `dast` | yes | builds the hardened image, runs it next to OWASP ZAP on an internal Docker network with no way out (`scripts/dast-scan.sh`), checks status codes and security headers itself, then ZAP's passive rules | a wrong status code or missing security header; a ZAP alert rated Low or higher that `.zap/accepted-risks` does not cover |
| `iac.yml` | pull requests, push to `main`, daily, by hand | `iac-scan` | yes | `scripts/iac-scan.sh`: `scripts/iac_policy.py` on the Terraform source, `terraform fmt`, an offline plan of both roots, the checker on that plan, Trivy misconfiguration checks, canary | a checker finding; a formatting change; a Trivy HIGH or CRITICAL not accepted in `.trivyignore` |
| | pull requests from this repo (not Dependabot), after `iac-scan` passed; AWS steps only if infra files, infra scripts or infra workflows changed | `infra-plan` | no | plans both roots against the real state as the read-only `sja-tf-plan` role (GitHub OIDC), checker on both plans, plan text in the job summary | a checker finding on the real plan; a plan error |
| `infra-apply.yml` | push to `main` under `infra/app/`, by hand | `plan-main`, `apply` | no | `plan-main` plans the app root and writes a review summary (diff since the last applied commit, plan, plan hash); `apply` waits for approval in environment `aws-apply`, plans again and applies only if the plan hash is unchanged | a changed plan hash; a re-run of the apply job; any plan or apply error |
| `publish.yml` | push to `main` that changes the image inputs, the workflow or the verify script, by hand (`main` only) | `build`, `sbom`, `sign`, `verify` | no | builds and pushes the hardened image to GHCR, writes a CycloneDX SBOM of its digest with Trivy, signs the digest with a GitHub artifact attestation (keyless, OIDC), then `scripts/verify-image.sh` checks the signer is exactly `publish.yml` on `main` | an SBOM canary missing; no attestation, or one from another signer |
| `baseline-scan.yml` | push to `main`, started by hand | `build-and-scan` | no | builds the naive image, smoke-tests it, Trivy-scans it | nothing: report-only, it is the "before" evidence |

Accepted risks go in `.trivyignore`, each with a reason and a review date at most 90 days ahead. Details
and red tests for every gate: [Phase 4](docs/phase4-cicd-security.md). The `dast` gate keeps its accepted
risks in `.zap/accepted-risks` (same rules): [Phase 5](docs/phase5-dast.md). Terraform, OIDC roles and the
apply approval: [Phase 6](docs/phase6-iac.md). Publishing, SBOM, signing and the verify gate:
[Phase 7](docs/phase7-supply-chain.md).

## Evidence

- [Baseline image scan](docs/baseline-scan.md)
- [Baseline config scan (Checkov, actionlint)](docs/baseline-config-scan.md)
- [Phase 2: container hardening](docs/phase2-container-hardening.md)
- [Phase 3: SAST, dependency and secret scanning](docs/phase3-sast-sca.md)
- [Phase 4: CI/CD security](docs/phase4-cicd-security.md)
- [Phase 5: DAST with OWASP ZAP](docs/phase5-dast.md)
- [Phase 6: cloud and IaC security](docs/phase6-iac.md)
- [Phase 7: supply chain (SBOM, signing, verify gate)](docs/phase7-supply-chain.md)
