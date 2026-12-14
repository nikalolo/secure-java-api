# Phase 6: cloud and IaC security (Terraform, GitHub OIDC, AWS)

**Goal:** manage a small piece of AWS with Terraform from CI without any stored AWS keys, check every change
before it reaches AWS, and make each apply wait for a human approval.
**Status:** done. PR 1 (checker and `iac-scan` gate, #44), bootstrap (2026-12-07), PR 2 (plan and apply
workflows, #49), the red tests and the provider update (#57) are complete; what is still open is listed under
known limits. All times are UTC.

## Scope and safety

- **One account, one region.** A Free plan AWS account (`863555332334`) in `eu-north-1`.
- **No stored keys.** CI gets short-lived credentials only through GitHub OIDC (`role-to-assume` in the
  workflows). The local PC never holds AWS credentials; Terraform `apply` never runs on it.
- **Two Terraform roots.**
  - `infra/bootstrap`: the GitHub OIDC provider, the plan and apply roles with their inline policies, the
    state bucket `sja-tfstate-863555332334`, and the account-level S3 public access block. The apply role has
    no IAM rights by design, so this root is applied by an admin in AWS CloudShell. Each such run is a
    recorded exception (date, commit, reason, checker output, diff review).
  - `infra/app`: one S3 bucket with public access block, owner-enforced ownership, encryption, versioning,
    lifecycle and a deny-only bucket policy. Applied only by CI, as the apply role.
- **Read-only by default.** Plans run as `sja-tf-plan`, which may only read (Get/List on the two buckets, the
  state objects, the two roles and the OIDC provider, plus the account public access block).
  Writes happen only as `sja-tf-apply`, only from `main`, only after approval.

## Who may assume what

Both roles trust only the GitHub OIDC provider, audience `sts.amazonaws.com`, and the owner's numeric GitHub
user id (`actor_id` `210658896`), so AWS refuses, by exact match, a run started by anyone else (the negative
case was not tested live; see the threat model).

| Role | Used by | Trust conditions (besides audience and actor) |
|---|---|---|
| `sja-tf-plan` | `infra-plan` on pull requests, `plan-main` on `main` | `sub` = this repo's `pull_request` or `ref:refs/heads/main` |
| `sja-tf-apply` | `apply` job only | `sub` = environment `aws-apply`, `ref` = `refs/heads/main`, `job_workflow_ref` = `infra-apply.yml@refs/heads/main` |

The `sub` values use GitHub's immutable format with numeric owner and repo ids
(`repo:nikalolo@210658896/secure-java-api@1453137526:...`). The policies are written in
`infra/bootstrap/iam.tf`; the allowed trust conditions and action/resource pairs live in
`infra/iam-allowlist.json`, and the checker compares the planned trust and permission policies against that
file.

Evidence that the conditions are enforced:
- **End-to-end OIDC test (2026-11-29, torn down the same day):** three throwaway roles, one per condition.
  A run with the right environment assumed all three; a job on the same branch without the environment got
  `AccessDenied` on `sts:AssumeRoleWithWebIdentity` (its token's sub named the branch, not the environment).
- **Live use (2026-12-09):** `infra-plan` on PR #49 (first `pull_request` sub), `plan-main` on `main` (first
  `ref:refs/heads/main` sub) and the first approved apply (environment sub, `ref`, `job_workflow_ref` and
  `actor_id` together).

## Threat model

What an attacker could want here is AWS access through CI. On `main`, only three jobs ask GitHub for an OIDC
token (`id-token: write`): `infra-plan` in `iac.yml` and `plan-main` and `apply` in `infra-apply.yml`. No AWS key is
stored in GitHub: the repository has 0 Actions secrets and 0 variables (checked 2026-12-12). For each actor
below: what it can reach, the worst realistic outcome, what stops it and how that was shown, and what is left.

**1. Outside attacker, through a pull request from a fork.** The repository is public (0 forks on 2026-12-12),
so anyone can open one. On `pull_request`, a fork's own workflow files run, without secrets.
- *Can reach:* CI runner time. Whether a fork run can get an OIDC token at all is not stated explicitly in
  the GitHub docs we read (2026-11-26), so the design assumes it can.
- *Worst outcome:* read access as `sja-tf-plan`, if a fork run got a token and AWS accepted it.
- *Stopped by:* `infra-plan` runs only when the PR comes from this repository and not from Dependabot
  (`iac.yml`, the job's `if`). Both trusts require the owner's `actor_id`, and a fork PR's run has the fork
  author as its actor. The apply role also needs environment `aws-apply`, `ref` = `main` and the
  `job_workflow_ref` of `infra-apply.yml` on `main`; in the end-to-end test (2026-11-29) GitHub refused to start
  an environment job on a PR ref ("not allowed to deploy ... due to environment protection rules"). That test
  also showed `actor_id` is in AWS's request context: the actor-only role was assumed by the owner's run.
- *Residual:* a wrong `actor_id` was never tested live; its rejection rests on the trust's exact-match
  condition. The owner never re-runs a fork PR's workflow, so the trust never has
  to decide which actor such a re-run carries.

**2. Author of a pull request from this repository.** Today that is only the owner (the only collaborator,
role admin, 2026-12-12).
- *Can reach:* the PR's own workflow definitions run, so any job in the PR can request a token with the
  `pull_request` sub and the owner's actor: plan role credentials. The PR can also change the infra code, the
  checker, the allowlist and the workflows.
- *Worst outcome:* reading what the plan role reads (both states, bucket settings, the two roles, the OIDC
  provider). A change that weakens the checker could reach `main` if it were merged.
- *Stopped by:* the plan role is read-only. The IAM policy simulator on the live policy (2026-12-07) denied
  it 8 write and escalation actions (state writes and deletes, bucket policy, bucket creation, role policy and
  trust changes, access keys), and R8 showed a real `s3:PutObject` on the bootstrap state ending in
  `AccessDenied` with the object unchanged. The apply role cannot be reached from a PR (see actor 1). The
  gate runs first: `infra-plan` needs `iac-scan`, and R1 to R4 were all blocked, with `infra-plan` skipped in
  R3 and R4. After a merge, nothing is applied before the owner approves a summary that shows the diff and any
  checker change since the last apply.
- *Residual:* `needs: iac-scan` and the change filter live in `iac.yml`, which the PR itself can change, so the
  read-only exposure stays (see known limits). With one maintainer the ruleset requires 0 approvals: the
  owner's own review is the last check before a merge.

**3. Dependabot.**
- *Can reach:* it opens PRs that change versions, lock-file hashes, action SHAs and image digests. Its PRs get
  no AWS credentials: `infra-plan` is skipped for them (on #53, 2026-12-11: `iac-scan` green, `infra-plan`
  skipped), and its actor is not the owner.
- *Worst outcome:* a malicious but validly published release that the owner merges. It would then run in
  `plan-main` and `apply` on `main`, as described under actor 4.
- *Stopped by:* a 7-day cooldown on every ecosystem (`.github/dependabot.yml`), exact pins, the gates on the
  PR, and own PRs with extra checks for the sensitive updates: the provider (#57: Dependabot's lock files kept,
  all 16 `zh` hashes found in the release's `SHA256SUMS`) and Maven (#58: zip SHA-512 and GPG signature).
- *Residual:* the cooldown only delays a bad release; it does not detect one. One person reviews.

**4. A malicious or compromised dependency, action or image.**
- *Can reach:* whatever its job holds. In `infra-plan` and `plan-main`: the plan role for 15 minutes. In
  `apply`, after approval: the apply role for up to 30 minutes. The Terraform provider runs in all three. In a
  bootstrap run in CloudShell: the console admin's rights.
- *Worst outcome:* through CI, anything the apply role allows: create, delete or reconfigure the app bucket
  and write the app state and `app/last-applied-sha`. Through a bootstrap run: changes at account level.
- *Stopped by:* actions pinned by full commit SHA (repository setting `sha_pinning_required` on, checked
  2026-12-12), images pinned by digest, the 7-day rule, and `terraform init -lockfile=readonly` against the
  lock file's hashes. The apply role has no IAM rights: the simulator denied it 6 actions (writing the
  bootstrap state, deleting the app state, the state bucket policy, its own role policy, creating a role,
  assuming the plan role). Its bucket configuration rights name only the app bucket, and in the state bucket it
  may only list and use the app state keys (`infra/bootstrap/iam.tf`), so it cannot change the account-level
  public access block, which has all four settings on (`infra/bootstrap/account.tf`).
  Bootstrap runs are rare and recorded, and the Terraform zip was GPG-checked before the bootstrap.
- *Residual:* a compromised action in the apply job can change the app bucket and its state within those
  rights. A bootstrap run trusts the Terraform binary and the provider with admin rights.

**5. Local dev tooling (no AWS access, cannot commit or apply).**
- *Can reach:* the working tree on the owner's PC, the network, and the same PC that holds the owner's git
  and GitHub CLI login. There are no AWS credentials on the PC.
- *Worst outcome:* a weakened rule, test or workflow that ends up in a commit.
- *Stopped by:* its local deny list blocks `git commit`, `git push`, `gh pr merge`, `aws`, `terraform
  apply`, `destroy` and `import`, and reading `~/.aws` (checked 2026-12-12). The owner commits, pushes,
  merges and approves. Plans for CI, security and dependency changes get an independent review, and docs a
  separate claim check. Every change still has to pass the required checks and, for infra, the approval.
- *Residual:* the deny list is a guard rail against mistakes, not a security boundary: it matches command
  patterns, and the owner's GitHub login is on the same PC. The owner's diff review is the real control.

**6. A stolen GitHub session of the owner.**
- *Can reach:* everything the owner can do on GitHub: push, open and merge PRs (an admin can also edit the
  ruleset), approve deployments in `aws-apply` (the owner is its only required reviewer), and change
  environments and settings. Its runs carry the owner's `actor_id`, so both trusts accept them.
- *Worst outcome:* an apply of the attacker's choice through a merged PR and a self-approved deployment:
  delete or reconfigure the app bucket, rewrite the app state. Read access as the plan role.
- *Stopped by:* the apply role's limits (actor 4): no IAM, no bootstrap state, no account-level S3 settings.
  There are no AWS keys in GitHub to steal.
- *Residual:* the largest one. Approval and merge are the same identity, so nothing on GitHub stops this
  actor inside the apply role's rights. The AWS console sign-in also goes through GitHub (AWS Builder ID),
  and no AWS-side MFA is set: on 2026-12-14 the IAM Security credentials page showed "Feature unavailable:
  To use this feature, activate advanced features", and advanced features stay off (project rule). Root MFA
  would not stop this actor anyway, because it enters through GitHub. So a stolen GitHub session, or a stolen password
  plus a 2FA bypass, reaches the AWS console as admin (`AccountFullAccessRole`, limited only by the
  project-account SCPs), with rights over IAM and the bootstrap root; this follows from the shared sign-in
  and was not tested. GitHub 2FA (authenticator app and GitHub Mobile, no SMS, recovery codes kept offline)
  guards a new sign-in, not a session that is already signed in (GitHub asks again only for some sensitive
  settings). Possible hardening: a passkey or security key on GitHub, which resists phishing. No CloudTrail
  trail or alerting is deployed (out of scope for this phase), so nothing raises an alarm on API activity;
  the free 90-day CloudTrail event history only allows looking back afterwards.

**Worst realistic outcomes overall.** Through GitHub and CI: changes to the app bucket and its state, made
by the apply role, after an approval (or by someone holding the owner's session). Account-level damage needs
the AWS console admin login, which a stolen GitHub session reaches (actor 6), or a compromised binary
during a recorded bootstrap run. On the Free plan this costs credits, not a bill: misuse could use up the
$100.00 in credits and close the account early.

## The checker: `scripts/iac_policy.py`

Terraform runs code at plan time: a provider block can point at a `credential_process` or a shared config
file, and functions like `file()` can read the runner. A plan of untrusted HCL is therefore not a safe first
step. The checker is a standard-library Python script with two modes:

- **`static`**, before `terraform init`: it reads the HCL itself, with its own tokenizer, over a deliberately
  small subset of the language (ASCII only, no comments of the `/* */` kind, no heredocs, no `for`, only
  `join`, `can` and `regex` as functions, exact `versions.tf` and `providers.tf` templates, an allowed list of
  resource types per root, only `.tf` files (no `*override.tf`), the lock file and the allowlist, all tracked by
  git, no directories or symlinks). Anything outside that subset is a finding or a tool error; the few
  exceptions are inputs Terraform itself rejects (see the docstring).
- **`plan`**, on `terraform show -json`: resource types and counts per root, every IAM trust and permission
  policy against `infra/iam-allowlist.json`, the OIDC provider URL and client, bucket settings (public access
  block, deny-only bucket policies, no lifecycle rule that could expire current objects), and the provider
  configuration. Duplicate JSON keys, errored, incomplete or deferred plans are findings.

It refuses to run without `python -I`, so a planted module next to the script (for example `scripts/json.py`)
can never be imported into it. Three independent reviews checked the static mode. The first two found six
bypasses, all reproduced and closed before merge. The third found no bypass, only gaps for inputs Terraform
itself rejects; the remaining ones are listed in the script's docstring.

One fix came from the first real run: IAM returns the OIDC provider URL without `https://`, so a refreshed
plan of the already applied bootstrap holds `token.actions.githubusercontent.com`. The plan check now accepts
exactly that host or `https://` plus that host, nothing else (PR #49, with tests for both spellings and seven
wrong values, including `http://`, a trailing `/` and a longer host).

## CI: four jobs, one gate

| Workflow | Job | Runs on | Required | AWS credentials |
|---|---|---|---|---|
| `iac.yml` | `iac-scan` | pull requests, push to `main`, daily, by hand | yes (8th required check, since 2026-12-06) | none |
| `iac.yml` | `infra-plan` | pull requests from this repo (not Dependabot), after `iac-scan` passed; AWS steps only if infra files, infra scripts or infra workflows changed | no | plan role, 15 min |
| `infra-apply.yml` | `plan-main`, `apply` | push to `main` under `infra/app/`, by hand | no | plan role, then apply role (30 min) after approval |

**`iac-scan`** (`scripts/iac-scan.sh`): checker `static` on each root, `terraform fmt`, an offline
`terraform plan` (local backend, dummy keys, no network), checker `plan` on that plan, then Trivy
misconfiguration checks on the HCL. Exit 10 on a finding (a checker finding, a formatting change, or a Trivy HIGH or CRITICAL
not accepted in `.trivyignore`), exit 1 on a tool error. A canary proves Trivy really ran: `AWS-0132` (S3 encryption
with a customer key) must show up on both buckets, as suppressed while the waiver in `.trivyignore` is valid.

**`infra-plan`**: needs `iac-scan`, so PR code that fails the gate never gets credentials. Provider
downloads happen before the credentials step. It checks the caller is `assumed-role/sja-tf-plan/`, plans both
roots against the real state, runs the checker on both plans and writes the plan text to the job summary.

**`infra-apply.yml`**:
1. `plan-main` plans the app root as the plan role, hashes the plan (`scripts/plan_hash.py`) and writes a
   review summary (`scripts/apply-summary.sh`): the last applied commit (stored in the state bucket as
   `app/last-applied-sha`) and the plan hash at the top, any checker change since then first, then the commits
   and the infra diff since that commit, then the plan.
2. `apply` only exists when the plan has changes. It waits for the owner's approval in environment
   `aws-apply` (required reviewer, admins cannot bypass, `main` only).
3. After approval it refuses a re-run (`GITHUB_RUN_ATTEMPT` must be 1), plans again with the state lock, and
   stops unless the new plan hash equals the approved one. Then it applies that saved plan and records the
   commit in `app/last-applied-sha`.
4. The workflow has one concurrency group (`infra-app`) that never cancels a running apply.

## Evidence

**Bootstrap (2026-12-07, CloudShell, from `a37df73`).** 13 resources created, state moved into the state
bucket, then a plan with no changes. Live trust, permission and bucket policies equal the planned ones. The
IAM policy simulator on the two live role policies: 2 allowed controls (one per role) and 14 write or
escalation actions implicitly denied (8 for the plan role, 6 for the apply role).

**First app apply (2026-12-09, `main` @ `b1c79c3`).**

| Run | What happened |
|---|---|
| Dispatch 1 (R6) | `plan-main` green, summary "FIRST APPLY", plan hash `45f064c1...`. Owner rejected: `apply` never ran. |
| Dispatch 2 | Same hash, so dispatch 1 created nothing. Owner approved; caller `assumed-role/sja-tf-apply/...`, approved hash = new hash, "Apply complete! Resources: 7 added", `app/last-applied-sha` written. |
| Dispatch 3 | `plan-main` "No changes", `apply` skipped. |

**R8: the plan role cannot write the state (draft PR #50, 2026-12-09, never merged).** A temporary step in
`infra-plan` tried `s3api put-object` on the real bootstrap state key as `sja-tf-plan`, with
`--if-none-match '*'` so that even an allowed call could not overwrite the existing object. Result:
`AccessDenied` "because no identity-based policy allows the s3:PutObject action"; the object's version id and
ETag were the same before and after; both roots then planned "No changes". The step only passed on a 403
naming `s3:PutObject`; a 412 (precondition failed) would have meant S3 got past authorisation and counted as
a failure.

**Provider update (2026-12-11/12, #57).** Dependabot proposed aws provider 6.74.0 (#45), then 6.75.0 (#54,
replacing #45). #54 failed `iac-scan`: Dependabot rewrote `version = "= 6.73.0"` as `"6.75.0"`, and the checker
accepts only the exact `versions.tf` template. Terraform reads both as an exact version, but the template is
strict on purpose, so the fix was an own PR instead of a looser checker. #57 took Dependabot's two lock files
unchanged, kept the `=`, and made the checker tests read the version from the real lock file instead of
hard-coding 6.73.0. On #57, `infra-plan` installed v6.75.0 in all four inits and planned both roots against the
real state: `bootstrap: no changes`, `app: no changes`, plan exit 0 for both. After the merge (`1ec75aa`),
`plan-main` said "No changes", `apply` was skipped and no approval was requested. Dependabot closed #54 itself.
Dependabot's lock files hold one `h1` hash (one platform) plus `zh` hashes for all 15 platform zips (all 16
`zh` values equal HashiCorp's `SHA256SUMS` for 6.75.0), and `init -lockfile=readonly` accepted them, which answers the open question from planning about single-platform locks.

**Doc vs reality.** The live account was compared with the code at each step, not only at the end:
- 2026-12-07, bootstrap: live trust, permission and bucket policies equal the planned ones (above).
- 2026-12-09, first apply: 7 resources created by the apply role after approval, then a plan with no changes.
- 2026-12-11/12: `infra-plan` on #57 planned both roots and `plan-main` on `1ec75aa` planned the app root,
  against the real state as the read-only role: no changes. The resources Terraform manages matched the code;
  a plan cannot see resources outside Terraform.
- IAM users and keys: the preflight before the bootstrap (2026-12-07) found 0 IAM users and 0 buckets; no
  later live check is recorded. None can be added through this repository: the checker's allowed resource
  types (`scripts/iac_policy.py`, `TYPES`) contain no IAM user and no access key, so such a change fails
  `iac-scan`.
- Cost (owner, AWS Billing console, 2026-12-14): $0.00 charged and $0.00 of the $100.00 Free plan credits
  used; the console's estimates update about every 24 hours. The Free plan ends 2027-05-25.

## Red tests

Most red tests are pull requests that are never merged and must show the expected red check with the PR
blocked. R6 is a rejected run, R7 is local only, and R8 is a probe that must pass.

| # | Change | Expected | Result |
|---|---|---|---|
| R1 | `.trivyignore`: AWS-0132 waiver date in the past (#46) | `iac-scan` exit 10 | Done 2026-12-06: `AWS-0132 HIGH` on both buckets, only `iac-scan` red, BLOCKED |
| R2 | new `infra/app/main_override.tf` (#47) | `iac-scan` exit 10 | Done 2026-12-06: file ban finding on both roots, exit 10, and `script-tests` red too (the test fixture copies the real `infra/`): two required checks caught it, BLOCKED |
| R3 | `"s3:*"` added to the apply role policy (#51) | `iac-scan` exit 10, `infra-plan` skipped | Done 2026-12-10: 2 checker findings (`s3:*` on the two state objects is not allowlisted for `sja-tf-apply`) plus Trivy `AWS-0345` HIGH, exit 10, `infra-plan` skipped, BLOCKED. `compare` was also red, from an unrelated Maven Central 429 on all 3 attempts, so "only `iac-scan` red" could not be shown (see CI reliability) |
| R4 | `profile` and `shared_config_files` in the app provider block (#56) | `iac-scan` static exit 10, `infra-plan` skipped | Done 2026-12-11: finding "`infra/app/providers.tf` must equal the template", exit 10, before any `init` or plan of that root; `infra-plan` skipped; `script-tests` red too (34 failed: the test fixture copies the real `infra/`), so two required checks caught it, BLOCKED |
| R6 | reject the first apply | `apply` never runs, nothing created | Done 2026-12-09 (see Evidence) |
| R7 | plan hash mismatch | apply stops | Local tests only (`tests/test_plan_hash.py`); not provable safely in CI |
| R8 | plan role writes the state | `AccessDenied` | Done 2026-12-09, PASS (see Evidence) |

## CI reliability during Phase 6

Background on the Maven Central rate limit is in the Phase 4 doc. During this phase it got worse: on
2026-12-09/10, 6 of 14 `compare` and `dast` attempts failed with HTTP 429 (too many requests) in the
`dependency:go-offline` step of the hardened image build, and the step's own retry after 60 s fixed none of
the 6. It also hid part of the R3 result.

**Fix: a layer cache for the hardened image (#52, #55).** Both jobs now build with buildx and a GitHub Actions
cache (`type=gha`, scope `hardened`). Only runs on `main` that are not pull requests write it (`cache-to` is
empty on PRs); pull requests only read it. With the dependency layer cached, the package step runs offline
(`mvn -o`, #55), so a cache hit makes no call to Maven Central at all. Checks:
- P1 (#52's own run): 0 layer cache entries in the pull request's scope.
- P2 (after merging #52): the layers are in the cache on `main`.
- P3 (next pull request, #55): `compare` and `dast` logged `importing cache manifest`, the go-offline step
  `CACHED`, and the offline package step BUILD SUCCESS.

Correction to our #52 notes: they took the largest new cache entry (139 MiB) to be the dependency layer. On
2026-12-12 the entries were matched against the layer digests in the maven image's own manifest: the 139 MiB
entry is a layer of the maven base image, and the dependency layer is about 75 MiB. P1 to P3 do not depend on
which entry is which.

**Maven 3.10.2 (#58).** Dependabot proposed the new build image (#53, Maven 3.10.2) and the new wrapper
(#43, Maven 3.10.2) as two separate PRs; either one alone would build the image with a different Maven than
CI's wrapper. #58 moved both. The zip's SHA-512 equals Apache's `.sha512`, its GPG signature is good (same key
as for 3.10.0), `mvn -v` inside the new image reports 3.10.2, and `app.jar` built with 3.10.2 is byte-identical
to one built with 3.10.0. A new Maven version means new cache keys, so the first run on `main` started cold and
needed one re-run (the wrapper zip download failed).

## Fallback B: if OIDC stops working

If a plan or apply job fails with an explicit SCP deny on `AssumeRoleWithWebIdentity`, or on the provider or
a role, the
credentialed jobs are switched off (`if: false`, no ruleset change: `infra-plan` is not required and
`iac-scan` needs no AWS), and app plans and applies move to CloudShell as `sja-tf-apply` via
`sts assume-role`. That needs a trust policy change, so it starts with a recorded bootstrap run; the identity
check, the checker and the diff review stay the same. The date and the error go into this doc.

## Known limits and accepted risks

- **PR code runs with the plan role.** Any step of a PR's own workflow can read what `sja-tf-plan` reads
  (state, bucket settings, the two roles). Kept small by the owner-only `actor_id` and the read-only role.
  `needs: iac-scan`, the change filter and the 15-minute session are set in `iac.yml`, so they hold only while
  a PR leaves that workflow unchanged (the role allows sessions of up to 60 minutes).
- **Job summaries are public.** The repository is public, so plan text in job summaries is public. It holds
  only what the source already shows (account id, bucket and role names, policies). Plan JSON and saved plans
  stay on the runner and are never uploaded.
- **Access Analyzer warning on the plan trust.** `validate-policy` reports `SPECIFIC_GITHUB_REPO_AND_BRANCH_RECOMMENDED`
  for the `pull_request` sub, which carries no branch. Pull request plans need that sub; the risk is covered by
  the `actor_id` condition and the read-only role.
- **Trivy logs an ERROR on every run:** `[misconfig] Falling back to embedded checks ... cache does not exist`.
  This is expected: `--skip-check-update` means no checks bundle is downloaded, so Trivy uses the checks built
  into the digest-pinned image (they change only when the Trivy image is updated). The canary shows the checks
  ran.
- **The approver sees `plan-main`'s plan; `apply` applies its own new plan.** The hash comparison makes them
  equal or stops the apply.
- **The review summary is produced by `apply-summary.sh` from the commit being applied,** so a commit that
  changes that script also shapes how its own change is shown. Pull requests that touch it get a closer review.
- **Re-runs are refused.** GitHub's documentation does not say whether re-running an approved job needs a new
  approval, so the apply job does not rely on it: a failed apply means a new run and a new approval.
- **State lock after a cancelled apply.** A cancel or timeout during `apply` can leave the state lock behind;
  later applies then fail closed. Recovery is a recorded admin run (`terraform force-unlock`).
- **Permission gaps of the apply role** show up only in an apply: pull requests and `plan-main` plan as
  `sja-tf-plan`, so `sja-tf-apply` never plans before a merge. Source reading found no gap, and the first
  apply created all 7 resources.
- **Unverified:** whether a run waiting for approval holds the `infra-app` concurrency group. Not observed yet.
- **Layer cache, not yet observed:** P3 for the Maven 3.10.2 image (the go-offline layer `CACHED` on the
  first pull request after #58) and P4 (a week of 429 counts with the cache in place).
- **Dependabot provider PRs fail `iac-scan`** while Dependabot drops the `=` from the version line (#54). Each
  provider update is an own PR that keeps Dependabot's lock files.
- **Plan test fixtures** still record `version_constraint: "6.73.0"`. The checker does not read that field, and
  CI still plans offline with the real 6.75.0 provider.
- **Provider download checks:** `terraform init` verifies HashiCorp's signature on the release's `SHA256SUMS`
  ("signed by HashiCorp" in every CI log) and checks the package against the lock file (one `h1`, `zh` for all
  platforms); we did not verify that signature independently.
- **Wind-down: 2027-05-01**, before the Free plan ends (2027-05-25): destroy the app resources, then the
  bootstrap root in a recorded admin run. `infra-apply.yml` has no destroy path (the checker has
  `--destroy`, for that run's plan): the owner dropped the destroy dispatch on 2026-12-07 because the
  wind-down is an admin run anyway. Destroying the app root as console admin is an exception to the rule that
  the app root runs only as `sja-tf-apply`; it is recorded as such before that date.
- **Environment `aws-apply` must not be deleted** while `sja-tf-apply` exists: a workflow that names a missing
  environment makes GitHub create it without protection rules, and the apply trust checks the environment's
  name, not its protection rules.
