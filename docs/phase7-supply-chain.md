# Phase 7: supply chain (SBOM, keyless signing, verify gate)

**Goal:** publish the hardened image from `main` only, describe what is in it (SBOM), sign it without any
stored key, and refuse any image that was not signed by exactly this repo's publish workflow on `main`.
**Status:** done. Publish and SBOM in #62 (`c4e0a88`), signing and the verify gate in #63 (`6e06bc7`), red
tests on draft PR #64 (closed unmerged), all on 2026-12-15. All times are UTC.

## What is published

`ghcr.io/nikalolo/secure-java-api@sha256:3d18258aaf9f697d7512d9791529e852e3307f26408a8c1792ad2857fe8cd20b`
(a single OCI image manifest, linux/amd64, 9 layers). The package is public.

- `.github/workflows/publish.yml` runs on a push to `main` that touches the image inputs, the workflow or the verify script, or by hand; every
  job checks `github.ref == 'refs/heads/main'`. It has no `pull_request` trigger, so a PR never gets
  `packages: write` or the signing identity.
- Tags are `sha-<commit>-<run id>` and there is no `latest`. Only the digest is trusted.
- Each job gets only the rights it needs (top level `permissions: {}`):

| Job | Permissions | Does |
|---|---|---|
| `build` | `contents: read`, `packages: write` | builds `Dockerfile.hardened` and pushes it; outputs the digest. The only job that can write to the registry. |
| `sbom` | none (anonymous pull of the public package) | pulls the digest, writes the SBOM with Trivy. Trivy uses the Docker socket (root on the runner), so it never shares a job with `packages: write`. |
| `sign` | `id-token: write`, `attestations: write` | gets only the digest string: no checkout, no build tools. Signs it. |
| `verify` | `contents: read` | runs `scripts/verify-image.sh` on the digest: the gate. |

## SBOM

- Trivy 0.76.2 (digest-pinned) writes a CycloneDX JSON SBOM of the published digest.
- A canary check fails the job unless the SBOM lists `org.apache.tomcat.embed:tomcat-embed-core` (proof that
  it saw the app's jars) and names `ghcr.io/nikalolo/secure-java-api@<digest>` (proof that it describes this
  digest).
- Result: 192 components with a package URL. Stored as the workflow artifact `sbom-sha256-<hex>`, kept 90 days.

## Signing

- `actions/attest` v4.2.2 (pinned by commit SHA) creates a GitHub artifact attestation with the SLSA
  provenance predicate (`https://slsa.dev/provenance/v1`).
- Keyless: the job's GitHub OIDC token gets a short-lived certificate from Sigstore's public instance. No
  key exists to leak or rotate. The certificate names the repo, the workflow file and the ref.
- The attestation is stored in this repo's attestation API, not pushed to the registry. For the digest above:
  [attestation 81850535](https://github.com/nikalolo/secure-java-api/attestations/81850535) (main run
  49640892147).

## The verify gate

`scripts/verify-image.sh IMAGE@sha256:<digest>` pins the signer inside the script, so no argument or variable
can change it:

- identity `https://github.com/nikalolo/secure-java-api/.github/workflows/publish.yml@refs/heads/main`,
  issuer `https://token.actions.githubusercontent.com`, source ref `refs/heads/main`, the SLSA predicate,
  no self-hosted runners;
- every returned attestation must also carry repo id `1453137526`, owner id `210658896` and a GitHub-hosted
  runner (a repo re-created under the same name would get new ids).

Exit codes follow the other gates: 0 = verified, 10 = refused, 1 = tool or setup error. `gh` exits 1 for a
refusal and an error alike, so the script tells them apart by gh's error text (a 404 from the attestation API =
no attestation; `verifying with issuer` = other signer or policy). Preflights (token and repo id, image
manifest reachable) turn most setup errors into 1 before gh runs. 29 tests in `tests/test_verify_image.py`.

On the main run 49640892147 (gh 2.106.0) the gate printed: `verified: ghcr.io/nikalolo/secure-java-api@sha256:3d18258a...
signed by .../publish.yml@refs/heads/main (repo id 1453137526, 1 attestation(s))`. The same check on the PC
(gh 2.103.3, 20:45Z) also exited 0.

## Red tests

Run 49639154485 on draft PR #64 (head `f321473`, 20:24Z), before #63 was merged. `red-sign.yml` pushed two
throwaway images (`FROM scratch` plus a text file) to a separate package, `secure-java-api-redtest`, with the
same job split as `publish.yml`. Each red job runs the unchanged script and is green only if the script
refuses for the right reason: exit 10 plus the expected gh text and `REFUSED` line. Exit 1 would turn it red.

| Test | Image | Expected | Result |
|---|---|---|---|
| R1 unsigned | r1 `sha256:f3a43995...` | no attestation | exit 10: `HTTP 404: Not Found (.../attestations/sha256:f3a43995...)`, `REFUSED  no attestation with predicate https://slsa.dev/provenance/v1 for ...` |
| R2 signed by another workflow | r2 `sha256:c11b7b76...`, signed by `red-sign.yml@refs/pull/64/merge` (attestation 81845633) | other signer | exit 10: `Error: verifying with issuer "sigstore.dev"`, `REFUSED  the attestation for ... does not match the pinned signer .../publish.yml@refs/heads/main or the policy` |

R2's signer differs from the pinned one in both workflow and ref, and gh's mismatch text names neither. Direct
`gh attestation verify` runs on r2 show what the gate actually compares: a baseline and two controls that
each change one value:

- (a) the real signer, `red-sign.yml@refs/pull/64/merge`: passed, so r2's signature itself is valid;
- (b) only the workflow changed (`publish.yml@refs/pull/64/merge`): failed;
- (c) only the ref changed (`red-sign.yml@refs/heads/main`): failed.

The PC re-check of r2 with gh 2.103.3 (20:29Z) also gave exit 10 with the same text. The red jobs are not
required checks, so the PR was not "BLOCKED"; it was kept as a draft and closed unmerged. Cleanup at 20:50Z:
the redtest package was deleted (anonymous pull token and manifest request: 403 `DENIED`; package page: 404).

## Verify it yourself

With [gh](https://cli.github.com/) logged in (checked with the owner's account and with a CI job token; the
image itself is public):

```bash
gh attestation verify \
  oci://ghcr.io/nikalolo/secure-java-api@sha256:3d18258aaf9f697d7512d9791529e852e3307f26408a8c1792ad2857fe8cd20b \
  --repo nikalolo/secure-java-api \
  --cert-identity https://github.com/nikalolo/secure-java-api/.github/workflows/publish.yml@refs/heads/main \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

Exit code 0 means verified (checked from the PC on 2026-12-16; with its output redirected gh printed
nothing, so judge by the exit code). Add `--format json` to see the signer it matched. The issuer and the
predicate type are gh's defaults. The repo id, owner id and runner checks are only in
`scripts/verify-image.sh` (needs gh, jq and Docker).

## Known limits

What a green gate proves, and what it does not:

1. A valid signature is not a safe image. A compromised dependency, cache or workflow on `main` is signed
   normally. `sign` isolates the signing identity, not the subject: it signs whatever digest `build` reports.
2. The gate detects after publishing; it does not prevent. The image is already in the public package before
   `sign` and `verify` run, and a red `verify` removes nothing.
3. Nothing downstream uses the gate: there is no deploy. It is CI checking its own output, on `main`, after
   the fact, and it cannot be a required PR check (it never runs on PRs).
4. No freshness: every image `publish.yml` ever signed on `main` passes, so an old, vulnerable digest (a rollback)
   verifies as well as the newest one.
5. The checker comes from the same commit it verifies. A change to `publish.yml` or `verify-image.sh` on `main`
   changes the signer and the checker at once; only PR review stands between them.
6. The ruleset requires 0 approvals, so "from `main`" means "passed the 8 required checks", not "reviewed by a
   second person".
7. Any workflow on a same-repo branch can ask for `packages: write` and push unsigned images (PR #64 did, to
   its own package). Only verification catches that, and only when someone runs it.

Tested image vs published image:

8. `publish.yml` builds the image again; it is not the image `compare` and `dast` tested. On `c4e0a88` and
   `6e06bc7` the tested image (config `28c681db...`) and the published one (config `0507ad4c...`) have the same
   9 layer digests (from the build logs and the published manifest) but a different config (the publish build
   adds the `org.opencontainers.image.source` label; other config differences were not checked). Same files, different metadata; "build once, promote" is
   not done.
9. `publish.yml` does not wait for that commit's `compare` and `dast` runs on `main`: a commit whose main
   gates fail is still published and signed.
10. Publish builds read the GitHub Actions cache that `main` runs of `compare` and `dast` write (the existing
    cache residual).

Tooling:

11. `gh` on the runner is not pinned, and neither is the shape of its JSON output.
12. The gate tells a refusal from a tool error by gh's error text. If a gh update changes that text, a real
    refusal becomes exit 1: still red (fails closed), but the "10 = do not rerun" signal is lost until the
    texts are updated.
13. `verifying with issuer` is a generic text. A tool problem that prints it would count as a refusal (10),
    and so would a stray 404 from the attestation API; other network errors exit 1. Still red either way.
14. Verifying needs the GitHub API and the registry. Attestations belong to this repo and are orphaned if it
    is re-created. The Sigstore transparency log entries are public and permanent.
15. R2 differs from the pinned signer in both workflow and ref; control (b) covers a workflow-only difference.
    A main-ref signature from another workflow was not tested (it would need that workflow merged).

Housekeeping:

16. The SBOM is not signed and nothing reads it in this phase: no scheduled re-scan. It is a workflow artifact
    kept 90 days.
17. The attestation carries an SLSA provenance predicate, but no SLSA level is claimed.
18. Package versions pile up (no cleanup policy); the paths filter limits how often publish runs.
19. One platform only (linux/amd64).
20. The red-test attestation 81845633 stays in this repo's attestation list (it can be deleted in the UI;
    the transparency log entry stays).

Lesson: the plan said "keep the package private until verified". GitHub's docs disagreed (one page: new
packages are private; another: they inherit the repository's visibility), and the plan followed the
convenient reading. The package inherited the public repo's visibility on the first push, before anything was
verified, and that change cannot be undone. When docs conflict about an irreversible outcome, plan for the
irreversible one.
