#!/usr/bin/env bash
# Verify gate for a published image: the digest must carry a GitHub artifact
# attestation (SLSA provenance predicate) signed by exactly publish.yml on main
# of this repo. usage: scripts/verify-image.sh IMAGE@sha256:<64 hex>
# Needs gh (GH_TOKEN in CI), jq and docker. Exit 0: verified. Exit 10: refused
# (no attestation, other signer or policy). Exit 1: a tool or setup error.
# gh exits 1 for refusals and errors alike; its stderr texts (gh 2.103.3) tell
# them apart. If gh changes them, a refusal becomes 1: still fails, never passes.
set -euo pipefail

# pinned on purpose: no argument or env var can change who counts as the signer
REPO=nikalolo/secure-java-api
REPO_ID=1453137526
OWNER_ID=210658896
IDENTITY=https://github.com/nikalolo/secure-java-api/.github/workflows/publish.yml@refs/heads/main
ISSUER=https://token.actions.githubusercontent.com
REF=refs/heads/main
PREDICATE=https://slsa.dev/provenance/v1
NO_ATTESTATION="HTTP 404: Not Found (https://api.github.com/repos/$REPO/attestations/"
MISMATCH="verifying with issuer"

# 10 is reserved for the gate result; any other failure leaves with 1
gate_exit=0
tmp=""
cleanup() {
  local rc=$?
  if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
  if [ "$rc" -ne 0 ] && [ "$gate_exit" -eq 0 ]; then exit 1; fi
}
trap cleanup EXIT

die() { echo "verify-image: $*" >&2; exit 1; }
refuse() {
  echo "REFUSED  $1" >&2
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::error title=Security gate::$1"; fi
  gate_exit=1
  exit 10
}

[ "$#" -eq 1 ] || die "usage: verify-image.sh IMAGE@sha256:<64 hex>"
ref=$1
# a digest is the only stable name; no leading - or / (option or path rewrite)
[[ "$ref" =~ ^[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$ ]] || die "not IMAGE@sha256:<64 hex>: '$ref'"
# timing only (tests use 0); it cannot change the result
sleep_s=${VERIFY_RETRY_SLEEP:-10}
[[ "$sleep_s" =~ ^[0-9]+$ ]] || die "VERIFY_RETRY_SLEEP must be whole seconds: '$sleep_s'"
for t in gh jq docker; do command -v "$t" >/dev/null || die "$t not found on PATH"; done

tmp=$(mktemp -d)
ghv=$(gh --version) || die "gh --version failed"
ghv=${ghv%%$'\n'*}; ghv=${ghv//$'\r'/}
echo "$ghv"

# one call proves the token, the api and the repo (ids survive a rename)
id=$(MSYS_NO_PATHCONV=1 gh api "repos/$REPO" --jq .id 2>"$tmp/api.err") \
  || die "repo probe failed: $(cat "$tmp/api.err")"
id=${id//$'\r'/}
[ "$id" = "$REPO_ID" ] || die "repo probe: $REPO has id '$id', expected $REPO_ID"

# a missing or private image is a setup problem, not a refusal
MSYS_NO_PATHCONV=1 docker buildx imagetools inspect --raw "$ref" >/dev/null 2>"$tmp/inspect.err" \
  || die "image manifest check failed: $(cat "$tmp/inspect.err")"

args=(attestation verify "oci://$ref" --repo "$REPO"
  --cert-identity "$IDENTITY" --cert-oidc-issuer "$ISSUER" --source-ref "$REF"
  --predicate-type "$PREDICATE" --deny-self-hosted-runners --format json)
out="$tmp/verify.json"
err="$tmp/verify.err"
attempt=1
while :; do
  rc=0
  MSYS_NO_PATHCONV=1 gh "${args[@]}" >"$out" 2>"$err" || rc=$?
  if [ -s "$err" ]; then cat "$err" >&2; fi
  if [ "$rc" -eq 0 ]; then break; fi
  if grep -qF -- "$NO_ATTESTATION" "$err"; then
    # right after signing the attestation api may lag; only this case is retried
    if [ "$attempt" -lt 3 ]; then
      echo "no attestation yet (try $attempt of 3), retrying in $sleep_s s" >&2
      sleep "$sleep_s"
      attempt=$((attempt + 1))
      continue
    fi
    refuse "no attestation with predicate $PREDICATE for $ref in $REPO"
  fi
  if grep -qF -- "$MISMATCH" "$err"; then
    refuse "the attestation for $ref does not match the pinned signer $IDENTITY or the policy"
  fi
  die "gh attestation verify failed (exit $rc), not a gate result"
done

# jq -e: 0 true, 1 false or null, anything else a jq error (a tool problem).
# input on stdin and comparisons inside jq: no path rewriting, no CRLF issues
check() { local rc=0; jq -e "$@" <"$out" >/dev/null 2>"$tmp/jq.err" || rc=$?; return "$rc"; }

rc=0; check 'type == "array"' || rc=$?
[ "$rc" -eq 0 ] || die "gh output is not a JSON array (jq exit $rc)"

rc=0; check 'length >= 1' || rc=$?
case "$rc" in
  0) ;;
  1) refuse "gh verified no attestation for $ref" ;;
  *) die "jq failed (exit $rc)" ;;
esac

# a renamed or moved field is a gh change (exit 1), not a refusal
shape='all(.[];
  (.verificationResult.signature.certificate | type) == "object"
  and (.verificationResult.statement.predicateType | type) == "string"
  and (.verificationResult.signature.certificate
       | has("subjectAlternativeName") and has("issuer") and has("sourceRepositoryRef")
         and has("sourceRepositoryIdentifier") and has("sourceRepositoryOwnerIdentifier")
         and has("runnerEnvironment")))'
rc=0; check "$shape" || rc=$?
[ "$rc" -eq 0 ] || die "unexpected gh JSON shape (jq exit $rc; $ghv): $(cat "$tmp/jq.err")"

# every entry must match, not just the first; ids are strings in gh's output
vars=(--arg id "$IDENTITY" --arg iss "$ISSUER" --arg ref "$REF" --arg rid "$REPO_ID"
  --arg oid "$OWNER_ID" --arg pred "$PREDICATE")
# shellcheck disable=SC2016 # $c, $id and the rest are jq variables
values='all(.[];
  .verificationResult.signature.certificate as $c
  | $c.subjectAlternativeName == $id and $c.issuer == $iss and $c.sourceRepositoryRef == $ref
    and $c.sourceRepositoryIdentifier == $rid and $c.sourceRepositoryOwnerIdentifier == $oid
    and $c.runnerEnvironment == "github-hosted"
    and .verificationResult.statement.predicateType == $pred)'
rc=0; check "${vars[@]}" "$values" || rc=$?
case "$rc" in
  0) ;;
  1)
    jq -r "${vars[@]}" '.[] | .verificationResult.signature.certificate as $c
      | [ (if $c.subjectAlternativeName != $id then "san \($c.subjectAlternativeName)" else empty end),
          (if $c.issuer != $iss then "issuer \($c.issuer)" else empty end),
          (if $c.sourceRepositoryRef != $ref then "ref \($c.sourceRepositoryRef)" else empty end),
          (if $c.sourceRepositoryIdentifier != $rid then "repo id \($c.sourceRepositoryIdentifier)" else empty end),
          (if $c.sourceRepositoryOwnerIdentifier != $oid then "owner id \($c.sourceRepositoryOwnerIdentifier)" else empty end),
          (if $c.runnerEnvironment != "github-hosted" then "runner \($c.runnerEnvironment)" else empty end),
          (if .verificationResult.statement.predicateType != $pred then "predicate \(.verificationResult.statement.predicateType)" else empty end) ]
      | select(length > 0) | "  mismatch: " + join(", ")' <"$out" >&2 || true
    refuse "an attestation for $ref does not match the pinned signer, repo or policy"
    ;;
  *) die "jq failed (exit $rc): $(cat "$tmp/jq.err")" ;;
esac

n=$(jq 'length' <"$out"); n=${n//$'\r'/}
echo "verified: $ref signed by $IDENTITY (repo id $REPO_ID, $n attestation(s))"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## Verify gate passed"
    echo
    echo "- image: \`$ref\`"
    echo "- signer: \`$IDENTITY\`"
    echo "- repo id $REPO_ID, owner id $OWNER_ID, ref $REF, $n attestation(s)"
    echo "- $ghv"
  } >> "$GITHUB_STEP_SUMMARY"
fi
