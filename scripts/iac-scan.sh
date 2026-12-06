#!/usr/bin/env bash
# IaC scan of infra/ without aws credentials: scripts/iac_policy.py static on each
# root, an offline terraform plan (ci override: local backend, dummy keys, no
# network), iac_policy.py plan on that plan, then trivy misconfiguration checks
# on the hcl. Requires: docker, python, git. Env: IAC_ACCOUNT_ID (12 digits).
# Exit 10: a check failed (policy finding, terraform fmt, trivy HIGH/CRITICAL
# not accepted in .trivyignore). Exit 1: a tool or setup error.
# This is early feedback: pr code can detect ci. The checks that count run on the
# real plan before an apply (see the phase 6 plan).
set -euo pipefail

# 10 is reserved for the gate result at the end; any other failure leaves with 1
gate_exit=0
work=""
cleanup() {
  local rc=$?
  if [ -n "$work" ]; then rm -rf "$work"; fi
  if [ "$rc" -ne 0 ] && [ "$gate_exit" -eq 0 ]; then exit 1; fi
}
trap cleanup EXIT

cd "$(dirname "$0")/.."

die() { echo "$*" >&2; exit 1; }

# git bash rewrites /src-style args; docker desktop and windows python want D:/... paths
export MSYS_NO_PATHCONV=1
mixed() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
SRC="$(pwd -W 2>/dev/null || pwd)"
# digest-pinned; checked by hand like the scanner images (dependabot can't see it here)
TERRAFORM_IMAGE="hashicorp/terraform:1.17.2@sha256:6e9c1e647c31a960dc9b59e13272f9111d90010c10b717f77ffb324767660475"
# one trivy pin for the repo: the one in code-scan.sh
TRIVY_IMAGE=$(sed -n 's/^TRIVY_IMAGE="\(.*\)"$/\1/p' scripts/code-scan.sh)
[[ "$TRIVY_IMAGE" =~ ^aquasec/trivy:[0-9.]+@sha256:[0-9a-f]{64}$ ]] || die "cannot read TRIVY_IMAGE from scripts/code-scan.sh"
ACCOUNT_ID=${IAC_ACCOUNT_ID:-}
[[ "$ACCOUNT_ID" =~ ^[0-9]{12}$ ]] || die "IAC_ACCOUNT_ID must be the 12-digit aws account id"
ROOTS=(bootstrap app)
OUT=scan-out/iac

# windows has a python3 store stub that is on PATH but doesn't run.
# every call uses -I: no script dir, cwd or PYTHON* env on sys.path
PY=""
for candidate in python3 python; do
  if "$candidate" --version >/dev/null 2>&1; then PY=$candidate; break; fi
done
[ -n "$PY" ] || die "no working python3/python found"
[ -f .trivyignore ] || die ".trivyignore missing (scripts/code-scan.sh lints it)"

# on linux the containers run as the runner user, so files they write stay ours
DOCKER_USER=()
case "$(uname -s)" in
  Linux) DOCKER_USER=(--user "$(id -u):$(id -g)") ;;
esac

rm -rf "$OUT"
mkdir -p "$OUT"
work=$(mktemp -d)
mkdir -p "$work/plugin-cache"
failed=()
# per check: ok / FAILED; a check that never ran stays unset
declare -A result=()

# tf <network> <dir> <terraform args...>; the dir is a copy, never the repo
tf() {
  local net=$1 dir=$2
  shift 2
  docker run --rm --network "$net" "${DOCKER_USER[@]}" \
    -e HOME=/tmp -e TF_IN_AUTOMATION=1 -e TF_PLUGIN_CACHE_DIR=/cache -e CHECKPOINT_DISABLE=1 \
    -v "$(mixed "$dir"):/work" -v "$(mixed "$work/plugin-cache"):/cache" -w /work \
    "$TERRAFORM_IMAGE" "$@"
}

# policy <label> <iac_policy.py args...>: 0 ok, 10 a finding, anything else stops the scan
policy() {
  local label=$1 rc=0
  shift
  "$PY" -I scripts/iac_policy.py "$@" | tee "$OUT/$label.txt" || rc=$?
  case "$rc" in
    0) result[$label]=ok; return 0 ;;
    10) result[$label]=FAILED; failed+=("$label"); return 10 ;;
    *) die "iac_policy.py $1 failed for $label (exit $rc)" ;;
  esac
}

for root in "${ROOTS[@]}"; do
  echo "== $root: static checks (before terraform runs any of it)"
  # a root that fails static is never planned: init/plan would run its code
  policy "$root-static" static "infra/$root" || continue

  dir="$work/$root"
  mkdir "$dir"
  # static proved the directory holds only tracked .tf files and the lock file
  cp "infra/$root"/*.tf "infra/$root/.terraform.lock.hcl" "$dir/"

  echo "== $root: terraform fmt"
  rc=0
  tf none "$dir" fmt -check -diff -no-color || rc=$?
  case "$rc" in
    0) result[$root-fmt]=ok ;;
    3) result[$root-fmt]=FAILED; failed+=("$root-fmt") ;;
    *) die "terraform fmt failed for $root (exit $rc)" ;;
  esac

  # written after the static check; the s3 backend and real credentials are only
  # used by the credentialed jobs and in cloudshell
  cat > "$dir/zz_ci_override.tf" <<'EOF'
terraform {
  backend "local" {}
}

provider "aws" {
  access_key                  = "offline"
  secret_key                  = "offline"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  allowed_account_ids         = null
  max_retries                 = 1
}
EOF

  echo "== $root: terraform init (registry only)"
  ok=0
  for attempt in 1 2; do
    if tf bridge "$dir" init -input=false -lockfile=readonly -no-color; then ok=1; break; fi
    if [ "$attempt" = 1 ]; then
      echo "::warning title=Retry::terraform init failed for $root, retrying in 30 s"
      sleep 30
    fi
  done
  [ "$ok" = 1 ] || die "terraform init failed for $root"

  echo "== $root: terraform validate + plan (no network)"
  tf none "$dir" validate -no-color || die "terraform validate failed for $root"
  tf none "$dir" plan -input=false -refresh=false -lock=false -no-color \
    -var "account_id=$ACCOUNT_ID" -out=tfplan || die "terraform plan failed for $root"
  tf none "$dir" show -json tfplan > "$dir/plan.json" || die "terraform show failed for $root"

  echo "== $root: policy checks on the plan"
  policy "$root-plan" plan "$(mixed "$dir")/plan.json" "infra/$root" --account-id "$ACCOUNT_ID" --offline-ci || true
done

echo "== trivy misconfiguration checks (no network, checks built into the pinned image)"
docker run --rm --network none "${DOCKER_USER[@]}" -e HOME=/tmp \
  -v "$SRC:/src:ro" -v "$SRC/$OUT:/out" \
  "$TRIVY_IMAGE" fs --scanners misconfig --skip-check-update --disable-telemetry \
  --cache-dir /tmp/trivy-cache --ignorefile /src/.trivyignore --show-suppressed \
  --format json --output /out/trivy-iac.json --exit-code 0 /src/infra 2>&1 | tee "$OUT/trivy.log"
# trivy skips a file it can't parse and still exits 0
if grep -F 'Error parsing' "$OUT/trivy.log" >/dev/null; then
  die "trivy could not parse a file under infra/ (see the log above)"
fi

rc=0
"$PY" -I - "$OUT/trivy-iac.json" <<'PY' | tee "$OUT/trivy-gate.txt" || rc=$?
import json, sys

data = json.load(open(sys.argv[1], encoding="utf-8"))
failed, suppressed, cmk = [], [], set()
for result in data.get("Results") or []:
    for m in result.get("Misconfigurations") or []:
        res = (m.get("CauseMetadata") or {}).get("Resource")
        if m.get("ID") == "AWS-0132":
            cmk.add(res)
        if m.get("Status") == "FAIL" and m.get("Severity") in ("HIGH", "CRITICAL"):
            failed.append((m["ID"], m["Severity"], result.get("Target"), res, m.get("Title")))
    for x in result.get("ExperimentalModifiedFindings") or []:
        f = x.get("Finding") or {}
        res = (f.get("CauseMetadata") or {}).get("Resource")
        if f.get("ID") == "AWS-0132":
            cmk.add(res)
        suppressed.append((f.get("ID"), x.get("Status"), result.get("Target"), res))
for row in suppressed:
    print("suppressed: %s %s %s %s" % row)
for row in failed:
    print("FAILED: %s %s %s %s  %s" % row)
print("trivy HIGH/CRITICAL not accepted: %d, suppressed: %d" % (len(failed), len(suppressed)))
# canary: AWS-0132 (failed or accepted) on both buckets proves trivy scanned both
# roots and read the ignore file. findings already prove it ran, so they win.
want = {"aws_s3_bucket_server_side_encryption_configuration.state",
        "aws_s3_bucket_server_side_encryption_configuration.app"}
if cmk != want:
    print("canary: AWS-0132 seen on %s, expected %s" % (sorted(r for r in cmk if r), sorted(want)))
    sys.exit(10 if failed else 3)
print("canary ok: AWS-0132 on both buckets")
sys.exit(10 if failed else 0)
PY
case "$rc" in
  0) result[trivy]=ok ;;
  10) result[trivy]=FAILED; failed+=("trivy") ;;
  *) die "trivy gate could not evaluate the scan (exit $rc)" ;;
esac

{
  echo "| check | result |"
  echo "|---|---|"
  for root in "${ROOTS[@]}"; do
    for part in static fmt plan; do
      key="$root-$part"
      echo "| $key | ${result[$key]:-not run} |"
    done
  done
  echo "| trivy | ${result[trivy]} |"
  echo
  echo "~~~~"
  # a root that failed static has no plan file: skip what is missing
  for f in "$OUT"/*-static.txt "$OUT"/*-plan.txt "$OUT/trivy-gate.txt"; do
    if [ -f "$f" ]; then cat "$f"; fi
  done
  echo "~~~~"
} > "$OUT/summary.md"

if [ "${#failed[@]}" -gt 0 ]; then
  echo "::error title=Security gate::iac-scan failed: ${failed[*]}"
  gate_exit=10
  exit 10
fi
echo "iac-scan: all checks passed"
