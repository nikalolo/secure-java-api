#!/usr/bin/env bash
# Terraform for one root with real aws credentials, for the ci jobs infra-plan
# (iac.yml), plan-main and apply (infra-apply.yml).
#   infra-plan.sh fetch <root> <dir>          static checks, copy the root to <dir>,
#                                             fmt, providers, validate (no credentials)
#   infra-plan.sh plan <root> <dir> [--lock]  s3 backend, plan, show, checker on the plan
#   infra-plan.sh apply <root> <dir>          apply <dir>/tfplan from "plan --lock"
# <dir> is the working copy and is kept: a saved plan only applies from the
# initialised dir it was made in. It is never the repo, and never uploaded
# (tfplan and plan.json hold state values).
# Exit: plan 0 = no changes, 2 = changes. 10 = a check failed. 1 = tool or setup error.
# Env: IAC_ACCOUNT_ID; plan and apply also need the AWS_* credentials of the job.
set -euo pipefail

# 2 and 10 are set on purpose below; any other failure leaves with 1
want_exit=0
cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ] && [ "$rc" -ne "$want_exit" ]; then exit 1; fi
}
trap cleanup EXIT

cd "$(dirname "$0")/.."

die() { echo "$*" >&2; exit 1; }
leave() { want_exit=$1; exit "$1"; }

[ $# -ge 3 ] || die "usage: infra-plan.sh fetch|plan|apply <root> <dir> [--lock]"
mode=$1 root=$2 dir=$3
lock=false
if [ $# -eq 4 ] && [ "$mode" = plan ] && [ "$4" = --lock ]; then
  lock=true
elif [ $# -ne 3 ]; then
  die "unknown option for $mode: ${*:4}"
fi
case "$root" in bootstrap | app) ;; *) die "root must be bootstrap or app" ;; esac
ACCOUNT_ID=${IAC_ACCOUNT_ID:-}
[[ "$ACCOUNT_ID" =~ ^[0-9]{12}$ ]] || die "IAC_ACCOUNT_ID must be the 12-digit aws account id"
REGION=eu-north-1
# one terraform pin for the repo: the one in iac-scan.sh
TERRAFORM_IMAGE=$(sed -n 's/^TERRAFORM_IMAGE="\(.*\)"$/\1/p' scripts/iac-scan.sh)
[[ "$TERRAFORM_IMAGE" =~ ^hashicorp/terraform:[0-9.]+@sha256:[0-9a-f]{64}$ ]] ||
  die "cannot read TERRAFORM_IMAGE from scripts/iac-scan.sh"
command -v python3 >/dev/null || die "python3 not found"
cache="$(dirname "$dir")/plugin-cache"

# the containers run as the runner user, so files they write stay ours
DOCKER_USER=()
case "$(uname -s)" in
  Linux) DOCKER_USER=(--user "$(id -u):$(id -g)") ;;
esac
# credentials go in by name only, never as values on a command line; no ~/.aws,
# no profile, no instance metadata fallback
CRED_ENV=()
with_credentials() {
  [ -n "${AWS_ACCESS_KEY_ID:-}" ] && [ -n "${AWS_SECRET_ACCESS_KEY:-}" ] && [ -n "${AWS_SESSION_TOKEN:-}" ] ||
    die "no aws session credentials in the environment (configure-aws-credentials first)"
  CRED_ENV=(-e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN
    -e "AWS_REGION=$REGION" -e AWS_EC2_METADATA_DISABLED=true)
}

tf() {
  docker run --rm "${DOCKER_USER[@]}" "${CRED_ENV[@]}" \
    -e HOME=/tmp -e TF_IN_AUTOMATION=1 -e TF_INPUT=0 -e TF_PLUGIN_CACHE_DIR=/cache -e CHECKPOINT_DISABLE=1 \
    -v "$dir:/work" -v "$cache:/cache" -w /work \
    "$TERRAFORM_IMAGE" "$@"
}

# fetch leaves this behind; plan and apply refuse a dir that didn't come from fetch
marker="$dir/.infra-plan-fetched"
need_fetched() {
  [ -f "$marker" ] && [ "$(cat "$marker")" = "$root" ] || die "$dir was not prepared by 'fetch $root'"
}

case "$mode" in
  fetch)
    [ ! -e "$dir" ] || die "$dir exists: use a fresh dir"
    echo "== $root: static checks (before terraform runs any of it)"
    rc=0
    python3 -I scripts/iac_policy.py static "infra/$root" || rc=$?
    case "$rc" in
      0) ;;
      10) leave 10 ;;
      *) die "iac_policy.py static failed for $root (exit $rc)" ;;
    esac
    mkdir -p "$dir" "$cache"
    # static proved the directory holds only tracked .tf files and the lock file
    cp "infra/$root"/*.tf "infra/$root/.terraform.lock.hcl" "$dir/"
    echo "== $root: terraform fmt"
    rc=0
    tf fmt -check -diff -no-color || rc=$?
    case "$rc" in
      0) ;;
      3) leave 10 ;;
      *) die "terraform fmt failed for $root (exit $rc)" ;;
    esac
    echo "== $root: providers (registry only, no credentials yet)"
    ok=0
    for attempt in 1 2; do
      if tf init -backend=false -input=false -lockfile=readonly -no-color; then ok=1; break; fi
      if [ "$attempt" = 1 ]; then
        echo "::warning title=Retry::terraform init failed for $root, retrying in 30 s"
        sleep 30
      fi
    done
    [ "$ok" = 1 ] || die "terraform init failed for $root"
    tf validate -no-color || die "terraform validate failed for $root"
    echo "$root" > "$marker"
    ;;

  plan)
    need_fetched
    with_credentials
    echo "== $root: init with the s3 backend"
    tf init -input=false -lockfile=readonly -no-color \
      -backend-config="bucket=sja-tfstate-$ACCOUNT_ID" \
      -backend-config="key=$root/terraform.tfstate" \
      -backend-config="region=$REGION" || die "terraform init failed for $root"
    echo "== $root: plan (lock: $lock)"
    rm -f "$dir/tfplan" "$dir/plan.json" "$dir/plan.txt" "$dir/checker.txt" "$dir/.plan-lock"
    prc=0
    tf plan -input=false -no-color -detailed-exitcode -lock="$lock" \
      -var "account_id=$ACCOUNT_ID" -out=tfplan || prc=$?
    case "$prc" in
      0 | 2) ;;
      *) die "terraform plan failed for $root (exit $prc)" ;;
    esac
    tf show -json tfplan > "$dir/plan.json" || die "terraform show -json failed for $root"
    tf show -no-color tfplan > "$dir/plan.txt" || die "terraform show failed for $root"
    echo "== $root: policy checks on the plan"
    rc=0
    python3 -I scripts/iac_policy.py plan "$dir/plan.json" "infra/$root" --account-id "$ACCOUNT_ID" |
      tee "$dir/checker.txt" || rc=$?
    case "$rc" in
      0) ;;
      10) leave 10 ;;
      *) die "iac_policy.py plan failed for $root (exit $rc)" ;;
    esac
    if [ "$prc" = 0 ]; then echo "$root: no changes"; else echo "$root: changes planned"; fi
    # apply refuses a plan made without the state lock
    echo "$lock" > "$dir/.plan-lock"
    leave "$prc"
    ;;

  apply)
    need_fetched
    [ -f "$dir/tfplan" ] && [ "$(cat "$dir/.plan-lock" 2>/dev/null)" = true ] ||
      die "no saved plan made with --lock in $dir (run 'plan $root $dir --lock' first)"
    with_credentials
    echo "== $root: apply the saved plan"
    tf apply -input=false -no-color tfplan || die "terraform apply failed for $root"
    ;;

  *) die "mode must be fetch, plan or apply" ;;
esac
