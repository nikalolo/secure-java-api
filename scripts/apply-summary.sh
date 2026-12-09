#!/usr/bin/env bash
# Review summary for the infra-apply approval, as markdown on stdout: what changed
# since the last apply (checker changes first), then the plan. Needs the plan
# role's credentials (reads app/last-applied-sha) and the full git history.
#   apply-summary.sh <plan.txt> <plan hash>
# Exit 1 on anything unexpected (unreadable record, a sha that is not an ancestor
# of HEAD): the approver must never see a smaller diff than the real one.
set -euo pipefail

tmp=""
cleanup() {
  local rc=$?
  if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
  if [ "$rc" -ne 0 ]; then exit 1; fi
}
trap cleanup EXIT

cd "$(dirname "$0")/.."

die() { echo "$*" >&2; exit 1; }

[ $# -eq 2 ] || die "usage: apply-summary.sh <plan.txt> <plan hash>"
plan_txt=$1 hash=$2
[ -f "$plan_txt" ] || die "no plan text at $plan_txt"
[[ "$hash" =~ ^[0-9a-f]{64}$ ]] || die "plan hash must be 64 hex characters"
ACCOUNT_ID=${IAC_ACCOUNT_ID:-}
[[ "$ACCOUNT_ID" =~ ^[0-9]{12}$ ]] || die "IAC_ACCOUNT_ID must be the 12-digit aws account id"
bucket=sja-tfstate-$ACCOUNT_ID
tmp=$(mktemp -d)
head=$(git rev-parse --verify HEAD)

# a missing record is the first apply; any other error stops (no guessing)
rc=0
aws s3api get-object --bucket "$bucket" --key app/last-applied-sha "$tmp/last" >/dev/null 2>"$tmp/err" || rc=$?
if [ "$rc" -eq 0 ]; then
  last=$(tr -d '[:space:]' < "$tmp/last")
  [[ "$last" =~ ^[0-9a-f]{40}$ ]] || die "app/last-applied-sha is not a full commit sha"
  git cat-file -e "$last^{commit}" 2>/dev/null || die "last applied commit $last is not in this clone"
  git merge-base --is-ancestor "$last" "$head" || die "last applied commit $last is not an ancestor of $head"
elif grep -q 'NoSuchKey' "$tmp/err"; then
  last=""
else
  cat "$tmp/err" >&2
  die "cannot read s3://$bucket/app/last-applied-sha"
fi

# a fence longer than any ~ run in the content, so no content line can close it
# early and hide the rest from the approver
fence() {
  local f="$tmp/fence" n t
  cat > "$f"
  n=$({ grep -o '~\+' "$f" || true; } | awk '{ if (length($0) > m) m = length($0) } END { print m + 0 }')
  [ "$n" -ge 4 ] || n=3
  t=$(printf '%*s' $((n + 1)) '' | tr ' ' '~')
  echo "$t${1:-}"
  cat "$f"
  echo "$t"
}

echo "## Infra apply review"
echo
echo "- commit: \`$head\`"
if [ -n "$last" ]; then
  echo "- last applied: \`$last\`"
else
  echo "- last applied: none. **FIRST APPLY**: no previous apply recorded"
fi
echo "- plan hash: \`$hash\` (the apply job re-plans and must get the same hash)"
echo

echo "### 1. Checker (scripts/iac_policy.py)"
if [ -z "$last" ]; then
  echo "First apply: the whole checker is in effect. sha256 \`$(sha256sum scripts/iac_policy.py | cut -d' ' -f1)\`,"
  echo "last changed in: $(git log -1 --format='%h %ad %s' --date=short -- scripts/iac_policy.py)"
else
  git diff --no-color "$last" "$head" -- scripts/iac_policy.py > "$tmp/checker.diff"
  if [ -s "$tmp/checker.diff" ]; then
    echo "**CHECKER CHANGED: review this first.** The checker that passed this plan is not the one of the last apply."
    fence diff < "$tmp/checker.diff"
  else
    echo "Unchanged since the last apply."
  fi
fi
echo

echo "### 2. Commits"
if [ -z "$last" ]; then
  git log --no-color --oneline -- infra/app | fence
else
  git log --no-color --oneline "$last..$head" -- infra scripts .github/workflows/iac.yml \
    .github/workflows/infra-apply.yml | fence
fi
echo

echo "### 3. Changes"
if [ -z "$last" ]; then
  echo "First apply: the full app root."
  git ls-files -z -- infra/app | while IFS= read -r -d '' f; do
    echo
    echo "\`$f\`"
    fence < "$f"
  done
else
  git diff --no-color "$last" "$head" -- infra .github/workflows/infra-apply.yml scripts/infra-plan.sh \
    scripts/plan_hash.py scripts/apply-summary.sh > "$tmp/infra.diff"
  if [ -s "$tmp/infra.diff" ]; then
    fence diff < "$tmp/infra.diff"
  else
    echo "No change under infra/ or in the apply path since the last apply (drift only, if the plan shows changes)."
  fi
fi
echo

echo "### 4. Plan"
fence < "$plan_txt"
