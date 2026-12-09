#!/usr/bin/env python3
"""Hash of what a terraform plan would do, so the apply job can prove it applies
the plan the owner approved (infra-apply.yml: plan-main hashes, apply re-plans and
compares).

  plan_hash.py <plan.json>      prints the sha256 of the plan's changes

Covers resource_changes, resource_drift, output_changes and action_invocations.
Terraform leaves a field out when it is empty, so absent and empty hash the same;
keys are sorted, so json key order does not matter. Left out on purpose: timestamp,
prior_state, planned_values, relevant_attributes and checks (they repeat the state or
the config of the same commit, or change between two plans of the same thing).

Exit 0: hash printed. Exit 1: unreadable plan, or a plan that is errored, incomplete
or has deferred changes (nothing to approve). Run it as `python -I`.
"""
import sys

if not sys.flags.isolated:
    print("ERROR: run plan_hash.py with python -I (isolated mode)", file=sys.stderr)
    sys.exit(1)

import hashlib
import json

FIELDS = ("resource_changes", "resource_drift", "output_changes", "action_invocations")


def plan_hash(plan):
    if not isinstance(plan, dict) or "format_version" not in plan:
        raise ValueError("not a terraform plan json")
    if plan.get("errored") or plan.get("complete") is False:
        raise ValueError("plan errored or is incomplete")
    if plan.get("deferred_changes"):
        raise ValueError("plan has deferred changes")
    body = {k: plan.get(k) or None for k in FIELDS}
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def main(argv):
    if len(argv) != 1:
        print("usage: plan_hash.py <plan.json>", file=sys.stderr)
        return 1
    try:
        with open(argv[0], encoding="utf-8") as fh:
            plan = json.load(fh)
        print(plan_hash(plan))
    except (OSError, ValueError) as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
