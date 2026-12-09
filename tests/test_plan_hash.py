"""Tests for scripts/plan_hash.py (red test R7, local): the apply job must refuse a
plan that differs from the approved one, and must not refuse the same plan made
again (other key order, other timestamp, other state copy).

Uses the offline ci plan of infra/app from fixtures/iac (7 creates).
"""
import copy
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "scripts", "plan_hash.py")
PLAN = os.path.join(REPO, "tests", "fixtures", "iac", "app-plan.json")


@pytest.fixture
def plan():
    with open(PLAN, encoding="utf-8") as fh:
        return json.load(fh)


def run(tmp_path, data, *flags):
    path = tmp_path / "plan.json"
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_text(json.dumps(data), encoding="utf-8")
    p = subprocess.run([sys.executable] + list(flags or ["-I"]) + [SCRIPT, str(path)],
                       capture_output=True, text=True)
    return p.returncode, p.stdout.strip(), p.stderr


def digest(tmp_path, data):
    rc, out, err = run(tmp_path, data)
    assert rc == 0, err
    assert len(out) == 64 and all(c in "0123456789abcdef" for c in out)
    return out


def reorder(x):
    # same content, every object's keys in reverse order
    if isinstance(x, dict):
        return {k: reorder(x[k]) for k in reversed(list(x))}
    if isinstance(x, list):
        return [reorder(v) for v in x]
    return x


# ---------- the same plan made again: same hash ----------

def test_stable(tmp_path, plan):
    assert digest(tmp_path, plan) == digest(tmp_path, copy.deepcopy(plan))


def test_key_order_does_not_matter(tmp_path, plan):
    assert digest(tmp_path, reorder(plan)) == digest(tmp_path, plan)


def test_fields_outside_the_changes_do_not_matter(tmp_path, plan):
    other = copy.deepcopy(plan)
    other["timestamp"] = "2030-01-01T00:00:00Z"
    other["relevant_attributes"] = []
    other["checks"] = [{"x": 1}]
    other["prior_state"] = {"format_version": "1.0", "values": {}}
    assert digest(tmp_path, other) == digest(tmp_path, plan)


def test_absent_and_empty_are_the_same(tmp_path, plan):
    assert "resource_drift" not in plan and "output_changes" not in plan
    other = copy.deepcopy(plan)
    other["resource_drift"] = []
    other["output_changes"] = {}
    other["action_invocations"] = []
    assert digest(tmp_path, other) == digest(tmp_path, plan)


# ---------- a different plan: different hash (R7) ----------

def test_changed_attribute(tmp_path, plan):
    other = copy.deepcopy(plan)
    rc = next(r for r in other["resource_changes"] if r["type"] == "aws_s3_bucket_versioning")
    rc["change"]["after"]["versioning_configuration"][0]["status"] = "Suspended"
    assert digest(tmp_path, other) != digest(tmp_path, plan)


def test_changed_action(tmp_path, plan):
    other = copy.deepcopy(plan)
    other["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
    assert digest(tmp_path, other) != digest(tmp_path, plan)


def test_added_resource(tmp_path, plan):
    other = copy.deepcopy(plan)
    extra = copy.deepcopy(other["resource_changes"][0])
    extra["address"] = extra["address"] + "_extra"
    other["resource_changes"].append(extra)
    assert digest(tmp_path, other) != digest(tmp_path, plan)


def test_drift_counts(tmp_path, plan):
    other = copy.deepcopy(plan)
    other["resource_drift"] = [copy.deepcopy(plan["resource_changes"][0])]
    assert digest(tmp_path, other) != digest(tmp_path, plan)


def test_output_change_counts(tmp_path, plan):
    other = copy.deepcopy(plan)
    other["output_changes"] = {"x": {"actions": ["create"], "after": "1"}}
    assert digest(tmp_path, other) != digest(tmp_path, plan)


def test_action_invocation_counts(tmp_path, plan):
    other = copy.deepcopy(plan)
    other["action_invocations"] = [{"address": "action.x.y"}]
    assert digest(tmp_path, other) != digest(tmp_path, plan)


# ---------- nothing to approve: exit 1 ----------

@pytest.mark.parametrize("change", [
    {"errored": True},
    {"complete": False},
    {"deferred_changes": [{"reason": "provider_config_unknown"}]},
])
def test_refuses_unfinished_plans(tmp_path, plan, change):
    plan.update(change)
    rc, out, err = run(tmp_path, plan)
    assert rc == 1 and out == "" and "ERROR" in err


@pytest.mark.parametrize("data", ["not json", "[]", "{}"])
def test_refuses_bad_input(tmp_path, data):
    rc, out, _ = run(tmp_path, data)
    assert rc == 1 and out == ""


def test_needs_isolated_mode(tmp_path, plan):
    rc, out, err = run(tmp_path, plan, "-B")
    assert rc == 1 and out == "" and "python -I" in err
