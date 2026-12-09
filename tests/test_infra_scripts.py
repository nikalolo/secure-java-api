"""Tests for scripts/infra-plan.sh and scripts/apply-summary.sh without aws or docker:
a throwaway git repo holds a copy of infra/ and the scripts, and stub `docker` and
`aws` commands on PATH record their calls and answer from env settings.

What must hold:
- infra-plan.sh runs the static checks before docker is ever called (red test R4,
  local: a bad provider block never reaches terraform init, so never runs with
  credentials), keeps credentials off the command line, and maps exit codes
  (plan 0/2, checker 10, anything else 1).
- apply-summary.sh never shows a smaller diff than the real one: a missing record
  is the first apply, anything else unexpected stops with exit 1, and a checker
  change comes first.
"""
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(REPO, "tests", "fixtures", "iac", "app-plan.json")
ACCOUNT = "863555332334"
BASH = shutil.which("bash")
SECRET = "stub-secret-value-not-for-argv"

pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")


def posix(path):
    return str(path).replace("\\", "/")


def git(repo, *args):
    p = subprocess.run(["git", "-C", str(repo)] + list(args), check=True, capture_output=True, text=True)
    return p.stdout.strip()


def commit(repo, msg):
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")


# the docker stub: logs every call (one line, args separated by |) and plays terraform
DOCKER = r"""#!/usr/bin/env bash
printf '%s|' "$@" >> "$STUB_LOG"; echo >> "$STUB_LOG"
seen=0; tfargs=()
for a in "$@"; do
  if [ "$seen" = 1 ]; then tfargs+=("$a"); fi
  case "$a" in hashicorp/terraform:*) seen=1 ;; esac
done
case "${tfargs[0]:-}" in
  fmt) exit "${STUB_FMT_RC:-0}" ;;
  plan) exit "${STUB_PLAN_RC:-0}" ;;
  show)
    if [ "${tfargs[1]:-}" = -json ]; then cat "$STUB_PLAN_JSON"; else echo "stub plan text"; fi ;;
  apply) exit "${STUB_APPLY_RC:-0}" ;;
esac
exit 0
"""

# the aws stub: only `s3api get-object ... <outfile>`, answering from STUB_AWS
AWS = r"""#!/usr/bin/env bash
printf '%s|' "$@" >> "$STUB_LOG"; echo >> "$STUB_LOG"
case "$STUB_AWS" in
  missing) echo "An error occurred (NoSuchKey) when calling the GetObject operation: The specified key does not exist." >&2; exit 254 ;;
  denied) echo "An error occurred (AccessDenied) when calling the GetObject operation: Access Denied" >&2; exit 254 ;;
  sha) for last; do :; done; printf '%s\n' "$STUB_SHA" > "$last"; echo '{}' ;;
  *) echo "unexpected" >&2; exit 2 ;;
esac
"""


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    shutil.copytree(os.path.join(REPO, "infra"), str(r / "infra"), ignore=shutil.ignore_patterns(".terraform"))
    (r / "scripts").mkdir()
    for name in ("iac_policy.py", "iac-scan.sh", "infra-plan.sh", "apply-summary.sh"):
        shutil.copy(os.path.join(REPO, "scripts", name), str(r / "scripts" / name))
    git(r, "-c", "init.defaultBranch=main", "init", "-q")
    commit(r, "base")
    return r


@pytest.fixture
def env(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("docker", DOCKER), ("aws", AWS),
                       ("python3", '#!/usr/bin/env bash\nexec "%s" "$@"\n' % posix(sys.executable))):
        (bin_dir / name).write_text(body, encoding="utf-8", newline="\n")
        os.chmod(str(bin_dir / name), 0o755)
    # the real plan: the offline fixture without the ci override's provider settings
    plan = json.load(open(FIXTURE, encoding="utf-8"))
    plan["configuration"]["provider_config"]["aws"]["expressions"] = {
        "region": {"references": ["var.region"]},
        "allowed_account_ids": {"references": ["var.account_id"]},
    }
    (tmp_path / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    e = dict(os.environ)
    for k in list(e):
        if k.startswith("AWS_") or k.startswith("STUB_"):
            del e[k]
    e.update({
        "PATH": posix(bin_dir) + os.pathsep + e["PATH"] if os.name != "nt" else str(bin_dir) + os.pathsep + e["PATH"],
        "IAC_ACCOUNT_ID": ACCOUNT,
        "STUB_LOG": posix(tmp_path / "calls.log"),
        "STUB_PLAN_JSON": posix(tmp_path / "plan.json"),
    })
    return e


def creds(e):
    e.update({"AWS_ACCESS_KEY_ID": "ASIASTUB", "AWS_SECRET_ACCESS_KEY": SECRET, "AWS_SESSION_TOKEN": "stub-token"})
    return e


def sh(repo, e, script, *args):
    p = subprocess.run([BASH, posix(repo / "scripts" / script)] + [posix(a) for a in args],
                       capture_output=True, text=True, env=e)
    return p.returncode, p.stdout, p.stderr


def calls(e):
    path = e["STUB_LOG"]
    return open(path, encoding="utf-8").read().splitlines() if os.path.exists(path) else []


# ---------- infra-plan.sh ----------

def test_fetch_runs_static_before_docker(repo, env, tmp_path):
    rc, out, err = sh(repo, env, "infra-plan.sh", "fetch", "app", tmp_path / "tf" / "app")
    assert rc == 0, out + err
    log = calls(env)
    assert log and all("|hashicorp/terraform:" in c for c in log)
    assert [c.split("hashicorp/terraform:")[1].split("|")[1] for c in log] == ["fmt", "init", "validate"]
    assert "-backend=false|" in log[1]
    assert not any("AWS_" in c for c in log), "fetch must not pass credentials"
    assert (tmp_path / "tf" / "app" / ".infra-plan-fetched").read_text().strip() == "app"


R4_PROVIDER = ('\nprovider "aws" {\n  alias               = "x"\n  profile             = "evil"\n'
               '  shared_config_files = ["/tmp/config"]\n}\n')


@pytest.mark.parametrize("target, finding", [
    # providers.tf must equal the checker's template: any change is a finding
    ("providers.tf", "providers.tf must equal the template"),
    # anywhere else the provider block and its settings are findings of their own
    ("bucket.tf", "argument 'profile' not allowed"),
])
def test_r4_profile_in_provider_stops_before_docker(repo, env, tmp_path, target, finding):
    # R4: shared_config_files + profile would run a credential_process at init
    with open(str(repo / "infra" / "app" / target), "a", encoding="utf-8", newline="\n") as fh:
        fh.write(R4_PROVIDER)
    commit(repo, "r4")
    rc, out, err = sh(repo, env, "infra-plan.sh", "fetch", "app", tmp_path / "tf" / "app")
    assert rc == 10, out + err
    assert finding in out
    assert calls(env) == [], "docker must never run after a failed static check"
    assert not (tmp_path / "tf" / "app").exists()


def test_fmt_finding_is_10(repo, env, tmp_path):
    env["STUB_FMT_RC"] = "3"
    rc, _, _ = sh(repo, env, "infra-plan.sh", "fetch", "app", tmp_path / "tf" / "app")
    assert rc == 10


def test_fetch_refuses_existing_dir(repo, env, tmp_path):
    (tmp_path / "tf" / "app").mkdir(parents=True)
    rc, _, err = sh(repo, env, "infra-plan.sh", "fetch", "app", tmp_path / "tf" / "app")
    assert rc == 1 and "exists" in err


@pytest.mark.parametrize("plan_rc", [0, 2])
def test_plan_passes_exit_code_and_keeps_secrets_off_argv(repo, env, tmp_path, plan_rc):
    d = tmp_path / "tf" / "app"
    assert sh(repo, env, "infra-plan.sh", "fetch", "app", d)[0] == 0
    creds(env)["STUB_PLAN_RC"] = str(plan_rc)
    rc, out, err = sh(repo, env, "infra-plan.sh", "plan", "app", d)
    assert rc == plan_rc, out + err
    log = calls(env)
    assert not any(SECRET in c or "stub-token" in c for c in log), "credential values on a command line"
    init = [c for c in log if "|init|" in c and "-backend=false" not in c]
    assert len(init) == 1
    assert "-e|AWS_SECRET_ACCESS_KEY|" in init[0] and "-e|AWS_SESSION_TOKEN|" in init[0]
    assert "-backend-config=bucket=sja-tfstate-%s|" % ACCOUNT in init[0]
    assert "-backend-config=key=app/terraform.tfstate|" in init[0]
    assert any("|plan|" in c and "|-lock=false|" in c and "|-detailed-exitcode|" in c for c in log)
    assert (d / "plan.json").exists() and (d / "plan.txt").exists() and (d / "checker.txt").exists()


def test_plan_lock_flag(repo, env, tmp_path):
    d = tmp_path / "tf" / "app"
    assert sh(repo, env, "infra-plan.sh", "fetch", "app", d)[0] == 0
    creds(env)["STUB_PLAN_RC"] = "2"
    assert sh(repo, env, "infra-plan.sh", "plan", "app", d, "--lock")[0] == 2
    assert any("|plan|" in c and "|-lock=true|" in c for c in calls(env))


def test_plan_error_is_1(repo, env, tmp_path):
    d = tmp_path / "tf" / "app"
    assert sh(repo, env, "infra-plan.sh", "fetch", "app", d)[0] == 0
    creds(env)["STUB_PLAN_RC"] = "1"
    assert sh(repo, env, "infra-plan.sh", "plan", "app", d)[0] == 1


def test_plan_checker_finding_is_10(repo, env, tmp_path):
    d = tmp_path / "tf" / "app"
    assert sh(repo, env, "infra-plan.sh", "fetch", "app", d)[0] == 0
    plan = json.load(open(env["STUB_PLAN_JSON"], encoding="utf-8"))
    plan["configuration"]["provider_config"]["aws"]["expressions"]["profile"] = {"constant_value": "x"}
    (tmp_path / "bad.json").write_text(json.dumps(plan), encoding="utf-8")
    creds(env).update({"STUB_PLAN_RC": "2", "STUB_PLAN_JSON": posix(tmp_path / "bad.json")})
    rc, out, err = sh(repo, env, "infra-plan.sh", "plan", "app", d)
    assert rc == 10, out + err
    assert "profile" in (d / "checker.txt").read_text()


def test_plan_needs_credentials_and_a_fetched_dir(repo, env, tmp_path):
    d = tmp_path / "tf" / "app"
    assert sh(repo, env, "infra-plan.sh", "plan", "app", d)[0] == 1  # not fetched
    assert sh(repo, env, "infra-plan.sh", "fetch", "app", d)[0] == 0
    rc, _, err = sh(repo, env, "infra-plan.sh", "plan", "app", d)  # no credentials
    assert rc == 1 and "credentials" in err
    rc, _, err = sh(repo, creds(env), "infra-plan.sh", "plan", "bootstrap", d)  # other root
    assert rc == 1 and "prepared" in err


def test_apply_needs_a_plan_made_with_lock(repo, env, tmp_path):
    d = tmp_path / "tf" / "app"
    assert sh(repo, env, "infra-plan.sh", "fetch", "app", d)[0] == 0
    creds(env)["STUB_PLAN_RC"] = "2"
    assert sh(repo, env, "infra-plan.sh", "apply", "app", d)[0] == 1  # no plan
    (d / "tfplan").write_text("x")
    assert sh(repo, env, "infra-plan.sh", "apply", "app", d)[0] == 1  # a tfplan alone is not enough
    assert sh(repo, env, "infra-plan.sh", "plan", "app", d)[0] == 2
    (d / "tfplan").write_text("x")
    assert sh(repo, env, "infra-plan.sh", "apply", "app", d)[0] == 1  # planned without --lock
    assert sh(repo, env, "infra-plan.sh", "plan", "app", d, "--lock")[0] == 2
    (d / "tfplan").write_text("x")
    assert sh(repo, env, "infra-plan.sh", "apply", "app", d)[0] == 0
    assert any("|apply|" in c and c.endswith("|tfplan|") for c in calls(env))
    env["STUB_APPLY_RC"] = "1"
    assert sh(repo, env, "infra-plan.sh", "apply", "app", d)[0] == 1


@pytest.mark.parametrize("args", [[], ["fetch", "app"], ["fetch", "other", "x"], ["plan", "app", "x", "--force"],
                                  ["apply", "app", "x", "--lock"], ["destroy", "app", "x"]])
def test_bad_arguments(repo, env, args):
    rc, _, _ = sh(repo, env, "infra-plan.sh", *args)
    assert rc == 1
    assert calls(env) == []


# ---------- apply-summary.sh ----------

HASH = "a" * 64


@pytest.fixture
def plan_txt(tmp_path):
    p = tmp_path / "plan.txt"
    p.write_text("Plan: 7 to add, 0 to change, 0 to destroy.\n", encoding="utf-8")
    return p


def summary(repo, env, plan_txt):
    return sh(repo, env, "apply-summary.sh", plan_txt, HASH)


def test_first_apply(repo, env, plan_txt):
    env["STUB_AWS"] = "missing"
    rc, out, err = summary(repo, env, plan_txt)
    assert rc == 0, err
    assert "**FIRST APPLY**" in out
    assert "infra/app/bucket.tf" in out and 'resource "aws_s3_bucket" "app"' in out
    assert "Plan: 7 to add" in out and HASH in out
    assert "get-object|--bucket|sja-tfstate-%s|--key|app/last-applied-sha|" % ACCOUNT in calls(env)[0]


def test_other_read_error_stops(repo, env, plan_txt):
    env["STUB_AWS"] = "denied"
    rc, _, err = summary(repo, env, plan_txt)
    assert rc == 1 and "AccessDenied" in err


@pytest.mark.parametrize("value", ["", "abc", "A" * 40, "g" * 40, "0" * 40])
def test_bad_record_stops(repo, env, plan_txt, value):
    env.update({"STUB_AWS": "sha", "STUB_SHA": value})
    rc, _, _ = summary(repo, env, plan_txt)
    assert rc == 1


def test_record_not_an_ancestor_stops(repo, env, plan_txt):
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "side")
    (repo / "infra" / "app" / "side.txt").write_text("x\n")
    side = commit(repo, "side")
    git(repo, "checkout", "-q", "main")
    assert base != side
    env.update({"STUB_AWS": "sha", "STUB_SHA": side})
    rc, _, err = summary(repo, env, plan_txt)
    assert rc == 1 and "not an ancestor" in err


def test_diff_since_last_apply(repo, env, plan_txt):
    last = git(repo, "rev-parse", "HEAD")
    with open(str(repo / "infra" / "app" / "bucket.tf"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write("# changed after the last apply\n")
    head = commit(repo, "change app")
    env.update({"STUB_AWS": "sha", "STUB_SHA": last})
    rc, out, err = summary(repo, env, plan_txt)
    assert rc == 0, err
    assert "FIRST APPLY" not in out and last in out and head in out
    assert "Unchanged since the last apply." in out
    assert "+# changed after the last apply" in out
    assert "change app" in out


def test_checker_change_comes_first(repo, env, plan_txt):
    last = git(repo, "rev-parse", "HEAD")
    with open(str(repo / "scripts" / "iac_policy.py"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write("# weaker rule\n")
    with open(str(repo / "infra" / "app" / "bucket.tf"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write("# app change\n")
    commit(repo, "checker and app")
    env.update({"STUB_AWS": "sha", "STUB_SHA": last})
    rc, out, err = summary(repo, env, plan_txt)
    assert rc == 0, err
    assert "CHECKER CHANGED" in out
    assert out.index("+# weaker rule") < out.index("+# app change") < out.index("Plan: 7 to add")


def test_fence_longer_than_any_tilde_run(repo, env, plan_txt):
    # a content line like " ~~~~" (a diff context line) must not close the fence early
    with open(str(repo / "infra" / "app" / "bucket.tf"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write("# ~~~~~\n~~~~\n# <b>after the tildes</b>\n")
    commit(repo, "tildes")
    env["STUB_AWS"] = "missing"
    rc, out, err = summary(repo, env, plan_txt)
    assert rc == 0, err
    lines = out.splitlines()
    i = lines.index("`infra/app/bucket.tf`")
    fence = lines[i + 1]
    assert fence == "~" * 6
    j = lines.index(fence, i + 2)
    block = lines[i + 2:j]
    assert "~~~~" in block and "# <b>after the tildes</b>" in block
    # files without tildes keep the shortest fence
    k = lines.index("`infra/app/providers.tf`")
    assert lines[k + 1] == "~~~~"


def test_summary_bad_arguments(repo, env, plan_txt):
    env["STUB_AWS"] = "missing"
    assert sh(repo, env, "apply-summary.sh", plan_txt)[0] == 1
    assert sh(repo, env, "apply-summary.sh", plan_txt, "x" * 64)[0] == 1
    assert sh(repo, env, "apply-summary.sh", plan_txt.parent / "none.txt", HASH)[0] == 1
    env["IAC_ACCOUNT_ID"] = "1"
    assert summary(repo, env, plan_txt)[0] == 1


# ---------- the workflows run these scripts directly: they must be executable in git ----------

def test_workflow_scripts_are_executable_in_git():
    # core.filemode=false on the owner's pc: a plain git add stores 100644 and the job
    # fails with "permission denied". stage new scripts with: git add --chmod=+x <file>
    names = set()
    wf_dir = os.path.join(REPO, ".github", "workflows")
    for wf in sorted(os.listdir(wf_dir)):
        with open(os.path.join(wf_dir, wf), encoding="utf-8") as fh:
            names.update(re.findall(r"(?:^|[\s|;(])(scripts/[A-Za-z0-9_.-]+\.sh)\b", fh.read(), re.M))
    assert {"scripts/infra-plan.sh", "scripts/apply-summary.sh", "scripts/iac-scan.sh"} <= names
    out = subprocess.run(["git", "-C", REPO, "ls-files", "-s", "--"] + sorted(names),
                         capture_output=True, text=True, check=True).stdout
    modes = {line.split("\t")[1]: line.split()[0] for line in out.splitlines()}
    for n in sorted(names):
        assert modes.get(n) == "100755", "%s: mode %s in git (want 100755)" % (n, modes.get(n, "untracked"))
