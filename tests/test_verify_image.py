"""Tests for scripts/verify-image.sh without network: stub `gh` and `docker` commands
on PATH log their calls and answer from env settings; jq is the real one.

What must hold:
- exit 10 only for a real refusal: no attestation (gh's 404 text, after the retry),
  a signer/policy mismatch (gh's "verifying with issuer" text), no verified entry,
  or any entry whose certificate or predicate differs from the pinned values.
- exit 1 for everything else: bad argument, failed probes, unknown gh errors,
  output that is not the JSON shape we know (a gh change is not a refusal).
- the pinned identity reaches gh exactly; no env var can change it.
"""
import json
import os
import shutil
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASH = shutil.which("bash")
IDENTITY = "https://github.com/nikalolo/secure-java-api/.github/workflows/publish.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://slsa.dev/provenance/v1"
REF = "ghcr.io/nikalolo/secure-java-api@sha256:" + "a" * 64

pytestmark = pytest.mark.skipif(BASH is None or shutil.which("jq") is None, reason="needs bash and jq")


def posix(path):
    return str(path).replace("\\", "/")


# the gh stub: logs every call; `attestation verify` answers per call from STUB_SEQ
# (comma list, last entry repeats) or STUB_GH: ok, 404, mismatch, other
GH = r"""#!/usr/bin/env bash
printf '%s|' "$@" >> "$STUB_LOG"; echo >> "$STUB_LOG"
case "$1" in
  --version) printf 'gh version 9.9.9 (stub)\nhttps://example.invalid\n' ;;
  api)
    if [ "${STUB_API_RC:-0}" != 0 ]; then echo "HTTP 401: Bad credentials" >&2; exit "$STUB_API_RC"; fi
    echo "${STUB_REPO_ID:-1453137526}" ;;
  attestation)
    n=$(( $(cat "$STUB_COUNT" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$STUB_COUNT"
    mode=${STUB_GH:-ok}
    if [ -n "${STUB_SEQ:-}" ]; then IFS=, read -ra s <<< "$STUB_SEQ"; mode=${s[$((n - 1))]:-${s[-1]}}; fi
    case "$mode" in
      ok) cat "$STUB_JSON" ;;
      404) echo "Error: HTTP 404: Not Found (https://api.github.com/repos/nikalolo/secure-java-api/attestations/sha256:aaaa?per_page=30&predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1)" >&2; exit 1 ;;
      mismatch) echo 'Error: verifying with issuer "sigstore.dev"' >&2; exit 1 ;;
      other) echo "Error: connection reset by peer" >&2; exit 1 ;;
    esac ;;
  *) echo "unexpected gh call" >&2; exit 2 ;;
esac
"""

DOCKER = r"""#!/usr/bin/env bash
printf '%s|' "$@" >> "$STUB_LOG"; echo >> "$STUB_LOG"
if [ "${STUB_DOCKER_RC:-0}" != 0 ]; then echo "ERROR: stub registry says no" >&2; exit "$STUB_DOCKER_RC"; fi
echo '{}'
"""


def entry(**over):
    """one entry in the shape gh 2.103.3 printed (plan TODO-VERIFY 2, C3a), with our values"""
    cert = {
        "subjectAlternativeName": IDENTITY,
        "issuer": ISSUER,
        "sourceRepositoryRef": "refs/heads/main",
        "sourceRepositoryIdentifier": "1453137526",
        "sourceRepositoryOwnerIdentifier": "210658896",
        "runnerEnvironment": "github-hosted",
        "certificateIssuer": "CN=sigstore-intermediate,O=sigstore.dev",
    }
    predicate = over.pop("predicateType", PREDICATE)
    cert.update(over)
    return {"verificationResult": {
        "signature": {"certificate": cert},
        "statement": {"predicateType": predicate},
        "verifiedIdentity": {"subjectAlternativeName": {"subjectAlternativeName": IDENTITY}},
    }}


@pytest.fixture
def env(tmp_path):
    (tmp_path / "scripts").mkdir()
    shutil.copy(os.path.join(REPO, "scripts", "verify-image.sh"), str(tmp_path / "scripts" / "verify-image.sh"))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("gh", GH), ("docker", DOCKER)):
        (bin_dir / name).write_text(body, encoding="utf-8", newline="\n")
        os.chmod(str(bin_dir / name), 0o755)
    e = dict(os.environ)
    # never the real token, and never the real job summary when this runs in ci
    for k in list(e):
        if k.startswith(("GITHUB_", "GH_", "STUB_", "VERIFY_")) or k == "RUNNER_TEMP":
            del e[k]
    e.update({
        "PATH": posix(bin_dir) + os.pathsep + e["PATH"] if os.name != "nt" else str(bin_dir) + os.pathsep + e["PATH"],
        "STUB_LOG": posix(tmp_path / "calls.log"),
        "STUB_COUNT": posix(tmp_path / "count"),
        "STUB_JSON": posix(tmp_path / "out.json"),
        "GITHUB_STEP_SUMMARY": posix(tmp_path / "summary.md"),
        "VERIFY_RETRY_SLEEP": "0",
    })
    e["_tmp"] = str(tmp_path)
    return e


def answer(e, data):
    text = data if isinstance(data, str) else json.dumps(data)
    with open(os.path.join(e["_tmp"], "out.json"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def run(e, *args):
    env = {k: v for k, v in e.items() if k != "_tmp"}
    p = subprocess.run([BASH, posix(os.path.join(e["_tmp"], "scripts", "verify-image.sh"))] + list(args),
                       capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr


def verify_calls(e):
    path = e["STUB_LOG"]
    lines = open(path, encoding="utf-8").read().splitlines() if os.path.exists(path) else []
    return [line for line in lines if line.startswith("attestation|")]


def summary(e):
    path = os.path.join(e["_tmp"], "summary.md")
    return open(path, encoding="utf-8").read() if os.path.exists(path) else ""


# ---------- arguments and probes: exit 1 ----------

@pytest.mark.parametrize("args", [
    [],
    [REF, REF],
    ["ghcr.io/nikalolo/secure-java-api:latest"],
    ["ghcr.io/nikalolo/secure-java-api@sha256:" + "A" * 64],
    ["-x@sha256:" + "a" * 64],
    ["/abs@sha256:" + "a" * 64],
])
def test_bad_argument_is_1(env, args):
    rc, _, err = run(env, *args)
    assert rc == 1, err
    assert verify_calls(env) == []


def test_bad_retry_sleep_is_1(env):
    env["VERIFY_RETRY_SLEEP"] = "1s"
    rc, _, err = run(env, REF)
    assert rc == 1 and "VERIFY_RETRY_SLEEP" in err


def test_repo_probe_wrong_id_is_1(env):
    env["STUB_REPO_ID"] = "999"
    rc, _, err = run(env, REF)
    assert rc == 1 and "'999'" in err
    assert verify_calls(env) == []


def test_repo_probe_failure_is_1(env):
    env["STUB_API_RC"] = "1"
    rc, _, err = run(env, REF)
    assert rc == 1 and "Bad credentials" in err


def test_manifest_unreachable_is_1_with_docker_message(env):
    env["STUB_DOCKER_RC"] = "1"
    rc, _, err = run(env, REF)
    assert rc == 1 and "stub registry says no" in err
    assert verify_calls(env) == []


# ---------- gh errors: refusal (10) or tool error (1) ----------

def test_no_attestation_is_10_after_three_tries(env):
    env["STUB_GH"] = "404"
    rc, _, err = run(env, REF)
    assert rc == 10, err
    assert len(verify_calls(env)) == 3
    assert "no attestation with predicate" in err


def test_retry_recovers(env):
    env["STUB_SEQ"] = "404,404,ok"
    answer(env, [entry()])
    rc, out, err = run(env, REF)
    assert rc == 0, err
    assert len(verify_calls(env)) == 3


def test_mismatch_is_10_without_retry(env):
    env["STUB_GH"] = "mismatch"
    rc, _, err = run(env, REF)
    assert rc == 10, err
    assert len(verify_calls(env)) == 1


def test_unknown_gh_error_is_1(env):
    env["STUB_GH"] = "other"
    rc, _, err = run(env, REF)
    assert rc == 1 and "not a gate result" in err
    assert len(verify_calls(env)) == 1


def test_refusal_in_actions_prints_error_annotation(env):
    env["STUB_GH"] = "mismatch"
    env["GITHUB_ACTIONS"] = "true"
    rc, out, _ = run(env, REF)
    assert rc == 10
    assert "::error title=Security gate::" in out


# ---------- gh exit 0: shape (1) and values (10) ----------

def test_empty_array_is_10(env):
    answer(env, [])
    rc, _, err = run(env, REF)
    assert rc == 10, err


@pytest.mark.parametrize("text", ['{"verificationResult": {}}', "not json"])
def test_not_an_array_is_1(env, text):
    answer(env, text)
    rc, _, err = run(env, REF)
    assert rc == 1, err


def test_unexpected_shape_is_1(env):
    e = entry()
    del e["verificationResult"]["signature"]["certificate"]["sourceRepositoryIdentifier"]
    answer(env, [e])
    rc, _, err = run(env, REF)
    assert rc == 1 and "unexpected gh JSON shape" in err


@pytest.mark.parametrize("over", [
    {"subjectAlternativeName": IDENTITY.replace("publish.yml", "red-sign.yml")},
    {"issuer": "https://accounts.example.invalid"},
    {"sourceRepositoryRef": "refs/heads/dev"},
    {"sourceRepositoryIdentifier": "1"},
    {"sourceRepositoryOwnerIdentifier": "2"},
    {"runnerEnvironment": "self-hosted"},
    {"predicateType": "https://example.invalid/other"},
])
def test_wrong_value_is_10(env, over):
    answer(env, [entry(**over)])
    rc, _, err = run(env, REF)
    assert rc == 10, err
    assert "mismatch:" in err


def test_one_bad_entry_of_two_is_10(env):
    answer(env, [entry(), entry(subjectAlternativeName=IDENTITY.replace("publish.yml", "red-sign.yml"))])
    rc, _, err = run(env, REF)
    assert rc == 10, err


def test_good_attestation_is_0(env):
    answer(env, [entry()])
    rc, out, err = run(env, REF)
    assert rc == 0, err
    assert "verified: " + REF + " signed by " + IDENTITY in out
    s = summary(env)
    assert "Verify gate passed" in s and IDENTITY in s


def test_pinned_arguments_reach_gh(env):
    answer(env, [entry()])
    env["GH_TOKEN"] = "stub-token"
    rc, _, err = run(env, REF)
    assert rc == 0, err
    (call,) = verify_calls(env)
    args = call.split("|")
    assert "oci://" + REF in args
    for flag, value in (("--repo", "nikalolo/secure-java-api"), ("--cert-identity", IDENTITY),
                        ("--cert-oidc-issuer", ISSUER), ("--source-ref", "refs/heads/main"),
                        ("--predicate-type", PREDICATE), ("--format", "json")):
        assert args[args.index(flag) + 1] == value, flag
    assert "--deny-self-hosted-runners" in args
    assert not any("stub-token" in a for a in args)
