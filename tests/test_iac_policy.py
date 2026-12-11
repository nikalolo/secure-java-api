"""Tests for scripts/iac_policy.py: every rule must turn a bad input into exit 10,
broken input into exit 1, and the real roots must pass.

fixtures/iac/*-plan.json are `terraform show -json` of the offline ci plan of
infra/bootstrap and infra/app (scripts/iac-scan.sh), timestamp fixed and pretty
printed. Regenerate them when infra/ changes (test_fixtures_match_infra fails).
"""
import copy
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "scripts", "iac_policy.py")
FIXTURES = os.path.join(REPO, "tests", "fixtures", "iac")
ACCOUNT = "863555332334"
HOST = "token.actions.githubusercontent.com"

# read from the real lock so a provider bump needs no test edit; any surprise fails collection
with open(os.path.join(REPO, "infra", "app", ".terraform.lock.hcl"), encoding="utf-8") as _fh:
    _LOCK = _fh.read()
_found = re.findall(r'^  version     = "([0-9]+\.[0-9]+\.[0-9]+)"$', _LOCK, re.M)
assert len(_found) == 1, "app lock: want exactly 1 version line, found %d" % len(_found)
AWS_VERSION = _found[0]
_found = re.findall(r'^    "zh:([0-9a-f]{64})",$', _LOCK, re.M)
assert _found, "app lock: no zh: hash line found"
ZH0 = _found[0]
assert _LOCK.count(ZH0) == 1, "app lock: zh %s found %d times, want 1" % (ZH0, _LOCK.count(ZH0))
assert ZH0 != ZH0.upper(), "app lock: zh %s has no a-f letter to upper-case" % ZH0


def run(*args):
    p = subprocess.run([sys.executable, "-I", SCRIPT] + list(args), capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo)] + list(args), check=True, capture_output=True)


# ---------- static mode: a throwaway git repo holding a copy of infra/ ----------

@pytest.fixture
def repo(tmp_path):
    shutil.copytree(os.path.join(REPO, "infra"), str(tmp_path / "infra"),
                    ignore=shutil.ignore_patterns(".terraform"))
    git(tmp_path, "-c", "init.defaultBranch=main", "init", "-q")
    git(tmp_path, "add", "-A")
    return tmp_path


def static(repo, root="app"):
    return run("static", str(repo / "infra" / root))


def append(repo, rel, text, stage=True):
    with open(str(repo / rel), "a", encoding="utf-8", newline="") as fh:
        fh.write(text)
    if stage:
        git(repo, "add", rel)


def write(repo, rel, data, stage=True):
    mode = "wb" if isinstance(data, bytes) else "w"
    kwargs = {} if isinstance(data, bytes) else {"encoding": "utf-8", "newline": ""}
    with open(str(repo / rel), mode, **kwargs) as fh:
        fh.write(data)
    if stage:
        git(repo, "add", rel)


def replace(repo, rel, old, new):
    path = repo / rel
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, (rel, old)
    write(repo, rel, text.replace(old, new))


def extra(repo, text, name="extra.tf"):
    write(repo, "infra/app/" + name, text)
    return static(repo)


@pytest.mark.parametrize("root", ["bootstrap", "app"])
def test_static_real_roots_pass(repo, root):
    rc, out = static(repo, root)
    assert rc == 0, out


def test_static_ignores_terraform_data_dir(repo):
    (repo / "infra" / "app" / ".terraform" / "providers").mkdir(parents=True)
    (repo / "infra" / "app" / ".terraform" / "providers" / "x").write_text("x")
    rc, out = static(repo)
    assert rc == 0, out


# files

@pytest.mark.parametrize("name", ["main_override.tf", "override.tf", "x.tf.json", "terraform.tfvars",
                                  "x.auto.tfvars", ".terraformrc", "Main.tf", "run.sh"])
def test_static_tracked_file_not_allowed(repo, name):
    append(repo, "infra/app/" + name, "\n")
    rc, out = static(repo)
    assert rc == 10 and "not allowed under infra/: infra/app/" + name in out, out


def test_static_untracked_file(repo):
    append(repo, "infra/app/zz_override.tf", 'resource "x" "y" {}\n', stage=False)
    rc, out = static(repo)
    assert rc == 10 and "not tracked" in out, out


def test_static_ignored_file(repo):
    append(repo, ".gitignore", "*.tfvars\n")
    append(repo, "infra/app/terraform.tfvars", 'account_id = "1"\n', stage=False)
    rc, out = static(repo)
    assert rc == 10 and "not tracked" in out, out


def test_static_subdirectory(repo):
    # an empty directory: git can't track it, only the directory rule sees it
    (repo / "infra" / "app" / "modules").mkdir()
    rc, out = static(repo)
    assert rc == 10 and "directory not allowed" in out, out


def test_static_file_outside_roots(repo):
    append(repo, "infra/extra.tf", "\n")
    rc, out = static(repo)
    assert rc == 10 and "infra/extra.tf" in out, out


def test_static_executable_mode(repo):
    git(repo, "update-index", "--chmod=+x", "infra/app/bucket.tf")
    rc, out = static(repo)
    assert rc == 10 and "100755" in out, out


def test_static_unstaged_change(repo):
    append(repo, "infra/app/bucket.tf", "\n", stage=False)
    rc, out = static(repo)
    assert rc == 10 and "not staged" in out, out


def test_static_symlink(repo):
    try:
        os.symlink(str(repo / "infra" / "app" / "bucket.tf"), str(repo / "infra" / "app" / "link.tf"))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    rc, out = static(repo)
    assert rc == 10 and "symlink" in out, out


@pytest.mark.parametrize("name", [".terraform.lock.hcl", "versions.tf", "providers.tf"])
def test_static_required_file_missing(repo, name):
    git(repo, "rm", "-q", "-f", "infra/app/" + name)
    rc, out = static(repo)
    assert rc == 10 and "%s is missing" % name in out, out


# bytes and constructs that are out of the subset everywhere

@pytest.mark.parametrize("data", [
    b"\xef\xbb\xbfdata \"external\" \"x\" {\n}\n",  # utf-8 bom hides line 1 from a line-based reader
    b"locals {\r\n  a = 1\r\n}\r\n",
    b"locals {\n  a = \"caf\xc3\xa9\"\n}\n",
    b"# na\xc3\xafve\n",
    b"locals {\n  a = \"\x0b\"\n}\n",
])
def test_static_non_ascii_bytes(repo, data):
    write(repo, "infra/app/extra.tf", data)
    rc, out = static(repo)
    assert rc == 10 and "plain ascii only" in out, out


@pytest.mark.parametrize("text,why", [
    ('/**/ data "external" "x" {\n}\n', "block comment"),
    ('locals {\n  a = "x/*y"\n}\n', "block comment"),
    ('locals {\n  a = 1 /* c */\n}\n', "block comment"),
    ('locals {\n  a = "*/"\n}\n', "block comment"),
    ('locals {\n  a = <<EOT\nhello\nEOT\n}\n', "heredoc"),
    ('locals {\n  a = "\\u0070rofile"\n}\n', "unicode escape"),
])
def test_static_shrunk_constructs(repo, text, why):
    rc, out = extra(repo, text)
    assert rc == 10 and why in out, out


# templates: versions.tf, providers.tf and the lock file

@pytest.mark.parametrize("old,new", [
    ('"~> 1.17.2"', '"~> 1.17"'),
    ('source  = "hashicorp/aws"', 'source  = "evil/aws"'),
    ('    use_lockfile = true\n', '    use_lockfile = true\n    sts_endpoint = "https://127.0.0.1:1"\n'),
    ('    use_lockfile = true\n', '    use_lockfile = true\n    profile = "x"\n'),
    ('    }\n  }\n', '    }\n    evil = { source = "someone/evil", version = "1.0.0" }\n  }\n'),
    ('  backend "s3" {', '  backend "http" {'),
    ('}\n', '}\n\nterraform {\n}\n'),
])
def test_static_versions_template(repo, old, new):
    text = (repo / "infra" / "app" / "versions.tf").read_text(encoding="utf-8")
    write(repo, "infra/app/versions.tf", text.replace(old, new, 1))
    rc, out = static(repo)
    assert rc == 10 and "versions.tf must equal the template" in out, out


@pytest.mark.parametrize("old,new", [
    ("  region = var.region\n", "  region = var.region\n  profile = \"x\"\n"),
    ("  region = var.region\n", "  region = var.region\n  shared_config_files = [\"/tmp/c\"]\n"),
    ("  region = var.region\n", "  region = \"us-east-1\"\n"),
    ("[var.account_id]", "null"),
    ("}\n", "}\n\nprovider \"aws\" {\n  alias = \"x\"\n}\n"),
])
def test_static_providers_template(repo, old, new):
    replace(repo, "infra/app/providers.tf", old, new)
    rc, out = static(repo)
    assert rc == 10 and "providers.tf must equal the template" in out, out


def test_static_provider_version_bump_in_both_files_passes(repo):
    # the shape of a dependabot pr: versions.tf and the lock file move together
    replace(repo, "infra/app/versions.tf", '"= %s"' % AWS_VERSION, '"= 9.9.9"')
    lock = (repo / "infra" / "app" / ".terraform.lock.hcl").read_text(encoding="utf-8")
    write(repo, "infra/app/.terraform.lock.hcl", lock.replace('"%s"' % AWS_VERSION, '"9.9.9"'))
    rc, out = static(repo)
    assert rc == 0, out


def test_static_version_bump_in_versions_only(repo):
    replace(repo, "infra/app/versions.tf", '"= %s"' % AWS_VERSION, '"= 9.9.9"')
    rc, out = static(repo)
    assert rc == 10 and "versions.tf must equal the template" in out, out


@pytest.mark.parametrize("old,new", [
    ('provider "registry.terraform.io/hashicorp/aws" {',
     '/**/provider "registry.terraform.io/someone/evil" {\n/**/version = "1.0.0"\n}\n\n'
     'provider "registry.terraform.io/hashicorp/aws" {'),
    ('  ]\n}\n', '  ]\n}\n\nprovider "registry.terraform.io/hashicorp/external" {\n  version = "2.3.5"\n}\n'),
    ('    "h1:', '    "h2:'),
    ('    "zh:' + ZH0, '    "zh:' + ZH0.upper()),
    ('# Manual edits', '#  Manual edits'),
    ('  ]\n}\n', '  ]\n}\n# trailing\n'),
])
def test_static_lock_template(repo, old, new):
    replace(repo, "infra/app/.terraform.lock.hcl", old, new)
    rc, out = static(repo)
    assert rc == 10 and "lock template" in out, out


def test_static_lock_version_and_constraints_differ(repo):
    replace(repo, "infra/app/.terraform.lock.hcl", 'constraints = "%s"' % AWS_VERSION, 'constraints = "9.9.9"')
    rc, out = static(repo)
    assert rc == 10 and "version and constraints differ" in out, out


# the rest: tokenizer + walker, top-level allowlist

@pytest.mark.parametrize("text,what", [
    ('module "m" {\n  source = "git::https://example.com/x"\n}\n', "'module'"),
    ('output "o" {\n  value = 1\n}\n', "'output'"),
    ('terraform {\n}\n', "'terraform'"),
    ('provider "aws" {\n}\n', "'provider'"),
    ('moved {\n  from = a.b\n  to   = a.c\n}\n', "'moved'"),
    ('import {\n  to = aws_s3_bucket.x\n  id = "x"\n}\n', "'import'"),
    ('removed {\n  from = aws_s3_bucket.x\n}\n', "'removed'"),
    ('ephemeral "aws_x" "y" {\n}\n', "'ephemeral'"),
    ('action "aws_x" "y" {\n}\n', "'action'"),
    ('check "x" {\n}\n', "'check'"),
])
def test_static_top_level_block_not_allowed(repo, text, what):
    rc, out = extra(repo, text)
    assert rc == 10 and "top-level block %s not allowed" % what in out, out


@pytest.mark.parametrize("label", ["external", "terraform_remote_state", "aws_caller_identity", "http",
                                   "aws_s3_object"])
@pytest.mark.parametrize("quoted", [True, False])
def test_static_data_source(repo, label, quoted):
    head = 'data "%s" "x"' % label if quoted else "data %s x" % label
    rc, out = extra(repo, head + " {\n}\n")
    assert rc == 10 and "data source %r not allowed" % label in out, out


def test_static_remote_state_with_credential_process(repo):
    # review finding 1: an unquoted label and profile after a comma ran a program at plan time
    rc, out = extra(repo, 'data terraform_remote_state "x" {\n  backend = "s3"\n'
                          '  config  = { bucket = "b", key = "k", profile = "p", shared_config_files = ["x"] }\n}\n')
    assert rc == 10 and "'terraform_remote_state' not allowed" in out and "'profile'" in out, out


@pytest.mark.parametrize("rtype", ["aws_instance", "terraform_data", "null_resource", "aws_iam_role"])
def test_static_resource_type_not_allowed(repo, rtype):
    rc, out = extra(repo, 'resource "%s" "x" {\n}\n' % rtype)
    assert rc == 10 and "resource type %r not allowed in app" % rtype in out, out


def test_static_resource_type_allowed_in_bootstrap_only(repo):
    write(repo, "infra/bootstrap/extra.tf", 'resource "aws_iam_role" "x" {\n}\n')
    rc, out = static(repo, "bootstrap")
    assert rc == 0, out


@pytest.mark.parametrize("text", [
    'resource "aws_s3_bucket" {\n}\n',
    'resource "aws_s3_bucket" "a" "b" {\n}\n',
    'variable {\n}\n',
    'locals "x" {\n}\n',
])
def test_static_block_labels(repo, text):
    rc, out = extra(repo, text)
    assert rc == 10 and "plain labels" in out, out


@pytest.mark.parametrize("block", ["provisioner \"local-exec\"", "connection", "dynamic \"tag\"",
                                   "provider \"aws\"", "data \"external\" \"y\"", "action_trigger"])
def test_static_nested_block_not_allowed(repo, block):
    rc, out = extra(repo, 'resource "aws_s3_bucket" "x" {\n  %s {\n  }\n}\n' % block)
    assert rc == 10 and "block %r not allowed" % block.split()[0] in out, out


def test_static_lifecycle_block_allowed(repo):
    rc, out = extra(repo, 'resource "aws_s3_bucket" "x" {\n  lifecycle {\n    prevent_destroy = true\n  }\n}\n')
    assert rc == 0, out


@pytest.mark.parametrize("call", [
    'file("/proc/self/environ")', 'templatefile("x", {})', 'filebase64("x")', 'fileset(".", "*")',
    'abspath(".")', 'core::file("x")', 'provider::aws::arn_parse("arn:aws:s3:::b")', 'base64encode("x")',
    'jsonencode({})', 'upper("x")',
])
def test_static_function_not_allowed(repo, call):
    rc, out = extra(repo, "locals {\n  x = %s\n}\n" % call)
    name = call.split("(")[0]
    assert rc == 10 and "function %s() not allowed" % name in out, out


@pytest.mark.parametrize("text", [
    'locals {\n  x = "${file("/proc/self/environ")}"\n}\n',
    'locals {\n  x = (file\n  ("/proc/self/environ"))\n}\n',
    'locals {\n  x = [\n    file("y"),\n  ]\n}\n',
    'locals {\n  x = { a = { b = file("y") } }\n}\n',
    'locals {\n  x = "%{ if true }${file("y")}%{ endif }"\n}\n',
])
def test_static_function_hidden_in_expressions(repo, text):
    rc, out = extra(repo, text)
    assert rc == 10 and "function file() not allowed" in out, out


# review of a+: hcl skips line breaks inside { for ... }, so "file" + line break + "(" is a call
@pytest.mark.parametrize("text", [
    'locals {\n  e = { for k in ["env"] : k => file\n  ("/proc/self/environ") }\n}\n',
    'locals {\n  e = { for k in ["a"] : file\n  ("/x") => k }\n}\n',
    'locals {\n  e = { for k in ["a"] : k => k if can(file\n  ("/x")) }\n}\n',
    'locals {\n  e = { for k in ["a"] : k => file # c\n  ("/x") }\n}\n',
    'locals {\n  e = "${ {for k in ["a"] : k => file\n  ("/x")} }"\n}\n',
    'locals {\n  e = { k = file\n  ("/x") }\n}\n',
])
def test_static_call_split_by_line_break(repo, text):
    rc, out = extra(repo, text)
    assert rc == 10 and "function file() not allowed" in out, out


def test_static_for_expression_not_allowed(repo):
    rc, out = extra(repo, 'locals {\n  e = [for k in ["a"] : k]\n}\n')
    assert rc == 10 and "for expressions not allowed" in out, out


def test_static_template_directive_not_allowed(repo):
    rc, out = extra(repo, 'locals {\n  a = "%{ if true }}%{ endif }"\n}\n' + TOP_BANNED)
    assert rc == 10 and "template directives" in out and "data source 'external' not allowed" in out, out


@pytest.mark.parametrize("expr,name", [
    ("file", "file"),
    ("templatefile", "templatefile"),
    ("path.module", "path"),
    ("terraform.workspace", "terraform"),
    ("self.id", "self"),
    ("each.key", "each"),
    ("count.index", "count"),
    ("aws_instance.x.id", "aws_instance"),
    ("true ? file : null", "file"),
    ('"${path.cwd}"', "path"),
    ("{ a = path.root }", "path"),
    # review r3: a name before "==" or ":" was read as an object key
    ("foo == 1", "foo"),
    ('"${foo == 1}"', "foo"),
    ("self == null", "self"),
    ("foo != 1", "foo"),
    ("foo : 1", "foo"),
    ("(foo = 1)", "foo"),
    ("[foo == 1]", "foo"),
    ("{ a = foo == 1 }", "foo"),
    ("foo ? 1 : 2", "foo"),
    ("{ k = foo ? 1 : 2 }", "foo"),
    ("var.a ? foo : 2", "foo"),
    ("{ k = var.a ? foo : 2 }", "foo"),
    # "==" must stay one token: read as "=" "=", foo would be a key
    ("{ foo == 1 : 2 }", "foo"),
    # a type allowed only in bootstrap
    ("aws_iam_role.x.arn", "aws_iam_role"),
])
def test_static_name_not_allowed(repo, expr, name):
    rc, out = extra(repo, "locals {\n  x = %s\n}\n" % expr)
    assert rc == 10 and "name %r not allowed" % name in out, out


def test_static_allowed_names(repo):
    rc, out = extra(repo, 'locals {\n  a = var.account_id\n  b = local.a\n  c = aws_s3_bucket.app.arn\n'
                          '  d = [true, false, null]\n  e = { k = data.aws_iam_policy_document.x.json }\n}\n')
    assert rc == 0, out


def test_static_root_type_name_in_bootstrap(repo):
    write(repo, "infra/bootstrap/extra.tf", 'locals {\n  x = aws_iam_role.x.arn\n}\n')
    rc, out = static(repo, "bootstrap")
    assert rc == 0, out


def test_static_object_literal_keys(repo):
    rc, out = extra(repo, 'locals {\n  x = {\n    a   = 1\n    "b" = var.a\n    c   = "${var.a}", d = 2\n'
                          '    e : local.y\n    f = { g = var.a == 1, h = [1, 2] }\n    i = var.a != null && true\n'
                          '  }\n}\n')
    assert rc == 0, out


def test_static_key_after_call_in_object(repo):
    # ")" must close the call's level, or b is no longer read as a key
    rc, out = extra(repo, 'locals {\n  x = { a = join("", []), b = 1 }\n}\n')
    assert rc == 0, out


@pytest.mark.parametrize("expr", ['core :: join("", [])', 'core ::join("", [])', 'core:: join("", [])'])
def test_static_spaced_namespace(repo, expr):
    rc, out = extra(repo, "locals {\n  x = %s\n}\n" % expr)
    assert rc == 10 and "'::' not allowed" in out, out


@pytest.mark.parametrize("expr", ['"x" "y"', "1 2", "var.a var.b", "(1) 2", '"$$${upper("x")}"',
                                  "{} 2", '[1] "x"', '"${var.a}" "b"', '"${}" "b"'])
def test_static_missing_operator(repo, expr):
    rc, out = extra(repo, "locals {\n  x = %s\n}\n" % expr)
    assert rc == 10 and "with no operator" in out, out


@pytest.mark.parametrize("text,why", [
    ('locals {\n  a = "\\${1}"\n}\n', "escape"),
    ('locals {\n  a = "\\a"\n}\n', "escape"),
    ('locals {\n  a = 1..2\n}\n', "number"),
    ('locals {\n  a = 1.2.3\n}\n', "number"),
])
def test_static_bad_escape_or_number_is_tool_error(repo, text, why):
    rc, out = extra(repo, text)
    assert rc == 1 and why in out, out


@pytest.mark.parametrize("vtype", ["any", "list(string)", "file", '"string"'])
def test_static_variable_type(repo, vtype):
    rc, out = extra(repo, 'variable "v" {\n  type = %s\n}\n' % vtype)
    assert rc == 10 and "variable type must be one of" in out, out


def test_static_variable_plain_types(repo):
    rc, out = extra(repo, 'variable "a" {\n  type = number\n}\nvariable "b" {\n  type = bool\n}\n')
    assert rc == 0, out


def test_static_allowed_functions(repo):
    rc, out = extra(repo, 'locals {\n  x = join("/", ["a", "*"])\n  y = can(regex("^a$", "a"))\n}\n')
    assert rc == 0, out


@pytest.mark.parametrize("text,name", [
    ('locals {\n  x = { a = 1, profile = "p" }\n}\n', "profile"),
    ('locals {\n  x = { "profile" = "p" }\n}\n', "profile"),
    ('locals {\n  x = { profile: "p" }\n}\n', "profile"),
    ('locals {\n  x = { token = "y" }\n}\n', "token"),
    ('resource "aws_s3_bucket" "x" {\n  provider = aws.other\n}\n', "provider"),
    ('resource "aws_s3_bucket" "x" {\n  sts_endpoint = "y"\n}\n', "sts_endpoint"),
    ('resource "aws_s3_bucket" "x" {\n  credential_process = "id"\n}\n', "credential_process"),
])
def test_static_banned_names_backstop(repo, text, name):
    rc, out = extra(repo, text)
    assert rc == 10 and "argument %r not allowed" % name in out, out


# the tracker must stay in sync: braces, quotes and comments inside strings,
# interpolations and escapes. each snippet alone passes (so the tokenizer read it
# correctly), and a banned block after it is still found.
SNIPPETS = [
    'locals {\n  a = "{"\n}\n',
    'locals {\n  a = "}"\n}\n',
    'locals {\n  a = "}}}"\n}\n',
    'locals {\n  a = "a\\"{"\n}\n',
    'locals {\n  a = "a\\\\"\n}\n',
    'locals {\n  a = "\\"}\\""\n}\n',
    'locals {\n  a = "${"}"}"\n}\n',
    'locals {\n  a = "${join("}", ["{", "\\"}"])}"\n}\n',
    'locals {\n  a = "$${"\n}\n',
    'locals {\n  a = "$${}"\n}\n',
    'locals {\n  a = "%%{ x"\n}\n',
    'locals {\n  a = "\\n\\r\\t\\"\\\\"\n}\n',
    'locals {\n  a = "x${var.a}y${local.b}"\n  b = 1.5\n}\n',
    'locals {\n  # { " }\n  a = 1 // } "\n}\n',
    'locals {\n  a = "# {"\n  b = "// {"\n}\n',
    'locals {\n  a = { b = "}" }\n}\n',
    'locals {\n  a = [\n    "}",\n    "{",\n  ]\n}\n',
]
TOP_BANNED = 'data "external" "x" {\n  program = ["id"]\n}\n'


@pytest.mark.parametrize("snippet", SNIPPETS)
def test_static_tracker_snippet_alone_passes(repo, snippet):
    rc, out = extra(repo, snippet)
    assert rc == 0, out


@pytest.mark.parametrize("snippet", SNIPPETS)
def test_static_tracker_stays_in_sync_top_level(repo, snippet):
    rc, out = extra(repo, snippet + TOP_BANNED)
    assert rc == 10 and "data source 'external' not allowed" in out, out


@pytest.mark.parametrize("value", ['"}"', '"{"', '"\\"}"', '"${"}"}"', '"$${"', '{ a = "}" }'])
def test_static_tracker_stays_in_sync_nested(repo, value):
    # a "}" inside a string must not end the resource before the provisioner
    rc, out = extra(repo, 'resource "aws_s3_bucket" "x" {\n  bucket = %s\n'
                          '  provisioner "local-exec" {\n    command = "id"\n  }\n}\n' % value)
    assert rc == 10 and "block 'provisioner' not allowed" in out, out


# unknown or unbalanced input: exit 1 (the tokenizer can't place it) or 10 (outside the subset)

@pytest.mark.parametrize("text", [
    'locals {\n  a = 1\n}\n}\n',
    'locals {\n  a = 1\n',
    'locals {\n  a = "x\n}\n',
    'locals {\n  a = (1}\n}\n',
    'locals {\n  a = [1)\n}\n',
    'locals {\n  a = "${ 1 # c\n }"\n}\n',
    'locals {\n  a = "${ 1 // c\n }"\n}\n',
    "locals {\n  a = 'x'\n}\n",
    'locals {\n  a = @x\n}\n',
    'locals {\n  a = $x\n}\n',
    'locals {\n  a = "x\\\n"\n}\n',
    'locals {\n  a = "${1"\n}\n',
])
def test_static_unreadable_source_is_tool_error(repo, text):
    rc, out = extra(repo, text)
    assert rc == 1 and "ERROR" in out, out


def test_static_string_closed_on_the_next_line_is_tool_error(repo):
    # terraform rejects it too; read as one string it would hide the banned block
    rc, out = extra(repo, 'locals {\n  a = "x\n}\ndata "external" "x" {\n}\nlocals {\n  b = "y"\n}\n')
    assert rc == 1 and "line break inside a string" in out, out


@pytest.mark.parametrize("text", [
    'a = 1\n',
    '"x" {\n}\n',
    'locals {\n  (1)\n}\n',
    'locals {\n} locals {\n}\n',
    'resource "aws_s3_bucket" "x" {\n  rule {\n  } x = 1\n}\n',
    'locals\n{\n}\n',
    # the interpolation's markers follow the label token, so the header breaks
    'resource "aws_s3_bucket" "${var.x}" {\n}\n',
])
def test_static_outside_subset_is_finding(repo, text):
    rc, out = extra(repo, text)
    assert rc == 10 and "outside the allowed subset" in out, out


def test_static_unknown_root_is_tool_error(repo):
    (repo / "infra" / "other").mkdir()
    rc, out = run("static", str(repo / "infra" / "other"))
    assert rc == 1, out


def test_static_outside_git_is_tool_error(tmp_path):
    shutil.copytree(os.path.join(REPO, "infra", "app"), str(tmp_path / "app"))
    rc, out = run("static", str(tmp_path / "app"))
    assert rc == 1, out


# ---------- plan mode: mutated copies of the real offline plans ----------

def load(root):
    with open(os.path.join(FIXTURES, root + "-plan.json"), encoding="utf-8") as fh:
        return json.load(fh)


def check(p, root, *extra_args, tmp_path, offline_ci=True):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(p))
    args = ["plan", str(path), os.path.join(REPO, "infra", root), "--account-id", ACCOUNT]
    return run(*(args + (["--offline-ci"] if offline_ci else []) + list(extra_args)))


def change(p, address):
    for rc in p["resource_changes"]:
        if rc["address"] == address:
            return rc
    raise KeyError(address)


def config(p, address):
    for r in p["configuration"]["root_module"]["resources"]:
        if r["address"] == address:
            return r
    raise KeyError(address)


def edit_policy(p, address, field, fn):
    after = change(p, address)["change"]["after"]
    doc = json.loads(after[field])
    fn(doc)
    after[field] = json.dumps(doc)


@pytest.mark.parametrize("root", ["bootstrap", "app"])
def test_fixtures_match_infra(root):
    # a fixture made from older .tf files would test the checker against a stale plan
    text = "".join(open(os.path.join(REPO, "infra", root, f), encoding="utf-8").read()
                   for f in sorted(os.listdir(os.path.join(REPO, "infra", root))) if f.endswith(".tf"))
    want = sorted(("data." if kind == "data" else "") + "%s.%s" % (t, n)
                  for kind, t, n in re.findall(r'^(resource|data) "([^"]+)" "([^"]+)"', text, re.M))
    got = sorted(r["address"] for r in load(root)["configuration"]["root_module"]["resources"])
    assert got == want


@pytest.mark.parametrize("root", ["bootstrap", "app"])
def test_plan_real_roots_pass(root, tmp_path):
    rc, out = check(load(root), root, tmp_path=tmp_path)
    assert rc == 0, out


def test_plan_offline_ci_keys_need_flag(tmp_path):
    rc, out = check(load("app"), "app", tmp_path=tmp_path, offline_ci=False)
    assert rc == 10 and "provider aws sets" in out and "skip_credentials_validation" in out, out


@pytest.mark.parametrize("key", ["profile", "shared_config_files", "assume_role", "endpoints", "default_tags"])
def test_plan_provider_setting_not_allowed(key, tmp_path):
    p = load("app")
    p["configuration"]["provider_config"]["aws"]["expressions"][key] = {"constant_value": "x"}
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "provider aws sets ['%s']" % key in out, out


def test_plan_wrong_account(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(load("app")))
    rc, out = run("plan", str(path), os.path.join(REPO, "infra", "app"), "--account-id", "111111111111",
                  "--offline-ci")
    assert rc == 10 and "account_id" in out, out


def new_resource(p, address, rtype, after, mode="managed"):
    p["resource_changes"].append({
        "address": address, "mode": mode, "type": rtype, "name": address.split(".")[-1],
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ["create"], "before": None, "after": after, "after_unknown": {}}})


def test_plan_resource_type_not_allowed(tmp_path):
    p = load("app")
    new_resource(p, "aws_instance.x", "aws_instance", {"instance_type": "t3.micro"})
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "aws_instance.x: resource type not allowed" in out, out


def test_plan_config_resource_type_not_allowed(tmp_path):
    p = load("app")
    p["configuration"]["root_module"]["resources"].append(
        {"address": "aws_instance.x", "mode": "managed", "type": "aws_instance", "name": "x",
         "provider_config_key": "aws", "expressions": {}})
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "aws_instance.x: resource type not allowed" in out, out


def test_plan_iam_type_not_allowed_in_app(tmp_path):
    p = load("app")
    new_resource(p, "aws_iam_role.x", "aws_iam_role", {"name": "x"})
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "aws_iam_role.x: resource type not allowed in app" in out, out


def test_plan_data_source_in_config(tmp_path):
    # provider key "aws" so only the data source rule can catch it
    p = load("app")
    p["configuration"]["root_module"]["resources"].append(
        {"address": "data.aws_caller_identity.x", "mode": "data", "type": "aws_caller_identity", "name": "x",
         "provider_config_key": "aws", "expressions": {}})
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "data.aws_caller_identity.x: data source not allowed" in out, out


def test_plan_deferred_data_read(tmp_path):
    p = load("app")
    new_resource(p, "data.aws_iam_policy_document.x", "aws_iam_policy_document", None, mode="data")
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "deferred" in out, out


def test_plan_module_call(tmp_path):
    p = load("app")
    p["configuration"]["root_module"]["module_calls"] = {"x": {"source": "./x"}}
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "module" in out, out


def test_plan_provisioner(tmp_path):
    p = load("app")
    config(p, "aws_s3_bucket.app")["provisioners"] = [{"type": "local-exec"}]
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "provisioner" in out, out


def test_plan_provider_alias(tmp_path):
    p = load("app")
    p["configuration"]["provider_config"]["aws.other"] = {"name": "aws", "alias": "other"}
    config(p, "aws_s3_bucket.app")["provider_config_key"] = "aws.other"
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "provider" in out, out


@pytest.mark.parametrize("root,address,key", [
    ("app", "aws_s3_bucket.app", "policy"),
    ("app", "aws_s3_bucket.app", "acl"),
    ("bootstrap", "aws_iam_role.plan", "managed_policy_arns"),
    ("bootstrap", "aws_iam_role.plan", "inline_policy"),
    ("bootstrap", "aws_iam_role.plan", "permissions_boundary"),
    ("bootstrap", "aws_iam_role_policy.plan", "name_prefix"),
])
def test_plan_config_key_not_allowed(root, address, key, tmp_path):
    p = load(root)
    config(p, address)["expressions"][key] = {"constant_value": "x"}
    rc, out = check(p, root, tmp_path=tmp_path)
    assert rc == 10 and "sets ['%s']" % key in out, out


def destroy_all(p):
    for rc in p["resource_changes"]:
        rc["change"]["actions"] = ["delete"]
        rc["change"]["before"], rc["change"]["after"] = rc["change"]["after"], None


def test_plan_delete_needs_flag(tmp_path):
    p = load("app")
    destroy_all(p)
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "--destroy" in out, out
    rc, out = check(p, "app", "--destroy", tmp_path=tmp_path)
    assert rc == 0, out


def test_plan_replace_needs_flag(tmp_path):
    p = load("app")
    change(p, "aws_s3_bucket.app")["change"]["actions"] = ["delete", "create"]
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "--destroy" in out, out


def test_plan_import_needs_flag(tmp_path):
    p = load("app")
    change(p, "aws_s3_bucket.app")["change"]["importing"] = {"id": "sja-app-" + ACCOUNT}
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "--import" in out, out
    rc, out = check(p, "app", "--import", tmp_path=tmp_path)
    assert rc == 0, out


def test_plan_forget_not_allowed(tmp_path):
    p = load("app")
    change(p, "aws_s3_bucket_versioning.app")["change"]["actions"] = ["forget"]
    rc, out = check(p, "app", "--destroy", tmp_path=tmp_path)
    assert rc == 10 and "forget" in out, out


@pytest.mark.parametrize("role,action,resource", [
    ("plan", "s3:*", "arn:aws:s3:::sja-app-" + ACCOUNT),
    ("plan", "s3:PutObject", "arn:aws:s3:::sja-tfstate-%s/app/terraform.tfstate" % ACCOUNT),
    ("plan", "s3:GetObject", "arn:aws:s3:::sja-app-%s/*" % ACCOUNT),
    ("plan", "s3:GetBucketAcl", "*"),
    ("plan", "iam:PassRole", "arn:aws:iam::%s:role/sja-tf-apply" % ACCOUNT),
    ("apply", "iam:PutRolePolicy", "arn:aws:iam::%s:role/sja-tf-apply" % ACCOUNT),
    ("apply", "s3:PutObject", "arn:aws:s3:::sja-tfstate-%s/bootstrap/terraform.tfstate" % ACCOUNT),
    ("apply", "s3:DeleteBucket", "arn:aws:s3:::sja-tfstate-" + ACCOUNT),
    ("apply", "sts:AssumeRole", "*"),
])
def test_plan_role_policy_pair_not_allowlisted(role, action, resource, tmp_path):
    p = load("bootstrap")
    edit_policy(p, "aws_iam_role_policy." + role, "policy",
                lambda d: d["Statement"].append({"Effect": "Allow", "Action": action, "Resource": resource}))
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "%s on %s is not allowlisted" % (action, resource) in out, out


@pytest.mark.parametrize("extra_keys", [
    {"Condition": {"Bool": {"aws:SecureTransport": "true"}}},
    {"NotAction": "s3:GetObject"},
    {"Principal": "*"},
    {"Effect": "Deny"},
])
def test_plan_role_policy_statement_shape(extra_keys, tmp_path):
    p = load("bootstrap")
    edit_policy(p, "aws_iam_role_policy.plan", "policy", lambda d: d["Statement"][0].update(extra_keys))
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "statement must be Allow" in out, out


def test_plan_policy_duplicate_keys(tmp_path):
    # review finding 6: the last of two "Action" keys wins in python; never accept a repeat
    p = load("bootstrap")
    after = change(p, "aws_iam_role_policy.plan")["change"]["after"]
    after["policy"] = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*",'
                       '"Action":"s3:ListBucket","Resource":"arn:aws:s3:::sja-app-%s"}]}' % ACCOUNT)
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "repeats key(s)" in out, out


@pytest.mark.parametrize("address,field", [
    ("aws_iam_role_policy.apply", "policy"),
    ("aws_iam_role.apply", "assume_role_policy"),
])
def test_plan_policy_unknown_at_plan_time(address, field, tmp_path):
    p = load("bootstrap")
    c = change(p, address)["change"]
    c["after"].pop(field)
    c["after_unknown"][field] = True
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "unknown at plan time" in out, out


def cond(d):
    return d["Statement"][0]["Condition"]


@pytest.mark.parametrize("role,fn", [
    ("plan", lambda d: cond(d).setdefault("StringLike", {}).update({HOST + ":sub": "repo:*"})),
    ("plan", lambda d: cond(d)["StringEquals"].pop(HOST + ":actor_id")),
    ("plan", lambda d: cond(d)["StringEquals"].update({HOST + ":actor_id": ["210658896", "49699333"]})),
    ("plan", lambda d: cond(d)["StringEquals"][HOST + ":sub"].append("repo:x/y:pull_request")),
    ("apply", lambda d: cond(d)["StringEquals"].pop(HOST + ":ref")),
    ("apply", lambda d: cond(d)["StringEquals"].pop(HOST + ":job_workflow_ref")),
    ("apply", lambda d: cond(d)["StringEquals"].update({HOST + ":sub": "repo:x:environment:aws-apply"})),
    ("apply", lambda d: d["Statement"][0].update({"Principal": {"AWS": "arn:aws:iam::%s:root" % ACCOUNT}})),
    ("apply", lambda d: d["Statement"][0].update({"Action": "sts:AssumeRole"})),
    ("apply", lambda d: d["Statement"][0].pop("Condition")),
])
def test_plan_trust_not_exact(role, fn, tmp_path):
    p = load("bootstrap")
    edit_policy(p, "aws_iam_role." + role, "assume_role_policy", fn)
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "trust policy for sja-tf-%s is not exactly" % role in out, out


def test_plan_trust_second_statement(tmp_path):
    p = load("bootstrap")
    edit_policy(p, "aws_iam_role.apply", "assume_role_policy",
                lambda d: d["Statement"].append(copy.deepcopy(d["Statement"][0])))
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "exactly one statement" in out, out


def test_plan_role_not_in_allowlist(tmp_path):
    p = load("bootstrap")
    change(p, "aws_iam_role.plan")["change"]["after"]["name"] = "sja-tf-admin"
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "role 'sja-tf-admin' is not in the allowlist" in out, out


def test_plan_role_policy_for_unlisted_role(tmp_path):
    p = load("bootstrap")
    change(p, "aws_iam_role_policy.plan")["change"]["after"]["role"] = "AccountFullAccessRole"
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "'AccountFullAccessRole', which is not in the allowlist" in out, out


def test_plan_missing_role(tmp_path):
    p = load("bootstrap")
    p["resource_changes"] = [rc for rc in p["resource_changes"] if rc["address"] != "aws_iam_role.apply"]
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "bootstrap roles" in out, out


def test_plan_bucket_name(tmp_path):
    p = load("app")
    change(p, "aws_s3_bucket.app")["change"]["after"]["bucket"] = "someone-elses-bucket"
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "bucket name" in out, out


def test_plan_second_bucket(tmp_path):
    p = load("app")
    extra_bucket = copy.deepcopy(change(p, "aws_s3_bucket.app"))
    extra_bucket["address"] = "aws_s3_bucket.extra"
    p["resource_changes"].append(extra_bucket)
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "exactly 1 aws_s3_bucket," in out, out


def test_plan_subresource_other_bucket(tmp_path):
    p = load("app")
    change(p, "aws_s3_bucket_versioning.app")["change"]["after"]["bucket"] = "other"
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "must belong" in out, out


@pytest.mark.parametrize("root,address,key", [
    ("app", "aws_s3_bucket_public_access_block.app", "block_public_policy"),
    ("app", "aws_s3_bucket_public_access_block.app", "restrict_public_buckets"),
    ("bootstrap", "aws_s3_account_public_access_block.this", "ignore_public_acls"),
])
def test_plan_public_access_block_off(root, address, key, tmp_path):
    p = load(root)
    change(p, address)["change"]["after"][key] = False
    rc, out = check(p, root, tmp_path=tmp_path)
    assert rc == 10 and key in out, out


@pytest.mark.parametrize("root,address", [
    ("app", "aws_s3_bucket_public_access_block.app"),
    ("bootstrap", "aws_s3_account_public_access_block.this"),
    ("bootstrap", "aws_iam_openid_connect_provider.github"),
])
def test_plan_required_resource_missing(root, address, tmp_path):
    p = load(root)
    p["resource_changes"] = [rc for rc in p["resource_changes"] if rc["address"] != address]
    rc, out = check(p, root, tmp_path=tmp_path)
    assert rc == 10 and "needs exactly" in out, out


def test_plan_bucket_policy_allow(tmp_path):
    p = load("app")
    edit_policy(p, "aws_s3_bucket_policy.app", "policy",
                lambda d: d["Statement"].append({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                                 "Resource": "arn:aws:s3:::sja-app-%s/*" % ACCOUNT}))
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "only deny" in out, out


@pytest.mark.parametrize("key,value", [
    ("expiration", [{"days": 1, "date": None, "expired_object_delete_marker": None}]),
    ("transition", [{"days": 1, "date": None, "storage_class": "GLACIER"}]),
    ("noncurrent_version_transition", [{"noncurrent_days": 1, "storage_class": "GLACIER"}]),
])
def test_plan_lifecycle_rule_not_allowed(key, value, tmp_path):
    # an expiration rule on the state bucket would delete the current state objects
    p = load("bootstrap")
    change(p, "aws_s3_bucket_lifecycle_configuration.state")["change"]["after"]["rule"][0][key] = value
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "uses ['%s']" % key in out, out


def test_plan_lifecycle_rules_unknown(tmp_path):
    p = load("app")
    c = change(p, "aws_s3_bucket_lifecycle_configuration.app")["change"]
    c["after"].pop("rule")
    c["after_unknown"]["rule"] = True
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and "lifecycle rules unknown" in out, out


@pytest.mark.parametrize("key,value", [
    ("url", "https://evil.example.com"),
    ("url", "evil.example.com"),
    ("url", "http://" + HOST),
    ("url", "https://" + HOST + "/"),
    ("url", "https://" + HOST + ".evil.example.com"),
    ("url", "evil." + HOST),
    ("url", None),
    ("client_id_list", ["sts.amazonaws.com", "other"]),
])
def test_plan_oidc_provider(key, value, tmp_path):
    p = load("bootstrap")
    change(p, "aws_iam_openid_connect_provider.github")["change"]["after"][key] = value
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 10 and "must be exactly https://" in out, out


# a refreshed no-op plan carries the bare host that iam returns
@pytest.mark.parametrize("url", ["https://" + HOST, HOST])
def test_plan_oidc_provider_url_spellings(url, tmp_path):
    p = load("bootstrap")
    change(p, "aws_iam_openid_connect_provider.github")["change"]["after"]["url"] = url
    rc, out = check(p, "bootstrap", tmp_path=tmp_path)
    assert rc == 0, out


@pytest.mark.parametrize("key,value,msg", [("errored", True, "errored"), ("complete", False, "incomplete"),
                                           ("deferred_changes", [{"reason": "x"}], "deferred changes")])
def test_plan_incomplete(key, value, msg, tmp_path):
    p = load("app")
    p[key] = value
    rc, out = check(p, "app", tmp_path=tmp_path)
    assert rc == 10 and msg in out, out


# ---------- the allowlist itself must stay inside the checker's hard limits ----------

def widened_allowlist(tmp_path, role, action, resource):
    with open(os.path.join(REPO, "infra", "iam-allowlist.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    data["roles"][role]["grants"].append({"actions": [action], "resources": [resource]})
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps(data))
    return str(path)


@pytest.mark.parametrize("role,action,resource,msg", [
    ("sja-tf-plan", "s3:PutObject", "arn:aws:s3:::sja-app-${account_id}", "may not have s3:PutObject"),
    ("sja-tf-plan", "iam:PassRole", "arn:aws:iam::${account_id}:role/sja-tf-apply", "may not have iam:PassRole"),
    ("sja-tf-apply", "iam:GetRole", "arn:aws:iam::${account_id}:role/sja-tf-apply", "may not have iam:GetRole"),
    ("sja-tf-apply", "s3:*", "arn:aws:s3:::sja-app-${account_id}", "may not have s3:*"),
    ("sja-tf-apply", "s3:GetObject", "arn:aws:s3:::sja-app-${account_id}/*", "wildcard resources only"),
    ("sja-tf-apply", "s3:ListAllMyBuckets", "*", "wildcard resources only"),
])
def test_allowlist_hard_limits(role, action, resource, msg, tmp_path):
    allowlist = widened_allowlist(tmp_path, role, action, resource)
    rc, out = check(load("bootstrap"), "bootstrap", "--allowlist", allowlist, tmp_path=tmp_path)
    assert rc == 10 and msg in out, out


def test_allowlist_unknown_role(tmp_path):
    with open(os.path.join(REPO, "infra", "iam-allowlist.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    data["roles"]["sja-tf-admin"] = {"trust": {}, "grants": []}
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps(data))
    rc, out = check(load("bootstrap"), "bootstrap", "--allowlist", str(path), tmp_path=tmp_path)
    assert rc == 10 and "hard limit" in out, out


# ---------- tool errors exit 1, never 0 ----------

@pytest.mark.parametrize("args", [
    [],
    ["static"],
    ["lint", "infra/app"],
    ["plan", "{fixtures}/app-plan.json", "{repo}/infra/app"],
    ["plan", "{fixtures}/app-plan.json", "{repo}/infra/app", "--account-id", "12345"],
    ["plan", "{fixtures}/app-plan.json", "{repo}/infra/app", "--account-id", ACCOUNT, "--bogus"],
    ["plan", "{fixtures}/missing.json", "{repo}/infra/app", "--account-id", ACCOUNT],
    ["plan", "{fixtures}/app-plan.json", "{repo}/infra/other", "--account-id", ACCOUNT],
    ["plan", "{fixtures}/app-plan.json", "{repo}/infra/app", "--account-id", ACCOUNT, "--allowlist", "/nope"],
])
def test_tool_errors(args):
    args = [a.format(fixtures=FIXTURES, repo=REPO) for a in args]
    rc, out = run(*args)
    assert rc == 1 and "ERROR" in out, out


@pytest.mark.parametrize("content", ["not json", "{}", '{"format_version": "2.0", "configuration": '
                                                       '{"root_module": {}}, "resource_changes": []}'])
def test_unreadable_plan(content, tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(content)
    rc, out = run("plan", str(path), os.path.join(REPO, "infra", "app"), "--account-id", ACCOUNT)
    assert rc == 1 and "ERROR" in out, out


# isolated mode: without -I python puts the script's directory first on sys.path,
# so a planted scripts/json.py would run with the caller's rights

def test_refuses_to_run_without_isolated_mode():
    p = subprocess.run([sys.executable, SCRIPT, "static", os.path.join(REPO, "infra", "app")],
                       capture_output=True, text=True)
    assert p.returncode == 1 and "python -I" in p.stderr, p.stdout + p.stderr


def test_planted_module_never_runs(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy(SCRIPT, scripts / "iac_policy.py")
    marker = tmp_path / "planted-ran"
    (scripts / "json.py").write_text("open(%r, 'w').close()\n" % str(marker))
    # control: the plant does run for an ordinary script in that directory
    (scripts / "control.py").write_text("import json\n")
    subprocess.run([sys.executable, str(scripts / "control.py")], capture_output=True)
    assert marker.exists()
    marker.unlink()
    for flags in ([], ["-I"]):
        p = subprocess.run([sys.executable] + flags + [str(scripts / "iac_policy.py"), "static", str(tmp_path)],
                           capture_output=True, text=True)
        assert p.returncode == 1 and not marker.exists(), (flags, p.stdout + p.stderr)


def test_iac_scan_runs_python_isolated():
    text = open(os.path.join(REPO, "scripts", "iac-scan.sh"), encoding="utf-8").read()
    calls = [m for m in re.findall(r'"\$PY" (\S+)', text) if m != "]"]
    assert calls == ["-I", "-I"], calls
