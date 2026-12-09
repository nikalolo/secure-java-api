#!/usr/bin/env python3
"""Policy checks for the Terraform roots in infra/ (stdlib only).

  iac_policy.py static <root dir>
      before every `terraform init`: files, lock file and HCL source. The roots may
      only use a small subset of the language (see STATIC below), so nothing PR code
      writes can run before these checks pass.
  iac_policy.py plan <plan.json> <root dir> --account-id <id> [--offline-ci] [--destroy] [--import]
      on `terraform show -json` of the plan: resource types, IAM and bucket rules,
      against infra/iam-allowlist.json (or --allowlist <file>). --offline-ci accepts the
      provider settings of the ci override (dummy keys, skip_*) in scripts/iac-scan.sh.

Exit 0: no findings. Exit 10: findings (printed as FINDING lines). Exit 1: tool
or input error (bad arguments, unreadable plan, git failure, source that can't be
tokenized).

Known limits of static (terraform rejects these inputs itself, so they can't run):
an expression cut short (`a = 1 +`) passes, names of nested blocks other than
the banned ones are not checked, and inside an object a name right after a line
break that follows `?` reads as a key (its name is not checked; calls still are).

Run it as `python -I`: otherwise the script's directory comes first on sys.path and a
planted scripts/json.py would run with the caller's rights (admin in cloudshell).
"""
import sys

# before any other import: sys is built in, everything else could be planted
if not sys.flags.isolated:
    print("ERROR: run iac_policy.py with python -I (isolated mode)", file=sys.stderr)
    sys.exit(1)

import json
import os
import re
import string
import subprocess

ROOTS = ("bootstrap", "app")
BUCKET = {"bootstrap": "sja-tfstate-{}", "app": "sja-app-{}"}
BUCKET_SUBRESOURCES = (
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_ownership_controls",
    "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_versioning",
    "aws_s3_bucket_lifecycle_configuration",
    "aws_s3_bucket_policy",
)
TYPES = {"app": {"aws_s3_bucket"} | set(BUCKET_SUBRESOURCES)}
TYPES["bootstrap"] = TYPES["app"] | {
    "aws_s3_account_public_access_block",
    "aws_iam_openid_connect_provider",
    "aws_iam_role",
    "aws_iam_role_policy",
}
# config keys a resource may set; anything else (inline_policy, managed_policy_arns,
# permissions_boundary, policy on the bucket itself ...) is a finding
KEYS = {
    "aws_s3_bucket": {"bucket", "force_destroy", "tags"},
    "aws_iam_role": {"name", "assume_role_policy", "max_session_duration", "description", "tags"},
    "aws_iam_role_policy": {"name", "role", "policy"},
    "aws_iam_openid_connect_provider": {"url", "client_id_list", "thumbprint_list", "tags"},
}
# provider settings allowed in a plan; the ci override adds dummy keys and skip_* on top
PROVIDER_KEYS = {"region", "allowed_account_ids"}
OFFLINE_CI_PROVIDER_KEYS = {"access_key", "secret_key", "skip_credentials_validation",
                            "skip_requesting_account_id", "skip_metadata_api_check", "max_retries"}
PAB_KEYS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
OIDC_HOST = "token.actions.githubusercontent.com"
OIDC_URL = "https://" + OIDC_HOST
# iam returns the url without the scheme, so a refreshed plan holds the bare host
OIDC_URLS = (OIDC_URL, OIDC_HOST)
# hard limits that hold whatever the allowlist file says: the plan role only reads,
# the apply role has no iam/sts/kms at all
ROLE_ACTION_RE = {
    "sja-tf-plan": re.compile(r"^(s3|iam):(Get|List)[A-Za-z]+$"),
    "sja-tf-apply": re.compile(r"^s3:[A-Za-z]+$"),
}
STAR_ACTIONS = {"s3:GetAccountPublicAccessBlock"}  # account-level: "*" is its only resource
TF_NAME = re.compile(r"^[a-z0-9_]+\.tf$")
LOCK = ".terraform.lock.hcl"

# ---------- STATIC: the subset of terraform's language the roots may use ----------
# versions.tf and providers.tf hold every block that decides which provider binary,
# backend and credentials terraform uses. they must equal these templates exactly;
# only the aws provider version may change, and it must equal the lock file.
VERSIONS_TF = (
    'terraform {\n'
    '  required_version = "~> 1.17.2"\n'
    '\n'
    '  required_providers {\n'
    '    aws = {\n'
    '      source  = "hashicorp/aws"\n'
    '      version = "= {version}"\n'
    '    }\n'
    '  }\n'
    '\n'
    '  # bucket, key and region come from -backend-config at init\n'
    '  backend "s3" {\n'
    '    use_lockfile = true\n'
    '    encrypt      = true\n'
    '  }\n'
    '}\n'
)
PROVIDERS_TF = (
    'provider "aws" {\n'
    '  region = var.region\n'
    '  # refuses to plan or apply with credentials for any other account\n'
    '  allowed_account_ids = [var.account_id]\n'
    '}\n'
)
TEMPLATES = ("versions.tf", "providers.tf")
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"
LOCK_RE = re.compile(
    r'# This file is maintained automatically by "terraform init"\.\n'
    r'# Manual edits may be lost in future updates\.\n'
    r'\n'
    r'provider "registry\.terraform\.io/hashicorp/aws" \{\n'
    r'  version     = "(' + VERSION + r')"\n'
    r'  constraints = "(' + VERSION + r')"\n'
    r'  hashes = \[\n'
    r'(?:    "(?:h1:[A-Za-z0-9+/]{43}=|zh:[0-9a-f]{64})",\n)+'
    r'  \]\n'
    r'\}\n')
# every other .tf file: only these top-level blocks (with their label counts)
TOP_BLOCKS = {"resource": 2, "data": 2, "locals": 0, "variable": 1}
DATA_SOURCES = {"aws_iam_policy_document"}  # computed locally; any other data source runs at plan time
# nested blocks that run code at apply, pull in code, or belong only at the top level
NESTED_BANNED = {"provisioner", "connection", "dynamic", "module", "terraform", "provider", "backend",
                 "cloud", "required_providers", "import", "removed", "ephemeral", "action",
                 "action_trigger", "check", "moved", "data", "resource", "locals", "variable", "output"}
FUNCS = {"join", "can", "regex"}  # every function call must be one of these
# every bare name in an expression (not after a dot, not a key) must be one of these, so a
# function or reference outside the subset is red however it is written
NAMES = {"var", "local", "data", "true", "false", "null"} | FUNCS
VAR_TYPES = {"string", "number", "bool"}  # the only variable type constraints
NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?")
# backstop only (the templates are the control): credential and endpoint settings, provider choice
BANNED_NAME = re.compile(
    r"provider|alias|profile|shared_[a-z_]+|credential_process|[a-z_]*endpoints?|custom_ca_bundle|"
    r"assume_role(?:_with_web_identity)?|access_key|secret_key|token|[a-z_]*proxy|ec2_metadata[a-z_]*|"
    r"sts_region|skip_[a-z_]+|insecure")
IDENT_START = set(string.ascii_letters + "_")
IDENT_CHARS = set(string.ascii_letters + string.digits + "_-")
PUNCT = set("=:,.?!<>&|+-*/%~")
# one token each, so "a == 1" can't read as a key "a" followed by "="
PUNCT2 = ("==", "!=", "<=", ">=", "=>", "&&", "||", "::")


class ToolError(Exception):
    pass


class Unsupported(Exception):
    """valid-looking source outside the allowed subset: the walk stops, it's a finding"""


findings = []


def finding(msg):
    findings.append(msg)


def git(top, *args):
    try:
        out = subprocess.run(["git", "-C", top] + list(args), capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        raise ToolError("git %s failed: %s" % (" ".join(args), getattr(e, "stderr", b"") or e))
    return out.stdout.decode("utf-8")


def root_name(root_dir):
    name = os.path.basename(os.path.normpath(root_dir))
    if name not in ROOTS:
        raise ToolError("unknown root %r (expected one of %s)" % (name, ", ".join(ROOTS)))
    if not os.path.isdir(root_dir):
        raise ToolError("root directory %s not found" % root_dir)
    return name


def tokenize(text, where):
    """Tokens (kind, value, line) of one .tf file. kind: ident, str (value None when the
    string has interpolations), num, punct, nl (only where a newline ends an item: at the
    top level and inside braces), istart / iend around the tokens of each ${} / %{}. Strings, ${} / %{} interpolations, escapes and comments
    are tracked exactly, so a brace or quote inside them can't shift the block structure.
    Anything it can't place is a ToolError, never a silent pass."""
    toks = []
    stack = []  # "{", "(", "[", "str", "interp"
    strs = []  # per open string: [chars, has_interpolation]
    i, n, line = 0, len(text), 1

    def fail(msg):
        raise ToolError("%s:%d: %s" % (where, line, msg))

    while i < n:
        c = text[i]
        if stack and stack[-1] == "str":
            if c == "\n":
                fail("line break inside a string")
            if c == "\\":
                if i + 1 >= n or text[i + 1] not in 'nrt"\\':
                    fail("escape %r not allowed (allowed: \\n \\r \\t \\\" \\\\)" % text[i:i + 2])
                strs[-1][0].append(text[i:i + 2])
                i += 2
                continue
            if text.startswith("$${", i) or text.startswith("%%{", i):
                strs[-1][0].append(text[i:i + 3])  # escaped: literal ${ or %{
                i += 3
                continue
            if text.startswith("${", i) or text.startswith("%{", i):
                strs[-1][1] = True
                stack.append("interp")
                toks.append(("istart", text[i:i + 2], line))
                i += 2
                continue
            if c == '"':
                stack.pop()
                chars, interp, idx = strs.pop()
                toks[idx] = ("str", None if interp else "".join(chars), toks[idx][2])
                i += 1
                continue
            strs[-1][0].append(c)
            i += 1
            continue
        if c == "#" or text.startswith("//", i):
            if "interp" in stack:
                fail("comment inside an interpolation")
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "\n":
            if not stack or stack[-1] == "{":
                toks.append(("nl", None, line))
            line += 1
            i += 1
            continue
        if c in " \t":
            i += 1
            continue
        if c == '"':
            # the token goes in at the opening quote, so the string sits before its
            # interpolations' tokens (filled in at the closing quote)
            stack.append("str")
            toks.append(("str", None, line))
            strs.append([[], False, len(toks) - 1])
            i += 1
            continue
        if c in "{([":
            stack.append(c)
            toks.append(("punct", c, line))
            i += 1
            continue
        if c in "})]":
            if c == "}" and stack and stack[-1] == "interp":
                stack.pop()  # end of ${...}: back inside the string
                toks.append(("iend", None, line))
                i += 1
                continue
            opener = {"}": "{", ")": "(", "]": "["}[c]
            if not stack or stack[-1] != opener:
                fail("unbalanced %r" % c)
            stack.pop()
            toks.append(("punct", c, line))
            i += 1
            continue
        if c in IDENT_START:
            j = i + 1
            while j < n:
                if text[j] in IDENT_CHARS:
                    j += 1
                elif text.startswith("::", j) and j + 2 < n and text[j + 2] in IDENT_START:
                    j += 3  # namespaced function: provider::aws::x, core::file
                else:
                    break
            toks.append(("ident", text[i:j], line))
            i = j
            continue
        if c in string.digits:
            j = i
            while j < n and (text[j] in string.digits or text[j] == "."):
                j += 1
            if not NUMBER.fullmatch(text[i:j]):
                fail("number %r not allowed" % text[i:j])
            toks.append(("num", text[i:j], line))
            i = j
            continue
        if text[i:i + 2] in PUNCT2:
            toks.append(("punct", text[i:i + 2], line))
            i += 2
            continue
        if c in PUNCT:
            toks.append(("punct", c, line))
            i += 1
            continue
        fail("unexpected character %r" % c)
    if stack:
        fail("unclosed %r at end of file" % stack[-1])
    return toks


def walk(toks, where, root):
    """Check the block structure of one tokenized file against the allowed subset."""
    n = len(toks)
    last_line = toks[-1][2] if toks else 1

    def at(k):
        return toks[k] if k < n else ("eof", None, last_line)

    def bad(k, msg):
        finding("%s:%d: %s" % (where, at(k)[2], msg))

    def item_end(k):
        if at(k)[0] not in ("nl", "eof") and at(k)[:2] != ("punct", "}"):
            raise Unsupported("%s:%d: expected a line break after the item" % (where, at(k)[2]))

    names = NAMES | TYPES[root]

    def after_nl(k):
        # hcl skips line breaks inside { for ... }, so "f" + line break + "(" is still a call
        while at(k)[0] == "nl":
            k += 1
        return at(k)

    def ends_value(t):
        return t is not None and (t[0] in ("ident", "str", "num") or t[:2] in (
            ("punct", ")"), ("punct", "]"), ("punct", "}")))

    def expression(k):
        # from k to the line break or "}" that ends the argument; records calls, names and keys
        depth = 0
        prev = [None]  # last token per level: the outer expression, then one per open ${}
        inside = ["value"]  # what encloses the token: value, "{", "(", "[" or ${}
        while True:
            kind, val, _ = at(k)
            if kind == "eof" or (depth == 0 and (kind == "nl" or (kind, val) == ("punct", "}"))):
                return k
            if kind == "istart":
                if val == "%{":
                    bad(k, "template directives %{ } not allowed")
                prev.append(None)
                inside.append("${")
                k += 1
                continue
            if kind == "iend":
                prev.pop()
                inside.pop()
                k += 1
                continue
            if kind == "punct" and val in ("{", "(", "["):
                depth += 1
            elif kind == "punct" and val in ("}", ")", "]"):
                depth -= 1
                inside.pop()
            elif kind == "punct" and val == "::":
                bad(k, "'::' not allowed")
            elif kind in ("ident", "str", "num") and ends_value(prev[-1]):
                bad(k, "%r follows %r with no operator" % (val, prev[-1][1]))
            nxt = at(k + 1)
            # a key starts an item directly inside an object literal; "? x :" is a
            # conditional, not a key
            is_key = inside[-1] == "{" and nxt[0] == "punct" and nxt[1] in ("=", ":") \
                and (prev[-1] is None or prev[-1][:2] in (("punct", "{"), ("punct", ",")))
            if kind == "punct" and val in ("{", "(", "["):
                inside.append(val)
            if kind == "ident":
                if val == "for":
                    bad(k, "for expressions not allowed")
                elif after_nl(k + 1)[:2] == ("punct", "("):
                    if val not in FUNCS:
                        bad(k, "function %s() not allowed (allowed: %s)" % (val, ", ".join(sorted(FUNCS))))
                elif prev[-1] is not None and prev[-1][:2] == ("punct", "."):
                    pass  # attribute name
                elif not is_key and val not in names:
                    bad(k, "name %r not allowed in an expression" % val)
            if kind in ("ident", "str") and val is not None and is_key and BANNED_NAME.fullmatch(val):
                bad(k, "argument %r not allowed" % val)
            prev[-1] = None if kind == "nl" else at(k)
            k += 1

    def block_header(k):
        # name at k, then labels, then "{"; returns (labels, index after "{")
        labels = []
        j = k + 1
        while at(j)[0] in ("str", "ident"):
            labels.append(at(j)[1])
            j += 1
        if at(j)[:2] != ("punct", "{"):
            raise Unsupported("%s:%d: expected '{' after block %r" % (where, at(k)[2], at(k)[1]))
        return labels, j + 1

    def body(k, block=None):
        # k is just after "{"; returns the index after the matching "}"
        while True:
            kind, val, _ = at(k)
            if kind == "nl":
                k += 1
                continue
            if (kind, val) == ("punct", "}"):
                return k + 1
            if kind != "ident":
                raise Unsupported("%s:%d: expected an argument or block, got %r" % (where, at(k)[2], val))
            if at(k + 1)[:2] == ("punct", "="):
                if BANNED_NAME.fullmatch(val):
                    bad(k, "argument %r not allowed" % val)
                if block == "variable" and val == "type":
                    # a type constraint, not an expression: one plain type only
                    if at(k + 2)[0] != "ident" or at(k + 2)[1] not in VAR_TYPES:
                        bad(k, "variable type must be one of %s" % ", ".join(sorted(VAR_TYPES)))
                    k += 3
                    item_end(k)
                    continue
                k = expression(k + 2)
                continue
            labels, k2 = block_header(k)
            if val in NESTED_BANNED:
                bad(k, "block %r not allowed" % val)
            if None in labels:
                bad(k, "block %r has an interpolated label" % val)
            k = body(k2)
            item_end(k)

    k = 0
    while k < n:
        kind, val, _ = at(k)
        if kind == "nl":
            k += 1
            continue
        if kind != "ident" or at(k + 1)[:2] == ("punct", "="):
            raise Unsupported("%s:%d: only blocks are allowed at the top level" % (where, at(k)[2]))
        labels, k2 = block_header(k)
        if val not in TOP_BLOCKS:
            bad(k, "top-level block %r not allowed (allowed: %s)" % (val, ", ".join(sorted(TOP_BLOCKS))))
        elif len(labels) != TOP_BLOCKS[val] or None in labels:
            bad(k, "block %r needs %d plain labels, has %r" % (val, TOP_BLOCKS[val], labels))
        elif val == "data" and labels[0] not in DATA_SOURCES:
            bad(k, "data source %r not allowed (data sources run at plan time)" % labels[0])
        elif val == "resource" and labels[0] not in TYPES[root]:
            bad(k, "resource type %r not allowed in %s" % (labels[0], root))
        k = body(k2, val)
        item_end(k)


def static(root_dir):
    name = root_name(root_dir)
    top = git(root_dir, "rev-parse", "--show-toplevel").strip()
    rel = os.path.relpath(os.path.abspath(root_dir), top).replace(os.sep, "/")
    if rel != "infra/" + name:
        raise ToolError("root must be infra/%s inside the repository, got %s" % (name, rel))

    # what git tracks under infra/ (the index, so staged files count as tracked)
    tracked = set()
    for entry in git(top, "ls-files", "-s", "-z", "--", "infra/").split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode = meta.split()[0]
        parts = path.split("/")
        if path == "infra/iam-allowlist.json":
            ok = True
        elif len(parts) == 3 and parts[1] in ROOTS:
            # override files merge into other files and hide what they change
            ok = parts[2] == LOCK or (TF_NAME.match(parts[2]) is not None
                                      and not parts[2].endswith("override.tf"))
        else:
            ok = False
        if not ok:
            finding("file not allowed under infra/: %s" % path)
        elif mode != "100644":
            finding("%s: mode %s, only plain files (100644) are allowed" % (path, mode))
        if path.startswith(rel + "/"):
            tracked.add(path[len(rel) + 1:])

    # every file terraform could load must be tracked: an untracked or ignored
    # *_override.tf or *.auto.tfvars would still be read by init/plan
    for dirpath, dirnames, filenames in os.walk(root_dir):
        sub = os.path.relpath(dirpath, root_dir).replace(os.sep, "/")
        if sub == ".":
            if ".terraform" in dirnames and not os.path.islink(os.path.join(dirpath, ".terraform")):
                dirnames.remove(".terraform")  # terraform's own data dir after init
        for d in dirnames:
            finding("directory not allowed in %s: %s" % (rel, d if sub == "." else sub + "/" + d))
        dirnames[:] = []
        for f in filenames:
            p = os.path.join(dirpath, f)
            if os.path.islink(p):
                finding("symlink not allowed: %s/%s" % (rel, f))
            elif f not in tracked:
                finding("file on disk is not tracked by git: %s/%s" % (rel, f))
    # disk must equal the index. a staged but uncommitted change is accepted: in ci and
    # cloudshell the tree is a fresh checkout, and whoever can stage there can edit this script
    if git(top, "diff", "--name-only", "--", rel).strip():
        finding("%s has changes that are not staged or committed" % rel)

    # plain ascii only (tab and newline allowed): no bom, cr or look-alike characters
    texts = {}
    for f in sorted(tracked):
        if not (f.endswith(".tf") or f == LOCK):
            continue
        with open(os.path.join(root_dir, f), "rb") as fh:
            raw = fh.read()
        badbyte = next((i for i, b in enumerate(raw) if not (b in (9, 10) or 32 <= b <= 126)), None)
        if badbyte is not None:
            finding("%s/%s:%d: byte 0x%02x not allowed (plain ascii only)"
                    % (rel, f, raw.count(b"\n", 0, badbyte) + 1, raw[badbyte]))
            continue
        texts[f] = raw.decode("ascii")

    for f in TEMPLATES + (LOCK,):
        if f not in tracked:
            finding("%s/%s is missing" % (rel, f))
    lock = LOCK_RE.fullmatch(texts.get(LOCK, ""))
    if LOCK in texts and not lock:
        finding("%s/%s does not match the lock template (one hashicorp/aws block, h1:/zh: hashes)" % (rel, LOCK))
    version = lock.group(1) if lock and lock.group(1) == lock.group(2) else None
    if lock and version is None:
        finding("%s/%s: version and constraints differ" % (rel, LOCK))
    for f, template in (("versions.tf", VERSIONS_TF), ("providers.tf", PROVIDERS_TF)):
        if f in texts and texts[f] != template.replace("{version}", version or "?"):
            finding("%s/%s must equal the template in scripts/iac_policy.py (aws version = the lock file's)"
                    % (rel, f))

    for f, text in sorted(texts.items()):
        if f in TEMPLATES or f == LOCK:
            continue
        where = "%s/%s" % (rel, f)
        # block comments and heredocs are the two constructs that let text hide code from
        # a reader; the roots don't need them
        shrink = [(s, why) for s, why in (("/*", "block comment"), ("*/", "block comment"),
                                           ("<<", "heredoc"), ("\\u", "unicode escape"),
                                           ("\\U", "unicode escape")) if s in text]
        for s, why in shrink:
            finding("%s: %r not allowed (%s)" % (where, s, why))
        if shrink:
            continue
        try:
            walk(tokenize(text, where), where, name)
        except Unsupported as e:
            finding("%s (outside the allowed subset)" % e)


def as_list(v):
    return v if isinstance(v, list) else [v]


def load_allowlist(path, account_id):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        roles = data["roles"]
        out = {}
        for role, spec in roles.items():
            pairs = set()
            for g in spec["grants"]:
                for a in g["actions"]:
                    for r in g["resources"]:
                        pairs.add((a, r.replace("${account_id}", account_id)))
            trust = {k: sorted(as_list(v)) for k, v in spec["trust"].items()}
            out[role] = (trust, pairs)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise ToolError("cannot read allowlist %s: %r" % (path, e))
    # the allowlist itself must stay inside the hard limits
    for role, (_, pairs) in out.items():
        rx = ROLE_ACTION_RE.get(role)
        if rx is None:
            finding("allowlist: role %s has no hard limit in the checker" % role)
            continue
        for a, r in sorted(pairs):
            if not rx.match(a):
                finding("allowlist: %s may not have %s" % (role, a))
            if (r == "*") != (a in STAR_ACTIONS) or (r != "*" and re.search(r"[*?]", r)):
                finding("allowlist: %s: %s on %s (wildcard resources only for %s)"
                        % (role, a, r, ", ".join(sorted(STAR_ACTIONS))))
    return out


class DuplicateKey(ValueError):
    pass


def no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise DuplicateKey(sorted(k for k in set(keys) if keys.count(k) > 1))
    return dict(pairs)


def policy_doc(rc, field):
    """The statements of a JSON policy attribute, or None if it is not known at plan time."""
    change = rc["change"]
    if (change.get("after_unknown") or {}).get(field):
        finding("%s: %s is unknown at plan time (build ARNs from variables)" % (rc["address"], field))
        return None
    raw = (change.get("after") or {}).get(field)
    if not isinstance(raw, str):
        finding("%s: %s missing" % (rc["address"], field))
        return None
    try:
        # a repeated key is read differently by different parsers; never accept one
        doc = json.loads(raw, object_pairs_hook=no_duplicates)
    except DuplicateKey as e:
        finding("%s: %s repeats key(s) %s" % (rc["address"], field, e))
        return None
    except ValueError:
        finding("%s: %s is not valid JSON" % (rc["address"], field))
        return None
    if not isinstance(doc, dict) or set(doc) - {"Version", "Statement", "Id"}:
        finding("%s: %s has unexpected top-level keys" % (rc["address"], field))
        return None
    stmts = as_list(doc.get("Statement", []))
    if not all(isinstance(s, dict) for s in stmts):
        finding("%s: %s statements must be objects" % (rc["address"], field))
        return None
    return stmts


def norm_map(m):
    return {k: sorted(as_list(v)) for k, v in m.items()} if isinstance(m, dict) else m


def check_trust(rc, role, trust, provider_arn):
    a = rc["address"]
    stmts = policy_doc(rc, "assume_role_policy")
    if stmts is None:
        return
    expected = {
        "Effect": "Allow",
        "Action": ["sts:AssumeRoleWithWebIdentity"],
        "Principal": {"Federated": [provider_arn]},
        "Condition": {"StringEquals": {OIDC_HOST + ":" + k: v for k, v in trust.items()}},
    }
    if len(stmts) != 1:
        finding("%s: trust policy needs exactly one statement, has %d" % (a, len(stmts)))
        return
    s = stmts[0]
    got = {
        "Effect": s.get("Effect"),
        "Action": sorted(as_list(s.get("Action"))),
        "Principal": norm_map(s.get("Principal")),
        "Condition": {op: norm_map(m) for op, m in (s.get("Condition") or {}).items()}
        if isinstance(s.get("Condition"), dict) else s.get("Condition"),
    }
    if set(s) - {"Sid", "Effect", "Action", "Principal", "Condition"} or got != expected:
        finding("%s: trust policy for %s is not exactly the allowlisted one: %s"
                % (a, role, json.dumps(s, sort_keys=True)))


def check_role_policy(rc, role, pairs):
    a = rc["address"]
    stmts = policy_doc(rc, "policy")
    if stmts is None:
        return
    for s in stmts:
        if set(s) - {"Sid", "Effect", "Action", "Resource"} or s.get("Effect") != "Allow":
            finding("%s: statement must be Allow with only Sid/Action/Resource: %s"
                    % (a, json.dumps(s, sort_keys=True)))
            continue
        for act in as_list(s.get("Action")):
            for res in as_list(s.get("Resource")):
                if (act, res) not in pairs:
                    finding("%s: %s on %s is not allowlisted for %s" % (a, act, res, role))


def plan(plan_path, root_dir, account_id, allowlist_path, destroy, importing, offline_ci):
    root = root_name(root_dir)
    if not re.match(r"^[0-9]{12}$", account_id):
        raise ToolError("--account-id must be 12 digits")
    provider_arn = "arn:aws:iam::%s:oidc-provider/%s" % (account_id, OIDC_HOST)
    roles = load_allowlist(allowlist_path, account_id)
    try:
        with open(plan_path, encoding="utf-8") as fh:
            p = json.load(fh)
        cfg = p["configuration"]
        rm = cfg["root_module"]
        changes = p["resource_changes"] if "resource_changes" in p else []
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ToolError("cannot read plan %s: %r" % (plan_path, e))

    if not str(p.get("format_version", "")).startswith("1."):
        raise ToolError("unexpected plan format_version %r" % p.get("format_version"))
    if p.get("errored") or p.get("complete") is False:
        finding("plan errored or is incomplete")
    if p.get("deferred_changes"):
        finding("plan has deferred changes")
    var_account = ((p.get("variables") or {}).get("account_id") or {}).get("value")
    if var_account != account_id:
        finding("plan variable account_id is %r, expected %s" % (var_account, account_id))

    pc = cfg.get("provider_config") or {}
    aws = pc.get("aws") or {}
    if list(pc) != ["aws"] or aws.get("full_name") != "registry.terraform.io/hashicorp/aws" or aws.get("alias"):
        finding("provider config must be exactly one hashicorp/aws provider without alias: %s" % sorted(pc))
    # terraform's own view of the provider block: the second check on credentials and endpoints
    allowed_keys = PROVIDER_KEYS | (OFFLINE_CI_PROVIDER_KEYS if offline_ci else set())
    extra = set(aws.get("expressions") or {}) - allowed_keys
    if extra:
        finding("provider aws sets %s (allowed: %s)" % (sorted(extra), sorted(allowed_keys)))
    if rm.get("module_calls"):
        finding("module calls are not allowed")
    for r in rm.get("resources", []):
        a = r.get("address")
        if r.get("provider_config_key") != "aws":
            finding("%s: provider %r not allowed" % (a, r.get("provider_config_key")))
        if r.get("provisioners"):
            finding("%s: provisioners are not allowed" % a)
        if r.get("mode") == "data":
            if r.get("type") != "aws_iam_policy_document":
                finding("%s: data source not allowed" % a)
        elif r.get("mode") != "managed" or r.get("type") not in TYPES[root]:
            finding("%s: resource type not allowed in %s" % (a, root))
        extra = set(r.get("expressions", {})) - KEYS.get(r.get("type"), set(r.get("expressions", {})))
        if extra:
            finding("%s: sets %s (allowed: %s)" % (a, sorted(extra), sorted(KEYS[r["type"]])))

    allowed_actions = {"create", "update", "no-op", "read"} | ({"delete"} if destroy else set())
    bucket = BUCKET[root].format(account_id)
    counts = {}
    seen_roles = []
    for rc in changes:
        a, t, mode = rc.get("address"), rc.get("type"), rc.get("mode")
        change = rc.get("change") or {}
        acts = change.get("actions") or []
        if mode == "data":
            finding("%s: data source read deferred to apply (its inputs are unknown at plan time)" % a)
            continue
        if mode != "managed" or t not in TYPES[root]:
            finding("%s: resource type not allowed in %s" % (a, root))
            continue
        if rc.get("provider_name") != "registry.terraform.io/hashicorp/aws":
            finding("%s: provider %r not allowed" % (a, rc.get("provider_name")))
        if not acts or not set(acts) <= allowed_actions:
            finding("%s: action %s not allowed%s" % (a, acts, "" if destroy else " (destroy needs --destroy)"))
        if change.get("importing") and not importing:
            finding("%s: import not allowed (recovery needs --import)" % a)
        after = change.get("after")
        if after is None:
            continue  # deleted: nothing left to check
        counts[t] = counts.get(t, 0) + 1
        unknown = change.get("after_unknown") or {}

        if t == "aws_s3_bucket" and after.get("bucket") != bucket:
            finding("%s: bucket name %r, expected %s" % (a, after.get("bucket"), bucket))
        if t in BUCKET_SUBRESOURCES and (unknown.get("bucket") or after.get("bucket") != bucket):
            finding("%s: must belong to %s (use aws_s3_bucket.<name>.bucket)" % (a, bucket))
        if t in ("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"):
            off = [k for k in PAB_KEYS if after.get(k) is not True]
            if off:
                finding("%s: public access block settings not true: %s" % (a, off))
        if t == "aws_s3_bucket_lifecycle_configuration":
            # only noncurrent versions and aborted uploads may expire: an expiration or
            # transition rule could delete or move the current state objects
            rules = after.get("rule")
            # after_unknown mirrors nested blocks; only True means the whole value is unknown
            if unknown.get("rule") is True or not isinstance(rules, list):
                finding("%s: lifecycle rules unknown at plan time" % a)
            for rule in rules if isinstance(rules, list) else []:
                used = [k for k in ("expiration", "transition", "noncurrent_version_transition")
                        if rule.get(k)]
                if used:
                    finding("%s: lifecycle rule %r uses %s" % (a, rule.get("id"), used))
        if t == "aws_s3_bucket_policy":
            stmts = policy_doc(rc, "policy")
            for s in stmts or []:
                if s.get("Effect") != "Deny":
                    finding("%s: bucket policies may only deny: %s" % (a, json.dumps(s, sort_keys=True)))
        if t == "aws_iam_openid_connect_provider":
            if after.get("url") not in OIDC_URLS or after.get("client_id_list") != ["sts.amazonaws.com"]:
                finding("%s: must be exactly %s with client sts.amazonaws.com" % (a, OIDC_URL))
        if t == "aws_iam_role":
            role = after.get("name")
            seen_roles.append(role)
            if role not in roles:
                finding("%s: role %r is not in the allowlist" % (a, role))
            else:
                check_trust(rc, role, roles[role][0], provider_arn)
        if t == "aws_iam_role_policy":
            role = after.get("role")
            if unknown.get("role") or role not in roles:
                finding("%s: policy for role %r, which is not in the allowlist" % (a, role))
            else:
                check_role_policy(rc, role, roles[role][1])

    if not destroy:
        want = {"aws_s3_bucket": 1, "aws_s3_bucket_public_access_block": 1}
        if root == "bootstrap":
            want.update({"aws_s3_account_public_access_block": 1, "aws_iam_openid_connect_provider": 1})
        for t, n in sorted(want.items()):
            if counts.get(t, 0) != n:
                finding("%s needs exactly %d %s, plan has %d" % (root, n, t, counts.get(t, 0)))
        if root == "bootstrap" and sorted(seen_roles) != sorted(roles):
            finding("bootstrap roles %s, allowlist has %s" % (sorted(seen_roles), sorted(roles)))


def main(argv):
    del findings[:]
    args = list(argv)
    if len(args) == 2 and args[0] == "static":
        static(args[1])
        label = "static %s" % args[1]
    elif len(args) >= 3 and args[0] == "plan":
        plan_path, root_dir, rest = args[1], args[2], args[3:]
        account_id, allowlist = None, None
        flags = {"--destroy": False, "--import": False, "--offline-ci": False}
        while rest:
            opt = rest.pop(0)
            if opt in flags:
                flags[opt] = True
            elif opt in ("--account-id", "--allowlist") and rest:
                if opt == "--account-id":
                    account_id = rest.pop(0)
                else:
                    allowlist = rest.pop(0)
            else:
                raise ToolError("unknown or incomplete option %r" % opt)
        if account_id is None:
            raise ToolError("--account-id is required")
        if allowlist is None:
            allowlist = os.path.join(os.path.dirname(os.path.abspath(root_dir)), "iam-allowlist.json")
        plan(plan_path, root_dir, account_id, allowlist,
             flags["--destroy"], flags["--import"], flags["--offline-ci"])
        label = "plan %s" % root_dir
    else:
        raise ToolError(__doc__.strip())
    for f in findings:
        print("FINDING: " + f)
    print("iac_policy %s: %d finding(s)" % (label, len(findings)))
    return 10 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ToolError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        sys.exit(1)
    except Exception as e:  # anything unexpected is a tool error, never a pass
        print("ERROR: unexpected %r" % e, file=sys.stderr)
        sys.exit(1)
