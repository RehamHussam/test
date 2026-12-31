"""The checks. Each one returns a list of findings and never changes the code."""
import ast
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tokenize
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone

import yaml

BLOCK, ADVISE, UNCHECKED = "block", "advise", "not checked"


@dataclass
class Finding:
    level: str
    gate: str
    check: str
    file: str
    line: int
    what: str
    fix: str


class ToolProblem(Exception):
    """A tool is missing or crashed. The gate must say so, never pass quietly."""


def run(cmd, cwd, timeout=120, env=None):
    exe = shutil.which(cmd[0], path=(env or os.environ).get("PATH"))
    if not exe:
        raise ToolProblem(f"{cmd[0]} is not installed")
    try:
        done = subprocess.run([exe, *cmd[1:]], cwd=cwd, env=env, timeout=timeout,
                              capture_output=True, text=True, errors="replace",
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as error:
        raise ToolProblem(f"{cmd[0]} needed more than {timeout} seconds") from error
    return done.returncode, done.stdout, done.stderr


def as_json(name, text, error):
    try:
        return json.loads(text)
    except ValueError as problem:
        raise ToolProblem(f"{name} gave no readable result: {(error or text)[-200:]}") from problem


class Folder:
    """One folder in scripts/, with its files sorted by language."""

    def __init__(self, path):
        self.path = pathlib.Path(path).resolve()
        self.name = self.path.name
        skip = {".terraform", "__pycache__", ".pytest_cache", ".git", ".ansible"}
        self.files = sorted(p for p in self.path.rglob("*") if p.is_file() and not p.is_symlink()
                            and not skip & set(p.relative_to(self.path).parts))
        self.links = [p for p in self.path.rglob("*") if p.is_symlink()]
        self.tests = [p for p in self.files if p.relative_to(self.path).parts[0] == "tests"]
        code = [p for p in self.files if p not in self.tests]
        self.python = [p for p in code if p.suffix == ".py"]
        self.bash = [p for p in code if p.suffix in (".sh", ".bash") or self._shebang(p)]
        self.terraform = [p for p in code if p.suffix == ".tf"]
        self.yaml = [p for p in code if p.suffix in (".yml", ".yaml")]
        self.ansible = [p for p in self.yaml if self._is_ansible(p)]
        known = {*self.python, *self.bash, *self.terraform, *self.yaml}
        plain = {".md", ".txt", ".json", ".csv", ".ini", ".cfg", ".toml", ".j2", ".hcl", ".example", ""}
        self.unknown = [p for p in code if p not in known and p.suffix not in plain]
        self.code = [*self.python, *self.bash, *self.terraform, *self.ansible]

    @staticmethod
    def _shebang(path):
        with path.open("rb") as file:
            first = file.readline(100)
        return not path.suffix and first.startswith(b"#!") and b"sh" in first

    def _is_ansible(self, path):
        if {"tasks", "handlers", "roles"} & set(path.relative_to(self.path).parts):
            return True
        try:
            data = yaml.safe_load(path.read_text())
        except (yaml.YAMLError, UnicodeDecodeError):
            return "hosts:" in path.read_text(errors="replace")
        return isinstance(data, list) and any(
            isinstance(x, dict) and ({"hosts", "import_playbook"} & set(x)) for x in data)

    def rel(self, path):
        path = pathlib.Path(path)
        try:
            return str((path if path.is_absolute() else self.path / path).resolve().relative_to(self.path))
        except ValueError:
            return path.name

    def text(self, path):
        return path.read_text(errors="replace")

    @property
    def rules(self):
        path = self.path / "RULES.md"
        return self.text(path) if path in self.files else ""


# ---------------------------------------------------------------- 1. complete
def complete(f):
    out = []

    def add(check, file, what, fix, level=BLOCK):
        out.append(Finding(level, "1 Complete", check, file, 0, what, fix))

    if not f.code:
        add("no-code", ".", "No Python, Bash, Terraform or Ansible code was found", "Put the code in this folder")
    for path in f.unknown:
        add("unknown-type", f.rel(path), f"There are no checks for {path.suffix} files", "Check this file by hand", UNCHECKED)
    for path in f.links:
        add("link", f.rel(path), "This is a link to another file", "Copy the real file here")
    numbers = re.findall(r"(?m)^\s*(\d+)\.\s+\S", f.rules)
    if not numbers:
        add("no-rules", "RULES.md", "There are no numbered rules", "Write what the code must do and must never do: 1. ..., 2. ...")
    if "README.md" not in {f.rel(p) for p in f.files}:
        add("no-readme", "README.md", "There is no README", "Write the exact command to run it, and what it needs")
    words = "\n".join(f.text(p) for p in f.tests if p.suffix in (".py", ".hcl"))
    if not words:
        add("no-tests", "tests/", "There are no tests", "Write one test for each rule, from RULES.md and not from the code")
    else:
        for number in dict.fromkeys(numbers):
            if not re.search(rf"rule_{number}(?!\d)", words):
                add("rule-no-test", "tests/", f"Rule {number} has no test", f"Write a test with rule_{number} in its name")
    return out


# ----------------------------------------------------------------- 2. secrets
def secrets(f):
    out = []
    code, text, error = run(["gitleaks", "dir", ".", "--no-banner", "--redact", "--ignore-gitleaks-allow",
                             "--report-format", "json", "--report-path", "-", "--exit-code", "0"], f.path)
    if code:
        raise ToolProblem(f"gitleaks failed: {error[-200:]}")
    for x in as_json("gitleaks", text or "[]", error) or []:
        out.append(Finding(BLOCK, "2 Secrets", "secret", f.rel(x["File"]), x["StartLine"],
                           f"This looks like a password or key ({x['RuleID']})",
                           "Change the password now if it is real, because Git keeps it. Then read it from an environment variable"))
    private = re.compile(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b"
                         r"|\b[\w.+-]+@(?!example\.)[\w-]+\.(?!example\b|service\b|timer\b)[a-z]{2,}\b")
    for path in f.files:
        for number, line in enumerate(f.text(path).splitlines(), 1):
            if private.search(line):
                out.append(Finding(ADVISE, "2 Secrets", "private-data", f.rel(path), number,
                                   "A private IP address or an email address", "Is it invented? Never upload real customer data"))
                break
    return out


# -------------------------------------------------------------- 3. correct form
RUFF_BLOCK = {"F821", "F822", "F823", "B006", "B012", "E722", "S110", "S112", "S102", "S307", "S113",
              "S501", "S602", "S605", "S608", "S323", "S506", "S301"}
RUFF_FIX = {
    "S113": "Add timeout=10. Without it, the script can wait for ever",
    "S501": "Remove verify=False. Give the path of the company certificate instead",
    "S602": "Use a list: subprocess.run(['cmd', value]) without shell=True",
    "S605": "Use subprocess.run with a list",
    "S608": "Give values as query parameters, not inside the SQL text",
    "E722": "Catch the exact error you expect. Let all others stop the script",
    "S110": "Do not hide the error. Write it to the log, and stop or decide",
    "S112": "Do not hide the error. Write it to the log, and stop or decide",
    "B006": "Use None as the default, and create the list inside the function",
    "F821": "This name does not exist. AI sometimes invents names",
}


def python_form(f):
    if not f.python:
        return []
    out = []
    names = [f.rel(p) for p in f.files if p.suffix == ".py"]
    base = ["ruff", "check", "--isolated", "--no-cache", "--ignore-noqa", "--output-format", "json",
            "--per-file-ignores", "tests/**:S,tests/**:B"]
    _, text, error = run([*base, "--select", "E4,E7,E9,F,B,S,BLE,PLE", "--ignore", "S603,S607,S311", *names], f.path)
    for x in as_json("ruff", text, error):
        rule = x["code"] or "syntax"
        bad = rule in RUFF_BLOCK or rule in ("syntax", "invalid-syntax") or rule.startswith(("E9", "PLE"))
        gate = "4 Security" if rule.startswith("S") and rule != "syntax" else "3 Form"
        out.append(Finding(BLOCK if bad else ADVISE, gate, rule, f.rel(x["filename"]), x["location"]["row"],
                           x["message"], RUFF_FIX.get(rule) or f"See {x.get('url') or 'the ruff documentation'}"))
    code, _, _ = run(["ruff", "format", "--isolated", "--no-cache", "--check", *names], f.path)
    if code == 1:
        out.append(Finding(ADVISE, "3 Form", "format", ".", 0, "The layout is not standard", "Run: ruff format ."))
    return out


SHELL_BLOCK = {2115, 2164, 2114, 2068, 2294}


def bash_form(f):
    if not f.bash:
        return []
    out = []
    _, text, error = run(["shellcheck", "--norc", "-f", "json", *[f.rel(p) for p in f.bash]], f.path)
    for x in as_json("shellcheck", text, error):
        bad = x["level"] == "error" or x["code"] in SHELL_BLOCK
        out.append(Finding(BLOCK if bad else ADVISE, "3 Form", f"SC{x['code']}", f.rel(x["file"]), x["line"],
                           x["message"], f"See https://www.shellcheck.net/wiki/SC{x['code']}"))
    for path in f.bash:
        text = f.text(path)
        if not re.search(r"(?m)^\s*set -(?=\w*e)(?=\w*u)\w*o pipefail", text):
            out.append(Finding(BLOCK, "3 Form", "bash-strict", f.rel(path), 1, "The script continues after an error",
                               "Add this as the second line: set -euo pipefail"))
    return out


def tf_env():
    cache = pathlib.Path(os.environ.get("TF_PLUGIN_CACHE_DIR") or pathlib.Path.home() / ".cache/code-gate/terraform")
    cache.mkdir(parents=True, exist_ok=True)
    return {"PATH": os.environ["PATH"], "HOME": str(cache), "TF_PLUGIN_CACHE_DIR": str(cache),
            "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}


def terraform_form(f, work):
    """`work` is a copy, because init writes files."""
    if not f.terraform:
        return []
    out = []
    code, text, _ = run(["terraform", "fmt", "-check", "-recursive"], work, env=tf_env())
    if code:
        out.append(Finding(ADVISE, "3 Form", "format", text.split("\n")[0], 0, "The layout is not standard", "Run: terraform fmt -recursive"))
    code, text, error = run(["terraform", "init", "-backend=false", "-input=false", "-no-color"], work, 180, tf_env())
    if code:
        out.append(Finding(BLOCK, "3 Form", "init", ".", 0, "terraform init failed: " + short(error or text),
                           "Check that the provider name and version really exist"))
        return out
    _, text, error = run(["terraform", "validate", "-json"], work, env=tf_env())
    for x in as_json("terraform validate", text, error)["diagnostics"]:
        if not x.get("range") and "plugin" in (x["summary"] + x.get("detail", "")).lower():
            raise ToolProblem("terraform could not start the provider: " + short(x["summary"]))
        place = x.get("range") or {"filename": ".", "start": {"line": 0}}
        out.append(Finding(BLOCK if x["severity"] == "error" else ADVISE, "3 Form", "validate", place["filename"],
                           place["start"]["line"], f"{x['summary']}. {short(x.get('detail', ''))}",
                           "Check the option in the provider documentation, for the version you use"))
    return out


LINT_BLOCK = ("syntax-check", "load-failure", "parser-error", "internal-error", "no-log-password", "risky-octal",
              "risky-file-permissions", "ignore-errors", "avoid-implicit", "partial-become", "deprecated-module", "args")


def ansible_form(f):
    if not f.ansible:
        return []
    env = {**{k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}, "NO_COLOR": "1", "ANSIBLE_NOCOLOR": "1"}
    names = [f.rel(p) for p in f.ansible]
    code, text, error = run(["ansible-lint", "--offline", "-q", "--profile", "production", "-f", "json", *names], f.path, env=env)
    if code not in (0, 2):
        raise ToolProblem(f"ansible-lint failed: {error[-200:]}")
    out = []
    for x in as_json("ansible-lint", text or "[]", error):
        rule = x["check_name"]
        begin = x["location"].get("lines", {}).get("begin") or x["location"].get("positions", {}).get("begin", {}).get("line", 0)
        out.append(Finding(BLOCK if rule.startswith(LINT_BLOCK) else ADVISE, "3 Form", rule, f.rel(x["location"]["path"]),
                           begin["line"] if isinstance(begin, dict) else begin, short(x["description"]),
                           f"See {x.get('url', 'the ansible-lint documentation')}"))
    return out


def yaml_form(f):
    out = []
    for path in f.yaml:
        try:
            list(yaml.compose_all(f.text(path)))
        except yaml.YAMLError as error:
            mark = getattr(error, "problem_mark", None)
            out.append(Finding(BLOCK, "3 Form", "yaml", f.rel(path), mark.line + 1 if mark else 0, "This YAML cannot be read", "Check spaces and quotes"))
    return out


# ---------------------------------------------------------------- 4. security
IMPORT_NAMES = {"yaml": "pyyaml", "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "dotenv": "python-dotenv",
                "jwt": "pyjwt", "git": "gitpython", "PIL": "pillow", "sklearn": "scikit-learn", "cv2": "opencv-python"}


def normal(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def packages(f):
    if not f.python:
        return []
    out, wanted = [], {}
    path = f.path / "requirements.txt"
    for number, line in enumerate(f.text(path).splitlines() if path in f.files else [], 1):
        line = line.split("#")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z0-9._-]+)(?:\[[\w,-]+\])?==([\w.!+-]+)", line)
        if match:
            wanted[normal(match[1])] = (match[2], number)
        else:
            out.append(Finding(BLOCK, "4 Security", "not-pinned", "requirements.txt", number, f"No exact version: {line}", "Write name==version"))
    own = {p.stem for p in f.python} | {p.parent.name for p in f.python}
    for file in f.python:
        try:
            tree = ast.parse(f.text(file))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and node.module and not node.level else []
            for name in {n.split(".")[0] for n in names} - own - set(sys.stdlib_module_names):
                if normal(IMPORT_NAMES.get(name, name)) not in wanted:
                    out.append(Finding(BLOCK, "4 Security", "unknown-import", f.rel(file), node.lineno,
                                       f"'{name}' is not in requirements.txt", "Check on pypi.org that this package is real and is the right one. Then add it with a version"))
    real = True
    for name, (_, number) in wanted.items():
        try:
            with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=15) as answer:
                uploads = [u["upload_time_iso_8601"] for r in json.load(answer)["releases"].values() for u in r]
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise ToolProblem(f"pypi.org answered {error.code}") from error
            real = False
            out.append(Finding(BLOCK, "4 Security", "invented-package", "requirements.txt", number, f"'{name}' does not exist on pypi.org",
                               "AI invents package names. Find the real one, or write the code without it"))
            continue
        except OSError as error:
            raise ToolProblem("pypi.org did not answer") from error
        if uploads and (datetime.now(timezone.utc) - datetime.fromisoformat(min(uploads))).days < 90:
            out.append(Finding(BLOCK, "4 Security", "new-package", "requirements.txt", number, f"'{name}' is less than 90 days old",
                               "It may be a false package. Check the owner and the source code"))
    if wanted and real:
        _, text, error = run(["pip-audit", "-r", "requirements.txt", "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off"], f.path)
        for x in as_json("pip-audit", text, error)["dependencies"]:
            for v in x.get("vulns", []):
                fixed = ", ".join(v["fix_versions"])
                out.append(Finding(BLOCK if fixed else ADVISE, "4 Security", v["id"], "requirements.txt", wanted.get(normal(x["name"]), (0, 0))[1],
                                   f"{x['name']} {x['version']} has a known security problem", f"Use version {fixed}" if fixed else "There is no fix yet. Do you need this package?"))
    return out


def infrastructure(f):
    if not f.terraform:
        return []
    _, text, error = run(["checkov", "-d", ".", "--framework", "terraform", "-o", "json", "--quiet", "--compact"], f.path,
                         env={**{k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}, "LOG_LEVEL": "ERROR"})
    data = as_json("checkov", text, error)
    out = []
    for part in data if isinstance(data, list) else [data]:
        for x in part.get("results", {}).get("failed_checks", []):
            out.append(Finding(ADVISE, "4 Security", x["check_id"], x["file_path"].lstrip("/"), x["file_line_range"][0],
                               f"{x['check_name']} ({x['resource']})", f"See {x.get('guideline') or 'the Checkov documentation'}"))
    return out


# --------------------------------------------------------------- 7. dangerous
SILENCE = re.compile(r"#\s*(?:noqa|nosec|checkov:skip|tfsec:ignore)|shellcheck\s+disable|type:\s*ignore", re.I)
LINES = {  # language: (check, pattern, what, fix)
    "bash": [
        ("no-timeout", r"\bcurl\b(?!.*(?:--max-time|\s-m\s?\d))", "curl can wait for ever", "Add --max-time 10"),
        ("no-certificate", r"\bcurl\b.*(?:\s-[a-zA-Z]*k\b|--insecure)|\bwget\b.*--no-check-certificate", "The certificate check is off", "Use --cacert with the company certificate"),
        ("run-from-web", r"\b(?:curl|wget)\b.*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", "Runs code from the internet without looking at it", "Download, check the checksum, read it, then run it"),
        ("open-rights", r"\bchmod\b.*\b0?777\b", "Everybody may change this file", "Give only the rights that are needed, for example 640"),
        ("eval", r"(?:^|[;&|]\s*)eval\s", "eval can run any text as a command", "Use an array for the command"),
    ],
    "terraform": [
        ("no-certificate", r"^\s*(?:insecure|skip_tls_verify|insecure_skip_verify)\s*=\s*true", "The certificate check is off", "Set it to false and trust the company certificate"),
        ("easy-destroy", r"^\s*(?:force_destroy|skip_final_snapshot)\s*=\s*true", "Data can be destroyed with no copy", "Remove this option"),
        ("runs-command", r'^\s*provisioner\s+"(?:local|remote)-exec"|^\s*data\s+"external"', "Terraform runs a script that the plan does not show", "Use Ansible in a separate step"),
        ("open-network", r'"0\.0\.0\.0/0"', "Open to every address", "Write only the networks that need it"),
    ],
    "ansible": [
        ("no-certificate", r"^\s*(?:-\s*)?validate_certs:\s*(?:false|no)\b", "The certificate check is off", "Remove it and trust the company certificate"),
        ("all-hosts", r"^\s*(?:-\s*)?hosts:\s*[\"']?(?:all|\*)[\"']?\s*$", "It changes every server in the inventory", "Use a group, and a default that matches no server"),
        ("open-rights", r"^\s*(?:-\s*)?mode:\s*[\"']?0?777", "Everybody may change this file", "Give only the rights that are needed, for example 0640"),
    ],
    "python": [],
}
DELETES = {
    "bash": r"(?:^|[;&|(]|\bsudo\s|\bxargs\s(?:-\S+\s)*|\bdo\s|\bthen\s)\s*(?:rm|shred|mkfs\S*|userdel)\s|kubectl\s+delete|terraform\s+destroy|-X\s*DELETE|drop\s+(?:table|database)",
    "ansible": r"^\s*(?:-\s*)?state:\s*[\"']?absent",
}


def without_comments(f, path):
    text = f.text(path)
    if path.suffix != ".py":
        return "\n".join("" if line.lstrip().startswith("#") else line for line in text.splitlines())
    try:
        return "\n".join(t.string for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.COMMENT)
    except (tokenize.TokenError, SyntaxError):
        return text


def python_deletes(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = node.name
        elif isinstance(node, ast.Call):
            name = getattr(node.func, "attr", None) or getattr(node.func, "id", "")
            if any(isinstance(a, ast.Constant) and a.value == "DELETE" for a in node.args):
                name = "delete"
            if name == "remove" and getattr(getattr(node.func, "value", None), "id", "") == "os":
                name = "delete"
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search(r"\brm -\w*r|DROP TABLE|DELETE FROM", node.value):
            name = "delete"
        else:
            continue
        if re.search(r"(?:^|_)(?:delete|destroy|rmtree|unlink|terminate|purge|wipe|drop)(?:_|$)", name):
            yield node.lineno


def dangerous(f):
    out = []

    def add(check, path, line, what, fix, level=BLOCK):
        out.append(Finding(level, "7 Dangerous", check, f.rel(path), line, what, fix))

    for kind in LINES:
        for path in getattr(f, kind):
            lines = without_comments(f, path).splitlines() if kind != "python" else []
            joined = [line + (lines[i + 1] if line.endswith("\\") and i + 1 < len(lines) else "") for i, line in enumerate(lines)]
            for check, pattern, what, fix in LINES[kind]:
                for number, line in enumerate(joined, 1):
                    if re.search(pattern, line):
                        add(check, path, number, what, fix)
            places = [n for n, line in enumerate(lines, 1) if kind in DELETES and re.search(DELETES[kind], line, re.I) and "trap " not in line]
            if kind == "python":
                try:
                    tree = ast.parse(f.text(path))
                except SyntaxError:
                    continue
                places = sorted(python_deletes(tree))
                risky_python(tree, path, add)
            if places:
                delete_brakes(f, kind, path, places[0], add)
    for path in f.ansible:
        for play in plays(f, path):
            if "serial" not in play:
                add("no-serial", path, 0, "All servers change at the same time", 'Add serial: [1, "25%", "100%"] and max_fail_percentage: 0')
    if f.terraform and not re.search(r"required_providers", "\n".join(f.text(p) for p in f.terraform)):
        add("no-version", f.terraform[0], 0, "No provider version is fixed", "Add required_providers with a version")
    for path in f.code:
        for number, line in enumerate(f.text(path).splitlines(), 1):
            if SILENCE.search(line):
                add("silenced", path, number, "A comment turns a check off", "Ask why. AI does this to make an error disappear", ADVISE)
    return out


def plays(f, path):
    try:
        data = yaml.safe_load(f.text(path))
    except yaml.YAMLError:
        return []
    local = ("localhost", "127.0.0.1")
    return [p for p in data or [] if isinstance(p, dict) and "hosts" in p and p["hosts"] not in local]


def risky_python(tree, path, add):
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for a, b in ((node.left, node.comparators[0]), (node.comparators[0], node.left)):
                if (isinstance(a, ast.Call) and getattr(a.func, "attr", "") == "get" and len(a.args) == 2
                        and isinstance(b, ast.Constant) and isinstance(a.args[1], ast.Constant) and a.args[1].value == b.value):
                    add("missing-means-yes", path, node.lineno, "A missing value is treated as a match", "Use .get(name) with no default, so a missing value never matches")
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Subscript) and isinstance(node.value.slice, ast.Slice) \
                and node.value.slice.upper is not None and node.value.slice.lower is None:
            add("cuts-list", path, node.lineno, "The list is cut and nobody is told", "If there are too many, stop with an error", ADVISE)


def delete_brakes(f, kind, path, line, add):
    words = without_comments(f, path)
    if kind == "ansible":
        if not re.search(r"\bassert\b", words):
            add("delete-no-limit", path, line, "It removes something with no check before", "Add an assert task that stops on too many servers")
    else:
        if not re.search(r"(?:^|[\W_])(?:max|limit)(?:$|[\W_])", words, re.I | re.M):
            add("delete-no-limit", path, line, "It deletes, and there is no limit", "Set a maximum number. More than that must stop with an error")
        if not re.search(r"dry.?run|--apply|--yes|(?:^|[\W_])plan(?:$|[\W_])", words, re.I | re.M):
            add("delete-no-dry-run", path, line, "It deletes, and there is no dry run", "Only show the plan by default. Delete only with --apply")
    if not re.search(r"\bnever\b", f.rules, re.I):
        add("delete-no-never", path, line, "It deletes, and no rule says what it must never touch", "Add a rule with the word 'never' to RULES.md, and a test for it")


def short(text, size=220):
    text = re.sub(r"[╷│╵]", " ", text)
    text = " ".join(text.split())
    return text if len(text) <= size else text[:size] + "..."
