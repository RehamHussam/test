"""Gates 5 and 6: run the tests, then break the code on purpose to see if the tests notice.

This part RUNS the code. It uses a copy, a time limit, and no passwords from your computer.
It is not a sandbox. Use GitHub for code you have not read.
"""
import io
import os
import pathlib
import re
import shutil
import sys
import tempfile
import time
import tokenize

import yaml
from checks import ADVISE, BLOCK, Finding, ToolProblem, run, short, tf_env

MAX_BREAKS, MAX_SECONDS = 30, 120


def copy_of(f, place):
    work = pathlib.Path(place) / f.name
    for path in f.files:
        target = work / path.relative_to(f.path)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    return work


def clean_env(home, extra=""):
    """Only what the tools need. No tokens and no cloud logins."""
    python_bin = str(pathlib.Path(sys.executable).parent)
    return {"PATH": python_bin + os.pathsep + os.environ["PATH"], "HOME": home, "TMPDIR": home, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": extra, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "false"}


def run_tests(f, work, env, timeout=90):
    """Return (all passed, last lines)."""
    passed, words = True, ""
    if any(p.suffix == ".py" for p in f.tests):
        code, out, err = run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "--tb=short", "tests"], work, timeout, env)
        passed, words = code == 0, out[-900:] + err[-300:]
    if passed and any(p.name.endswith(".tftest.hcl") for p in f.tests):
        code, out, err = run(["terraform", "test", "-no-color"], work, timeout, tf_env())
        none_ran = "0 passed" in out
        passed, words = code == 0 and not none_ran, (err or out)[-900:]
    return passed, words


SWAPS = {
    ".py": {"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "==", "and": "or", "or": "and", "not": "", "continue": "pass", "True": "False", "False": "True"},
    ".sh": {"-gt": "-ge", "-ge": "-gt", "-lt": "-le", "-le": "-lt", "-eq": "-ne", "-ne": "-eq", "-z": "-n", "-n": "-z", "==": "!=", "!=": "==", "&&": "||", "||": "&&"},
    ".tf": {">=": ">", "<=": "<", "==": "!=", "!=": "==", "&&": "||", "||": "&&"},
}


def breaks(path):
    """Give (line, what, broken text) for each small change."""
    text = path.read_text(errors="replace")
    lines = text.splitlines(keepends=True)
    swaps = SWAPS.get(path.suffix, SWAPS[".sh"])
    if path.suffix == ".py":
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (tokenize.TokenError, SyntaxError):
            return
        spots = [(t.start[0], t.start[1], t.string) for t in tokens if t.type in (tokenize.OP, tokenize.NAME) and t.string in swaps]
    else:
        words = "|".join(sorted(map(re.escape, swaps), key=len, reverse=True))
        spots = [(n, m.start(1), m[1]) for n, line in enumerate(lines, 1) if not line.lstrip().startswith("#")
                 for m in re.finditer(rf"(?<=\s)({words})(?=\s)", line)]
    for row, column, old in spots:
        line = lines[row - 1]
        if "__name__" in line or "version" in line and path.suffix == ".tf":
            continue
        new = line[:column] + swaps[old] + line[column + len(old):]
        yield row, f"{old} -> {swaps[old] or 'removed'}", "".join([*lines[:row - 1], new, *lines[row:]])


def task_breaks(path):
    """For Ansible: remove one task at a time."""
    data = yaml.safe_load(path.read_text())
    for play in data if isinstance(data, list) else []:
        for part in ("pre_tasks", "tasks", "handlers"):
            for number, task in enumerate(play.get(part) or [] if isinstance(play, dict) else []):
                del play[part][number]
                yield 0, f"task removed: {task.get('name', part)}", yaml.safe_dump(data, sort_keys=False)
                play[part].insert(number, task)


def test_gates(f, f_packages=None):
    """Return (findings, note about gate 6)."""
    out = []
    with tempfile.TemporaryDirectory() as home:
        work = copy_of(f, home)
        extra = ""
        if (work / "requirements.txt").exists():
            extra = str(pathlib.Path(home) / "packages")
            code, _, err = run([sys.executable, "-m", "pip", "install", "-q", "--only-binary", ":all:", "--target", extra, "-r", "requirements.txt"], work, 180)
            if code:
                raise ToolProblem("could not install requirements.txt: " + short(err))
        env = clean_env(home, extra)
        if f.terraform:
            code, _, err = run(["terraform", "init", "-backend=false", "-input=false", "-no-color"], work, 180, tf_env())
            if code:
                raise ToolProblem("terraform init: " + short(err))
        start = time.monotonic()
        passed, words = run_tests(f, work, env)
        one = time.monotonic() - start
        if not passed:
            return [Finding(BLOCK, "5 Your tests", "test-failed", "tests/", 0, "A test failed: " + short(words, 700),
                            "Read the rule first. Then decide if the code or the test is wrong. Do not let AI change the test to make it pass")], "not run, because a test failed"

        todo = [(p, *b) for p in [*f.python, *f.bash, *f.terraform] for b in breaks(p)] + [(p, *b) for p in f.ansible for b in task_breaks(p)]
        total = len(todo)
        if total > MAX_BREAKS:
            todo = [todo[i * total // MAX_BREAKS] for i in range(MAX_BREAKS)]
        noticed, tried, missed = 0, 0, []
        for path, line, what, broken in todo:
            if time.monotonic() - start > MAX_SECONDS:
                break
            target = work / path.relative_to(f.path)
            good = target.read_bytes()
            target.write_text(broken)
            try:
                ok, _ = run_tests(f, work, env, max(10, one * 5))
            except ToolProblem:
                ok = False  # the broken code never finished, and that is noticed too
            target.write_bytes(good)
            tried += 1
            noticed += not ok
            if ok:
                missed.append((path, line, what))
        note = f"{noticed} of {tried} small breaks noticed" + (f" ({total} possible)" if total > tried else "") if tried else "nothing to break"
        for path, line, what in missed[:8]:
            out.append(Finding(ADVISE, "6 Good tests", "not-noticed", f.rel(path), line, f"I changed the code ({what}) and no test failed",
                               "Write a test for this line, or check that the change makes no difference"))
        if tried and not noticed:
            out.append(Finding(BLOCK, "6 Good tests", "tests-see-nothing", "tests/", 0, "The code can be broken in any way and the tests still pass", "The tests do not check the result. Write them again from RULES.md"))
        return out, note
