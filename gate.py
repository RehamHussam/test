#!/usr/bin/env python3
"""Check code before a person reviews it.

  python gate.py                      read-only checks for every folder in scripts/
  python gate.py scripts/my-script    one folder
  python gate.py --run                also RUN the tests (do this on GitHub, or after you read the code)

Exit code: 0 ready for review, 1 fix it, 2 not everything was checked.
"""
import argparse
import os
import pathlib
import re
import sys
import tempfile

import checks
from checks import ADVISE, BLOCK, UNCHECKED, Finding, Folder, ToolProblem
from run_tests import copy_of, test_gates

GATES = ["1 Complete", "2 Secrets", "3 Form", "4 Security", "5 Your tests", "6 Good tests", "7 Dangerous"]
ALLOW = re.compile(r"gate-allow:\s*([\w-]+)\s+(.*)")
YOUR_WORK = {"no-rules", "no-tests", "rule-no-test", "delete-no-never", "tests-see-nothing", "secret", "test-failed"}
NEVER_ALLOWED = {"secret", "test-failed", "no-tests", "no-rules", "rule-no-test", "tests-see-nothing", "invented-package"}


def check_folder(path, run_code):
    f = Folder(path)
    found, notes = [], {}

    def do(gate, function, *args):
        try:
            found.extend(function(*args))
        except ToolProblem as problem:
            found.append(Finding(UNCHECKED, gate, "tool", ".", 0, str(problem), "Fix the tool and run the gate again"))

    do("1 Complete", checks.complete, f)
    do("2 Secrets", checks.secrets, f)
    for function in (checks.python_form, checks.bash_form, checks.yaml_form, checks.ansible_form):
        do("3 Form", function, f)
    with tempfile.TemporaryDirectory() as place:
        do("3 Form", checks.terraform_form, f, copy_of(f, place) if f.terraform else None)
    do("4 Security", checks.packages, f)
    do("4 Security", checks.infrastructure, f)
    do("7 Dangerous", checks.dangerous, f)
    found, allowed = exceptions(f, found)

    # Code that looks dangerous is not run.
    stop = [x for x in found if x.level == BLOCK and x.gate[0] in "247"]
    blocked = any(x.level == BLOCK for x in found)
    if not run_code:
        notes["5 Your tests"] = notes["6 Good tests"] = "not run (use --run)"
    elif blocked:
        notes["5 Your tests"] = notes["6 Good tests"] = "not run, fix the problems first"
    else:
        try:
            more, notes["6 Good tests"] = test_gates(f)
            found.extend(more)
        except ToolProblem as problem:
            found.append(Finding(UNCHECKED, "5 Your tests", "tool", ".", 0, str(problem), "Fix the tool and run the gate again"))
            notes["6 Good tests"] = "not run"

    if stop:
        verdict = "STOP"
    elif any(x.level == BLOCK for x in found):
        verdict = "FIX"
    elif not run_code or any(x.level == UNCHECKED for x in found):
        verdict = "INCOMPLETE"
    else:
        verdict = "READY FOR REVIEW"
    return f, verdict, found, allowed, notes


def exceptions(f, found):
    """`gate-allow: check-name reason` on the line or the line above. The reason is shown in the report."""
    kept, allowed = [], []
    for x in found:
        path = f.path / x.file
        lines = path.read_text(errors="replace").splitlines() if path.is_file() and x.line else []
        near = lines[max(0, x.line - 2):x.line]
        reason = next((m[2] for line in near if (m := ALLOW.search(line)) and m[1] == x.check and len(m[2].split()) >= 3), None)
        if reason and x.check not in NEVER_ALLOWED:
            allowed.append((x, reason))
        else:
            kept.append(x)
    return kept, allowed


def safe(text):
    """Text from the checked code must not change the look of the report."""
    return re.sub(r"([|<>`\[\]*_])", r"\\\1", " ".join(str(text).split()))


def report(f, verdict, found, allowed, notes):
    meaning = {
        "STOP": "It may be dangerous. The code was not run.",
        "FIX": "Something must be corrected first.",
        "INCOMPLETE": "Not everything was checked, so this is not a pass.",
        "READY FOR REVIEW": "The gate found no serious problem. A person must still review it.",
    }[verdict]
    out = [f"# {verdict}: {safe(f.name)}", "", meaning, "", "| Gate | Result |", "|---|---|"]
    for gate in GATES:
        mine = [x for x in found if x.gate == gate]
        count = {level: sum(x.level == level for x in mine) for level in (BLOCK, ADVISE, UNCHECKED)}
        words = [f"**{count[BLOCK]} to fix**"] * bool(count[BLOCK]) + [f"{count[ADVISE]} advice"] * bool(count[ADVISE]) + ["**not checked**"] * bool(count[UNCHECKED])
        note = notes.get(gate, "")
        out.append(f"| {gate} | {', '.join(words) or ('' if note else 'OK')}{'. ' if words and note else ''}{note} |")
    for level, title in ((BLOCK, "Must fix"), (UNCHECKED, "Not checked"), (ADVISE, "Advice")):
        mine = [x for x in found if x.level == level]
        if mine:
            out += ["", f"## {title}", "", "| Where | Problem | What to do |", "|---|---|---|"]
            out += [f"| {safe(x.file)}{f':{x.line}' if x.line else ''} | {safe(x.what)} ({safe(x.check)}) | {safe(x.fix)} |" for x in mine[:40]]
            if len(mine) > 40:
                out.append(f"\n{len(mine) - 40} more are not shown.")
    if allowed:
        out += ["", "## Allowed by the author", ""] + [f"- {safe(x.file)}:{x.line} {safe(x.check)}: {safe(reason)}" for x, reason in allowed]
    mine = [x for x in found if x.level == BLOCK and x.check in YOUR_WORK]
    if mine:
        out += ["", "## Do this yourself, not with AI", ""] + [f"- {safe(x.what)[:200]}: {safe(x.fix)}" for x in mine]
    fixes = [x for x in found if x.level == BLOCK and x.check not in YOUR_WORK]
    if fixes:
        out += ["", "## Copy this to your AI", "", "```text", "Fix only these problems. Do not change RULES.md or the tests. Do not turn a check off.", "Explain each change in one sentence.", ""]
        out += [f"{n}. {x.file}{f' line {x.line}' if x.line else ''}: {x.what}. {x.fix}.".replace("`", "'") for n, x in enumerate(fixes[:20], 1)] + ["```"]
    out += ["", "## Still your job", "", "- Are the rules right? Ask the person who needs this.", "- Read every line. Can you explain it?",
            "- Try it on a safe test system.", "- Ask a second person before production."]
    return "\n".join(out) + "\n"


def annotate(f, found):
    """Show the problems beside the code on GitHub."""
    def clean(text, more=""):
        for bad, good in (("%", "%25"), ("\r", "%0D"), ("\n", "%0A"), *((c, f"%{ord(c):02X}") for c in more)):
            text = str(text).replace(bad, good)
        return text
    root = pathlib.Path.cwd().resolve()
    for x in found:
        if x.level == ADVISE:
            continue
        path = f.path / x.file
        name = path.relative_to(root) if path.is_file() and path.is_relative_to(root) else ""
        print(f"::error file={clean(name, ':,')},line={x.line or 1},title={clean(x.check, ':,')}::{clean(x.what)}. {clean(x.fix)}")


def main():
    parser = argparse.ArgumentParser(description="Check code before a person reviews it.")
    parser.add_argument("folders", nargs="*", help="default: every folder in scripts/")
    parser.add_argument("--run", action="store_true", help="also run the tests, which runs the code")
    parser.add_argument("--report", default="report.md", help="where to write the report")
    options = parser.parse_args()
    folders = [pathlib.Path(x) for x in options.folders] or sorted(p for p in pathlib.Path("scripts").glob("*") if p.is_dir())
    if loose := [p.name for p in pathlib.Path("scripts").glob("*") if p.is_file() and not p.name.startswith(".")]:
        sys.exit(f"Move these into a folder of their own, scripts/<name>/: {', '.join(loose)}")
    if not folders or not all(p.is_dir() for p in folders):
        sys.exit("No folder to check. Put your code in scripts/<name>/")
    pages, verdicts = [], []
    for folder in folders:
        result = check_folder(folder, options.run)
        pages.append(report(*result))
        verdicts.append(result[1])
        print(f"{result[1]}: {folder}")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            annotate(result[0], result[2])
    text = "\n---\n\n".join(pages)
    pathlib.Path(options.report).write_text(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as file:
            file.write(text[:900_000])
    print(f"Report: {options.report}")
    sys.exit(1 if {"STOP", "FIX"} & set(verdicts) else 2 if "INCOMPLETE" in verdicts else 0)


if __name__ == "__main__":
    main()
