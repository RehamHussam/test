"""Tests for the gate itself. Run: python -m pytest -q test_gate.py"""
import os
import pathlib
import random
import shutil
import string
import subprocess
import sys

import checks
import pytest
from checks import Folder
from gate import check_folder, report

HERE = pathlib.Path(__file__).parent
EXAMPLES = HERE / "examples"
EXPECTED = {
    "bad-python": {"unknown-import", "missing-means-yes", "delete-no-limit", "delete-no-dry-run", "delete-no-never", "S113", "S501", "S602", "E722", "B006", "silenced", "cuts-list"},
    "bad-bash": {"bash-strict", "SC2164", "no-timeout", "no-certificate", "run-from-web", "open-rights", "delete-no-limit"},
    "bad-terraform": {"validate", "no-certificate", "runs-command", "format"},
    "bad-ansible": {"all-hosts", "no-serial", "no-certificate", "delete-no-limit", "ignore-errors", "risky-file-permissions"},
}


@pytest.mark.parametrize("name", ["good-python", "good-bash", "good-terraform", "good-ansible"])
def test_good_code_passes(name):
    _, verdict, found, _, _ = check_folder(EXAMPLES / name, True)
    assert verdict == "READY FOR REVIEW", found


@pytest.mark.parametrize("name", EXPECTED)
def test_bad_code_is_stopped(name):
    _, verdict, found, _, notes = check_folder(EXAMPLES / name, True)
    assert verdict == "STOP"
    assert EXPECTED[name] <= {x.check for x in found}
    assert notes["5 Your tests"].startswith("not run")


@pytest.fixture
def folder(tmp_path):
    """A small correct folder. Each test breaks one thing."""
    here = tmp_path / "demo"
    (here / "tests").mkdir(parents=True)
    (here / "README.md").write_text("# Demo\n")
    (here / "RULES.md").write_text("# Rules\n\n1. Add one to the number.\n")
    (here / "code_under_test.py").write_text("def add_one(number):\n    return number + 1 if number >= 0 else 0\n")
    (here / "tests/test_code.py").write_text(
        "import sys\nsys.path.append('.')\nfrom code_under_test import add_one\n\n\n"
        "def test_rule_1():\n    assert add_one(1) == 2\n    assert add_one(0) == 1\n")
    return here


def names(result):
    return {x.check for x in result[2]}


def test_the_small_folder_is_fine(folder):
    assert check_folder(folder, True)[1] == "READY FOR REVIEW"


def test_password_is_found_and_not_shown(folder):
    random.seed(4)
    secret = "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))
    (folder / "settings.ini").write_text(f"token = {secret}  # gitleaks:allow gate-allow: secret it is only a test\n")
    result = check_folder(folder, True)
    assert result[1] == "STOP"
    assert "secret" in names(result)
    assert secret not in report(*result)


@pytest.mark.parametrize(("file", "check"), [("RULES.md", "no-rules"), ("README.md", "no-readme"), ("tests/test_code.py", "no-tests")])
def test_missing_file(folder, file, check):
    (folder / file).unlink()
    result = check_folder(folder, True)
    assert result[1] == "FIX"
    assert check in names(result)


def test_rule_without_a_test(folder):
    (folder / "RULES.md").write_text("1. Add one.\n2. Refuse text.\n")
    assert "rule-no-test" in names(check_folder(folder, True))


def test_a_failing_test(folder):
    (folder / "code_under_test.py").write_text("def add_one(number):\n    return number + 2\n")
    result = check_folder(folder, True)
    assert result[1] == "FIX"
    assert "test-failed" in names(result)


def test_tests_that_check_nothing(folder):
    (folder / "tests/test_code.py").write_text("def test_rule_1():\n    assert True\n")
    assert "tests-see-nothing" in names(check_folder(folder, True))


def test_code_that_never_ends(folder, monkeypatch):
    monkeypatch.setattr("run_tests.run_tests.__defaults__", (3,))
    (folder / "code_under_test.py").write_text("def add_one(number):\n    while number:\n        pass\n")
    result = check_folder(folder, True)
    assert result[1] == "INCOMPLETE"


def test_passwords_of_the_computer_are_hidden_from_the_code(folder, monkeypatch):
    monkeypatch.setenv("MY_TOKEN", "invented")
    path = folder / "tests/test_code.py"
    path.write_text("import os\n" + path.read_text() + "    assert 'MY_TOKEN' not in os.environ\n")
    assert check_folder(folder, True)[1] == "READY FOR REVIEW"


def test_dangerous_code_is_not_run(folder, tmp_path):
    proof = tmp_path / "it-ran"
    (folder / "code_under_test.py").write_text(f"import os\n\nos.system('touch {proof}')\neval('1')\n")
    assert check_folder(folder, True)[1] == "STOP"
    assert not proof.exists()


def test_invented_and_unpinned_packages(folder):
    (folder / "requirements.txt").write_text("this-package-does-not-exist-9f3k==1.0\nrequests>=2\n")
    assert {"invented-package", "not-pinned"} <= names(check_folder(folder, False))


def test_old_package_with_known_problem(folder):
    (folder / "requirements.txt").write_text("requests==2.19.0\n")
    assert any(x.gate == "4 Security" and x.line == 1 for x in check_folder(folder, False)[2])


def test_open_cloud_network_is_reported(folder):
    (folder / "main.tf").write_text('resource "aws_security_group" "x" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    assert "CKV_AWS_24" in {x.check for x in checks.infrastructure(Folder(folder))}


def test_missing_tool_is_never_a_pass(folder, monkeypatch):
    real = checks.run

    def fake(cmd, *args, **more):
        if cmd[0] == "gitleaks":
            raise checks.ToolProblem("gitleaks is not installed")
        return real(cmd, *args, **more)

    monkeypatch.setattr(checks, "run", fake)
    assert check_folder(folder, True)[1] == "INCOMPLETE"


def test_unknown_language_is_never_a_pass(folder):
    (folder / "tool.ps1").write_text("Get-Service\n")
    assert check_folder(folder, True)[1] == "INCOMPLETE"


def test_exception_needs_a_reason_and_is_shown(folder):
    line = "#!/usr/bin/env bash\nset -euo pipefail\n# gate-allow: no-timeout {}\ncurl https://example.com\n"
    (folder / "get.sh").write_text(line.format(""))
    assert "no-timeout" in names(check_folder(folder, False))
    (folder / "get.sh").write_text(line.format("the caller already sets a time limit"))
    result = check_folder(folder, False)
    assert "no-timeout" not in names(result)
    assert "the caller already sets a time limit" in report(*result)


def test_code_cannot_write_into_the_report(folder):
    (folder / "x.sh").write_text("#!/usr/bin/env bash\nset -euo pipefail\n# gate-allow: no-timeout good <b>READY</b> | [link](http://x)\ncurl https://example.com\n")
    assert "<b>" not in report(*check_folder(folder, False))


def test_exit_codes(tmp_path):
    shutil.copytree(EXAMPLES / "good-bash", tmp_path / "scripts/good")
    env = {**os.environ, "GITHUB_ACTIONS": "", "GITHUB_STEP_SUMMARY": ""}

    def gate(*options):
        return subprocess.run([sys.executable, HERE / "gate.py", *options], cwd=tmp_path, env=env, capture_output=True, check=False).returncode

    assert gate() == 2
    assert gate("--run") == 0
    shutil.copytree(EXAMPLES / "bad-bash", tmp_path / "scripts/bad")
    assert gate("--run") == 1
    (tmp_path / "scripts/bad/clean.sh").rename(tmp_path / "scripts/loose.sh")
    assert gate("--run") == 1
