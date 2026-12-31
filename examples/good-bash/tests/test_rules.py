import os
import pathlib
import subprocess

SCRIPT = pathlib.Path(__file__).parent.parent / "healthcheck.sh"
# This false curl fails for every address that has "down" in it. No network is used.
FAKE_CURL = '#!/bin/sh\ncase "$*" in *down*) exit 7 ;; esac\n'


def check(tmp_path, *lines):
    curl = tmp_path / "curl"
    curl.write_text(FAKE_CURL)
    curl.chmod(0o755)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("\n".join(lines))
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    return subprocess.run(["bash", SCRIPT, hosts], env=env, capture_output=True, text=True, check=False)


def test_rule_1_all_good(tmp_path):
    result = check(tmp_path, "web01", "web02")
    assert result.returncode == 0
    assert result.stdout.count("OK") == 2


def test_rule_2_one_down(tmp_path):
    result = check(tmp_path, "down01", "web02")
    assert result.returncode == 1
    assert "FAIL  down01" in result.stdout
    assert "OK    web02" in result.stdout
    assert "Failed hosts: 1" in result.stdout


def test_rule_3_skips_comments(tmp_path):
    result = check(tmp_path, "# down", "", "web01")
    assert result.returncode == 0
    assert result.stdout.count("OK") == 1


def test_rule_4_needs_a_file():
    result = subprocess.run(["bash", SCRIPT], capture_output=True, text=True, check=False)
    assert result.returncode == 2
    assert "Usage" in result.stderr
