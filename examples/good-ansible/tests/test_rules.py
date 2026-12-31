import pathlib
import subprocess

PLAYBOOK = pathlib.Path(__file__).parent.parent / "site.yml"


def play(tmp_path, *extra):
    inventory = tmp_path / "inventory"
    inventory.write_text("[web]\nweb01 ansible_connection=local ansible_python_interpreter=auto_silent\n")
    command = ["ansible-playbook", "-i", inventory, PLAYBOOK, "-e", f"settings_file={tmp_path}/app.conf"]
    return subprocess.run([*command, *extra], capture_output=True, text=True, check=False)


def test_rules_1_and_2(tmp_path):
    """rule_1 writes the setting, rule_2 changes nothing the second time."""
    first = play(tmp_path, "-e", "target=web")
    assert first.returncode == 0, first.stdout
    assert (tmp_path / "app.conf").read_text() == "log_level=info\n"
    assert "changed=0" in play(tmp_path, "-e", "target=web").stdout


def test_rule_3_limit(tmp_path):
    result = play(tmp_path, "-e", "target=web", "-e", "max_hosts=0")
    assert result.returncode != 0
    assert not (tmp_path / "app.conf").exists()


def test_rule_4_no_target(tmp_path):
    assert play(tmp_path).returncode == 0
    assert not (tmp_path / "app.conf").exists()
