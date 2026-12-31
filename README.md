# Code gate

Checks scripts before a person reviews them, also when AI wrote them. For Python, Bash, Terraform and Ansible.

**Use it only for your own code with invented data.** Never put customer or company code in a personal repository, not even a private one.

## Add a script

Copy the folder from `examples/` for your language, for example `examples/good-python`, to `scripts/my-script`. Then change it:

```text
scripts/my-script/
  RULES.md            1. what it must do   2. what it must never do
  README.md           the exact command to run it
  cleanup.py          the code
  requirements.txt    only if it needs packages, with exact versions
  tests/test_rules.py one test for each rule, with rule_1, rule_2 ... in the name
```

**Write RULES.md and decide the test results yourself, before you read the code.** The gate cannot know what the customer wants. If AI writes the rules, the tests and the code, they can all share the same mistake.

## What happens

Make a branch, upload the folder and open a pull request. After some minutes, open the check called **gate** and read its summary.

| Result | Meaning | Do this |
|---|---|---|
| STOP | It may be dangerous. The tests were not run | Fix it. The report has a text to copy to your AI |
| FIX | Something is wrong or missing | The same |
| INCOMPLETE | Something was not checked. This is not a pass | Repair the tool, or check that part by hand |
| READY FOR REVIEW | No serious problem was found | **Now read it yourself**, and try it on a test system |

## The gates

| Gate | Checks | Tools |
|---|---|---|
| 1 Complete | Rules, README, and a test for each rule | Own check |
| 2 Secrets | Passwords and keys. Asks about private addresses and emails | gitleaks, own check |
| 3 Form | Syntax, common mistakes, options that do not exist | ruff, ShellCheck, terraform validate, ansible-lint |
| 4 Security | Unsafe code, invented packages, packages with known problems | ruff, pip-audit, Checkov, pypi.org |
| 5 Your tests | Runs your tests on a copy, with a time limit and without the passwords of the computer | pytest, terraform test |
| 6 Good tests | Breaks the code in small ways, up to 30, and sees if your tests notice | Own check |
| 7 Dangerous | Deletes with no limit or dry run, no timeout, certificate check off, all servers together | Own check |

Only serious problems stop the gate. The others are advice.

**An exception** needs a reason of three words or more, on the line or the line above. The report shows it: `# gate-allow: no-timeout the caller already sets a limit`. It does not work for passwords, missing tests or failed tests.

## Set it up on GitHub, once

1. Create an empty **public** repository. On a free account, blocking a merge works only in public repositories.
2. In this folder, run:

```bash
git init -b main
git add .
git status        # look: is there anything that must not be public?
git commit -m "Add code gate"
git remote add origin https://github.com/YOUR-NAME/YOUR-REPOSITORY.git
git push -u origin main
```

3. Open **Actions**. Both jobs, `gate` and `self-test`, should be green.
4. Open **Settings > Rules > Rulesets > New branch ruleset**. Choose the default branch, set it to active, and turn on **Require a pull request before merging** and **Require status checks to pass**. Add `gate` and `self-test`.
5. Try it: copy `examples/bad-bash` to `scripts/try-me` in a branch and open a pull request. It must be **red**. Then close it.

`.github` is a hidden folder. On a Mac, press Cmd+Shift+. in Finder to see it. Upload with `git`, because dragging files into the website can miss it.

## On your computer

```bash
python3 -m venv ~/gate-venv && source ~/gate-venv/bin/activate      # Python 3.13 or newer
pip install -r requirements.txt
brew install gitleaks checkov hashicorp/tap/terraform
python gate.py scripts/my-script            # reads the code and does not run it
python gate.py --run scripts/my-script      # also runs the tests. Read the code first
python -m pytest -q test_gate.py            # tests the gate itself
```

Without `--run`, the best result is INCOMPLETE. **`--run` executes the code and is not a sandbox.** Use GitHub for code you have not read.

## What it cannot do

- It cannot say that the rules are right, or that the code is correct.
- Gate 7 looks for words and patterns. It finds common mistakes, not all of them, and sometimes it is wrong.
- It never touches a real Nutanix system. A mock does not prove rights, network, images or versions.
- It does not check speed, screens, or how the code works with other systems.
- It checks only folders inside `scripts/`.

## Keep it healthy

Every three months: update the versions in `requirements.txt`, `install-tools.sh` and the workflow, in a pull request. `self-test` shows if the gate still works. When a real mistake gets through, add it as a new example first, and then a new check.

GitLab: `gate.py` is the same. Only the workflow file must be written again.
