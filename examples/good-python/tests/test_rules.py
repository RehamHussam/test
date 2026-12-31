import json
import pathlib
import sys

import pytest

sys.path.append(str(pathlib.Path(__file__).parent.parent))
from cleanup import clean, vms_to_delete  # noqa: E402

TODAY = "2027-01-10"


def vm(number=1, **changes):
    base = {
        "id": f"vm-{number}",
        "managed_by": "cleanup-bot",
        "environment": "dev",
        "expires": "2027-01-01",
    }
    return {**base, **changes}


def picked(*vms, limit=5):
    return vms_to_delete(list(vms), TODAY, limit)


def test_normal_case():
    assert picked(vm()) == ["vm-1"]


def test_rule_1_only_our_vms():
    assert picked(vm(managed_by="someone")) == []


def test_rule_2_today_is_not_expired():
    assert picked(vm(expires=TODAY)) == []


@pytest.mark.parametrize("name", ["prod", "Prod", "PROD", " prod "])
def test_rule_3_never_production(name):
    assert picked(vm(environment=name)) == []


@pytest.mark.parametrize("value", [None, ""])
@pytest.mark.parametrize("field", ["managed_by", "environment", "expires"])
def test_rule_4_unknown_means_keep(field, value):
    assert picked(vm(**{field: value})) == []
    missing = vm()
    del missing[field]
    assert picked(missing) == []


def test_rule_5_limit():
    assert len(picked(*[vm(n) for n in range(5)])) == 5
    with pytest.raises(ValueError):
        picked(*[vm(n) for n in range(6)])


def test_rule_6_dry_run_changes_nothing(tmp_path):
    file = tmp_path / "vms.json"
    file.write_text(json.dumps([vm(1), vm(2, environment="prod")]))
    before = file.read_text()
    assert clean(file, TODAY, 5, apply=False) == ["vm-1"]
    assert file.read_text() == before
    clean(file, TODAY, 5, apply=True)
    assert [x["id"] for x in json.loads(file.read_text())] == ["vm-2"]
