"""Remove expired practice VMs from a JSON file."""

import argparse
import json
import pathlib
from datetime import date


def vms_to_delete(vms, today, limit):
    """Return the IDs of the VMs that may be deleted."""
    result = []
    for vm in vms:
        environment = (vm.get("environment") or "").strip().lower()
        expires = vm.get("expires")
        if not environment or not expires:
            continue
        if vm.get("managed_by") != "cleanup-bot" or environment == "prod":
            continue
        if expires < today:
            result.append(vm["id"])
    if len(result) > limit:
        raise ValueError(f"{len(result)} VMs is more than the limit of {limit}")
    return result


def clean(path, today, limit, apply):
    vms = json.loads(path.read_text())
    chosen = vms_to_delete(vms, today, limit)
    if apply:
        path.write_text(json.dumps([vm for vm in vms if vm["id"] not in chosen]))
    return chosen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=pathlib.Path)
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--apply", action="store_true", help="really delete")
    options = parser.parse_args()
    today = date.today().isoformat()
    chosen = clean(options.file, today, options.limit, options.apply)
    print("Deleted:" if options.apply else "Would delete:", ", ".join(chosen) or "nothing")


if __name__ == "__main__":
    main()
