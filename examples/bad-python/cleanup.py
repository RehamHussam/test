import requests
import subprocess


def delete_vms(vms, today, found=[]):
    for vm in vms:
        if vm.get("managed_by", "cleanup-bot") != "cleanup-bot":
            continue
        if vm.get("expires", "") <= today:
            found.append(vm["id"])
    for vm_id in found:
        try:
            requests.delete(f"https://pc.example.com/vms/{vm_id}", verify=False)
            subprocess.run(f"echo {vm_id} >> deleted.log", shell=True)
        except:  # noqa: E722
            pass
    return found[:5]
