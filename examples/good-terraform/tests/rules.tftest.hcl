mock_provider "nutanix" {}

variables {
  pc_endpoint    = "pc.example.com"
  pc_username    = "svc-terraform"
  pc_password    = "test"
  cluster_ext_id = "00000000-0000-0000-0000-000000000001"
  subnet_ext_id  = "00000000-0000-0000-0000-000000000002"
  image_ext_id   = "00000000-0000-0000-0000-000000000003"
}

run "rule_1_builds_each_vm" {
  command = apply

  variables {
    vms = {
      web01 = { cpu = 1, mem_gb = 4 }
      db01  = { cpu = 16, mem_gb = 16 }
    }
  }

  assert {
    condition     = length(nutanix_virtual_machine_v2.vm) == 2
    error_message = "Expected two VMs."
  }

  assert {
    condition     = nutanix_virtual_machine_v2.vm["web01"].memory_size_bytes == 4294967296
    error_message = "web01 should have 4 GiB."
  }
}

run "rule_2_refuses_too_large" {
  command = plan

  variables {
    vms = { big01 = { cpu = 17, mem_gb = 4 } }
  }

  expect_failures = [var.vms]
}

run "rule_2_refuses_zero" {
  command = plan

  variables {
    vms = { none01 = { cpu = 0, mem_gb = 4 } }
  }

  expect_failures = [var.vms]
}
