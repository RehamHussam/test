terraform {
  required_version = ">= 1.11"
  required_providers {
    nutanix = {
      source  = "nutanix/nutanix"
      version = "~> 2.5"
    }
  }
}

provider "nutanix" {
  endpoint = var.pc_endpoint
  username = var.pc_username
  password = var.pc_password
  port     = 9440
  insecure = false
}

variable "pc_endpoint" { type = string }
variable "pc_username" { type = string }
variable "pc_password" {
  type      = string
  sensitive = true
}
variable "cluster_ext_id" { type = string }
variable "subnet_ext_id" { type = string }
variable "image_ext_id" { type = string }

variable "vms" {
  description = "VMs to build, keyed by name"
  type = map(object({
    cpu    = number
    mem_gb = number
  }))

  validation {
    condition     = alltrue([for v in var.vms : v.cpu >= 1 && v.cpu <= 16])
    error_message = "Each VM needs between 1 and 16 vCPUs."
  }
}

resource "nutanix_category_v2" "env" {
  key         = "Environment-TF"
  value       = "Dev"
  description = "Managed by Terraform"
}

resource "nutanix_virtual_machine_v2" "vm" {
  for_each = var.vms

  name                 = each.key
  description          = "Managed by Terraform"
  num_sockets          = each.value.cpu
  num_cores_per_socket = 1
  memory_size_bytes    = each.value.mem_gb * pow(1024, 3)

  cluster {
    ext_id = var.cluster_ext_id
  }

  categories {
    ext_id = nutanix_category_v2.env.id
  }

  disks {
    disk_address {
      bus_type = "SCSI"
      index    = 0
    }
    backing_info {
      vm_disk {
        disk_size_bytes = 40 * pow(1024, 3)
        data_source {
          reference {
            image_reference {
              image_ext_id = var.image_ext_id
            }
          }
        }
      }
    }
  }

  nics {
    nic_network_info {
      virtual_ethernet_nic_network_info {
        nic_type  = "NORMAL_NIC"
        vlan_mode = "ACCESS"
        subnet {
          ext_id = var.subnet_ext_id
        }
      }
    }
  }

  power_state = "ON"
}

output "vm_ids" {
  value = { for name, vm in nutanix_virtual_machine_v2.vm : name => vm.id }
}
