terraform {
  required_providers {
    nutanix = {
      source  = "nutanix/nutanix"
      version = "~> 2.5"
    }
  }
}

provider "nutanix" {
  endpoint = "pc.example.com"
  insecure = true
}

resource "nutanix_category_v2" "env" {
  key = "Environment"
  value       = "Dev"
  auto_protect = true

  provisioner "local-exec" {
    command = "echo done"
  }
}
