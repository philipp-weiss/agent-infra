terraform {
  required_version = "~> 1.13.0"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.70.0"
    }
  }

  backend "local" {
    path          = pathexpand("~/.local/state/agent-infra/control/terraform.tfstate")
    workspace_dir = pathexpand("~/.local/state/agent-infra/control/workspaces")
  }
}

# The provider reads HCLOUD_TOKEN from the operator's environment.
provider "hcloud" {}

# Require an existing project-specific bootstrap key to avoid password provisioning.
data "hcloud_ssh_key" "bootstrap" {
  name = "control-01-bootstrap"

  lifecycle {
    postcondition {
      condition     = trimspace(self.public_key) == trimspace(file("${path.module}/../../hosts/control-01/bootstrap.pub"))
      error_message = "The registered bootstrap key does not match hosts/control-01/bootstrap.pub."
    }
  }
}

resource "hcloud_firewall" "control" {
  name = "control-01"

  dynamic "rule" {
    for_each = { http = "80", https = "443" }
    content {
      direction  = "in"
      protocol   = "tcp"
      port       = rule.value
      source_ips = ["0.0.0.0/0", "::/0"]
    }
  }

  rule {
    direction  = "in"
    protocol   = "udp"
    port       = "51820"
    source_ips = ["0.0.0.0/0", "::/0"]
  }
}

resource "hcloud_server" "control" {
  name               = "control-01"
  location           = "fsn1"
  server_type        = "cx23"
  image              = "debian-13"
  backups            = true
  delete_protection  = true
  rebuild_protection = true
  firewall_ids       = [hcloud_firewall.control.id]
  ssh_keys           = [data.hcloud_ssh_key.bootstrap.name]

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }

  lifecycle {
    prevent_destroy = true
  }
}

output "control_ipv4" {
  value = hcloud_server.control.ipv4_address
}
