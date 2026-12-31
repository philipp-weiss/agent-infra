mock_provider "hcloud" {
  mock_data "hcloud_ssh_key" {
    defaults = { public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC38K0+L+LOKnWu/8ERlmwpHkdQxDm1YPLbCdkO4MpBj" }
  }
  mock_resource "hcloud_firewall" {
    defaults = { id = "456" }
  }
}

run "controller" {
  command = plan

  assert {
    condition = (
      hcloud_server.control.location == "fsn1" &&
      hcloud_server.control.server_type == "cx23" &&
      hcloud_server.control.backups &&
      hcloud_server.control.delete_protection &&
      hcloud_server.control.rebuild_protection &&
      one(hcloud_server.control.public_net).ipv4_enabled &&
      one(hcloud_server.control.ssh_keys) == "control-01-bootstrap"
    )
    error_message = "Check controller sizing, bootstrap key, networking and protection settings."
  }

  assert {
    condition = (
      one(hcloud_server.control.firewall_ids) == 456 &&
      length(hcloud_firewall.control.rule) == 3 &&
      toset([for r in hcloud_firewall.control.rule : "${r.direction}/${r.protocol}/${r.port}"]) ==
      toset(["in/tcp/80", "in/tcp/443", "in/udp/51820"])
    )
    error_message = "Attach one firewall permitting only HTTP, HTTPS and management WireGuard."
  }
}

run "reject_wrong_bootstrap_key" {
  command = plan
  override_data {
    target = data.hcloud_ssh_key.bootstrap
    values = { public_key = "different-key" }
  }
  expect_failures = [data.hcloud_ssh_key.bootstrap]
}
