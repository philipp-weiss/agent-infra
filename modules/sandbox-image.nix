{
  pkgs,
  lib,
  config,
  ...
}:
{
  imports = [ ./sandbox-platform.nix ];
  agentEnrollment = {
    role = "client";
    certificate = ../hosts/control-01/enrollment.crt;
  };
  networking.hostName = "sandbox-base";

  systemd.services.sandbox-identity = {
    description = "Initialize per-clone hybrid age and SSH identities";
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${import ../packages/sandbox-identity.nix { inherit pkgs; }}/bin/sandbox-identity /";
    };
  };

  services.tailscale = {
    enable = true;
    openFirewall = false;
    extraDaemonFlags = [ "--no-logs-no-support" ];
  };
  boot.kernel.sysctl = {
    "net.ipv4.ip_forward" = 0;
    "net.ipv6.conf.all.forwarding" = 0;
  };
  systemd.services.sandbox-bootstrap = {
    requires = [ "tailscaled.service" ];
    after = [ "tailscaled.service" ];
    environment.PROJECT_TAILSCALE_SOCKET = "/run/tailscale/tailscaled.sock";
  };

  # No listener on fresh images or disposable clones. Require the exact
  # project node before binding the single overlay IPv4 address.
  services.openssh.generateHostKeys = false;
  systemd.paths.sshd = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = "/var/lib/sandbox-client/enrolled";
  };
  systemd.services.sshd = {
    wantedBy = lib.mkForce [ ];
    requires = [
      "sandbox-identity.service"
      "tailscaled.service"
      "firewall.service"
    ];
    after = [
      "sandbox-identity.service"
      "tailscaled.service"
      "firewall.service"
    ];
    unitConfig.ConditionPathExists = "/var/lib/sandbox-client/enrolled";
    serviceConfig.ExecStart = lib.mkForce (
      pkgs.writeShellScript "project-sshd" ''
        set -euo pipefail
        ts=${config.services.tailscale.package}/bin/tailscale
        jq=${pkgs.jq}/bin/jq
        "$ts" wait --timeout=45s
        "$ts" debug prefs | "$jq" -e '
          .ControlURL == "https://headscale.pweiss.org" and .RunSSH == false and
          .RouteAll == false and .CorpDNS == false' >/dev/null
        address=$("$ts" status --json --peers=false | "$jq" -er \
          --slurpfile enrolled /var/lib/sandbox-client/enrolled '
          select(.BackendState == "Running" and .Self.Tags == ["tag:sandbox"]
            and .Self.PublicKey == $enrolled[0].node_key
            and (.Self.TailscaleIPs | sort) == ($enrolled[0].ips | sort))
          | .Self.TailscaleIPs[] | select(startswith("100."))')
        [[ $address =~ ^100\.([0-9]+)\.[0-9]+\.[0-9]+$ ]]
        (( BASH_REMATCH[1] >= 64 && BASH_REMATCH[1] <= 127 ))
        ${pkgs.iproute2}/bin/ip -j -4 addr show dev tailscale0 | "$jq" -e --arg ip "$address" \
          'any(.[].addr_info[]; .local == $ip)' >/dev/null
        exec ${config.services.openssh.package}/bin/sshd -D -f /etc/ssh/sshd_config -o "ListenAddress=$address"
      ''
    );
  };

  agentSandbox = {
    ssh = {
      enable = true;
      workstationIPv4 = "100.64.0.1";
      adminKeys = map (path: lib.trim (builtins.readFile path)) [
        ../hosts/sandbox-01/admin.pub
        ../hosts/sandbox-01/admin-pq.pub
      ];
      devKeys = map (path: lib.trim (builtins.readFile path)) [
        ../hosts/sandbox-01/workstation.pub
        ../hosts/sandbox-01/dev-pq.pub
      ];
    };
    enable = true;
    herdr.enable = true;
    pi.enable = true;
    pi.herdrSubagents.enable = true;
  };
}
