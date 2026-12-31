{
  config,
  lib,
  pkgs,
  ...
}:
let
  domain = "headscale.pweiss.org";
  hs = config.services.headscale;
  headscaleUsers = [ "philipp" ];
in
{
  imports = [
    ../../modules/hetzner.nix
    (import ../../modules/ssh-policy.nix [ "admin" ])
  ];
  age.rekey.hostPubkey = lib.trim (builtins.readFile ./host-age.pub);
  # Bootstrap without a publishing credential. Only the controller receives it.
  age.secrets.image-publisher-token =
    lib.mkIf (builtins.pathExists ../../secrets/image-publisher-token.age)
      {
        rekeyFile = ../../secrets/image-publisher-token.age;
        owner = "root";
        mode = "0400";
      };
  controlManagement = {
    enable = true;
    workstationPublicKey = lib.trim (builtins.readFile ./workstation-wireguard.pub);
    rekeyFile = ../../secrets/control-wireguard.age;
  };
  users.users.admin = {
    isNormalUser = true;
    homeMode = "0700";
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keys = [
      (lib.trim (builtins.readFile ./admin.pub))
      (lib.trim (builtins.readFile ./admin-pq.pub))
    ];
  };
  security.sudo.extraRules = [
    {
      users = [ "admin" ];
      commands = [
        {
          command = "ALL";
          options = [ "NOPASSWD" ];
        }
      ];
    }
  ];
  networking.hostName = "control-01";
  networking.firewall.allowedTCPPorts = [
    80
    443
  ];
  services.headscale = {
    enable = true;
    address = "127.0.0.1";
    port = 8080;
    settings = {
      server_url = "https://${domain}";
      dns.base_domain = "agents.internal";
      dns.override_local_dns = false;
      policy.path = ./policy.json;
    };
  };
  # Ensure local accounts exist without deleting users or changing device ownership.
  systemd.services.headscale-users = {
    description = "Ensure declared Headscale users exist";
    wantedBy = [ "multi-user.target" ];
    requires = [ "headscale.service" ];
    after = [ "headscale.service" ];
    partOf = [ "headscale.service" ];
    path = [
      hs.package
      pkgs.jq
    ];
    serviceConfig = {
      Type = "oneshot";
      User = hs.user;
      Group = hs.group;
      RemainAfterExit = true;
      Restart = "on-failure";
      RestartSec = "5s";
    };
    startLimitIntervalSec = 120;
    startLimitBurst = 6;
    script = ''
      set -euo pipefail
      users=$(headscale users list --output json)
      for name in ${lib.escapeShellArgs headscaleUsers}; do
        count=$(jq -er --arg name "$name" '[(. // [])[] | select(.name == $name)] | length' <<< "$users")
        if [[ $count == 0 ]]; then
          headscale users create "$name"
        fi
      done
    '';
  };
  services.caddy = {
    enable = true;
    virtualHosts.${domain}.extraConfig = ''
      reverse_proxy 127.0.0.1:8080
    '';
  };
}
