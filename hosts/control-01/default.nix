{ lib, ... }:
let
  domain = "headscale.pweiss.org";
in
{
  imports = [
    ../../modules/hetzner.nix
    (import ../../modules/ssh-policy.nix [ "admin" ])
  ];
  controlManagement = {
    enable = lib.mkDefault false;
    workstationPublicKey = lib.trim (builtins.readFile ./workstation-wireguard.pub);
    rekeyFile = ../../secrets/control-wireguard.age;
  };
  users.users.admin = {
    isNormalUser = true;
    homeMode = "0700";
    openssh.authorizedKeys.keys = [
      (lib.trim (builtins.readFile ./admin.pub))
      (lib.trim (builtins.readFile ./admin-pq.pub))
    ];
  };
  services.openssh.settings.AllowUsers = [ "admin" ];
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
  services.caddy = {
    enable = true;
    virtualHosts.${domain}.extraConfig = ''
      reverse_proxy 127.0.0.1:8080
    '';
  };
  warnings = [
    "control-01 is for evaluation only. Configure DNS and administrative access before installation."
  ];
}
