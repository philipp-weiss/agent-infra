{ lib, ... }:
let
  domain = "headscale.pweiss.org";
in
{
  imports = [
    ../../modules/hetzner.nix
    (import ../../modules/ssh-policy.nix [ "admin" ])
  ];
  age.rekey.hostPubkey = lib.trim (builtins.readFile ./host-age.pub);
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
  services.caddy = {
    enable = true;
    virtualHosts.${domain}.extraConfig = ''
      reverse_proxy 127.0.0.1:8080
    '';
  };
}
