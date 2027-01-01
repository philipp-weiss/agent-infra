{ config, lib, ... }:
let
  cfg = config.agentSandbox.ssh;
  project =
    (config.agentEnrollment.role or "disabled") == "client" && config.services.tailscale.enable;
  keys =
    role:
    lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[^[:space:]]+ +[A-Za-z0-9+/=]+( +.*)?");
      default = [ ];
      description = "Plain SSH public keys for the ${role} account.";
    };
in
{
  imports = [
    (import ./ssh-policy.nix [
      "admin"
      "dev"
    ])
  ];
  options.agentSandbox.ssh = {
    enable = lib.mkEnableOption "SSH access to admin and dev over the agent tailnet";
    workstationIPv4 = lib.mkOption {
      type = lib.types.addCheck lib.types.str (
        ip:
        let
          parts = lib.splitString "." ip;
        in
        builtins.length parts == 4
        && builtins.head parts == "100"
        && builtins.all (n: builtins.match "(0|[1-9][0-9]{0,2})" n != null && lib.toInt n <= 255) parts
        && lib.toInt (builtins.elemAt parts 1) >= 64
        && lib.toInt (builtins.elemAt parts 1) <= 127
      );
      description = "Headscale IPv4 address of the trusted workstation.";
    };
    adminKeys = keys "admin";
    devKeys = keys "dev";
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion =
          config.agentSandbox.enable
          && (config.agentSandbox.headscale.enable || project)
          && cfg.adminKeys != [ ]
          && cfg.devKeys != [ ];
        message = "Sandbox SSH requires the sandbox, Headscale and keys for both accounts.";
      }
    ];

    users.users.admin.openssh.authorizedKeys.keys = cfg.adminKeys;
    users.users.dev.openssh.authorizedKeys.keys = cfg.devKeys;

    # Require successful enrollment and role verification before accepting logins.
    systemd.services.sshd = lib.mkIf (!project) {
      requires = [ "sandbox-enroll.service" ];
      after = [ "sandbox-enroll.service" ];
    };

    services.openssh = {
      enable = true;
      settings.AllowUsers = [
        "admin@${cfg.workstationIPv4}"
        "dev"
      ];
    };

    networking.firewall = {
      enable = true;
      interfaces.tailscale0.allowedTCPPorts = config.services.openssh.ports;
    };
  };
}
