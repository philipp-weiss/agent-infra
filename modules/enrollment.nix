{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.agentEnrollment;
  controller = cfg.role == "controller";
  cert = if cfg.certificate == null then "" else "${cfg.certificate}";
  gate = "${pkgs.python3}/bin/python3 -I -B ${../infra/enrollment/gate.py}";
  common = {
    Type = "oneshot";
    TimeoutStartSec = "330s";
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    UMask = "0077";
    RestrictAddressFamilies = [
      "AF_INET"
      "AF_UNIX"
    ];
    CapabilityBoundingSet = [ ];
  };
in
{
  options.agentEnrollment = {
    role = lib.mkOption {
      type = lib.types.enum [
        "disabled"
        "controller"
        "client"
      ];
      default = "disabled";
    };
    certificate = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Public enrollment TLS certificate with IP SAN 10.247.93.2.";
    };
  };
  config = lib.mkIf (cfg.role != "disabled") {
    assertions = [
      {
        assertion =
          !controller
          || (
            config.networking.firewall.enable
            && config.networking.firewall.backend == "iptables"
            && config.networking.enableIPv6
          );
        message = "The enrollment gate requires the dual-stack NixOS iptables firewall.";
      }
      {
        assertion = cfg.certificate != null;
        message = "Pin the public enrollment certificate.";
      }
      {
        assertion = controller == (config.networking.hostName == "control-01");
        message = "Only control-01 may collect sandbox identities.";
      }
    ];
    systemd.tmpfiles.rules = lib.mkIf controller [ "f /run/xtables.lock 0600 root root -" ];
    # Reserve the controller's secondary NIC before the clone is attached.
    networking.firewall.extraCommands = lib.mkIf controller ''
      ip46tables -I nixos-fw -i enp7s0 -j DROP
      iptables -I nixos-fw -i enp7s0 -p udp --sport 67 --dport 68 -j ACCEPT
    '';
    systemd.services.sandbox-gate = lib.mkIf controller {
      description = "Verify the temporary private link and scope sandbox enrollment";
      requires = [ "firewall.service" ];
      wants = [ "network-online.target" ];
      after = [
        "firewall.service"
        "network-online.target"
      ];
      path = [
        pkgs.curl
        pkgs.iproute2
        config.networking.firewall.package
        pkgs.systemd
      ];
      serviceConfig = common // {
        ExecStart = "${gate} enroll";
        ExecStopPost = "${gate} close";
        StateDirectory = "sandbox-gate";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "sandbox-bootstrap";
        RuntimeDirectoryMode = "0700";
        LoadCredential = [
          "request:/run/sandbox-enrollment/request.json"
          "token:/run/agenix/enrollment-inventory"
        ];
        CapabilityBoundingSet = [
          "CAP_NET_ADMIN"
          "CAP_NET_RAW"
        ];
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
          "AF_NETLINK"
        ];
        ReadWritePaths = [ "/run/xtables.lock" ];
      };
    };
    systemd.services.sandbox-bootstrap = {
      description = "Prove sandbox identities on the temporary enrollment network";
      startLimitIntervalSec = 600;
      startLimitBurst = 20;
      path = [
        pkgs.age
        pkgs.openssh
        pkgs.iproute2
        pkgs.curl
      ]
      ++ lib.optional (!controller) pkgs.tailscale;
      after = [ "network-online.target" ] ++ lib.optional (!controller) "sandbox-identity.service";
      requires = lib.optional (!controller) "sandbox-identity.service";
      wants = [ "network-online.target" ];
      wantedBy = lib.optional (!controller) "multi-user.target";
      serviceConfig =
        common
        // {
          ExecStart = "${pkgs.python3}/bin/python3 -I -B ${../infra/enrollment/handshake.py} ${cfg.role} ${cert}";
        }
        // lib.optionalAttrs controller {
          DynamicUser = true;
          StateDirectory = "sandbox-bootstrap";
          StateDirectoryMode = "0700";
          LoadCredential = [
            "pending:/run/sandbox-bootstrap/pending.json"
            "certificate:${cert}"
            "key:/run/agenix/enrollment-tls"
          ];
        }
        // lib.optionalAttrs (!controller) {
          RestrictAddressFamilies = common.RestrictAddressFamilies ++ [ "AF_NETLINK" ];
          RuntimeDirectory = "sandbox-client";
          RuntimeDirectoryMode = "0700";
          StateDirectory = "sandbox-client";
          StateDirectoryMode = "0700";
          Type = "simple";
          Restart = "on-failure";
          RestartSec = "10s";
        };
    };
  };
}
