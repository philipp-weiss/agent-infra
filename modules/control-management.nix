{ config, lib, ... }:
let
  cfg = config.controlManagement;
in
{
  options.controlManagement = {
    enable = lib.mkEnableOption "point-to-point WireGuard access to the controller";
    workstationPublicKey = lib.mkOption {
      type = lib.types.strMatching "[A-Za-z0-9+/]{43}=";
      description = "Public WireGuard key dedicated to the management workstation.";
    };
    rekeyFile = lib.mkOption {
      type = lib.types.path;
      description = "Encrypted WireGuard private key for the controller.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.hasPrefix "age1pq1" config.age.rekey.hostPubkey;
        message = "Supply the verified post-quantum age recipient for control-01.";
      }
    ];
    age.identityPaths = [ "/var/lib/agenix/host.agekey" ];
    age.secrets.control-wireguard = {
      inherit (cfg) rekeyFile;
      mode = "0400";
    };

    networking.wireguard.interfaces.wg-admin = {
      ips = [ "10.77.0.1/32" ];
      listenPort = 51820;
      mtu = 1280;
      privateKeyFile = config.age.secrets.control-wireguard.path;
      peers = [
        {
          publicKey = cfg.workstationPublicKey;
          allowedIPs = [ "10.77.0.2/32" ];
        }
      ];
    };
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 0;
      "net.ipv6.conf.all.forwarding" = 0;
    };
    networking.firewall = {
      allowedUDPPorts = [ 51820 ];
      interfaces.wg-admin.allowedTCPPorts = [ 22 ];
    };
    services.openssh = {
      enable = true;
      settings.AllowUsers = [ "admin@10.77.0.2" ];
    };
  };
}
