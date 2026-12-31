{
  config,
  lib,
  ...
}:
let
  cfg = config.agentSandbox.headscale;
in
{
  options.agentSandbox.headscale = {
    enable = lib.mkEnableOption "sandbox enrollment with a dedicated Headscale server";
    serverURL = lib.mkOption { type = lib.types.strMatching "https://[a-zA-Z0-9.-]+"; };
    rekeyFile = lib.mkOption {
      type = lib.types.path;
      description = "Encrypted single-use sandbox enrollment key.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.agentSandbox.enable && lib.hasPrefix "age1pq1" config.age.rekey.hostPubkey;
        message = "Enable the sandbox and supply the verified native post-quantum age host recipient.";
      }
    ];
    age.identityPaths = [ "/var/lib/agenix/host.agekey" ];
    age.secrets.headscale-enrollment = {
      inherit (cfg) rekeyFile;
      owner = "root";
      mode = "0400";
    };
    services.tailscale = {
      enable = true;
      openFirewall = false;
      authKeyFile = config.age.secrets.headscale-enrollment.path;
      extraUpFlags = [
        "--login-server=${cfg.serverURL}"
        "--accept-routes=false"
        "--ssh=false"
      ];
    };
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 0;
      "net.ipv6.conf.all.forwarding" = 0;
    };
  };
}
