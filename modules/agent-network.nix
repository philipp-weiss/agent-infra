{
  config,
  lib,
  pkgs,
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
    };
    # Keep the decrypted key out of argv and skip enrollment after a restart.
    systemd.services.sandbox-enroll = {
      description = "Enroll this sandbox with Headscale";
      after = [
        "tailscaled.service"
        "network-online.target"
      ];
      wants = [ "network-online.target" ];
      requires = [ "tailscaled.service" ];
      wantedBy = [ "multi-user.target" ];
      path = [
        config.services.tailscale.package
        pkgs.jq
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        TimeoutStartSec = "90s";
      };
      enableStrictShellChecks = true;
      script = ''
        set -euo pipefail
        while true; do
          state=$(tailscale status --json --peers=false | jq -er .BackendState)
          case "$state" in
            NoState|Starting) sleep 1 ;;
            NeedsLogin|Running) break ;;
            *) echo "Unexpected Tailscale state: $state" >&2; exit 1 ;;
          esac
        done
        if [[ $state == NeedsLogin ]]; then
          tailscale up --auth-key=file:${config.age.secrets.headscale-enrollment.path} \
            --login-server=${lib.escapeShellArg cfg.serverURL} \
            --accept-dns=false --accept-routes=false --ssh=false
        fi
        tailscale wait --timeout=60s
        tailscale debug prefs | jq -e --arg server ${lib.escapeShellArg cfg.serverURL} \
          '.ControlURL == $server and .RouteAll == false and .CorpDNS == false and .RunSSH == false' >/dev/null
        tailscale status --json --peers=false | jq -e '.Self.Tags == ["tag:sandbox"]' >/dev/null
      '';
    };
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 0;
      "net.ipv6.conf.all.forwarding" = 0;
    };
  };
}
