{ pkgs, ... }:
{
  imports = [ ./sandbox-platform.nix ];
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

  agentSandbox = {
    enable = true;
    herdr.enable = true;
    pi.enable = true;
    pi.herdrSubagents.enable = true;
  };
}
