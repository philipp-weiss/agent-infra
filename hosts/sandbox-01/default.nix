{ lib, ... }:
{
  imports = [ ../../modules/sandbox-platform.nix ];
  networking.hostName = "sandbox-01";
  agentSandbox = {
    enable = true;
    ssh = {
      adminKeys = [
        (lib.trim (builtins.readFile ./admin.pub))
        (lib.trim (builtins.readFile ./admin-pq.pub))
      ];
      devKeys = [
        (lib.trim (builtins.readFile ./workstation.pub))
        (lib.trim (builtins.readFile ./dev-pq.pub))
      ];
    };
    herdr.enable = true;
    pi.enable = true;
    pi.herdrSubagents.enable = true;
  };
  warnings = [
    # Replaced when the dedicated tunnel and authorized keys are enrolled.
    "sandbox-01 is for evaluation only. No remote login is configured. Do not install yet."
  ];

}
