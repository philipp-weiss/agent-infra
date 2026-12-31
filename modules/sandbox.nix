{ unstable, pi-herdr-subagents }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.agentSandbox;
  tools = unstable.legacyPackages.${pkgs.stdenv.hostPlatform.system};
  supervisor = pkgs.writeShellScriptBin "pi" ''
    exec ${lib.getExe tools.pi-coding-agent} --extension ${pi-herdr-subagents}/src/index.ts "$@"
  '';
in
{
  imports = [ ./ssh.nix ];

  options.agentSandbox = {
    enable = lib.mkEnableOption "a project workspace for coding agents";
    herdr.enable = lib.mkEnableOption "Herdr for the dev account";
    pi.herdrSubagents.enable = lib.mkEnableOption "oddlama Pi subagents in Herdr Core";
    pi.enable = lib.mkEnableOption "Pi for the dev account";
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.pi.herdrSubagents.enable -> cfg.pi.enable && cfg.herdr.enable;
        message = "Pi Herdr subagents require Pi and Herdr.";
      }
    ];
    users.users.admin = {
      isNormalUser = true;
      homeMode = "0700";
      extraGroups = [ "wheel" ];
    };

    # Key-only administration without changing sudo policy for other wheel users.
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

    users.users.dev = {
      isNormalUser = true;
      home = "/home/dev";
      homeMode = "0700";
      group = "dev";
      packages = [
        pkgs.git
      ]
      ++ lib.optional cfg.herdr.enable tools.herdr
      ++ lib.optional cfg.pi.enable (
        if cfg.pi.herdrSubagents.enable then supervisor else tools.pi-coding-agent
      )
      ++ lib.optional cfg.pi.herdrSubagents.enable tools.herdr-core;
    };
    users.groups.dev = { };

    systemd.tmpfiles.rules = [
      "d /home/dev/workspace 0700 dev dev -"
    ];
  };
}
