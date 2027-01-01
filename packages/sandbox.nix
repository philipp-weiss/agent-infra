{
  pkgs,
  hosts,
  publisher ? null,
}:
let
  profiles = builtins.mapAttrs (
    _: host:
    let
      cfg = host.config.agentSandbox;
    in
    {
      platform = host.pkgs.stdenv.hostPlatform.system;
      herdr = cfg.herdr.enable;
      pi = cfg.pi.enable;
      subagents = cfg.pi.herdrSubagents.enable;
      ssh = cfg.ssh.enable;
      headscale = cfg.headscale.enable or false;
    }
  ) hosts;
  inventory = pkgs.writeText "sandbox-profiles.json" (builtins.toJSON profiles);
in
pkgs.writeShellApplication {
  name = "sandbox";
  runtimeInputs = [ pkgs.jq ];
  text = ''
    ${pkgs.lib.optionalString (publisher != null) ''
      if [[ $# == 1 && $1 == list ]]; then
        exec ${publisher}/bin/sandbox-image --list-projects
      elif [[ $# == 2 && ( $1 == status || $1 == destroy || $1 == ssh-info ) ]]; then
        exec ${publisher}/bin/sandbox-image "--$1-project=$2"
      elif [[ $# == 4 && $1 == create && $3 == --from ]]; then
        exec ${publisher}/bin/sandbox-image --create-project="$2" --from="$4"
      elif [[ $# == 1 && $1 == profiles ]]; then
        set -- list
      fi
    ''}
    case "$*" in
      ""|help|--help|-h)
        ${
          if publisher == null then
            ''
              echo "sandbox list                    List configured sandbox profiles"
            ''
          else
            ''
              echo "sandbox profiles                List configured sandbox profiles"
              echo "sudo sandbox list               List recorded projects"
              echo "sudo sandbox ssh-info NAME      Export verified host key and address"
              echo "sudo sandbox status NAME        Check VM, firewall and Headscale membership"
              echo "sudo sandbox destroy NAME       Permanently delete project after confirmation"
              echo "sudo sandbox create NAME --from JOB    Retain one billable project VM"
            ''
        }
        echo "sandbox plan NAME [PROFILE]     Preview a new sandbox locally"
        exit 0 ;;
    esac
    if [[ $1 == list && $# == 1 ]]; then
      jq -r 'keys[]' ${inventory}
    elif [[ $1 == plan && ( $# == 2 || $# == 3 ) ]]; then
      name=$2
      profile=''${3:-sandbox-01}
      if [[ ! $name =~ ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
        echo "Use a lowercase hostname starting with a letter (max 63 characters)." >&2
        exit 2
      fi
      jq -e --arg name "$name" --arg profile "$profile" '
        if has($name) or $name == "control-01" then error("Name already configured")
        elif has($profile) | not then error("Unknown sandbox profile")
        else {name: $name, profile: $profile, settings: .[$profile], previewOnly: true}
        end' ${inventory}
    else
      echo "Invalid command. Run sandbox --help." >&2
      exit 2
    fi
  '';
}
