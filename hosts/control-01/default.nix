{
  config,
  lib,
  pkgs,
  imagePublisher,
  ...
}:
let
  key = name: ./. + "/${name}.pub";
  previewKeys = map (name: lib.trim (builtins.readFile (key name))) (
    builtins.filter (name: builtins.pathExists (key name)) [
      "preview"
      "preview-pq"
    ]
  );
  approvalKeys = map (name: lib.trim (builtins.readFile (key name))) (
    builtins.filter (name: builtins.pathExists (key name)) [
      "approval"
      "approval-pq"
    ]
  );
  imageService = name: {
    Type = "oneshot";
    User = name;
    Group = "image-artifact";
    StateDirectory = name;
    StateDirectoryMode = "0750";
    ExecStart = "${imagePublisher}/bin/sandbox-image --${name}";
    TimeoutStartSec = "infinity";
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    CapabilityBoundingSet = "";
    UMask = "0077";
    # Only the publisher receives the systemd credential copy.
    InaccessiblePaths = [
      "-/run/agenix"
      "-/var/lib/agenix"
    ];
  };
  domain = "headscale.pweiss.org";
  hs = config.services.headscale;
  headscaleUsers = [ "philipp" ];
in
{
  imports = [
    ../../modules/hetzner.nix
    (import ../../modules/ssh-policy.nix (
      [ "admin" ]
      ++ lib.optional (previewKeys != [ ]) "image-preview"
      ++ lib.optional (approvalKeys != [ ]) "sandbox-approve"
    ))
  ];
  age.rekey.hostPubkey = lib.trim (builtins.readFile ./host-age.pub);
  # Bootstrap without a publishing credential. Only the controller receives it.
  age.secrets.image-publisher-token =
    lib.mkIf (builtins.pathExists ../../secrets/image-publisher-token.age)
      {
        rekeyFile = ../../secrets/image-publisher-token.age;
        owner = "root";
        mode = "0400";
      };
  age.secrets.enrollment-tls = lib.mkIf (builtins.pathExists ../../secrets/enrollment-tls.age) {
    rekeyFile = ../../secrets/enrollment-tls.age;
    owner = "root";
    mode = "0400";
  };
  age.secrets.enrollment-inventory =
    lib.mkIf (builtins.pathExists ../../secrets/enrollment-inventory.age)
      {
        rekeyFile = ../../secrets/enrollment-inventory.age;
        owner = "root";
        mode = "0400";
      };
  agentEnrollment = {
    role = "controller";
    certificate = ./enrollment.crt;
  };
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
  users.groups.image-artifact = { };
  users.groups.image-preview = { };
  users.users.image-preview = {
    isSystemUser = true;
    group = "image-preview";
    shell = pkgs.bashInteractive;
    openssh.authorizedKeys.keys = previewKeys;
  };
  users.groups.sandbox-approve = { };
  users.users.sandbox-approve = {
    isSystemUser = true;
    group = "sandbox-approve";
    shell = pkgs.bashInteractive;
    openssh.authorizedKeys.keys = approvalKeys;
  };
  services.openssh.settings.AllowUsers = lib.mkAfter (
    [ "image-preview@10.77.0.2" ] ++ lib.optional (approvalKeys != [ ]) "sandbox-approve@10.77.0.2"
  );
  services.openssh.extraConfig = ''
    Match User sandbox-approve
      ForceCommand ${pkgs.socat}/bin/socat STDIO UNIX-CONNECT:/run/sandbox-enrollment/approval.sock
      PermitTTY no
      PermitUserRC no
      DisableForwarding yes
      MaxSessions 1
    Match User image-preview
      ForceCommand /run/wrappers/bin/sudo -n ${imagePublisher}/bin/sandbox-image --preview
      PermitTTY no
      PermitUserRC no
      DisableForwarding yes
    Match all
  '';
  users.users.image-build = {
    isSystemUser = true;
    group = "image-artifact";
  };
  users.users.image-publish = {
    isSystemUser = true;
    group = "image-artifact";
  };
  users.users.image-audit = {
    isSystemUser = true;
    group = "image-audit";
  };
  users.groups.image-audit = { };
  systemd.services."image-audit@".serviceConfig =
    removeAttrs (imageService "image-audit") [
      "StateDirectory"
      "StateDirectoryMode"
    ]
    // {
      Group = "image-audit";
      ExecStart = "${imagePublisher}/bin/sandbox-image --audit-worker %i";
      LoadCredential = [ "token:/run/agenix/image-publisher-token" ];
    };
  systemd.services.image-build.serviceConfig = imageService "image-build" // {
    StandardOutput = "truncate:/run/image-build.json";
    StandardError = "journal";
    Environment = "HOME=/var/lib/image-build";
  };
  systemd.services.image-publish.serviceConfig = imageService "image-publish" // {
    StateDirectoryMode = "0700";
    RuntimeDirectory = "image-publish";
    RuntimeDirectoryMode = "0700";
    LoadCredential = [
      "token:/run/agenix/image-publisher-token"
      "approval:/run/image-approval.json"
    ];
  };
  security.sudo.extraRules = [
    {
      users = [ "image-preview" ];
      commands = [
        {
          command = "${imagePublisher}/bin/sandbox-image --preview";
          options = [
            "NOPASSWD"
            "NOSETENV"
          ];
        }
      ];
    }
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
  environment.systemPackages = [
    (pkgs.writeShellApplication {
      name = "sandbox-preauth";
      runtimeInputs = [
        pkgs.age
        pkgs.python3
        pkgs.curl
        pkgs.iproute2
        config.networking.firewall.package
        hs.package
      ];
      text = ''
        unset SSH_AUTH_SOCK
        export ENROLLMENT_MASTER=${../../secrets/yubikey-recipient.pub}
        exec python3 -E -s -B ${../../infra/enrollment}/preauth.py "$@"
      '';
    })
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
  # Ensure local accounts exist without deleting users or changing device ownership.
  systemd.services.headscale-users = {
    description = "Ensure declared Headscale users exist";
    wantedBy = [ "multi-user.target" ];
    requires = [ "headscale.service" ];
    after = [ "headscale.service" ];
    partOf = [ "headscale.service" ];
    path = [
      hs.package
      pkgs.jq
    ];
    serviceConfig = {
      Type = "oneshot";
      User = hs.user;
      Group = hs.group;
      RemainAfterExit = true;
      Restart = "on-failure";
      RestartSec = "5s";
    };
    startLimitIntervalSec = 120;
    startLimitBurst = 6;
    script = ''
      set -euo pipefail
      users=$(headscale users list --output json)
      for name in ${lib.escapeShellArgs headscaleUsers}; do
        count=$(jq -er --arg name "$name" '[(. // [])[] | select(.name == $name)] | length' <<< "$users")
        if [[ $count == 0 ]]; then
          headscale users create "$name"
        fi
      done
    '';
  };
  services.caddy = {
    enable = true;
    virtualHosts.${domain}.extraConfig = ''
      reverse_proxy 127.0.0.1:8080
    '';
  };
}
