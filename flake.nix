{
  description = "Project-specific NixOS sandboxes for coding agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  inputs.unstable.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.pi-herdr-subagents = {
    url = "github:oddlama/pi-herdr-subagents";
    flake = false;
  };

  inputs.disko = {
    url = "github:nix-community/disko";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  inputs.agenix = {
    url = "github:ryantm/agenix";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  inputs.agenix-rekey = {
    url = "github:oddlama/agenix-rekey";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    {
      self,
      unstable,
      pi-herdr-subagents,
      disko,
      nixpkgs,
      agenix,
      agenix-rekey,
      ...
    }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      cli = import ./packages/sandbox.nix {
        inherit pkgs;
        hosts = builtins.removeAttrs self.nixosConfigurations [ "control-01" ];
      };
      publisher = pkgs.writeShellApplication {
        name = "sandbox-image";
        runtimeInputs = with pkgs; [
          bash
          coreutils
          curl
          gawk
          hcloud
          hostname
          iproute2
          nix
          openssh
          python3
          qemu-utils
          systemd
        ];
        runtimeEnv = {
          IMAGE_TOOLS = "${./infra/image}";
          IMAGE_REVISION = self.rev or "";
        };
        text = builtins.readFile ./scripts/sandbox-image;
      };
      master = {
        identity = "${./secrets/yubikey-identity.pub}";
        pubkey = nixpkgs.lib.trim (builtins.readFile ./secrets/yubikey-recipient.pub);
      };
      projectSecrets = { config, ... }: {
        age.rekey = {
          masterIdentities = [ master ];
          storageMode = "local";
          localStorageDir = ./secrets + "/rekeyed/${config.networking.hostName}";
          agePlugins = [ pkgs.age-plugin-yubikey ];
        };
      };
      baseSandbox = import ./modules/sandbox.nix { inherit unstable pi-herdr-subagents; };
      sandbox = {
        imports = [
          ./modules/agent-network.nix
          agenix.nixosModules.default
          agenix-rekey.nixosModules.default
          baseSandbox
        ];
      };
      imageHost = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          sandbox
          projectSecrets
          ./modules/enrollment.nix
          ./modules/sandbox-image.nix
        ];
      };
      testHost =
        settings:
        (nixpkgs.lib.nixosSystem {
          inherit system;
          modules = [
            sandbox
            projectSecrets
            {
              agentSandbox = settings;
              system.stateVersion = "26.11";
            }
          ];
        }).config;
    in
    {
      packages.${system} = {
        sandbox = cli;
        sandbox-image = import ./packages/sandbox-disk.nix {
          inherit pkgs;
          config = imageHost.config;
        };
        sandbox-identity = import ./packages/sandbox-identity.nix { inherit pkgs; };
      };
      nixosModules.sandbox = sandbox;
      nixosModules.enrollment = ./modules/enrollment.nix;
      nixosConfigurations.control-01 = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          disko.nixosModules.disko
          agenix.nixosModules.default
          agenix-rekey.nixosModules.default
          projectSecrets
          ./modules/enrollment.nix
          ./modules/control-management.nix
          ./hosts/control-01
          { _module.args.imagePublisher = publisher; }
          {
            environment.systemPackages = [
              cli
              publisher
            ];
          }
        ];
      };
      nixosConfigurations.sandbox-01 = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          sandbox
          projectSecrets
          ./hosts/sandbox-01
        ];
      };
      agenix-rekey = agenix-rekey.configure {
        userFlake = self;
        nixosConfigurations = nixpkgs.lib.filterAttrs (
          _: host: host.config ? age.rekey
        ) self.nixosConfigurations;
        systems = [ system ];
      };

      formatter.${system} = pkgs.nixfmt;

      devShells.${system} = {
        bootstrap = pkgs.mkShellNoCC {
          packages = with pkgs; [
            age
            age-plugin-yubikey
            iproute2
            iptables
            netcat-openbsd
            openssh
            shellcheck
            wireguard-tools
          ];
        };

        default = pkgs.mkShellNoCC {
          packages = [
            (pkgs.extend agenix-rekey.overlays.default).agenix-rekey
            pkgs.age
            pkgs.age-plugin-yubikey
            pkgs.git
            pkgs.hcloud
            pkgs.nixfmt
            pkgs.openssl
            pkgs.python3
            pkgs.opentofu
          ];
        };

      };
      checks.${system} = {
        enrollment =
          let
            controller = self.nixosConfigurations.control-01.config;
            client = imageHost.config;
            listener = controller.systemd.services.sandbox-bootstrap;
            gate = controller.systemd.services.sandbox-gate;
            inventoryToken = "token:/run/agenix/enrollment-inventory";
          in
          assert listener.wantedBy == [ ];
          assert listener.serviceConfig.DynamicUser;
          assert !(builtins.elem inventoryToken listener.serviceConfig.LoadCredential);
          assert gate.wantedBy == [ ];
          assert builtins.elem inventoryToken gate.serviceConfig.LoadCredential;
          assert controller.agentEnrollment.certificate == client.agentEnrollment.certificate;
          assert !(client.systemd.services ? sandbox-gate);
          assert builtins.elem "sandbox-identity.service" client.systemd.services.sandbox-bootstrap.requires;
          assert !(self.nixosConfigurations.sandbox-01.config.systemd.services ? sandbox-bootstrap);
          pkgs.runCommand "check-enrollment"
            {
              nativeBuildInputs = [
                pkgs.python3
                pkgs.openssh
                pkgs.age
                pkgs.openssl
              ];
            }
            ''
              python3 -B ${./infra/enrollment}/test_handshake.py
              python3 -B ${./infra/enrollment}/test_gate.py
              touch "$out"
            '';
        image-publication =
          pkgs.runCommand "check-image-publication"
            {
              nativeBuildInputs = [
                pkgs.python3
                pkgs.shellcheck
              ];
            }
            ''
              ${publisher}/bin/sandbox-image --help
              ${pkgs.openssh}/bin/ssh-keygen -q -t mldsa44-ed25519 -N "" -f "$PWD/host"
              sed "s|^HostKey .*|HostKey $PWD/host|i" \
                ${
                  self.nixosConfigurations.control-01.config.environment.etc."ssh/sshd_config".source
                } > sshd_config
              for user in admin image-preview sandbox-approve; do
                ${pkgs.openssh}/bin/sshd -T -f "$PWD/sshd_config" -C "user=$user,addr=10.77.0.2" > "$user"
                grep -Fx 'AuthenticationMethods publickey,publickey' "$user"
              done
              grep -Fx 'ForceCommand ${pkgs.socat}/bin/socat STDIO UNIX-CONNECT:/run/sandbox-enrollment/approval.sock' sandbox-approve
              grep -Fx 'PermitTTY no' sandbox-approve
              grep -Fx 'PermitUserRC no' sandbox-approve
              grep -Fx 'DisableForwarding yes' sandbox-approve
              grep -Fx 'MaxSessions 1' sandbox-approve
              grep -Fx 'ForceCommand none' admin
              grep -Fx 'PermitTTY yes' admin
              grep -Fx 'ForceCommand /run/wrappers/bin/sudo -n ${publisher}/bin/sandbox-image --preview' image-preview
              grep -Fx 'PermitTTY no' image-preview
              grep -Fx 'DisableForwarding yes' image-preview
              python3 -B ${./infra/image}/test_publish.py
              shellcheck ${./agent-ssh} ${./scripts/approval-keys} ${./scripts/approve} ${./scripts/test-ssh} ${./scripts/prepare-headscale} ${./scripts/control-token} ${./scripts/sandbox-image} ${./infra/image}/*.sh
              bash ${./infra/image}/test-writer.sh ${./infra/image}/write-rescue.sh
              touch "$out"
            '';

        sandbox-layout =
          let
            clone = self.nixosConfigurations.sandbox-01.config;
            layout = cfg: {
              inherit (cfg.fileSystems."/") device fsType autoResize;
              esp = cfg.fileSystems."/boot".device;
              espType = cfg.fileSystems."/boot".fsType;
              espOptions = cfg.fileSystems."/boot".options;
              inherit (cfg.boot) growPartition;
              inherit (cfg.boot.loader.grub) devices efiSupport efiInstallAsRemovable;
            };
          in
          assert layout imageHost.config == layout clone;
          assert !(clone.system.build ? diskoScript);
          assert self.nixosConfigurations.control-01.config.system.build ? diskoScript;
          pkgs.runCommand "check-sandbox-layout" { } "touch $out";

        sandbox-identity =
          pkgs.runCommand "check-sandbox-identity"
            { nativeBuildInputs = [ self.packages.${system}.sandbox-identity ]; }
            ''
              mkdir a b
              sandbox-identity a
              sandbox-identity b
              for key in var/lib/agenix/host.agekey etc/ssh/ssh_host_mldsa44_ed25519_key; do
                test "$(stat -c %a "a/$key")" = 600
                if cmp -s "a/$key" "b/$key"; then exit 1; fi
                sha256sum "a/$key" >> before
              done
              sandbox-identity a
              sha256sum -c before
              grep -q '^age1pq1' a/var/lib/agenix/host-age.pub
              grep -q '^ssh-mldsa44-ed25519 ' a/etc/ssh/ssh_host_mldsa44_ed25519_key.pub
              echo invalid > a/var/lib/agenix/host.agekey
              if sandbox-identity a; then exit 1; fi
              grep -qx invalid a/var/lib/agenix/host.agekey
              touch "$out"
            '';

        cli =
          pkgs.runCommand "check-sandbox-cli"
            {
              nativeBuildInputs = [
                cli
                pkgs.jq
              ];
            }
            ''
              sandbox list | grep -Fx sandbox-01
              sandbox plan demo | jq -e '.previewOnly and .settings.subagents'
              for bad in control-01 sandbox-01 ../escape; do
                if sandbox plan "$bad"; then exit 1; fi
              done
              if sandbox plan demo missing; then exit 1; fi
              touch "$out"
            '';

        recipients =
          assert nixpkgs.lib.hasPrefix "age1tagpq1" master.pubkey;
          pkgs.runCommand "check-pq-recipients"
            {
              nativeBuildInputs = [
                pkgs.age
                pkgs.rage
                pkgs.age-plugin-yubikey
              ];
            }
            ''
              for tool in age rage; do
                echo probe | "$tool" -r "${master.pubkey}" > probe.age
                grep -aq '^-> mlkem768p256tagv2 ' probe.age
              done
              age-keygen -o test.key 2>/dev/null
              age-keygen -y test.key > test.pub
              grep -q '^age1pq1' test.pub
              echo probe | rage -R test.pub > host.age
              age -d -i test.key host.age | grep -qx probe
              touch "$out"
            '';

        headscale =
          let
            host = self.nixosConfigurations.control-01.config;
            hs = host.services.headscale;
          in
          assert host.controlManagement.enable;
          assert hs.enable && hs.address == "127.0.0.1";
          assert !(builtins.elem hs.port host.networking.firewall.allowedTCPPorts);
          pkgs.runCommand "check-headscale"
            {
              nativeBuildInputs = [
                hs.package
                pkgs.python3
              ];
            }
            ''
              export HOME="$TMPDIR"
              # Headscale initializes its state even when validating configuration.
              sed "s|/var/lib/headscale|$TMPDIR|g;s|/run/headscale|$TMPDIR|g" ${hs.configFile} > test.yaml
              headscale configtest -c test.yaml
              headscale policy check --force --bypass-grpc-and-access-database-directly \
                -c test.yaml -f ${hs.settings.policy.path}
              # No external DERP fetch or connection to a deployed Headscale instance.
              echo '{"regions":{999: {"regionid":999,"regioncode":"local","regionname":"local","nodes":[{"name":"test","hostname":"localhost","regionid":999}]}}}' > derp.yaml
              sed -i -e "s|paths: \[\]|paths: [$TMPDIR/derp.yaml]|;s|  urls:|  urls: []|;/controlplane.tailscale.com/d;s|auto_update_enabled: true|auto_update_enabled: false|" test.yaml
              headscale serve -c test.yaml >headscale.log 2>&1 &
              pid=$!
              trap 'kill "$pid" 2>/dev/null || true' EXIT
              for i in {1..100}; do
                test -S "$TMPDIR/headscale.sock" && break
                kill -0 "$pid" || exit 1
                sleep 0.1
              done
              test -S "$TMPDIR/headscale.sock"
              TEST_HEADSCALE_CONFIG="$PWD/test.yaml" python3 -B ${./infra/enrollment}/test_preauth.py
              touch "$out"
            '';

        ssh =
          let
            keys = self.nixosConfigurations.sandbox-01.config.agentSandbox.ssh;
            control = self.nixosConfigurations.control-01.config;
            settings = {
              enable = true;
              headscale = {
                enable = true;
                serverURL = "https://headscale.example.invalid";
                rekeyFile = ./flake.nix;
              };
              ssh.workstationIPv4 = "100.64.0.2";
              ssh.enable = true;
              ssh.adminKeys = keys.adminKeys;
              ssh.devKeys = keys.devKeys;
            };
            host = testHost settings;
            policyFails =
              cfg:
              builtins.any (
                a:
                !a.assertion
                && (
                  nixpkgs.lib.hasPrefix "Each SSH role" a.message
                  || nixpkgs.lib.hasPrefix "Extra SSH key sources" a.message
                )
              ) cfg.assertions;
            withAdminKeys =
              adminKeys:
              testHost (
                settings
                // {
                  ssh = settings.ssh // {
                    inherit adminKeys;
                  };
                }
              );
            ssh = host.services.openssh;
            ts = host.services.tailscale;
            enroll = host.systemd.services.sandbox-enroll.script;
            fw = host.networking.firewall;
          in
          assert host.age.identityPaths == [ "/var/lib/agenix/host.agekey" ];
          assert ts.enable && !ts.openFirewall && ts.useRoutingFeatures == "none";
          assert ts.authKeyFile == null;
          assert builtins.elem "sandbox-enroll.service" host.systemd.services.sshd.requires;
          assert builtins.elem "sandbox-enroll.service" host.systemd.services.sshd.after;
          assert nixpkgs.lib.hasInfix "--auth-key=file:/run/agenix/headscale-enrollment" enroll;
          assert nixpkgs.lib.hasInfix "https://headscale.example.invalid" enroll;
          assert nixpkgs.lib.hasInfix "--accept-routes=false" enroll;
          assert host.age.secrets.headscale-enrollment.mode == "0400";
          assert host.age.secrets.headscale-enrollment.owner == "root";
          assert host.boot.kernel.sysctl."net.ipv4.ip_forward" == 0;
          assert host.boot.kernel.sysctl."net.ipv6.conf.all.forwarding" == 0;
          assert ssh.enable && !ssh.openFirewall && !ssh.authorizedKeysInHomedir;
          assert
            ssh.settings.AllowUsers == [
              "admin@100.64.0.2"
              "dev"
            ];
          assert !(policyFails control);
          assert control.services.openssh.settings.PermitRootLogin == "no";
          assert control.users.users.admin.extraGroups == [ "wheel" ];
          assert control.security.sudo.enable && control.security.sudo.wheelNeedsPassword;
          assert builtins.any (
            rule:
            rule.users == [ "admin" ]
            && builtins.any (cmd: cmd.command == "ALL" && builtins.elem "NOPASSWD" cmd.options) rule.commands
          ) control.security.sudo.extraRules;
          assert control.services.openssh.enable && !control.services.openssh.openFirewall;
          assert
            control.services.openssh.settings.AllowUsers == (
              [
                "admin@10.77.0.2"
                "image-preview@10.77.0.2"
              ]
              ++ nixpkgs.lib.optional (
                control.users.users.sandbox-approve.openssh.authorizedKeys.keys != [ ]
              ) "sandbox-approve@10.77.0.2"
            );
          assert control.users.users.sandbox-approve.extraGroups == [ ];
          assert
            !(builtins.any (
              rule: builtins.elem "sandbox-approve" (rule.users or [ ])
            ) control.security.sudo.extraRules);
          assert control.systemd.services.image-build.serviceConfig.User == "image-build";
          assert !(control.systemd.services.image-build.serviceConfig ? LoadCredential);
          assert control.systemd.services.image-publish.serviceConfig.User == "image-publish";
          assert builtins.elem "token:/run/agenix/image-publisher-token"
            control.systemd.services.image-publish.serviceConfig.LoadCredential;
          assert control.networking.firewall.interfaces.wg-admin.allowedTCPPorts == [ 22 ];
          assert control.networking.firewall.allowedUDPPorts == [ 51820 ];
          assert
            control.networking.wireguard.interfaces.wg-admin.privateKeyFile == "/run/agenix/control-wireguard";
          assert
            map (peer: peer.allowedIPs) control.networking.wireguard.interfaces.wg-admin.peers
            == [ [ "10.77.0.2/32" ] ];
          assert control.networking.wireguard.interfaces.wg-admin.mtu == 1280;
          assert !control.services.tailscale.enable;
          assert control.boot.kernel.sysctl."net.ipv4.ip_forward" == 0;
          assert control.services.openssh.settings.AuthenticationMethods == "publickey,publickey";
          assert !(builtins.elem 22 control.networking.firewall.allowedTCPPorts);
          assert !(policyFails host);
          assert policyFails (withAdminKeys [ (builtins.head keys.adminKeys) ]);
          assert policyFails (withAdminKeys [
            (builtins.head keys.adminKeys)
            (builtins.head keys.devKeys)
          ]);
          assert policyFails (withAdminKeys (keys.adminKeys ++ keys.devKeys));
          assert policyFails (withAdminKeys [
            (builtins.head keys.adminKeys)
            (builtins.elemAt keys.devKeys 1)
          ]);
          assert ssh.settings.AuthenticationMethods == "publickey,publickey";
          assert ssh.settings.KexAlgorithms == [ "mlkem768x25519-sha256" ];
          assert ssh.settings.HostKeyAlgorithms == "ssh-mldsa44-ed25519";
          assert map (k: k.type) ssh.hostKeys == [ "mldsa44-ed25519" ];
          assert ssh.settings.PubkeyAcceptedAlgorithms == "sk-ssh-ed25519@openssh.com,ssh-mldsa44-ed25519";
          assert ssh.settings.DisableForwarding;
          assert ssh.settings.PubkeyAuthOptions == "touch-required verify-required";
          assert
            nixpkgs.lib.intersectLists
              self.nixosConfigurations.control-01.config.users.users.admin.openssh.authorizedKeys.keys
              (keys.adminKeys ++ keys.devKeys) == [ ];
          assert host.users.users.admin.openssh.authorizedKeys.keys == settings.ssh.adminKeys;
          assert host.users.users.dev.openssh.authorizedKeys.keys == settings.ssh.devKeys;
          assert fw.enable && fw.interfaces.tailscale0.allowedTCPPorts == [ 22 ];
          assert !(builtins.elem 22 fw.allowedTCPPorts);
          host.environment.etc."ssh/sshd_config".source;

        sandbox =
          let
            host = testHost { enable = true; };
          in
          assert !((testHost { }).users.users ? dev);
          assert !((testHost { }).users.users ? admin);
          assert host.users.users.admin.extraGroups == [ "wheel" ];
          assert host.security.sudo.enable;
          assert builtins.any (
            rule:
            rule.users == [ "admin" ]
            && builtins.any (cmd: cmd.command == "ALL" && builtins.elem "NOPASSWD" cmd.options) rule.commands
          ) host.security.sudo.extraRules;
          assert host.users.users.dev.isNormalUser;
          assert host.users.users.dev.extraGroups == [ ];
          assert !host.services.openssh.enable;
          assert builtins.elem "d /home/dev/workspace 0700 dev dev -" host.systemd.tmpfiles.rules;
          pkgs.runCommand "check-sandbox" { } "touch $out";

        tools =
          let
            users = self.nixosConfigurations.sandbox-01.config.users.users;
            tools = users.dev.packages;
          in
          assert builtins.all (tool: !(builtins.elem tool users.admin.packages)) tools;
          pkgs.runCommand "check-sandbox-tools" { nativeBuildInputs = tools; } ''
            export HOME="$TMPDIR"
            herdr --version
            hc --version
            pi --version
            echo '{"type":"get_commands"}' | HC_TERMINAL_ID=t1 pi --mode rpc --no-session > commands.json
            grep -q '"name":"subagents"' commands.json
            touch "$out"
          '';

        format = pkgs.runCommand "check-nix-format" { } ''
          ${pkgs.nixfmt}/bin/nixfmt --check ${./packages/sandbox.nix} ${./packages/sandbox-identity.nix} ${./packages/sandbox-disk.nix} ${./flake.nix} ${./modules/sandbox.nix} ${./modules/enrollment.nix} ${./modules/sandbox-image.nix} ${./modules/sandbox-platform.nix} ${./modules/ssh.nix} ${./modules/ssh-policy.nix} ${./modules/agent-network.nix} ${./modules/control-management.nix} ${./hosts/sandbox-01/default.nix} ${./modules/disk.nix} ${./modules/hetzner.nix} ${./hosts/control-01/default.nix}
          touch "$out"
        '';
      };
    };
}
