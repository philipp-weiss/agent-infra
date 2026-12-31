roles:
{ config, lib, ... }:
let
  ssh = config.services.openssh;
  hardware = "sk-ssh-ed25519@openssh.com";
  hybrid = "ssh-mldsa44-ed25519";
  keysFor = role: config.users.users.${role}.openssh.authorizedKeys;
  allKeys = lib.concatMap (role: (keysFor role).keys) roles;
  blobs = map (key: builtins.elemAt (lib.splitString " " key) 1) allKeys;
  validPair =
    role:
    let
      auth = keysFor role;
      count = algorithm: lib.count (key: lib.hasPrefix "${algorithm} " key) auth.keys;
    in
    auth.keyFiles == [ ] && builtins.length auth.keys == 2 && count hardware == 1 && count hybrid == 1;
in
{
  config = lib.mkIf ssh.enable {
    # OpenSSH requires two distinct keys. Restrict the complete authorized
    # set to one key of each type so two keys of the same kind cannot suffice.
    assertions = [
      {
        assertion =
          builtins.all validPair roles
          && builtins.all (key: builtins.match "[^ ]+ [A-Za-z0-9+/=]+( [^\n]*)?" key != null) allKeys
          && lib.length (lib.unique blobs) == lib.length allKeys;
        message = "Each SSH role requires one unique FIDO Ed25519 key and one unique ML-DSA-44/Ed25519 key.";
      }
      {
        assertion =
          ssh.authorizedKeysFiles == [ "/etc/ssh/authorized_keys.d/%u" ]
          && ssh.authorizedKeysCommand == "none";
        message = "Extra SSH key sources would invalidate the two-key policy.";
      }
    ];
    services.openssh = {
      openFirewall = false;
      authorizedKeysInHomedir = false;
      hostKeys = [
        {
          type = "mldsa44-ed25519";
          path = "/etc/ssh/ssh_host_mldsa44_ed25519_key";
        }
      ];
      settings = {
        KexAlgorithms = [ "mlkem768x25519-sha256" ];
        HostKeyAlgorithms = hybrid;
        PubkeyAcceptedAlgorithms = "${hardware},${hybrid}";
        AuthenticationMethods = "publickey,publickey";
        PubkeyAuthOptions = "touch-required verify-required";
        PermitRootLogin = "no";
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        DisableForwarding = true;
      };
    };
  };
}
