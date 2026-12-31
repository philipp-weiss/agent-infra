{ pkgs }:
pkgs.writeShellApplication {
  name = "sandbox-identity";
  runtimeInputs = with pkgs; [
    age
    coreutils
    openssh
  ];
  text = ''
    # Run inside the target or against a freshly mounted, trusted clone.
    root=''${1:?expected target root directory}
    test -d "$root"
    umask 077
    dir="$root/var/lib/agenix"
    sshDir="$root/etc/ssh"
    install -d -m 0700 "$dir"
    mkdir -p "$sshDir"
    identity="$dir/host.agekey"
    host="$sshDir/ssh_host_mldsa44_ed25519_key"
    tmp=$(mktemp -d "$dir/.init.XXXXXXXX")
    trap 'rm -rf "$tmp"' EXIT

    # Publish only complete keys. Never replace a damaged or existing identity.
    if [[ ! -e $identity ]]; then
      age-keygen -o "$tmp/age" 2>/dev/null
      ln "$tmp/age" "$identity"
    fi
    if [[ ! -e $host ]]; then
      ssh-keygen -q -t mldsa44-ed25519 -N "" -C "" -f "$tmp/ssh"
      ln "$tmp/ssh" "$host"
    fi
    chmod 0600 "$identity" "$host"
    recipient=$(age-keygen -y "$identity")
    public=$(ssh-keygen -y -P "" -f "$host")
    [[ $recipient == age1pq1* && $public == ssh-mldsa44-ed25519\ * ]]
    printf '%s\n' "$recipient" > "$dir/host-age.pub"
    printf '%s\n' "$public" > "$host.pub"
    chmod 0644 "$host.pub"
  '';
}
