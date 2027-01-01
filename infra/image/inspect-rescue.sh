#!/usr/bin/env bash
# Inspect a stopped clone from Rescue without executing any guest code.
set -euo pipefail
metadata=http://169.254.169.254/hetzner/v1/metadata
[[ $(curl --noproxy '*' -fsS --max-time 5 "$metadata/instance-id") == "$1" ]]
[[ $(curl --noproxy '*' -fsS --max-time 5 "$metadata/hostname") == "$2" ]]
[[ $(blkid -s LABEL -o value /dev/sda3) == nixos ]]
root=$(mktemp -d)
mount -t ext4 -o ro,noload,nodev,nosuid,noexec /dev/sda3 "$root"
trap 'umount "$root"' EXIT
disk=$(blockdev --getsize64 /dev/sda)
size=$(df -B1 --output=size "$root" | tail -1)
(( size > $3 && size > disk * 90 / 100 ))
python3 - "$root" "$1" "$size" <<'PY'
import hashlib, os, sys
os.chdir(sys.argv[1])
os.chroot(".")
os.chdir("/")
for tool in ("herdr", "pi"):
    path = "/etc/profiles/per-user/dev/bin/" + tool
    if not os.path.isfile(path) or not os.stat(path).st_mode & 0o111:
        sys.exit("Missing executable " + path)
hashes = []
for path, prefix in [("/var/lib/agenix/host-age.pub", b"age1pq1"),
                     ("/etc/ssh/ssh_host_mldsa44_ed25519_key.pub", b"ssh-mldsa44-ed25519 ")]:
    with open(path, "rb") as f:
        key = f.read(8192).strip()
    if not key.startswith(prefix):
        sys.exit("Unexpected public key format")
    hashes.append(hashlib.sha256(key).hexdigest())
print("inspected", sys.argv[2], sys.argv[3].strip(), *hashes)
PY
