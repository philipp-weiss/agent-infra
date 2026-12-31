#!/usr/bin/env bash
# Local transfer helper on control-01. The temporary key stays in /run.
set -euo pipefail
writer=$1
umask 077
[[ $(hostname) == control-01 ]]
tmp=$(mktemp -d "${RUNTIME_DIRECTORY:?}/image.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
ssh-keygen -q -t ed25519 -C image-import -N '' -f "$tmp/key"
cat "$tmp/key.pub"
IFS=' ' read -r -t 900 server name bytes digest src dst
[[ $server =~ ^[1-9][0-9]*$ && $name =~ ^img-[a-f0-9]{16}$ ]]
[[ $bytes =~ ^[1-9][0-9]*$ && $digest =~ ^[a-f0-9]{64}$ ]]
[[ $src =~ ^[0-9.]+$ && $dst =~ ^[0-9.]+$ && $src != "$dst" ]]
for attempt in {1..120}; do
  route=$(ip -4 route get "$dst")
  [[ $route == *"src $src "* ]] || { echo "Unexpected controller route" >&2; exit 1; }
  if ssh-keyscan -4 -T 3 -t ed25519 "$dst" > "$tmp/hosts" 2>/dev/null && [[ -s $tmp/hosts ]]; then
    break
  fi
  if (( attempt % 6 == 0 )); then
    echo "Waiting for Rescue SSH (attempt $attempt/120)" >&2
  fi
  sleep 2
done
[[ -s $tmp/hosts ]] || { echo "Rescue SSH host key timed out" >&2; exit 1; }
echo ready
# Do not launch the disk writer until the controller rechecks provider state.
IFS= read -r -t 180 approval
[[ $approval == "send $name" ]]
timeout 1h ssh -F /dev/null -b "$src" -i "$tmp/key" -o IdentitiesOnly=yes \
  -o IdentityAgent=none -o ForwardAgent=no -o BatchMode=yes -o ConnectTimeout=10 \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$tmp/hosts" \
  -o GlobalKnownHostsFile=none "root@$dst" \
  "bash -c $writer -- $server $name $bytes $digest"
