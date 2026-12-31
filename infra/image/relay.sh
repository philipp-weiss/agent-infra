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
IFS=' ' read -r -t 900 server name bytes digest mac
[[ $server =~ ^[1-9][0-9]*$ && $name =~ ^img-[a-f0-9]{16}$ ]]
[[ $bytes =~ ^[1-9][0-9]*$ && $digest =~ ^[a-f0-9]{64}$ ]]
[[ $mac =~ ^([a-f0-9]{2}:){5}[a-f0-9]{2}$ ]]
src=10.247.93.2
dst=10.247.93.3
# Fail closed unless the route uses the temporary NIC verified by the API.
for _ in {1..120}; do
  route=$(ip -4 route get "$dst" 2>/dev/null || true)
  dev=$(awk 'NR==1 {for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}' <<< "$route")
  if [[ -n $dev && $route == *"src $src "* && $(cat "/sys/class/net/$dev/address") == "$mac" ]]; then
    if ssh-keyscan -4 -T 3 -t ed25519 "$dst" > "$tmp/hosts" 2>/dev/null && [[ -s $tmp/hosts ]]; then
      break
    fi
  fi
  sleep 2
done
[[ -s $tmp/hosts ]]
echo ready
timeout 1h ssh -F /dev/null -b "$src" -i "$tmp/key" -o IdentitiesOnly=yes \
  -o IdentityAgent=none -o ForwardAgent=no -o BatchMode=yes -o ConnectTimeout=10 \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$tmp/hosts" \
  -o GlobalKnownHostsFile=none "root@$dst" \
  "bash -c $writer -- $server $name $bytes $digest"
