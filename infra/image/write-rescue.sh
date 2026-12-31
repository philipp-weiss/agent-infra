#!/usr/bin/env bash
# Executed only in the newly allocated builder's RAM-based Rescue session.
set -euo pipefail
id=$1 name=$2 bytes=$3 sha=$4
metadata=http://169.254.169.254/hetzner/v1/metadata
[[ $id =~ ^[1-9][0-9]*$ && $name =~ ^img-[a-f0-9]{16}$ ]]
[[ $sha =~ ^[a-f0-9]{64}$ && $bytes =~ ^[1-9][0-9]*$ ]]
[[ $(curl --noproxy '*' -fsS --max-time 5 "$metadata/instance-id") == "$id" ]]
[[ $(curl --noproxy '*' -fsS --max-time 5 "$metadata/hostname") == "$name" ]]
disk=/dev/sda
disks=$(lsblk -dnpo NAME,TYPE | awk '$2=="disk"{print $1}')
root=$(findmnt -no FSTYPE /)
mounts=$(lsblk -nrpo MOUNTPOINTS "$disk" | tr -d '[:space:]')
swap=$(swapon --noheadings --show=NAME)
[[ $disks == "$disk" && $root =~ ^(overlay|tmpfs|rootfs|ramfs|aufs)$ ]]
[[ -z $mounts && -z $swap ]]
size=$(blockdev --getsize64 "$disk")
(( bytes >= 1073741824 && bytes < size && bytes % 512 == 0 ))
# Remove the previous GPT backup as well as filesystem signatures.
wipefs --all --force "$disk" >&2
dd iflag=fullblock,count_bytes count="$bytes" of="$disk" bs=4M conv=fsync status=none
blockdev --flushbufs "$disk"
[[ $(head -c "$bytes" "$disk" | sha256sum) == "$sha  -" ]]
echo "verified $id $sha"
