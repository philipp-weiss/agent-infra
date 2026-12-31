#!/usr/bin/env bash
# Exercise the Rescue checks against a regular file, without disks or root.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
sed 's|/dev/sda|./target|g; s/bytes >= 1073741824/bytes >= 512/' "$1" > writer
if grep -q '/dev/sda' writer; then exit 1; fi
head -c 8192 /dev/urandom > source
digest=$(sha256sum source | cut -d' ' -f1)
name=img-0123456789abcdef
curl() {
  case ${!#} in
    */instance-id) echo 42 ;;
    */hostname) echo img-0123456789abcdef ;;
    *) return 1 ;;
  esac
}
lsblk() {
  if [[ $1 == -dnpo ]]; then
    echo './target disk'
    if [[ -n ${EXTRA_DISK:-} ]]; then echo './other disk'; fi
  elif [[ -n ${MOUNTED:-} ]]; then
    echo /
  fi
}
findmnt() { echo overlay; }
swapon() { :; }
blockdev() { if [[ $1 == --getsize64 ]]; then echo 16384; fi; }
wipefs() { touch started; }
export -f curl lsblk findmnt swapon blockdev wipefs
if bash writer 41 "$name" 8192 "$digest" < source; then exit 1; fi
if EXTRA_DISK=1 bash writer 42 "$name" 8192 "$digest" < source; then exit 1; fi
if MOUNTED=1 bash writer 42 "$name" 8192 "$digest" < source; then exit 1; fi
test ! -e started
if bash writer 42 "$name" 8192 "$digest" < /dev/null; then exit 1; fi
bash writer 42 "$name" 8192 "$digest" < source | grep -Fx "verified 42 $digest"
cmp source target
