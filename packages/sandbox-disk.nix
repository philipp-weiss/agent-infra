# Assemble a hybrid disk using regular files only. No mounts or KVM required.
{ config, pkgs }:
let
  system = config.system.build.toplevel;
  closure = pkgs.closureInfo { rootPaths = [ system ]; };
  efiGrub = pkgs.grub2.override { efiSupport = true; };
in
assert config.services.openssh.enable && !config.services.openssh.openFirewall;
assert config.services.tailscale.enable && !config.services.tailscale.openFirewall;
assert config.services.tailscale.authKeyFile == null && !config.services.openssh.generateHostKeys;
assert config.systemd.services.sshd.wantedBy == [ ];
assert
  config.systemd.services.sshd.unitConfig.ConditionPathExists == "/var/lib/sandbox-client/enrolled";
assert config.networking.firewall.interfaces.tailscale0.allowedTCPPorts == [ 22 ];
assert !(builtins.elem 22 config.networking.firewall.allowedTCPPorts);
assert config.age.secrets == { };
pkgs.runCommand "sandbox-disk"
  {
    nativeBuildInputs = with pkgs; [
      dosfstools
      e2fsprogs
      gptfdisk
      gnutar
      grub2
      mtools
      nix
      sqlite
      qemu-utils
    ];
  }
  ''
    set -euo pipefail
    export HOME="$TMPDIR" TZ=UTC
    # Keep the Nix registration and generation links in the root filesystem.
    mkdir -p root/{boot,etc/nixos,nix/store,nix/var/nix/profiles}
    touch root/etc/NIXOS
    NIX_REMOTE=local NIX_STATE_DIR="$PWD/root/nix/var/nix" nix-store --load-db < ${closure}/registration
    # Normalize registration times in this offline database only. Checkpoint
    # SQLite before archiving so transient WAL data never enters the image.
    sqlite3 root/nix/var/nix/db/db.sqlite \
      'PRAGMA journal_mode=DELETE; UPDATE ValidPaths SET registrationTime=1; VACUUM;'
    ln -s ${system} root/nix/var/nix/profiles/system-1-link
    ln -s system-1-link root/nix/var/nix/profiles/system
    sed 's|^/||' ${closure}/store-paths > paths
    # Stream the closure once, assigning guest ownership independently of nixbld.
    truncate -s 8G root.ext4
    export E2FSPROGS_FAKE_TIME=1
    tar --sort=name --mtime=@1 --owner=0 --group=0 -cf - -C root . -C / -T paths |
      mkfs.ext4 -q -F -b 4096 -L nixos -U f222513b-ded1-49fa-b591-20ce86a2fe7f \
        -E hash_seed=92283b79-670a-4efb-96ee-17b6e2d33424 -d - root.ext4

    # Both firmware paths read the same initial GRUB menu on the ESP.
    mkdir -p esp/EFI/BOOT esp/grub
    cp -L ${system}/kernel esp/kernel
    cp -L ${system}/initrd esp/initrd
    cat > early.cfg <<'GRUB'
    search --no-floppy --label --set=root ESP
    set prefix=($root)/grub
    GRUB
    cat > esp/grub/grub.cfg <<GRUB
    set timeout=0
    menuentry 'NixOS sandbox' {
      linux /kernel init=${system}/init $(cat ${system}/kernel-params)
      initrd /initrd
    }
    GRUB
    modules=(part_gpt fat search search_label normal linux configfile)
    grub-mkimage -O i386-pc -p /grub -c early.cfg -o core.img biosdisk "''${modules[@]}"
    ${efiGrub}/bin/grub-mkimage -O x86_64-efi -p /grub -c early.cfg \
      -o esp/EFI/BOOT/BOOTX64.EFI "''${modules[@]}"
    truncate -s 512M esp.fat
    mkfs.vfat --invariant -F 32 -n ESP esp.fat
    find esp -exec touch -d 1980-01-01 {} +
    # FAT creation times otherwise reflect the host clock even with -m.
    FAKETIME="1980-01-01 00:00:00" LD_PRELOAD=${pkgs.libfaketime}/lib/libfaketime.so.1 \
      mcopy -s -m -i esp.fat esp/* ::

    # 1 MiB GPT alignment, BIOS embedding area, ESP, growable root, backup GPT.
    truncate -s 8707M disk.raw
    sgdisk -o -n 2:2048:+1M -t 2:ef02 -n 1:4096:+512M -t 1:ef00 \
      -n 3:1052672:+8G -t 3:8300 -U 97fd5997-d90b-4aa3-8d16-c1723aea73cb \
      -u 1:1c06f03b-704e-4657-b9cd-681a087a2fdc \
      -u 2:970c694f-afd0-4b99-b750-cdb7a329ab6f \
      -u 3:f222513b-ded1-49fa-b591-20ce86a2fe7f disk.raw
    dd if=esp.fat of=disk.raw bs=1M seek=2 conv=notrunc,sparse status=none
    dd if=root.ext4 of=disk.raw bs=1M seek=514 conv=notrunc,sparse status=none

    # grub-bios-setup resolves its files via mountinfo. Give just this process
    # a synthetic mapping to the image instead of probing the builder's disk.
    cp ${pkgs.grub2}/lib/grub/i386-pc/boot.img .
    echo "(hd0) $PWD/disk.raw" > device.map
    echo "21 0 0:42 / / rw - ext4 $PWD/disk.raw rw" > mountinfo
    NIX_REDIRECTS="/proc/self/mountinfo=$PWD/mountinfo" \
      LD_PRELOAD=${pkgs.libredirect}/lib/libredirect.so \
      grub-bios-setup -s -d "$PWD" -m device.map "$PWD/disk.raw"
    mkdir "$out"
    qemu-img convert -f raw -O qcow2 disk.raw "$out/sandbox-base.qcow2"
    qemu-img check "$out/sandbox-base.qcow2"
  ''
