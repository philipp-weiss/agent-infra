# Console installation of control-01

This is a runbook for a future, explicitly approved installation. The current
host definition is deliberately disabled for management. Do not boot into
the installed system until enrollment and recovery are ready.

## Before provisioning

- Run `./scripts/control-token isos` on WSL to list NixOS matches by ID,
  architecture, name and description. Choose x86 for the CX23. Confirm
  compatibility with Hetzner if the architecture is unspecified.
- Confirm the project, x86_64 NixOS installer ISO availability and access
  to the Hetzner web console. Arrange console recovery with that ISO.
  Check the workstation supports WireGuard, has sudo access and has no
  conflicting routes to 10.77.0.1 or 10.77.0.2.
- Publish a reviewed revision including the enrollment script and public
  workstation key. Record the full commit hash on the trusted workstation.
  Do not put an API token or personal SSH agent on the installer.
- Keep the cloud firewall attached throughout. No public SSH rule is needed.
  Use the numeric public IPv4 until the dedicated DNS record is verified.

## Installer console

After separate provisioning approval, attach the x86_64 NixOS ISO and boot
it via the provider console. In the live system become root and check out
the exact reviewed revision. Replace REV with the full hash.

```sh
sudo -i
export NIX_CONFIG='experimental-features = nix-command flakes'
git clone https://github.com/philipp-weiss/agent-infra.git
cd agent-infra
git checkout --detach REV
git rev-parse HEAD
lsblk -o NAME,MODEL,SERIAL,SIZE,TYPE,FSTYPE,MOUNTPOINTS
nix build --no-link --print-out-paths .#nixosConfigurations.control-01.config.system.build.diskoScript
```

### Optional SSH session from WSL

After verifying the revision, start the temporary SSH server in the live
ISO console as root from the checkout. This does not touch the target disk.

```sh
nix develop .#bootstrap -c ./scripts/control-enroll installer
```

Leave it running. In WSL use the temporary WireGuard public key printed
in the console and the VM's public IPv4 address.

```sh
nix develop .#bootstrap -c ./scripts/control-enroll ssh SERVER_IPV4 TEMPORARY_PEER
```

Compare the SSH SHA256 fingerprint with the console before accepting.
The live ISO login is `nixos` with the two controller admin keys. Use
`sudo -i` and return to the original checkout for installer work.
No public SSH rule is needed. The listener binds to 10.77.0.1:2222.
Exit SSH and press Ctrl+C in the web console before starting the separate
recipient transfer below. Both helpers use the same temporary interface.

### Disk preparation

Compare the hash with the workstation. Confirm this is the new VM and
`/dev/sda` is the disposable system disk. **Running the printed disko
script erases the target disk.** Stop on any mismatch. Only after explicit
approval for that disk, run the printed script once. Never rerun it to
retry enrollment. Verify the resulting mounts before proceeding.

```sh
findmnt --mountpoint /mnt
findmnt --mountpoint /mnt/boot
nix develop .#bootstrap -c ./scripts/control-enroll console
```

The helper creates or reuses the target's root-only age identity, opens a
temporary WireGuard interface on UDP 51820 and sends only the public
recipient. It expects the NixOS live system's iptables firewall. The
temporary TCP rule is limited to the workstation inside the tunnel. Keep
the console open. The listener times out after ten minutes.

## Trusted workstation

From the same checkout in WSL, substitute the server IPv4 and the two
values displayed in the console. Use the temporary peer key, not the
permanent management key. Enter sudo and YubiKey prompts locally.

```sh
nix develop .#bootstrap -c ./scripts/control-enroll receive SERVER_IPV4 TEMPORARY_PEER SHA256
```

The helper verifies the digest before writing `hosts/control-01/host-age.pub`.
Both sides remove the temporary link on normal exit. If interrupted, check
for a stale wg-enroll link and firewall rule before retrying. On failure,
repeat enrollment with the same mounted disk and a new temporary peer.

## Release gate before first boot

1. Review the recipient, stage only the verified public file, set
   `age.rekey.hostPubkey = ./host-age.pub;` in the controller definition and
   enable `controlManagement`. Update the evaluation-only SSH assertions
   and warning to reflect enrollment. Run `agenix rekey -a` in the default
   development shell with the YubiKey. Review the controller ciphertext.
2. Run `nix flake check`, prepare the permanent workstation tunnel and
   verify DNS. Publish the reviewed installation revision separately.
   Fetch it on the installer and verify the full hash again.
3. Confirm the original identity is still on the mounted target and the
   controller ciphertext decrypts with it. Pipe decryption into `wg pubkey`
   and compare with `hosts/control-01/control-wireguard.pub`. Stop on failure.
4. Only after installation approval run `nixos-install --flake .#control-01`.
   Set a strong console recovery password interactively. Detach the ISO and
   reboot. Verify the SSH host key via console before trusting it in WSL.
   Test admin login over the permanent tunnel and confirm public SSH is
   blocked. Keep console recovery available until both checks pass.
