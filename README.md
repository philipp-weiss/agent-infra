# agent-infra

A NixOS sandbox for each coding project. The initial flake provides a development
shell and formatting check on x86_64 Linux. OpenTofu describes the controller VM. See the [sandbox provisioning design](docs/sandbox-provisioning.md) for the planned workflow.

## Local development

Use Nix with flakes and nix-command enabled. Run from the repository root.

```sh
nix develop
nix fmt flake.nix modules/*.nix packages/*.nix hosts/*/*.nix
nix flake check
```

Stage new files before checking.

## Planned architecture

- Each project gets its own NixOS VM in a dedicated Hetzner Cloud project.
- Run Herdr and Pi inside the VM. Give parallel tasks separate Git worktrees.
  Agents in a VM share access to the project and its credentials.
- Connect from a terminal or phone over SSH through a dedicated Headscale
  network. Keep it separate from personal networks and block traffic between VMs.

Host definitions live under `hosts/<name>/`. This public flake also tracks
reviewed public keys and age ciphertext. Publication exposes host metadata,
key comments and ciphertext in Git history. Keep plaintext credentials,
private keys, personal memory and OpenTofu state outside the checkout.

## Management host

From WSL, run `./scripts/deploy-control` to switch to the exact commit shared
by local HEAD and GitHub main. It rejects tracked edits, opens WireGuard if
needed and closes only a tunnel it started. It checks failed units, Headscale,
Caddy, the publisher revision and credential, and public HTTPS health.
A failed check after activation does not automatically roll back.

`control-01` is the permanent Headscale coordinator and management host.
Preview the configured profiles locally from this checkout.

```sh
nix run .#sandbox -- list
nix run .#sandbox -- plan playground
```

On the control host use `sandbox profiles` and `sandbox plan playground`.
The list shows configured profiles. The preview reads the selected profile
(default `sandbox-01`) and reports its platform, tools and access settings.
It does not query Hetzner, reserve names or create resources.

From an existing controller admin shell, `sudo sandbox list` shows project
records. See [project creation](docs/sandbox-provisioning.md#create-one-project)
before using `sudo sandbox create NAME --from JOB`. This retains a billable
VM. Use `sudo sandbox status NAME` to check live ownership and connectivity
to Headscale. See [project removal](docs/sandbox-provisioning.md#inspect-and-remove-a-project)
before using `sudo sandbox destroy NAME`. Project SSH requires an image built with the enrollment-gated SSH service.

### Controller provisioning preview

Run these checks from the repository root. The test uses a mock provider,
requires no Hetzner token and creates no cloud resources.

```sh
nix develop
tofu -chdir=infra/control init -lockfile=readonly
tofu -chdir=infra/control fmt -check
tofu -chdir=infra/control validate
tofu -chdir=infra/control test
```

The configuration targets a CX23 in Falkenstein with IPv4, IPv6, backups,
delete and rebuild protection. The firewall attaches at creation and permits
inbound TCP 80/443 and UDP 51820. The initial image is Debian 13.
The image has no management tunnel and public SSH
is blocked. Follow the [console installation runbook](infra/control/INSTALL.md) first.
Coordinate rebuild protection with the installation procedure.

Before a live plan, register a dedicated bootstrap SSH public key named
`control-01-bootstrap` in the separate agent-infra project. Supply that
project's token only to the operator's OpenTofu process via `HCLOUD_TOKEN`
from a YubiKey-backed secret. Never put it in HCL, shell history or a VM.
Use the default workspace. Local state belongs under
`~/.local/state/agent-infra/control/`. Use a private directory (0700),
restrict file creation with `umask 077`, and keep saved plans there too.
Keep the provider lock file under version control.

### Operator token

In the dedicated Hetzner project, create a token for the workstation.
Read access is enough for the preview. Provisioning later requires write
access. From the repository root, run these commands individually.

```sh
./scripts/control-token store
./scripts/control-token verify
```

Paste the token only at the hidden terminal prompt. The helper encrypts it
to the project YubiKey recipient in ignored `private/hetzner-control.age`
and refuses to overwrite an existing file. Verification checks local
decryption only. Clear your clipboard after pasting.

Once the bootstrap key exists and OpenTofu is initialized, run
`./scripts/control-token plan`. This passes the decrypted token to the
OpenTofu process via its environment.
After completing the pre-provisioning checks in the installation runbook,
run `./scripts/control-token apply` in an interactive terminal. Review the
fresh plan. For initial creation expect only the controller and its firewall.
Type `yes` only to start billable provisioning. This step does not install NixOS.

### Private controller access

The optional `controlManagement` module uses a dedicated WireGuard tunnel
independent of Headscale. It is disabled until enrollment. Keep the controller
off the tailnet it coordinates and cloud API credentials out of sandboxes.

- Verify the addresses do not overlap workstation routes. Use a fresh WSL
  peer with address `10.77.0.2/32`, AllowedIPs `10.77.0.1/32` and endpoint
  `headscale.pweiss.org:51820` after verifying DNS and the controller peer key.
  Keep both private keys encrypted with YubiKey-backed agenix-rekey.
- Set `age.rekey.hostPubkey` to the verified controller recipient and set
  `controlManagement.workstationPublicKey` and `controlManagement.rekeyFile`
  (encrypted controller WireGuard key) before enabling `controlManagement.enable`.
- Permit public TCP 80/443 and UDP 51820. SSH is limited to the workstation
  on `wg-admin`. Forwarding is disabled. Verify console recovery and test
  access with the tunnel up and down before relying on it.

## Sandbox base image

Build on x86_64 Linux without KVM, loop devices or privileged mounts.
The root filesystem starts at 8 GiB and grows on first boot.

```bash
nix build .#sandbox-image
ls -lh result/sandbox-base.qcow2
```

The image includes Herdr, Pi and the subagent extension. It uses a hybrid
BIOS/UEFI disk with a growable ext4 root. The flake pins the build inputs.
To compare another build with the same store output, run `nix build .#sandbox-image --rebuild --no-link`.

The offline template contains no enrolled Tailscale state or age secrets.
OpenSSH starts only after project enrollment. On boot, `sandbox-identity.service` generates missing
hybrid age and SSH host keys locally. It preserves existing keys and fails
if either key is unreadable or has the wrong type. The controller assigns the project name during Headscale enrollment.
Keep the original image unbooted. Use a disposable overlay for local tests.

Only `control-01` installs the publisher. From its admin shell run
`sudo sandbox-image --check` to see capacity and credential status.
Then `sudo sandbox-image` builds and verifies the deployed revision without
calling Hetzner. For delegated previews, use `./agent-ssh control-preview`
after enrolling separate keys. Keep the admin session private.
See the [publication runbook](docs/sandbox-provisioning.md)
for credentials, the billable import and cleanup.

## Sandbox host

**Do not install sandbox-01 yet.** The current x86_64 Hetzner Cloud target
is for local evaluation. It has no SSH
or tailnet access. The workstation public keys are staged in the host configuration. SSH remains disabled.

- Check the target with `nix eval .#nixosConfigurations.sandbox-01.config.system.build.toplevel.drvPath`.
- Use a clone of the base image. Both profiles import
  [sandbox-platform.nix](modules/sandbox-platform.nix) and mount the existing
  `nixos` and `ESP` filesystems by label. Check for these labels and the
  expected GRUB disk `/dev/sda` before activation. Never run Disko on a clone.
- For enrollment, supply the
  settings below in `hosts/sandbox-01/default.nix` and arrange recovery
  access before removing the installation warning.

## Sandbox module

The module creates two accounts with private home directories.

- `dev` runs Herdr and coding agents with Git in `/home/dev/workspace`.
  All processes under this account share files and credentials.
- `admin` has passwordless sudo for system maintenance. Treat its SSH key
  as root access. Keep it on the trusted workstation.

## Herdr and Pi

The first host enables `agentSandbox.herdr.enable`, `agentSandbox.pi.enable`
and `agentSandbox.pi.herdrSubagents.enable` for dev. Herdr, Herdr Core and Pi
come from the locked unstable input. NixOS stays on stable. The Pi wrapper loads
[oddlama/pi-herdr-subagents](https://github.com/oddlama/pi-herdr-subagents)
from the Nix store. No separate Pi installation step is needed.

After enrollment, connect as dev and run these commands from the project
checkout on the VM. Start the supervisor once, then attach from either device.

```sh
hc run --bg --name supervisor -- pi
hc attach supervisor
```

Open `/subagents` in Pi. Detach with Ctrl+backslash and use
`hc attach supervisor` to return. The extension requires a Core terminal.
Running Pi in a standalone `herdr` pane alone does not activate it.

Model credentials are not configured. Child sessions share dev's access
and consume model quota. Ask Pi for separate Git worktrees when editing
in parallel. The extension does not create them automatically.

## Dedicated Headscale network

**Both hosts are evaluation targets. Do not install them yet.** The
dedicated coordinator uses Caddy on TCP 80/443 and Headscale on loopback.
Once the VM has a public IPv4 address, create an explicit A record for
`headscale.pweiss.org` pointing directly to `control-01`. Verify that the
A record and any AAAA record resolve only to this VM before connecting
clients. Do not rely on wildcard DNS or proxy through another host. Set up an
administrative access and recovery path before installation. Back up
Headscale state and protect the coordinator separately from the agents.

Use the official Tailscale clients with the custom Headscale URL on WSL
and Android. Use an independent tailnet without subnet routers or exit
nodes. Disable forwarding on the workstation. The default relay list
can use Tailscale-operated DERP servers.

The [policy](hosts/control-01/policy.json) allows only TCP 22 from
`tag:workstation` and `tag:phone` to `tag:sandbox`. Assign tags through
the coordinator. Verify the policy against enrolled devices before use.
The rules cover the tailnet only. Public internet egress remains available.

## Sandbox enrollment

Use a short-lived, single-use Headscale preauth key scoped to `tag:sandbox`.
For the [disposable trial](docs/sandbox-provisioning.md#test-headscale-enrollment-from-the-controller), the controller encrypts it directly to the verified clone.
Keep long-lived secrets in YubiKey-backed agenix-rekey. Keep plaintext out
of Git, the Nix store and terminal history. The project explicitly pairs the YubiKey
plugin descriptor with its hybrid `age1tagpq1` recipient. Forks must replace
both public files before encrypting anything.

### Manual profile installation (separate from sandbox create)

For unattended first boot, initialize identities on the VM before activating
the enrolled configuration. From an authenticated installer with a fresh
clone mounted at `/mnt`, run the same initializer as root on the target.
Check that `/mnt` is the intended root partition first.

```bash
mountpoint -q /mnt && nix run .#sandbox-identity -- /mnt
```

This step must precede agenix activation. A boot service alone runs too late
to decrypt a first-boot secret. The private age identity stays at
`/var/lib/agenix/host.agekey` (0600) on the clone. Retrieve only
`/mnt/var/lib/agenix/host-age.pub` and
`/mnt/etc/ssh/ssh_host_mldsa44_ed25519_key.pub` over the authenticated
installation channel. Verify the age recipient and SSH fingerprint before
rekeying or pinning. Never initialize keys on the shared template.

Merge the following into the existing sandbox host settings after host enrollment. Replace the sample URL and workstation IPv4 address.
The workstation address must match its actual Headscale assignment.

```nix
{
  age.rekey.hostPubkey = lib.trim (builtins.readFile ./host-age.pub);
  agentSandbox = {
    headscale = {
      enable = true;
      serverURL = "https://headscale.pweiss.org";
      rekeyFile = ../../secrets/sandbox-01-enrollment.age;
    };
    ssh = {
      enable = true;
      workstationIPv4 = "100.64.0.1";
    };
  };
}
```

Run `agenix rekey -a` in the development shell. Review and stage only
encrypted outputs. On the enrolled host, `sandbox-enroll.service` passes the
root-only secret path to Tailscale and waits for connectivity. SSH startup
requires the expected Headscale URL, exactly `tag:sandbox`, and disabled
Tailscale SSH, DNS overrides and subnet route acceptance. An already
connected client skips key use.
Check the result with `systemctl status sandbox-enroll`.
Use a fresh key for a replacement VM. Never clone enrolled client state.

## SSH authentication

Fresh clones have no SSH listener. The shared policy requires ML-KEM-768 + X25519 key exchange and
an ML-DSA-44 + Ed25519 host signature. Verify each host fingerprint over
the authenticated installation channel before trusting it.

Each account needs exactly two distinct public keys, one FIDO Ed25519 key
with touch and user verification and one hybrid ML-DSA-44 + Ed25519 key.
OpenSSH requires both signatures. Keep the software key encrypted with an
independent passphrase on the client. Never copy a private SSH key to Git
or forward a workstation agent into a sandbox.

Control accepts only admin from the management workstation over WireGuard.
Sandbox SSH opens only on tailscale0, with admin limited to the workstation
tailnet IPv4 address. Tailscale SSH stays disabled. Android access is pending
a compatible two-key client and a separate enrollment design. Adding a third
key to dev would break the one-key-per-algorithm guarantee.

## Workstation SSH client

Run `./agent-ssh shell` from the checkout for a temporary Bash session with
a dedicated SSH agent. After enrollment, use the commands below. The helper
works without the shell too, with no agent caching.

| Command | Destination | Key lifetime |
| --- | --- | --- |
| `./agent-ssh control` | admin@control-01 | 5 minutes |
| `./agent-ssh sandbox-admin` | admin@sandbox-01 over IPv4 | 10 minutes |
| `./agent-ssh sandbox-dev` | dev@sandbox-01 | 1 hour |

The timer starts when each key is added. Exit the temporary shell to stop
the agent early. OpenSSH can cache both identities, including the FIDO
handle. New authentications still require hardware verification and touch.
No SSH connections are multiplexed or agents forwarded.

For a newly provisioned project, connect from WSL with the project name.

```bash
./agent-ssh playground
./agent-ssh --admin playground
```

The default account is `dev`. The first connection requires the management
WireGuard link and the existing verified `control-01` pin in
`~/.ssh/known_hosts_agent_infra`. The helper authenticates to the controller
once to retrieve the verified host key and overlay IPv4 address. Expect
separate controller and sandbox authentication prompts the first time.
The two project roles share the pin in `~/.ssh/agent-infra-projects/PROJECT`.
Subsequent connections use the cached record and require only the agent
tailnet. A changed key fails closed. After a deliberate replacement, check
`sudo sandbox status PROJECT` and `sudo sandbox ssh-info PROJECT` on the
controller before moving the old pin aside and reconnecting. Never accept
an unexplained host-key change.

Use `ssh -G -F client/ssh_config sandbox-dev` to inspect settings offline.

## Local SSH authentication test

From an unprivileged WSL account with OpenSSH 10.6 or newer and Nix, run
`./scripts/test-ssh --offline` to check that one valid hybrid signature only
achieves partial authentication. To repeat that check and then authenticate with both keys for a profile,
run one of the following commands.

```sh
./scripts/test-ssh sandbox-dev
./scripts/test-ssh sandbox-admin
./scripts/test-ssh control
```

Enter the selected key’s passphrase and FIDO PIN locally and touch the key.
All three profiles use the sandbox policy for this test.

The client connects to a temporary sshd over pipes. No port opens. The
test uses the generated sandbox policy with the local username, temporary
host key and authorized keys, PAM disabled and a fixed command. It bypasses
agent caching. Network rules, VM accounts and PAM still require live tests.

## TODO

- [ ] Test SSH and agenix recovery with the backup YubiKey once it arrives.
