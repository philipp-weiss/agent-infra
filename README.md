# agent-infra

A NixOS sandbox for each coding project. The initial flake provides a development
shell and formatting check on x86_64 Linux. VM provisioning is still planned.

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

`control-01` is the permanent Headscale coordinator and management host.
It installs the `sandbox` CLI. Try the same commands locally from this checkout.

```sh
nix run .#sandbox -- list
nix run .#sandbox -- plan playground
```

On the control host use `sandbox list` and `sandbox plan playground`.
The list shows configured profiles. The preview reads the selected profile
(default `sandbox-01`) and reports its platform, tools and access settings.
It does not query Hetzner, reserve names or create resources.

Private management access and provisioning are pending. Keep the controller
off the tailnet it coordinates. Only the HTTPS service and HTTP redirect
are intended for public access. Keep cloud API credentials out of sandboxes.

## Sandbox host

**Do not install sandbox-01 yet.** The current x86_64 Hetzner Cloud target
is for local evaluation. It has no SSH
or tailnet access. The workstation public keys are staged in the host configuration. SSH remains disabled.

- Check the target with `nix eval .#nixosConfigurations.sandbox-01.config.system.build.toplevel.drvPath`.
- Verify the VM disk before installation. The disko layout assumes
  `/dev/sda` and would replace its contents with GPT, a BIOS boot partition,
  a 512 MiB EFI partition and an ext4 root filesystem.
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
Choose a public hostname for `hosts/control-01/default.nix`, replace the
`.invalid` placeholder and point DNS directly at that VM. Set up an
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
Encrypt it with the enrolled YubiKey using agenix-rekey. Keep plaintext out
of Git, the Nix store and terminal history. The project explicitly pairs the YubiKey
plugin descriptor with its hybrid `age1tagpq1` recipient. Forks must replace
both public files before encrypting anything.

Generate a unique native hybrid age identity on each VM using age 1.4 or newer.
Keep it root-only at `/var/lib/agenix/host.agekey` (0600). Verify its
`age1pq1` public recipient through the provider console and store only that
recipient in `hosts/sandbox-01/host-age.pub`. SSH host keys are independent.

Merge the following into the existing sandbox host settings after host enrollment. Replace the sample URL and workstation IPv4 address.
The workstation address must match its actual Headscale assignment.

```nix
{
  age.rekey.hostPubkey = ./host-age.pub;
  agentSandbox = {
    headscale = {
      enable = true;
      serverURL = "https://headscale.example.invalid";
      rekeyFile = ../../secrets/sandbox-01-enrollment.age;
    };
    ssh = {
      enable = true;
      workstationIPv4 = "100.64.0.2";
    };
  };
}
```

Run `agenix rekey -a` in the development shell. Review and stage only
encrypted outputs. The VM reads the enrollment key from a root-only file.
Use a fresh key for a replacement VM. Never clone enrolled client state.

## SSH authentication

SSH remains disabled on both hosts pending key enrollment and recovery
access. The shared policy requires ML-KEM-768 + X25519 key exchange and
an ML-DSA-44 + Ed25519 host signature. Verify each host fingerprint over
the provider console before trusting it.

Each account needs exactly two distinct public keys, one FIDO Ed25519 key
with touch and user verification and one hybrid ML-DSA-44 + Ed25519 key.
OpenSSH requires both signatures. Keep the software key encrypted with an
independent passphrase on the client. Never copy a private SSH key to Git
or forward a workstation agent into a sandbox.

Control accepts only admin once a private management path is configured.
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

Before connecting, configure private name resolution for both hosts and
verify the hybrid public host keys through the provider console. Put the
verified full public keys in `~/.ssh/known_hosts_agent_infra`, one line per
host prefixed by its hostname. Unknown or changed host keys are rejected.
Use `ssh -G -F client/ssh_config sandbox-dev` to inspect settings offline.

## Local SSH authentication test

From an unprivileged WSL account with OpenSSH 10.6 or newer and Nix, run
`./scripts/test-ssh --offline` to check that one valid hybrid signature only
achieves partial authentication. Run `./scripts/test-ssh sandbox-dev` to
repeat that check and then authenticate with both real development keys.
Enter the development key passphrase and FIDO PIN locally and touch the key.

The client connects to a temporary sshd over pipes. No port opens. The
test uses the generated sandbox policy with the local username, temporary
host key and authorized keys, PAM disabled and a fixed command. It bypasses
agent caching. Network rules, VM accounts and PAM still require live tests.
