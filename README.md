# agent-infra

A NixOS sandbox for each coding project. The initial flake provides a development
shell and formatting check on x86_64 Linux. VM provisioning is still planned.

## Local development

Use Nix with flakes and nix-command enabled. Run from the repository root.

```sh
nix develop
nix fmt flake.nix
nix flake check
```

Stage new files before checking. Formatting currently covers flake.nix.

## Planned architecture

- Each project gets its own NixOS VM in a dedicated Hetzner Cloud project.
- Run Herdr and Pi inside the VM. Give parallel tasks separate Git worktrees.
  Agents in a VM share access to the project and its credentials.
- Connect from a terminal or phone over SSH through a dedicated WireGuard
  network. Keep it separate from personal networks and block traffic between VMs.

Keep real inventory, secrets and provisioning state outside the public checkout.
