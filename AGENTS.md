# Working on agent-infra

- Use terminal commands and keep changes scoped to the current setup step.
- This repository is public. Host definitions, reviewed public keys and
  age ciphertext belong here. Check public keys for identifying comments.
  Keep plaintext credentials, private keys, memory and OpenTofu state out.
  Never stage a secret based on its file extension alone.
- Protect secrets with YubiKey-backed agenix-rekey. Never forward a personal
  SSH agent into a sandbox or give agents infrastructure credentials.
- Preserve one VM per project and a dedicated WireGuard network with no routes
  to personal infrastructure. Worktrees share the VM's security boundary.
- Review new files before staging them. Run `nix fmt flake.nix` after editing
  flake.nix and `nix flake check` before reporting success.
- Only provision resources, deploy or commit when explicitly requested.
