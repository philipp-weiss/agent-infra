# Sandbox provisioning design

Image publication has an offline preview and a live path awaiting a cloud
trial. Project creation below is still a proposal. The controller coordinates
jobs and WSL authorizes them with the YubiKey. No personal SSH agent,
Hetzner token or Headscale admin credential enters a sandbox.

## Publish an image once per release

From WSL run `./scripts/sandbox-image` for an offline preview. It builds
the locked flake, checks the standalone QCOW2, converts it to a temporary
sparse raw file and prints both digests. Allow space for the raw image.
The preview does not decrypt credentials or contact Hetzner.

### Candidate publication

Use a clean checkout of a reviewed revision after local boot tests.
Connect `wg-admin`, check the controller is running, and keep the YubiKey
attached. The existing `infra/control` OpenTofu state and encrypted local
API token must be available. Run only one import at a time.

```bash
./scripts/sandbox-image --apply
```

Typing `publish` authorizes billable resources and temporary controller
network attachment. The importer uses a dedicated network
(`10.247.93.0/24`) and requires a controller without other Hetzner private
network attachments. Confirm the range is unused before applying.

1. WSL checks the project controller IP against OpenTofu. The pinned
   management SSH session generates a temporary SSH key on the controller
   under its runtime directory. Only the public key goes to the API.
2. Create a powered-off CX23 in fsn1 with a deny-inbound public firewall.
   Attach the builder and controller to the temporary network. Arm Rescue
   before powering on. The Debian image must never boot.
3. Check both private addresses, network membership, routes, firewall and
   controller NIC against provider data. The relay learns the Rescue SSH
   key on that private link and pins it for this transfer. Initial trust
   depends on Hetzner network isolation. There is no independent provider
   attestation of this key. No SSH agent or private API credential is sent
   to Rescue. If private DHCP or SSH fails, stop and inspect the failure.
   Never fall back to public SSH.
4. Rescue checks its metadata ID and name, RAM root, inactive swap, and
   exactly one unmounted disk at `/dev/sda`. It overwrites that disposable
   disk and checks the written byte range against the WSL SHA-256 digest.
5. Power off, snapshot, and verify the source server and architecture.
   The importer records a candidate under
   `~/.local/state/agent-infra/images/`. A separate clone boot test must
   pass before using the snapshot for projects.

The importer attempts to detach the controller and delete its own temporary
builder, network, firewall and key on success or error. If interrupted or
an API action times out, reconcile the exact `import-job` label and IDs
before retrying. Check for remaining charged resources and controller NICs.
Snapshots persist and incur storage charges. Never reuse an initialized
disk as a template. No custom-image cloud-init behavior is assumed.

The image and sandbox profile share label-based mounts, GRUB settings and
root expansion through [sandbox-platform.nix](../modules/sandbox-platform.nix).
Disko remains available for controller installation only. Never repartition
a sandbox clone.

## Create one project

1. Validate the project name and lock its inventory entry. Pin the approved
   snapshot and flake revision. Use a separate OpenTofu root and private
   state per project. Check for collisions with existing VMs, controller
   names and Headscale records. Abort on replacement or deletion.
2. Attach a firewall denying unsolicited public inbound traffic at creation.
   Keep the management WireGuard link independent. Create a temporary
   Hetzner Network with just the controller and the new VM, no routes or
   forwarding. Serialize bootstraps and restrict the controller's host
   firewall to the enrollment service on this link. Verify attachment IDs
   and assigned addresses through the provider API before accepting traffic.
3. The clone generates its own keys. A proposed one-shot client sends only
   its public age recipient and SSH host key to a pinned TLS endpoint on
   the private link. Bind the request to a pending job, exact interface,
   assigned source address, server ID and fresh challenge. Verify proof of
   key possession. Reject changed keys, expired jobs and replay. This trusts
   the provider's network isolation and control plane for initial VM
   identity. It does not attest the VM's software. Keep the endpoint closed
   outside a pending job. Never accept a self-reported instance ID alone.
4. WSL verifies the job over the existing authenticated management channel.
   Build the project profile with the verified recipient, hostname, access
   policy and actual workstation address. Issue a short-lived, single-use
   Headscale key with only `tag:sandbox` just before activation. Pipe it into
   the YubiKey-backed agenix-rekey workflow and deliver only the host-specific
   ciphertext. Keep secrets out of user-data, OpenTofu state, arguments,
   Git history and logs. A YubiKey prompt may be needed for each new VM.
5. The client verifies an operator-signed manifest binding the job, host
   keys, release and expected system closure. Verify the closure before
   activation. The age key must exist before agenix runs. Retry interrupted
   jobs with the same host keys. Never fall back to a public login.
6. Verify the exact node ID, role, server and IP. Pin the previously verified
   SSH key on WSL. Remove the bootstrap link and job permissions before
   allowing project workloads. Check the management network is unreachable,
   public SSH is closed, peer sandbox traffic is blocked and workstation SSH
   works. Check failed units, disk growth, Herdr and Pi after reboot.
   Test phone access separately once a compatible SSH client is available.

## Failure and removal

Expire outstanding enrollment keys and close the temporary link on failure.
Keep failed instances quarantined and report their cost-bearing IDs. Require
explicit approval before deleting a VM or project data. On teardown verify
the recorded IDs, revoke the Headscale node, remove only that project's
resources and reconcile inventory. Preserve the controller and approved
base snapshot. Test interruption, retries and cleanup with a mock provider.

## Provider references

- [Server and snapshot behavior](https://docs.hetzner.com/cloud/servers/faq/)
- [Firewall defaults](https://docs.hetzner.com/cloud/firewalls/faq/)
- [Network isolation and encryption](https://docs.hetzner.com/networking/networks/faq/)
