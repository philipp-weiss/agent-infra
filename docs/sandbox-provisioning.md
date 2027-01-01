# Sandbox provisioning design

Image publication runs on `control-01`. Publication and two-clone
validation passed a cloud trial. Project creation remains a proposal.
The controller coordinates
jobs and WSL authorizes them with the YubiKey. No personal SSH agent,
Hetzner token or Headscale admin credential enters a sandbox.

## Publish an image once per release

### Controller preview

Deploy the controller from a reviewed Git revision. The installed command
uses that exact revision of the public flake. A dirty source has no release
revision and cannot publish. No checkout, OpenTofu state, SSH agent forwarding
or workstation image transfer is needed on the controller.

Connect over the existing management WireGuard link with `./agent-ssh control`.
In the controller shell run these separately.

```bash
sudo sandbox-image --check
sudo sandbox-image
```

The check reports the revision, available memory, disk space and credential
presence. The preview builds with one Nix job and one core, verifies QCOW2,
converts it to a temporary sparse raw file and prints both digests. Allow for
Nix downloads and build scratch space on the same filesystem as the output.
The preview can fetch from GitHub and Nix caches. It needs no Hetzner token.

### Delegate previews only

Use `./agent-ssh control-preview` from WSL for delegated work. This login
uses two dedicated keys. To rotate them, provision a distinct FIDO
Ed25519 key at `~/.ssh/id_control_preview` and a passphrase-protected hybrid
key at `~/.ssh/id_control_preview_mldsa44`. Review the two public keys,
remove comments and add them under `hosts/control-01/` as `preview.pub`
and `preview-pq.pub` respectively. Deploy both together. The same two-signature
policy applies, including FIDO PIN and touch. Keep admin keys and authenticated
admin sessions out of the automation environment.

Only the management WireGuard workstation can connect. SSH forces the
fixed preview command even when a client supplies another command. The
account has no interactive shell over SSH, forwarding or general sudo.
Its only sudo rule runs the preview coordinator. Repeated previews can
consume compute, network and disk. The build service runs as `image-build`
without cloud credentials. To inspect its logs as admin, use
`sudo journalctl -u image-build.service -b`.

Before provisioning any token, verify that `./agent-ssh control-preview id`
returns preview metadata instead of executing `id`. Also verify the separate
admin login still works. Anyone with admin sudo can read the project token
and bypass these controls.

### Provision the publisher credential once

Use a separate read/write token for the dedicated agent project. Keep the
workstation OpenTofu credential local. Treat controller root access as
access to this project's cloud resources. A separate token allows independent
revocation. The YubiKey protects rekeying, and the running controller can read
the decrypted token without a YubiKey prompt.

On WSL, from a clean checkout, run `./scripts/control-token store-publisher`.
Enter the new token at the hidden prompt only. The helper encrypts to the
YubiKey recipient and refuses to overwrite an existing file. Clear the
clipboard. Review the encrypted output before making it visible to the flake.

```bash
git add -N secrets/image-publisher-token.age
nix develop -c agenix rekey -a
```

Review the master ciphertext and the generated ciphertext under
`secrets/rekeyed/control-01/` before staging either. Commit them together
and deploy the pinned controller revision. The token must be root-owned
with mode 0400 at `/run/agenix/image-publisher-token`. Without it the
controller still builds and previews images, but refuses publication.

### Candidate publication

After local boot tests, start an interactive session on `control-01`.
Keep the SSH session open until cleanup finishes. A local lock serializes
imports. Check the printed revision and digests before confirming.

```bash
sudo sandbox-image --apply
```

Typing `publish` starts the separate `image-publish` service. Systemd
provides the token and approval as service credentials. The worker checks
the approved revision, size and digest before contacting Hetzner. Inspect
progress with `sudo journalctl -fu image-publish.service`. The service can
continue after an SSH disconnect. Check its status before retrying.

Approval authorizes billable resources and temporary SSH access to the
disposable Rescue builder from the controller's public IPv4 address only.
The controller and sandbox ingress policies stay unchanged.

1. Match the controller ID from the Hetzner API to local instance metadata.
   Generate a temporary SSH key under `/run`. Only the public key goes to the API.
2. Create a firewall with exactly one inbound TCP 22 rule for the controller's
   IPv4 /32. Attach it at creation to a powered-off CX23 in fsn1. Verify the
   applied rule, public addresses and absence of private NICs and volumes.
   Arm Rescue before powering on. The Debian image must never boot.
3. Check the controller route and learn the builder's Ed25519 host key over
   public IPv4. This uses trust on first use. An attacker on the initial
   network path could impersonate Rescue. The source firewall restricts
   inbound clients but cannot authenticate the server. Pin that key for the
   transfer and recheck addresses and firewall before starting the writer.
   No personal SSH agent or private API credential goes to Rescue.
4. Rescue checks its metadata ID and name, RAM root, inactive swap, and
   exactly one unmounted disk at `/dev/sda`. It overwrites that disposable
   disk and checks the written byte range against the controller's SHA-256 digest.
5. Power off, snapshot, and verify the source server and architecture.
   The importer records a candidate under
   `/var/lib/image-publish/`. A separate clone boot test must
   pass before using the snapshot for projects.

The importer attempts to delete its own temporary server, firewall and
SSH key on success or error. It then lists resources with the exact
`import-job` label, including networks from older runs. Check the journal
for each deletion and the inventory's separate `cleanup` result. If
interrupted, run this on the controller with the job ID from the log.

```bash
sudo sandbox-image --audit "$job"
```

This admin-only audit lists temporary resources without changing them.
It uses the publisher's project credential. A failed query or remaining
resource produces a nonzero exit. Check the reported IDs before retrying.
The label check excludes snapshots and cannot detect removed labels.
Snapshots persist and incur storage charges. Never reuse an initialized
disk as a template. No custom-image cloud-init behavior is assumed.

The image and sandbox profile share label-based mounts, GRUB settings and
root expansion through [sandbox-platform.nix](../modules/sandbox-platform.nix).
Disko remains available for controller installation only. Never repartition
a sandbox clone.

### Validate a candidate

On the deployed controller, use the original publication job ID in `job`.
The command checks the local record and provider snapshot label. It does
not rebuild, republish or delete the snapshot.

```bash
sudo sandbox-image --test "$job"
```

Typing `test` approves creation and deletion of two billable CX23 clones
in sequence. Record the new test job ID. Follow progress with
`sudo journalctl -fu image-publish.service`. Each clone gets the same
controller-only IPv4 SSH firewall rule as the publisher. After 90 seconds
the controller expects TCP 22 to refuse or time out, requests a graceful
shutdown and boots Rescue with a temporary key. Rescue mounts the root
filesystem read-only and checks filesystem growth, executable paths for
Herdr and Pi, and first-boot age and SSH public keys. The controller
compares the two pairs of fingerprints and audits cleanup after each clone.

A pass gives evidence of first boot. It does not check all systemd units,
run the tools or prove SSH isolation from every network. The test job
record is separate from the candidate. After an interruption or failure,
run `sudo sandbox-image --audit "$test_job"` with the new ID and review
any remaining resources before retrying.

## Enrollment credentials

On WSL, `./scripts/control-token enrollment-cert` generates a 365-day
ML-DSA-65 certificate for the private address, tests a TLS 1.3 handshake
and encrypts its private key from memory to the master recipient. It
refuses replacement. Review `hosts/control-01/enrollment.crt` and
`secrets/enrollment-tls.age`. Plan rotation and image replacement before
expiry. No private key belongs in the image.

Create a separate **Read** token named `control-01-enrollment-inventory`
in the dedicated Hetzner project. Run `./scripts/control-token store-inventory`
and enter it at the hidden prompt. Clear the clipboard. The helper checks
the encrypted file format. Verify the permission in Hetzner separately.
Review both master envelopes before running these commands from WSL.

```bash
git add -N secrets/enrollment-tls.age secrets/enrollment-inventory.age
nix develop -c agenix rekey -a
nix flake check
```

Review the controller ciphertexts under `secrets/rekeyed/control-01/`
before staging. Neither enrollment role is activated by adding secrets.

## Test private enrollment on a disposable clone

The base image includes the [enrollment client](../modules/enrollment.nix).
The controller has an on-demand listener and firewall service. Neither
starts at boot. Both roles pin the same public certificate. The client
requires the private route to 10.247.93.2 through 10.247.93.1 before TLS.
No SSH or Headscale login is enabled by this test.

Before deployment verify that the controller's public and management
interfaces are distinct from the reserved private interface below. Deploy
the controller and use the candidate publication job ID in `job`. For an
earlier revision the controller first rebuilds locally and requires the
same raw size and both SHA-256 digests (QCOW2 and raw). Publish a new
candidate if the image changed. From the controller admin shell run

```bash
sudo sandbox-image --test-enrollment "$job"
```

Check the proposed snapshot before typing `enroll-test`. Keep the shell
open. The trial creates and deletes one billable CX23, an empty inbound
firewall and a private network attached temporarily to the controller.
It preserves the snapshot. Follow the three services in a second shell.

```bash
sudo journalctl -f -u image-publish -u sandbox-gate -u sandbox-bootstrap
```

The publisher verifies the controller NIC before attaching the stopped
clone. It sends resource IDs to the admin process over a restricted local
socket. The admin process starts the gate and compares both receipts.
The publisher waits up to six minutes for the reply, then cleans up on
success or failure. Look for `Private enrollment and cleanup passed`.
If interrupted, audit the **new** img- job ID with `sudo sandbox-image
--audit "$test_job"` and check the controller attachment before retrying.
A clean audit covers labeled temporary resources only.

## Approve a pending trial from WSL

The optional `sandbox-approve` account can connect only from the management
workstation. Its SSH command relays one pending approval through a local
Unix socket. It has no sudo rule, interactive login, forwarding or
permission to start trials. The admin still starts trials on control-01.

### One-time setup

With the YubiKey attached in WSL run `./scripts/approval-keys`. Choose a
passphrase for the hybrid key. The helper keeps private keys under
`~/.ssh` and writes only the two comment-free public keys under
`hosts/control-01`. Review both before making them visible to the flake.

```bash
git add -N hosts/control-01/approval.pub hosts/control-01/approval-pq.pub
./scripts/test-ssh control-approval
nix flake check
```

Deploy the reviewed commit before using the approval account. Missing
keys keep the role out of AllowUsers. A partial pair fails evaluation.

### Trial

1. From WSL, run `./scripts/approve --connect` to authenticate the
   restricted account before starting the timer. This is optional.
2. In your existing controller admin session, run
   `sudo sandbox-image --test-approval "$job"` using the publication ID.
   Review the snapshot and confirm with `approval-test`. The usual billable
   disposable clone and temporary private network are created.
3. When the controller displays the server and snapshot, run
   `./scripts/approve` in WSL within 120 seconds. Check both numbers
   against the controller terminal before typing `approve`. Complete the
   hardware challenge and agenix rekey prompts. The key is expired at
   the end of the exercise. Verify cleanup in the controller terminal.
4. Use `./scripts/approve --close` to end connection reuse early.

Only the approval connection persists, for ten idle minutes. A process
running as your WSL user could reuse that connection to see public job
details or interrupt the trial. It still needs the hardware challenge
to authorize issuance. Admin SSH connections remain independent. An
interrupted or timed-out exchange fails the trial and triggers cleanup.

## Test Headscale key approval from WSL

After deploying the controller, connect the management WireGuard tunnel
and run the following in WSL using a **publication** job ID.

```bash
./scripts/prepare-headscale "$job"
```

Typing `preauth-test` authorizes one billable private enrollment trial.
It uses the same snapshot verification and cleanup as the preceding test.
WSL connects over the pinned admin SSH channel. Keep the terminal open.
After the private handshake, check the displayed server and snapshot.
Type `approve` to decrypt a fresh YubiKey challenge bound to the job,
the public identities and the sandbox tag. Approval has a 100-second
window. The controller checks the live provider attachments again before
claiming the job and issuing one single-use, five-minute `tag:sandbox` key.

Only the master-encrypted key travels to WSL. Expect another YubiKey
prompt as agenix-rekey re-encrypts it to the verified host recipient.
The temporary flake uses the project lock and contains public data and
ciphertext only. Nix may retain encrypted inputs until garbage collection.
WSL checks the output format and discards the test ciphertext. The
controller expires the key by ID on success or failure. An abrupt kill or
API failure can leave it valid until the five-minute expiry. Review
`/var/lib/sandbox-preauth/<enrollment-job>.json` on control-01 for the ID
when available. Use the same image job audit procedure on interruption.

This exercise does not send the key to the clone or register a node.
Actual delivery belongs with the signed project configuration.

## Bootstrap identity exchange

Run `nix build --no-link .#checks.x86_64-linux.enrollment` for the
loopback TLS test with disposable keys.

- Reserve `enp7s0` for the controller's temporary NIC. Verify this name
  before enabling the role. Its NixOS firewall drops incoming traffic on
  that interface except DHCP replies and the time-limited enrollment rule.
  The gate assumes the controller uses the dual-stack iptables firewall.
  Provision a separate read-only project token through agenix-rekey at
  `/run/agenix/enrollment-inventory`. Only the gate receives this credential.
- The disposable test serializes jobs and prepares a
  dedicated cloud network (10.247.93.0/24), a clone with an empty public
  firewall and the controller attachment. Label the network, firewall
  and clone with `enroll-job` equal to the job ID. Check the planned and
  actual NIC before attaching the untrusted guest.
- Write a root-only `/run/sandbox-enrollment/request.json` with exactly
  `job` (enroll- followed by 32 random lowercase hexadecimal digits),
  `server`, `network`, `firewall`, `snapshot` (positive numeric IDs) and
  `expires` (Unix seconds, at most five minutes ahead). The snapshot ID
  must come from the approved release inventory.
- Start `sandbox-gate.service`. It checks Hetzner inventory, the local
  instance ID, private NIC MAC and route. It temporarily permits only
  TCP from 10.247.93.3 to 10.247.93.2 port 8443 on the reserved NIC.
  It passes a restricted pending job to `sandbox-bootstrap.service`.
  The listener accepts one connection. The clone checks its metadata ID,
  decrypts a random age challenge and signs the job, identities and
  challenge with the hybrid SSH host key.
- The gate removes the exception and rechecks the network before recording
  success. The rule has a kernel time limit and a systemd stop hook.
  Require matching job files in both `/var/lib/sandbox-bootstrap/` (public
  identities) and `/var/lib/sandbox-gate/` (verified request). Treat either
  file alone as incomplete. Reconcile interrupted jobs before retrying.
  Neither file grants access or establishes continuous network integrity.
- The offline tests exercise TLS on loopback and simulate provider data,
  firewall commands and service startup. Live networking, YubiKey approval,
  configuration delivery, resource creation and teardown remain pending.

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
