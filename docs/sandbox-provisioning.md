# Sandbox provisioning design

Image publication runs on `control-01`. Publication and two-clone
validation passed a cloud trial. Persistent project creation awaits its first cloud trial.
An authenticated controller admin authorizes each trial. The controller
issues a short-lived Headscale key after verifying the clone. No personal SSH agent,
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

## Test Headscale enrollment from the controller

Use the existing authenticated admin shell on control-01. Publish a
candidate containing the registration client first. Use the publication
job ID, not the snapshot number.

```bash
sudo sandbox-image --test-headscale "$job"
```

Confirm with `headscale-test`. This authorizes one billable disposable
clone, the temporary private link and one ephemeral Headscale node. The
controller rechecks the verified clone and issues a single-use five-minute
key tagged only `tag:sandbox`. It encrypts the key to the clone's age
recipient. A second pinned TLS exchange requires the same identities and
job before delivery. The clone uses an in-memory key file and a temporary
userspace Tailscale daemon with SSH, route and DNS acceptance disabled.

The controller compares the online node with the expected name, tag, key
ID, public node key and addresses. It expires the enrollment key, removes
only the matching trial node and audits cloud cleanup. The trial does not
grant SSH access or install a persistent project configuration. If interrupted,
check Headscale nodes and key IDs against `/var/lib/sandbox-preauth/`
as well as running the image job audit. Unmatched nodes require review.
Administrative SSH and long-lived secrets still use the YubiKey.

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
  firewall commands and service startup. Disposable Headscale registration
  has a separate local integration test.

## Create one project

In the controller admin shell, use the publication job for an image with
persistent client support. A successful two-clone test of this snapshot
is required. Each test creates two temporary billable servers.

```bash
sudo sandbox-image --test "$job"
sudo sandbox create playground --from "$job"
sudo sandbox list
```

Confirm with `create playground`. This retains one billable CX23, an inbound
deny firewall and a persistent Headscale node. A controller lock serializes
creation. The controller checks local records and Headscale names before
approval. The publisher checks cloud labels before creating resources.
The temporary network is detached and deleted after enrollment.

The controller lists recorded state from `/var/lib/image-publish`, including
incomplete jobs. It does not poll current VM health. The job and enrollment
IDs link to the publisher record and `/var/lib/sandbox-preauth` receipt.
Inspect both after interruption. Servers and firewalls may remain even
on failure. Check the job labels before manual recovery. An existing
record blocks duplicate creation until verified teardown.

Persistent projects enroll through the system Tailscale daemon. The clone
records its node key and addresses under `/var/lib/sandbox-client` after
the second exchange. Never use an enrolled disk as a base image.

### Project SSH

Only new images include the SSH service and only new enrollments have
a host key stored in the controller's root-owned receipt. Existing VMs
require a separately planned replacement or migration.

OpenSSH checks the Headscale URL, tag, node key and assigned addresses
before binding the overlay IPv4 address on `tailscale0`. The NixOS
firewall permits TCP 22 only on that interface. Admin login is restricted
to the configured workstation address. Both roles require hybrid and FIDO
signatures. The controller exports the pin only for an enrolled, online
node with matching receipts. See [WSL access](../README.md#workstation-ssh-client).

From WSL, verify the account and follow service logs on the new project.

```bash
./agent-ssh playground id
./agent-ssh --admin playground sudo journalctl -f -u sshd -u tailscaled -u sandbox-bootstrap
```

### Provisioning design and remaining work

1. Bind each project to a validated snapshot and the deployed revision.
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
4. The controller checks both receipts and verifies the network again.
   Issue a single-use Headscale key scoped to `tag:sandbox` and encrypt it
   directly to the verified recipient. Keep long-lived project secrets in
   the YubiKey-backed agenix-rekey workflow.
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

## Inspect and remove a project

Use the existing admin shell on `control-01`. The status command reads the
Hetzner inventory with the read-only credential and compares the VM,
firewall and Headscale node with the project and enrollment records.

```bash
sudo sandbox list
sudo sandbox status playground
```

Status shows the last recorded lifecycle state, live server state, firewall
attachment and Headscale membership. It does not test SSH or application
health. An ownership mismatch stops the command. Inspect incomplete
enrollments manually using their job labels and recorded IDs.

**Deletion permanently removes the VM and its local disk data.** Back up
any work you need first. In a second shell follow the services.

```bash
sudo journalctl -f -u image-publish.service -u headscale.service
```

Only when you intend to delete that project, run the following command
and type the exact confirmation including the displayed server ID.

```bash
sudo sandbox destroy playground && sudo sandbox list && sudo headscale nodes list
```

The controller verifies the target again, records the pending removal
under `/var/lib/sandbox-lifecycle` and revokes the matching Headscale node.
The publisher verifies the cloud resources independently before removing
the VM and its dedicated firewall. The controller checks that all three
are gone before releasing the name. The base snapshot and historical job
records remain. Preserve lifecycle records alongside the publisher and
enrollment records when backing up the controller.

If interrupted, check status and the service logs. A project marked
`destroying` can still incur charges. After reviewing the IDs, rerun
destroy for the same project to finish removing verified resources.
Changed identities, shared firewalls and additional attachments require
manual inspection.

## Provider references

- [Server and snapshot behavior](https://docs.hetzner.com/cloud/servers/faq/)
- [Firewall defaults](https://docs.hetzner.com/cloud/firewalls/faq/)
- [Network isolation and encryption](https://docs.hetzner.com/networking/networks/faq/)
