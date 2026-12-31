"""Publish a single candidate snapshot. No API calls in preview mode."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TOKEN = Path("/run/agenix/image-publisher-token")
INVENTORY = Path("/var/lib/image-publish")
WORK = Path("/var/lib/image-build/work")
REPORT = Path("/run/image-build.json")
LOCK = Path("/run/image-controller.lock")
APPROVAL = Path("/run/image-approval.json")
SUBNET = "10.247.93.0/24"
CONTROL_IP = "10.247.93.2"
BUILDER_IP = "10.247.93.3"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def read(*args):
    return sp.check_output(args, text=True).strip()


def checksum(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_controller():
    require(socket.gethostname() == "control-01", "Run on control-01 only")
    require(os.geteuid() == 0, "Use sudo sandbox-image on control-01")


def check_token(path):
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o400,
            "Expected a root-owned 0400 agenix token")


def capacity():
    memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    return dict(nix_free_gib=round(shutil.disk_usage("/nix").free / 2**30, 2),
                state_free_gib=round(shutil.disk_usage("/var/lib").free / 2**30, 2),
                available_ram_mib=int(memory["MemAvailable"].split()[0]) // 1024)


def prepare(directory, revision):
    require(re.fullmatch("[0-9a-f]{40}", revision), "Deploy from a pinned, clean Git revision")
    out = read("nix", "--extra-experimental-features", "nix-command flakes",
               "build", "--max-jobs", "1", "--cores", "1", "--no-write-lock-file",
               "--out-link", directory / "image",
               "--print-out-paths", f"github:philipp-weiss/agent-infra/{revision}#sandbox-image")
    image = Path(out) / "sandbox-base.qcow2"
    info = json.loads(read("qemu-img", "info", "--output=json", image))
    require(info["format"] == "qcow2" and "backing-filename" not in info,
            "Expected a standalone QCOW2 image")
    read("qemu-img", "check", "-f", "qcow2", image)
    require(shutil.disk_usage(directory).free > info["virtual-size"],
            "Insufficient disk space for raw conversion")
    raw = directory / "sandbox.raw"
    read("qemu-img", "convert", "-f", "qcow2", "-O", "raw", image, raw)
    require(raw.stat().st_size == info["virtual-size"], "Raw size mismatch")
    return raw, dict(revision=revision, architecture="x86",
                     image=str(image), qcow2_sha256=checksum(image),
                     bytes=raw.stat().st_size, sha256=checksum(raw))


def cloud_cli(token, config):
    def call(*args, output=False):
        cmd = ["hcloud", "--config", str(config), "--endpoint",
               "https://api.hetzner.cloud/v1", *map(str, args)]
        if output:
            cmd.extend(["-o", "json"])
        result = sp.run(cmd, check=True, stdout=sp.PIPE, timeout=1800,
                        env={"PATH": os.environ["PATH"], "HCLOUD_TOKEN": token,
                             "HOME": str(config.parent), "SSL_CERT_FILE": ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt"})
        return json.loads(result.stdout) if output else None
    return call


def describe(call, kind, ref):
    return call(kind, "describe", ref, output=True)


def owned(call, kind, ref, job):
    obj = describe(call, kind, ref)
    require(obj["name"] == job and obj["labels"].get("import-job") == job
            and int(obj["id"]) > 0 and str(ref) in (job, str(obj["id"])),
            f"Unexpected {kind} ownership for {ref}")
    return obj


def delete_owned(call, kind, ref, job):
    owned(call, kind, ref, job)
    call(kind, "delete", ref)


def check_link(call, ctrl, builder, network, firewall, job):
    net = owned(call, "network", network, job)
    require(set(net["servers"]) == {ctrl, builder} and not net["routes"]
            and net["ip_range"] == SUBNET, "Unexpected network membership or routes")
    require(not owned(call, "firewall", firewall, job)["rules"], "Unexpected firewall rules")
    vm = owned(call, "server", builder, job)
    rules = vm["public_net"]["firewalls"]
    require(len(rules) == 1 and rules[0]["id"] == firewall and rules[0]["status"] == "applied",
            "Missing builder firewall")
    require(not vm["volumes"] and vm["status"] == "running",
            "Expected only a Rescue builder with no volumes")
    admin = describe(call, "server", ctrl)
    require(admin["name"] == "control-01", "Controller mismatch")
    for host, ip in [(admin, CONTROL_IP), (vm, BUILDER_IP)]:
        links = host["private_net"]
        require(len(links) == 1 and links[0]["network"] == network and links[0]["ip"] == ip
                and not links[0]["alias_ips"], "Unexpected private NIC")
    return admin["private_net"][0]["mac_address"]


def line(proc, seconds):
    require(select.select([proc.stdout], [], [], seconds)[0], "Controller relay timed out")
    reply = proc.stdout.readline(4096).decode().strip()
    require(reply, "Controller relay exited")
    return reply


def relay():
    writer = shlex.quote((HERE / "write-rescue.sh").read_text())
    return sp.Popen(["bash", HERE / "relay.sh", writer], stdin=sp.PIPE, stdout=sp.PIPE)


def close_relay(proc):
    proc.stdin.close()
    if proc.poll() is None:
        proc.terminate()
    proc.wait(timeout=15)


def transfer(proc, raw, meta, builder, job, mac, verify):
    proc.stdin.write(f"{builder} {job} {meta['bytes']} {meta['sha256']} {mac}\n".encode())
    proc.stdin.flush()
    require(line(proc, 660) == "ready", "Private Rescue SSH unavailable")
    require(verify() == mac, "Private network changed")
    with raw.open("rb") as f:
        shutil.copyfileobj(f, proc.stdin, 1024 * 1024)
    proc.stdin.close()
    require(line(proc, 1800) == f"verified {builder} {meta['sha256']}",
            "Rescue disk readback did not match")
    require(proc.wait(timeout=30) == 0, "Transfer failed")


def publish(call, raw, meta, job, record):
    label = "import-job=" + job
    ctrl = describe(call, "server", "control-01")
    require(ctrl["name"] == "control-01" and ctrl["status"] == "running"
            and not ctrl["private_net"], "Expected an isolated, running controller")
    cid = ctrl["id"]
    local_id = read("curl", "--noproxy", "*", "-fsS", "--max-time", "5",
                    "http://169.254.169.254/hetzner/v1/metadata/instance-id")
    require(str(cid) == local_id, "Controller does not match local instance ID")
    with ExitStack() as stack:
        def create(kind, *args):
            call(kind, "create", "--name", job, "--label", label, *args)
            ref = owned(call, kind, job, job)["id"]
            require(kind != "server" or ref != cid, "Refusing controller as builder")
            stack.callback(delete_owned, call, kind, ref, job)
            print(f"Temporary {kind} {ref}", flush=True)
            return ref

        proc = relay()
        stack.callback(close_relay, proc)
        key = line(proc, 180)
        require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+ image-import", key),
                "Invalid ephemeral public key")
        ssh = create("ssh-key", "--public-key", key)
        fw = create("firewall")
        net = create("network", "--ip-range", SUBNET)
        call("network", "add-subnet", "--type", "cloud", "--network-zone", "eu-central",
             "--ip-range", SUBNET, net)
        call("server", "attach-to-network", "--network", net, "--ip", CONTROL_IP, cid)
        stack.callback(call, "server", "detach-from-network", "--network", net, cid)
        vm = create("server", "--type", "cx23", "--location", "fsn1", "--image", "debian-13",
                    "--ssh-key", ssh, "--firewall", fw, "--start-after-create=false")
        require(owned(call, "server", vm, job)["status"] == "off",
                "Builder must start powered off")
        call("server", "attach-to-network", "--network", net, "--ip", BUILDER_IP, vm)
        call("server", "enable-rescue", "--ssh-key", ssh, vm)
        require(owned(call, "server", vm, job)["rescue_enabled"], "Rescue not armed")
        call("server", "poweron", vm)

        def verify():
            return check_link(call, cid, vm, net, fw, job)

        transfer(proc, raw, meta, vm, job, verify(), verify)
        owned(call, "server", vm, job)
        call("server", "poweroff", vm)
        require(owned(call, "server", vm, job)["status"] == "off", "Builder is still running")
        call("server", "create-image", "--type", "snapshot", "--label", label,
             "--description", "sandbox-base-" + meta["revision"][:12], vm)
        images = call("image", "list", "--type", "snapshot", "--selector", label, output=True)
        require(len(images) == 1 and images[0]["status"] == "available"
                and images[0]["architecture"] == "x86" and images[0]["created_from"]["id"] == vm,
                "Unexpected snapshot result")
        record.update(snapshot=images[0]["id"], builder=vm, status="candidate")
        print("Candidate snapshot", record["snapshot"])


def build_worker(revision):
    WORK.mkdir(mode=0o750)
    WORK.chmod(0o750)
    raw, meta = prepare(WORK, revision)
    raw.chmod(0o640)
    print(json.dumps(meta))


def publish_worker(revision, credentials):
    approval = json.loads((credentials / "approval").read_text())
    job, meta = approval["job"], approval["meta"]
    require(re.fullmatch(r"img-[0-9a-f]{16}", job) and meta["revision"] == revision,
            "Approval does not match deployed revision")
    raw = WORK / "sandbox.raw"
    require(raw.stat().st_size == meta["bytes"] and checksum(raw) == meta["sha256"],
            "Approved image changed")
    path = INVENTORY / (job + ".json")
    record = dict(meta, job=job, status="incomplete")
    with path.open("x") as f:
        json.dump(record, f, indent=2)
    token = (credentials / "token").read_text().strip()
    require(token and not re.search(r"\s", token), "Invalid API token")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            publish(cloud_cli(token, Path(tmp) / "cli.toml"), raw, meta, job, record)
    finally:
        path.write_text(json.dumps(record, indent=2))


def approve(meta):
    job = "img-" + secrets.token_hex(8)
    print(f"{job}: attach temporary network to control-01, create and delete a CX23 "
          "in fsn1, retain a billable candidate snapshot.")
    require(input("Type publish to continue: ") == "publish", "Cancelled")
    with APPROVAL.open("x") as f:
        json.dump(dict(job=job, meta=meta), f)
    try:
        sp.run(["systemctl", "start", "image-publish.service"], check=True)
    finally:
        APPROVAL.unlink(missing_ok=True)
        print(f"Check {INVENTORY}/{job}.json and remaining resources tagged import-job={job}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="create billable cloud resources")
    mode.add_argument("--check", action="store_true", help="show local capacity and token readiness")
    for internal in ("--preview", "--image-build", "--image-publish"):
        mode.add_argument(internal, action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    revision = os.environ.get("IMAGE_REVISION", "")
    if args.image_build or args.image_publish:
        require(socket.gethostname() == "control-01" and os.geteuid() != 0,
                "Expected controller service account")
        if args.image_build:
            return build_worker(revision)
        return publish_worker(revision, Path(os.environ["CREDENTIALS_DIRECTORY"]))
    check_controller()
    if args.check:
        if TOKEN.exists():
            check_token(TOKEN)
        print(json.dumps(dict(**capacity(), revision=revision, credential=TOKEN.exists()), indent=2))
        return
    if args.apply:
        require(TOKEN.exists(), "Provision image-publisher-token via agenix-rekey first")
        check_token(TOKEN)
        require(sys.stdin.isatty(), "Publication requires an interactive terminal")
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for unit in ("image-build", "image-publish"):
            state = read("systemctl", "show", "-p", "ActiveState", "--value", unit)
            require(state in ("inactive", "failed"), f"{unit} is busy")
        if WORK.exists():
            shutil.rmtree(WORK)
        sp.run(["systemctl", "start", "image-build.service"], check=True)
        try:
            meta = json.loads(REPORT.read_text())
            require(meta["revision"] == revision, "Controller revision changed")
            print(json.dumps(meta, indent=2))
            if args.apply:
                approve(meta)
            else:
                print("Preview only. No provider calls.")
        finally:
            if read("systemctl", "show", "-p", "ActiveState", "--value", "image-publish") in ("inactive", "failed"):
                shutil.rmtree(WORK)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, sp.SubprocessError) as error:
        sys.exit(str(error))
