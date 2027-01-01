"""Publish a single candidate snapshot. No API calls in preview mode."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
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
import time

HERE = Path(__file__).resolve().parent
TOKEN = Path("/run/agenix/image-publisher-token")
INVENTORY = Path("/var/lib/image-publish")
WORK = Path("/var/lib/image-build/work")
REPORT = Path("/run/image-build.json")
LOCK = Path("/run/image-controller.lock")
APPROVAL = Path("/run/image-approval.json")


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
    progress("Building pinned image")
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
    progress("Converting QCOW2 to raw")
    read("qemu-img", "convert", "-f", "qcow2", "-O", "raw", image, raw)
    require(raw.stat().st_size == info["virtual-size"], "Raw size mismatch")
    progress("Computing QCOW2 and raw digests")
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
    progress(f"Deleting temporary {kind} {ref}")
    call(kind, "delete", ref)
    progress(f"Deleted temporary {kind} {ref}")


def progress(message):
    print(message, file=sys.stderr, flush=True)


def audit(call, job, record):
    record["cleanup"] = "unverified"
    remaining = {}
    for kind in ("server", "firewall", "ssh-key", "network"):
        items = call(kind, "list", "--selector", "import-job=" + job, output=True)
        require(isinstance(items, list), f"Invalid {kind} inventory")
        if items:
            remaining[kind] = [item["id"] for item in items]
        progress(f"{job} remaining {kind}: {remaining.get(kind, [])}")
    record["remaining"] = remaining
    record["cleanup"] = "incomplete" if remaining else "verified"
    require(not remaining, f"Temporary resources remain for {job}: {remaining}")
    progress(f"{job} cleanup verified by label")


def ipv4(server):
    address = ipaddress.IPv4Address(server["public_net"]["ipv4"]["ip"])
    require(address.is_global and not address.is_multicast, "Expected public IPv4")
    return str(address)


def check_link(call, ctrl, builder, firewall, job, source, status):
    admin = describe(call, "server", ctrl)
    require(admin["name"] == "control-01" and ipv4(admin) == source,
            "Controller address changed")
    rules = owned(call, "firewall", firewall, job)["rules"]
    require(len(rules) == 1 and rules[0].get("direction") == "in"
            and rules[0].get("protocol") == "tcp" and rules[0].get("port") == "22"
            and rules[0].get("source_ips") == [source + "/32"], "Unexpected firewall rules")
    vm = owned(call, "server", builder, job)
    attached = vm["public_net"]["firewalls"]
    require(len(attached) == 1 and attached[0]["id"] == firewall and attached[0]["status"] == "applied",
            "Missing builder firewall")
    require(not vm["volumes"] and not vm["private_net"] and vm["status"] == status,
            "Unexpected builder configuration")
    destination = ipv4(vm)
    require(destination != source, "Refusing controller address")
    return destination


def line(proc, seconds):
    require(select.select([proc.stdout], [], [], seconds)[0], "Controller relay timed out")
    reply = proc.stdout.readline(4096).decode().strip()
    require(reply, "Controller relay exited")
    return reply


def relay(script="write-rescue.sh"):
    writer = shlex.quote((HERE / script).read_text())
    return sp.Popen(["bash", HERE / "relay.sh", writer], stdin=sp.PIPE, stdout=sp.PIPE)


def close_relay(proc):
    proc.stdin.close()
    if proc.poll() is None:
        proc.terminate()
    proc.wait(timeout=15)


def connect_rescue(proc, meta, builder, job, source, destination, verify):
    progress(f"Waiting for Rescue SSH on builder {builder} from controller IPv4 only")
    proc.stdin.write(f"{builder} {job} {meta['bytes']} {meta['sha256']} {source} {destination}\n".encode())
    proc.stdin.flush()
    require(line(proc, 660) == "ready", "Rescue SSH unavailable")
    require(verify() == destination, "Builder address changed")
    proc.stdin.write(f"send {job}\n".encode())
    proc.stdin.flush()


def transfer(proc, raw, meta, builder, job, source, destination, verify):
    connect_rescue(proc, meta, builder, job, source, destination, verify)
    progress("Rescue host key pinned for this transfer. Sending disk image")
    sent = 0
    with raw.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            proc.stdin.write(chunk)
            sent += len(chunk)
            if sent % (512 * 1024 * 1024) == 0:
                progress(f"Sent {sent} of {meta['bytes']} bytes")
    progress(f"Sent {sent} bytes. Waiting for disk readback")
    proc.stdin.close()
    require(line(proc, 1800) == f"verified {builder} {meta['sha256']}",
            "Rescue disk readback did not match")
    require(proc.wait(timeout=30) == 0, "Transfer failed")


def boot_test(call, vm, job, destination):
    progress(f"Booting clone {vm}. Waiting 90 seconds for first boot")
    call("server", "poweron", vm)
    time.sleep(90)
    server = owned(call, "server", vm, job)
    require(server["status"] == "running" and ipv4(server) == destination
            and not server["rescue_enabled"], "Unexpected clone state")
    # The firewall permits this controller, so a listener would be reachable.
    try:
        connection = socket.create_connection((destination, 22), timeout=5)
    except (ConnectionRefusedError, TimeoutError):
        pass
    else:
        connection.close()
        raise RuntimeError("Clone SSH reachable before Rescue")
    progress("SSH probe blocked. Requesting graceful shutdown for disk inspection")
    call("server", "shutdown", vm)
    for _ in range(30):
        if owned(call, "server", vm, job)["status"] == "off":
            return
        time.sleep(2)
    raise RuntimeError("Clone did not shut down")


def check_candidate(call, meta):
    image = describe(call, "image", meta["snapshot"])
    require(image["id"] == meta["snapshot"] and image["type"] == "snapshot"
            and image["labels"].get("import-job") == meta["candidate"]
            and image["status"] == "available" and image["architecture"] == "x86",
            "Candidate snapshot mismatch")


def validate(call, meta, job, record):
    check_candidate(call, meta)
    results = record["clones"] = []
    for _ in range(2):
        results.append(publish(call, None, meta, job, record, inspect=True))
    for field in ("server", "age", "ssh"):
        require(results[0][field] != results[1][field], f"Duplicate clone {field}")
    record["status"] = "passed"
    progress("Both clones passed with distinct identities")


def isolated_controller(call):
    ctrl = describe(call, "server", "control-01")
    require(ctrl["name"] == "control-01" and ctrl["status"] == "running"
            and not ctrl["private_net"], "Expected an isolated, running controller")
    cid = ctrl["id"]
    local_id = read("curl", "--noproxy", "*", "-fsS", "--max-time", "5",
                    "http://169.254.169.254/hetzner/v1/metadata/instance-id")
    require(str(cid) == local_id, "Controller does not match local instance ID")
    return ctrl


TRIAL = Path("/run/sandbox-enrollment")
LOCAL = "10.247.93.2"
PEER = "10.247.93.3"


def wait_private_route(control, network):
    link, = control["private_net"]
    require(link["network"] == network and link["ip"] == LOCAL and not link["alias_ips"],
            "Unexpected controller attachment")
    for _ in range(30):
        route, = json.loads(read("ip", "-j", "-4", "route", "get", PEER))
        if route["dev"] == "enp7s0" and route.get("prefsrc") == LOCAL:
            require(Path("/sys/class/net/enp7s0/address").read_text().strip().lower()
                    == link["mac_address"].lower(), "Controller MAC mismatch")
            return
        time.sleep(1)
    raise RuntimeError("Private NIC not ready. Refusing to attach clone")


def request_gate(ids, timeout=360):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(timeout)
        conn.connect(str(TRIAL / "gate.sock"))
        conn.sendall(json.dumps(ids).encode())
        require(conn.recv(32) == b"verified", "Enrollment failed. Check sandbox-gate.service")


def project_name(name):
    require(re.fullmatch("[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", name)
            and name not in ("control-01", "sandbox-01"), "Invalid or reserved project name")
    return name


def jobs():
    for path in sorted(INVENTORY.glob("img-*.json")):
        data = json.loads(path.read_text())
        yield data


LIFECYCLE = Path("/var/lib/sandbox-lifecycle")


def lifecycle_path(item):
    require(re.fullmatch("img-[0-9a-f]{16}", item["job"]), "Invalid project job")
    return LIFECYCLE / (item["job"] + ".json")


def target(item):
    ids = item["resources"]
    require(re.fullmatch("enroll-[0-9a-f]{32}", item["enrollment"]), "Invalid enrollment")
    require(all(type(ids.get(k)) is int and ids[k] > 0 for k in ("server", "firewall", "network"))
            and type(item["snapshot"]) is int and item["snapshot"] > 0, "Invalid project IDs")
    return dict(job=item["job"], project=project_name(item["project"]), enrollment=item["enrollment"],
                snapshot=item["snapshot"], server=ids["server"], firewall=ids["firewall"], network=ids["network"])


def lifecycle_state(item):
    path = lifecycle_path(item)
    if not path.exists():
        return item["status"]
    data = json.loads(path.read_text())
    require(data["target"] == target(item) and data["status"] in ("destroying", "destroyed"),
            "Lifecycle record mismatch")
    return data["status"]


def mark(item, status):
    LIFECYCLE.mkdir(mode=0o700, exist_ok=True)
    path = lifecycle_path(item)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(target=target(item), status=status)))
    tmp.replace(path)


def project_node(t, root=Path("/var/lib")):
    filename = t["enrollment"] + ".json"
    gate = json.loads((root / "sandbox-gate" / filename).read_text())
    receipt = json.loads((root / "sandbox-preauth" / filename).read_text())
    proof = json.loads((root / "sandbox-bootstrap" / (t["enrollment"] + ".joined")).read_text())
    require(gate["job"] == t["enrollment"] and all(gate[k] == t[k] for k in
            ("server", "firewall", "network", "snapshot")), "Gate receipt mismatch")
    require(receipt["project"] == t["project"] and receipt["server"] == t["server"]
            and receipt["status"] == "enrolled" and type(receipt["node"]) is int and receipt["node"] > 0
            and sorted(receipt["ips"]) == sorted(proof["ips"]), "Project receipt mismatch")
    rows = json.loads(read("headscale", "nodes", "list", "--output", "json")) or []
    found = [n for n in rows if n["id"] == receipt["node"] or n.get("node_key") == proof["node_key"]
             or t["project"] in (n.get("name"), n.get("given_name"))]
    if not found:
        return None
    require(len(found) == 1, "Ambiguous Headscale identity")
    node = found[0]
    require(node["id"] == receipt["node"] and node["name"] == t["project"]
            and node["tags"] == ["tag:sandbox"] and node["node_key"] == proof["node_key"]
            and sorted(node["ip_addresses"]) == sorted(receipt["ips"])
            and (node.get("pre_auth_key") or {}).get("id") == receipt["key_id"],
            "Headscale identity changed")
    return dict(id=node["id"], online=node.get("online", False), ips=receipt["ips"])


def cloud_state(call, t):
    require(isolated_controller(call)["id"] != t["server"], "Refusing controller")
    result = {}
    for kind in ("server", "firewall", "network"):
        rows = call(kind, "list", output=True)
        require(isinstance(rows, list), "Invalid cloud inventory")
        matches = [r for r in rows if r["id"] == t[kind] or r["name"] == t["job"]
                   or (r.get("labels") or {}).get("sandbox-project") == t["project"]
                   or (r.get("labels") or {}).get("import-job") == t["job"]]
        if not matches:
            continue
        require(kind != "network" and len(matches) == 1 and matches[0]["id"] == t[kind],
                f"Unexpected {kind} membership")
        obj = owned(call, kind, t[kind], t["job"])
        require(obj["labels"].get("sandbox-project") == t["project"]
                and obj["labels"].get("enroll-job") == t["enrollment"], "Project labels changed")
        result[kind] = obj
    if "server" in result:
        vm = result["server"]
        require("firewall" in result and not vm["volumes"] and not vm["private_net"]
                and not vm["rescue_enabled"] and vm["image"]["id"] == t["snapshot"]
                and vm["public_net"]["firewalls"] == [{"id": t["firewall"], "status": "applied"}],
                "Unexpected server configuration")
    if "firewall" in result:
        fw = result["firewall"]
        attachments = fw["applied_to"] or []
        require(not fw["rules"] and len(attachments) == int("server" in result)
                and all(a["type"] == "server" and a["server"]["id"] == t["server"] for a in attachments),
                "Unexpected firewall rules or attachments")
    return result


def destroy_cloud(call, t):
    current = cloud_state(call, t)
    for kind in ("server", "firewall"):
        if kind in current:
            delete_owned(call, kind, t[kind], t["job"])
            current = cloud_state(call, t)
            require(kind not in current, f"Could not verify {kind} deletion")
    require(not current, "Project resources remain")


def ssh_info(item, root=Path("/var/lib")):
    require(item["status"] == "enrolled", "Project is not enrolled")
    t = target(item)
    node = project_node(t, root)
    require(node and node["online"], "Project node offline or missing")
    path = t["enrollment"] + ".json"
    request = json.loads((root / "sandbox-gate" / path).read_text())
    verify_receipts(request, root)
    key = json.loads((root / "sandbox-bootstrap" / path).read_text())["keys"]["ssh"]
    admin = json.loads((root / "sandbox-preauth" / path).read_text())
    require(admin.get("ssh") == key, "No matching controller host pin. Check the image version.")
    require(re.fullmatch(r"ssh-mldsa44-ed25519 [A-Za-z0-9+/]+=*", key), "Invalid host key")
    ips = [ipaddress.ip_address(ip) for ip in node["ips"] if ":" not in ip]
    require(len(ips) == 1 and ips[0] in ipaddress.ip_network("100.64.0.0/10"), "Invalid overlay address")
    print(ips[0], key)


def manage_project(name, destroy, revision, export=False):
    project_name(name)
    items = [i for i in projects() if i["project"] == name]
    require(len(items) == 1, "Expected exactly one active project. Check sudo sandbox list")
    item = items[0]
    if export:
        return ssh_info(item)
    print(f"{name}  {item['status']}  {item['job']}  resources={item.get('resources', {})}", flush=True)
    require(item["status"] in ("enrolled", "destroying"),
            "Incomplete enrollment. Inspect the job and cloud inventory manually")
    t = target(item)
    inventory = TOKEN.parent / "enrollment-inventory"
    check_token(inventory)
    with tempfile.TemporaryDirectory() as tmp:
        call = cloud_cli(inventory.read_text().strip(), Path(tmp) / "cli.toml")
        current = cloud_state(call, t)
        node = project_node(t)
        print("VM:", current.get("server", {}).get("status", "absent"),
              "Firewall:", "attached" if "server" in current else ("unused" if current else "absent"),
              "Headscale:", json.dumps(node))
        if not destroy:
            return
        require(sys.stdin.isatty(), "Destroy requires an interactive terminal")
        check_token(TOKEN)
        action = f"destroy {name} {t['server']}"
        print("Permanently delete the project VM including all disk data, its firewall and Headscale node.")
        require(input(f"Type {action} to continue: ") == action, "Cancelled")
        require(cloud_state(call, t).keys() == current.keys() and project_node(t) == node,
                "Project changed during confirmation")
        mark(item, "destroying")
        if node:
            sp.run(["headscale", "nodes", "delete", "--identifier", str(node["id"]), "--force"], check=True)
        require(project_node(t) is None, "Headscale node still present")
        with APPROVAL.open("x") as stream:
            json.dump(dict(job=t["job"], meta=dict(revision=revision, destroy=t)), stream)
        try:
            sp.run(["systemctl", "start", "image-publish.service"], check=True)
        finally:
            APPROVAL.unlink(missing_ok=True)
        require(not cloud_state(call, t) and project_node(t) is None, "Teardown incomplete")
        mark(item, "destroyed")
        print(f"Destroyed {name}. Kept the base snapshot and historical records.")


def projects():
    for data in jobs():
        if "project" in data:
            project_name(data["project"])
            state = lifecycle_state(data)
            if state != "destroyed":
                yield dict(data, status=state)


def project_preflight(name, meta):
    project_name(name)
    validated = False
    for item in jobs():
        require(item.get("project") != name or lifecycle_state(item) == "destroyed", "Project already recorded. Check sandbox list before retrying.")
        if (item.get("candidate") == meta["candidate"] and item.get("snapshot") == meta["snapshot"]
                and item.get("status") == "passed" and item.get("cleanup") == "verified"
                and len(item.get("clones", [])) == 2):
            validated = True
    require(validated, "Run sudo sandbox-image --test " + meta["candidate"] + " before project creation")
    nodes = json.loads(read("headscale", "nodes", "list", "--output", "json")) or []
    require(not any(name in (n.get("name"), n.get("given_name")) for n in nodes),
            "Headscale name collision")


def list_projects():
    print("PROJECT  STATUS  SERVER  FIREWALL  JOB  ENROLLMENT")
    for item in projects():
        ids = item.get("resources", {})
        print(item["project"], item["status"], ids.get("server", "-"),
              ids.get("firewall", "-"), item["job"], item["enrollment"], sep="  ")


def trial(call, meta, job, record, checkpoint=lambda: None):
    check_candidate(call, meta)
    cid = isolated_controller(call)["id"]
    label = "enroll-job=" + meta["enrollment"]
    project = meta.get("project")
    if project:
        project_name(project)
        record["resources"] = {}
        for kind in ("server", "firewall"):
            require(not call(kind, "list", "--selector", "sandbox-project=" + project, output=True),
                    "Project resources already exist")
    with ExitStack() as stack:
        if not project:
            stack.callback(audit, call, job, record)

        def create(kind, *args):
            call(kind, "create", "--name", job, "--label", "import-job=" + job,
                 "--label", label, *(["--label", "sandbox-project=" + project] if project else []), *args)
            obj = owned(call, kind, job, job)
            ref = obj["id"]
            require(kind != "server" or ref != cid, "Refusing controller as trial")
            if not project or kind == "network":
                stack.callback(delete_owned, call, kind, ref, job)
            if project:
                record["resources"][kind] = ref
                checkpoint()
                require(obj["labels"].get("sandbox-project") == project, "Project label mismatch")
            require(obj["labels"].get("enroll-job") == meta["enrollment"], "Trial label mismatch")
            progress(f"{project or 'Trial'} {kind} {ref}")
            return ref

        fw = create("firewall")
        net = create("network", "--ip-range", "10.247.93.0/24")
        call("network", "add-subnet", "--type", "cloud", "--network-zone", "eu-central",
             "--ip-range", "10.247.93.0/24", net)

        def detach():
            owned(call, "network", net, job)
            if any(link["network"] == net for link in describe(call, "server", cid)["private_net"]):
                call("server", "detach-from-network", "--network", net, cid)

        stack.callback(detach)
        call("server", "attach-to-network", "--network", net, "--ip", LOCAL, cid)
        wait_private_route(describe(call, "server", cid), net)
        vm = create("server", "--type", "cx23", "--location", "fsn1", "--image", meta["snapshot"],
                    "--firewall", fw, "--start-after-create=false")
        clone = owned(call, "server", vm, job)
        require(clone["image"]["id"] == meta["snapshot"] and clone["status"] == "off"
                and not clone["rescue_enabled"] and not clone["private_net"] and not clone["volumes"]
                and clone["public_net"]["firewalls"] == [{"id": fw, "status": "applied"}]
                and not owned(call, "firewall", fw, job)["rules"], "Unexpected clone or firewall")
        if project:
            def detach_project():
                server = owned(call, "server", vm, job)
                owned(call, "network", net, job)
                if any(link["network"] == net for link in server["private_net"]):
                    call("server", "detach-from-network", "--network", net, vm)
                require(not owned(call, "server", vm, job)["private_net"], "Project still attached")
            stack.callback(detach_project)
        call("server", "attach-to-network", "--network", net, "--ip", PEER, vm)
        call("server", "poweron", vm)
        record["trial"] = dict(server=vm, network=net, firewall=fw)
        progress(f"Waiting for private enrollment {meta['enrollment']}")
        if project or meta.get("test_headscale"):
            request_gate(record["trial"], timeout=750)
        else:
            request_gate(record["trial"])
    if project:
        require(not call("network", "list", "--selector", "import-job=" + job, output=True),
                "Temporary network remains")
        require(not describe(call, "server", cid)["private_net"], "Controller still attached")
        server = owned(call, "server", vm, job)
        require(server["status"] == "running" and not server["private_net"]
                and server["public_net"]["firewalls"] == [{"id": fw, "status": "applied"}]
                and not owned(call, "firewall", fw, job)["rules"], "Unexpected final project state")
        record["status"] = "enrolled"
        progress(f"Retained {project} server {vm} and firewall {fw}. Bootstrap network removed.")
        return
    record["status"] = "passed"
    progress("Private enrollment and cleanup passed")


def verify_receipts(request, state=Path("/var/lib")):
    name = request["job"] + ".json"
    verified = json.loads((state / "sandbox-gate" / name).read_text())
    receipt = json.loads((state / "sandbox-bootstrap" / name).read_text())
    expected = {key: request[key] for key in ("job", "server", "expires")}
    require(verified == request and receipt["job"] == dict(expected, interface="enp7s0", peer=PEER),
            "Enrollment receipts disagree")
    require(receipt["keys"]["age"].startswith("age1pq1") and
            receipt["keys"]["ssh"].startswith("ssh-mldsa44-ed25519 "), "Missing public identities")


def run_gate(meta, ids):
    require(set(ids) == {"server", "network", "firewall"} and
            all(type(value) is int and value > 0 for value in ids.values()), "Invalid trial IDs")
    request = dict(ids, job=meta["enrollment"], snapshot=meta["snapshot"], expires=int(time.time()) + 300)
    headscale = meta.get("test_headscale") or meta.get("project")
    path = TRIAL / "request.json"
    with path.open("x") as f:
        json.dump(dict(request=request, phase="prove") if headscale else request, f)
    try:
        sp.run(["systemctl", "start", "sandbox-gate.service"], check=True, timeout=345)
        verify_receipts(request)
        if headscale:
            options = [project_name(meta["project"])] if "project" in meta else []
            sp.run(["/run/current-system/sw/bin/sandbox-preauth", request["job"], *options],
                   check=True, timeout=390)
    finally:
        path.unlink(missing_ok=True)


def coordinate(meta):
    # One admin-approved exchange. Only the publisher can connect to this socket.
    uid = pwd.getpwnam("image-publish").pw_uid
    TRIAL.mkdir(mode=0o711)
    try:
        TRIAL.chmod(0o711)
        path = TRIAL / "gate.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(path))
            os.chown(path, uid, -1)
            listener.listen(1)
            with sp.Popen(["systemctl", "start", "image-publish.service"]) as worker:
                while worker.poll() is None:
                    if select.select([listener], [], [], 1)[0]:
                        conn, _ = listener.accept()
                        with conn:
                            conn.settimeout(10)
                            run_gate(meta, json.loads(conn.recv(1024)))
                            conn.sendall(b"verified")
                        break
                else:
                    raise RuntimeError("Publisher exited before enrollment")
                require(worker.wait() == 0, "Enrollment worker failed")
    finally:
        (TRIAL / "gate.sock").unlink(missing_ok=True)
        TRIAL.rmdir()


def publish(call, raw, meta, job, record, *, inspect=False):
    label = "import-job=" + job
    ctrl = isolated_controller(call)
    cid = ctrl["id"]
    source = ipv4(ctrl)
    with ExitStack() as stack:
        stack.callback(audit, call, job, record)

        def create(kind, *args):
            call(kind, "create", "--name", job, "--label", label, *args)
            ref = owned(call, kind, job, job)["id"]
            require(kind != "server" or ref != cid, "Refusing controller as builder")
            stack.callback(delete_owned, call, kind, ref, job)
            print(f"Temporary {kind} {ref}", flush=True)
            return ref

        proc = relay("inspect-rescue.sh") if inspect else relay()
        stack.callback(close_relay, proc)
        key = line(proc, 180)
        require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+ image-import", key),
                "Invalid ephemeral public key")
        ssh = create("ssh-key", "--public-key", key)
        fw = create("firewall")
        call("firewall", "add-rule", "--direction", "in", "--protocol", "tcp",
             "--port", "22", "--source-ips", source + "/32", fw)
        vm = create("server", "--type", "cx23", "--location", "fsn1", "--image",
                    meta["snapshot"] if inspect else "debian-13",
                    "--ssh-key", ssh, "--firewall", fw, "--start-after-create=false")
        destination = check_link(call, cid, vm, fw, job, source, "off")
        if inspect:
            server = owned(call, "server", vm, job)
            require(server["image"]["id"] == meta["snapshot"] and not server["rescue_enabled"],
                    "Wrong clone image or boot mode")
            boot_test(call, vm, job, destination)
            require(check_link(call, cid, vm, fw, job, source, "off") == destination,
                    "Clone address changed")
        call("server", "enable-rescue", "--ssh-key", ssh, vm)
        require(owned(call, "server", vm, job)["rescue_enabled"], "Rescue not armed")
        call("server", "poweron", vm)

        def verify():
            return check_link(call, cid, vm, fw, job, source, "running")

        require(verify() == destination, "Builder address changed")
        if inspect:
            connect_rescue(proc, meta, vm, job, source, destination, verify)
            proc.stdin.close()
            result = line(proc, 120)
            require(proc.wait(timeout=30) == 0 and re.fullmatch(
                rf"inspected {vm} [0-9]+ [0-9a-f]{{64}} [0-9a-f]{{64}}", result),
                "Clone inspection failed")
            _, _, size, age, ssh = result.split()
            require(int(size) > meta["bytes"], "Root filesystem did not grow")
            progress(f"Clone {vm} root {size} bytes, Herdr and Pi present")
            return dict(server=vm, root_bytes=int(size), age=age, ssh=ssh)
        transfer(proc, raw, meta, vm, job, source, destination, verify)
        progress("Disk readback verified. Powering off for snapshot")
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
    if "destroy" in meta:
        t = meta["destroy"]
        record = json.loads((INVENTORY / (job + ".json")).read_text())
        require(target(record) == t and record["status"] == "enrolled" and t["job"] == job,
                "Destroy approval mismatch")
        token = (credentials / "token").read_text().strip()
        require(token and not re.search(r"\s", token), "Invalid API token")
        with tempfile.TemporaryDirectory() as tmp:
            return destroy_cloud(cloud_cli(token, Path(tmp) / "cli.toml"), t)
    raw = WORK / "sandbox.raw"
    if "candidate" not in meta:
        require(raw.stat().st_size == meta["bytes"] and checksum(raw) == meta["sha256"],
                "Approved image changed")
    path = INVENTORY / (job + ".json")
    record = dict(meta, job=job, status="incomplete")
    with path.open("x") as f:
        json.dump(record, f, indent=2)
    def checkpoint():
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=2))
        tmp.replace(path)

    token = (credentials / "token").read_text().strip()
    require(token and not re.search(r"\s", token), "Invalid API token")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            call = cloud_cli(token, Path(tmp) / "cli.toml")
            if "enrollment" in meta:
                trial(call, meta, job, record, checkpoint)
            elif "candidate" in meta:
                validate(call, meta, job, record)
            else:
                publish(call, raw, meta, job, record)
    finally:
        checkpoint()


def candidate_meta(candidate, revision, enrollment=False, build=None):
    require(re.fullmatch(r"img-[0-9a-f]{16}", candidate), "Invalid candidate job")
    data = json.loads((INVENTORY / (candidate + ".json")).read_text())
    require(data["job"] == candidate and data["status"] == "candidate"
            and data["cleanup"] == "verified" and type(data["snapshot"]) is int
            and data["snapshot"] > 0 and re.fullmatch(r"[a-f0-9]{40}", revision),
            "Expected a clean candidate and deployed revision")
    if enrollment:
        if data["revision"] != revision:
            require(build is not None, "Rebuild from the deployed revision to verify this candidate")
            current = build()
            require(current["revision"] == revision and all(
                current[key] == data[key] for key in ("bytes", "qcow2_sha256", "sha256")),
                "Image changed. Publish a candidate from the deployed revision first")
            progress("Candidate matches both current image digests")
        return dict(candidate=candidate, snapshot=data["snapshot"], revision=revision,
                    enrollment="enroll-" + secrets.token_hex(16))
    return dict(candidate=candidate, snapshot=data["snapshot"], revision=revision,
                bytes=data["bytes"], sha256=data["sha256"])


def approve(meta):
    job = "img-" + secrets.token_hex(8)
    if "project" in meta:
        action = "create " + project_name(meta["project"])
        progress(f"{job}: attach controller temporarily, retain one billable CX23 in fsn1 "
                 f"from snapshot {meta['snapshot']} and a firewall, even on failure. SSH stays closed.")
    elif meta.get("test_headscale"):
        action = "headscale-test"
        progress(f"{job}: private network, one billable CX23 from snapshot {meta['snapshot']}, register and remove one trial node.")
    elif "enrollment" in meta:
        action = "enroll-test"
        print(f"{job}: attach control-01 to a temporary network, create and delete one "
              f"billable CX23 in fsn1 from snapshot {meta['snapshot']}, test private identity proof.")
    elif "candidate" in meta:
        action = "test"
        print(f"{job}: create and delete two billable CX23 clones of snapshot "
              f"{meta['snapshot']} in fsn1, SSH allowed only from control-01 IPv4.")
    else:
        action = "publish"
        print(f"{job}: allow SSH only from control-01 public IPv4, create and delete a CX23 "
              "in fsn1, retain a billable candidate snapshot.")
    require(input(f"Type {action} to continue: ") == action, "Cancelled")
    with APPROVAL.open("x") as f:
        json.dump(dict(job=job, meta=meta), f)
    try:
        progress("Follow with sudo journalctl -fu image-publish.service")
        if "enrollment" in meta:
            coordinate(meta)
        else:
            sp.run(["systemctl", "start", "image-publish.service"], check=True)
    finally:
        APPROVAL.unlink(missing_ok=True)
        progress(f"Check {INVENTORY}/{job}.json and remaining resources tagged import-job={job}")


@contextmanager
def verified_build(revision):
    if WORK.exists():
        shutil.rmtree(WORK)
    progress("Building and verifying image. Follow image-build.service for details")
    sp.run(["systemctl", "start", "image-build.service"], check=True)
    try:
        meta = json.loads(REPORT.read_text())
        require(meta["revision"] == revision, "Controller revision changed")
        yield meta
    finally:
        if read("systemctl", "show", "-p", "ActiveState", "--value", "image-publish") in ("inactive", "failed"):
            shutil.rmtree(WORK)


def build_report(revision):
    with verified_build(revision) as meta:
        return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--ssh-info-project", help=argparse.SUPPRESS)
    mode.add_argument("--status-project", help=argparse.SUPPRESS)
    mode.add_argument("--destroy-project", help=argparse.SUPPRESS)
    mode.add_argument("--list-projects", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--create-project", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument("--from", dest="candidate", metavar="JOB", help=argparse.SUPPRESS)
    mode.add_argument("--apply", action="store_true", help="create billable cloud resources")
    mode.add_argument("--test-headscale", metavar="JOB", help="disposable Headscale registration trial")
    mode.add_argument("--test-enrollment", metavar="JOB", help="test private enrollment on one billable clone")
    mode.add_argument("--test", metavar="JOB", help="validate a candidate using two billable clones")
    mode.add_argument("--audit", metavar="JOB", help="list temporary resources for a job")
    mode.add_argument("--audit-worker", help=argparse.SUPPRESS)
    mode.add_argument("--check", action="store_true", help="show local capacity and token readiness")
    for internal in ("--preview", "--image-build", "--image-publish"):
        mode.add_argument(internal, action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    revision = os.environ.get("IMAGE_REVISION", "")
    if args.audit is not None or args.audit_worker is not None:
        job = args.audit if args.audit is not None else args.audit_worker
        require(re.fullmatch(r"img-[0-9a-f]{16}", job), "Invalid import job")
        unit = f"image-audit@{job}.service"
        if args.audit is not None:
            check_controller()
            check_token(TOKEN)
            try:
                sp.run(["systemctl", "start", unit], check=True)
            finally:
                sp.run(["journalctl", "--no-pager", "-n", "12", "-u", unit], check=True)
            return
        require(socket.gethostname() == "control-01" and os.geteuid() != 0, "Controller service only")
        token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "token").read_text().strip()
        require(token and not re.search(r"\s", token), "Invalid API token")
        with tempfile.TemporaryDirectory() as tmp:
            return audit(cloud_cli(token, Path(tmp) / "cli.toml"), job, {})
    if args.image_build or args.image_publish:
        require(socket.gethostname() == "control-01" and os.geteuid() != 0,
                "Expected controller service account")
        if args.image_build:
            return build_worker(revision)
        return publish_worker(revision, Path(os.environ["CREDENTIALS_DIRECTORY"]))
    check_controller()
    require((args.create_project is None) == (args.candidate is None), "Use sandbox create NAME --from JOB")
    if args.list_projects:
        return list_projects()
    if args.create_project is not None:
        project_name(args.create_project)
        args.test_enrollment = args.candidate
    if args.check:
        if TOKEN.exists():
            check_token(TOKEN)
        print(json.dumps(dict(**capacity(), revision=revision, credential=TOKEN.exists()), indent=2))
        return
    if args.test_headscale is not None:
        args.test_enrollment = args.test_headscale
    if args.apply or args.test is not None or args.test_enrollment is not None:
        require(TOKEN.exists(), "Provision image-publisher-token via agenix-rekey first")
        check_token(TOKEN)
        require(sys.stdin.isatty(), "Publication requires an interactive terminal")
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for unit in ("image-build", "image-publish"):
            state = read("systemctl", "show", "-p", "ActiveState", "--value", unit)
            require(state in ("inactive", "failed"), f"{unit} is busy")
        if args.ssh_info_project is not None:
            return manage_project(args.ssh_info_project, False, revision, export=True)
        if args.status_project is not None or args.destroy_project is not None:
            return manage_project(args.status_project or args.destroy_project, args.destroy_project is not None, revision)
        if args.test_enrollment is not None:
            for name in ("enrollment-tls", "enrollment-inventory"):
                check_token(TOKEN.parent / name)
            meta = candidate_meta(args.test_enrollment, revision, enrollment=True,
                                  build=lambda: build_report(revision))
            if args.create_project is not None:
                project_preflight(args.create_project, meta)
                meta["project"] = args.create_project
            if args.test_headscale is not None:
                meta["test_headscale"] = True
            return approve(meta)
        if args.test is not None:
            return approve(candidate_meta(args.test, revision))
        with verified_build(revision) as meta:
            print(json.dumps(meta, indent=2))
            if args.apply:
                approve(meta)
            else:
                print("Preview only. No provider calls.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, sp.SubprocessError) as error:
        sys.exit(str(error))
