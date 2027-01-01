"""Controller-only gate for one already attached, quarantined clone."""
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

LOCAL = "10.247.93.2"
PEER = "10.247.93.3"
NIC = "enp7s0"
CIDR = "10.247.93.0/24"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_request(req, *, expired_ok=False):
    require(set(req) == {"job", "server", "network", "firewall", "snapshot", "expires"},
            "Unexpected request fields")
    require(re.fullmatch(r"enroll-[0-9a-f]{32}", req["job"]), "Invalid enrollment ID")
    for field in ("server", "network", "firewall", "snapshot"):
        require(type(req[field]) is int and req[field] > 0, "Invalid resource ID")
    require(type(req["expires"]) is int and (expired_ok or 0 < req["expires"] - time.time() <= 300),
            "Expired or excessive enrollment window")


def inventory(kind, resource, token_file=None):
    if token_file is None:
        token_file = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "token"
    token = token_file.read_text().strip()
    require(token and not re.search(r"\s", token), "Invalid inventory token")
    connection = http.client.HTTPSConnection("api.hetzner.cloud", timeout=5)
    try:
        connection.request("GET", f"/v1/{kind}s/{resource}",
                           headers={"Authorization": "Bearer " + token})
        reply = connection.getresponse()
        require(reply.status == 200, f"Inventory lookup failed for {kind}: {reply.status}")
        item = json.load(reply)[kind]
        require(item["id"] == resource, "Provider returned wrong resource")
        return item
    finally:
        connection.close()


def verify(req, local_id, lookup, route, mac):
    check_request(req)
    vm_id, net_id, fw_id = req["server"], req["network"], req["firewall"]
    require(vm_id != local_id, "Refusing controller as sandbox")
    control = lookup("server", local_id)
    vm = lookup("server", vm_id)
    network = lookup("network", net_id)
    firewall = lookup("firewall", fw_id)
    for item in (vm, network, firewall):
        require(item["labels"].get("enroll-job") == req["job"], "Ownership mismatch")
    require(control["name"] == "control-01" and vm["image"]["id"] == req["snapshot"]
            and not vm["volumes"] and not vm["rescue_enabled"], "Unexpected server configuration")
    require(network["ip_range"] == CIDR and sorted(network["servers"]) == sorted([local_id, vm_id])
            and not network["routes"] and not network["load_balancers"]
            and not network["expose_routes_to_vswitch"], "Unexpected network membership or routes")
    subnet, = network["subnets"]
    require(subnet["type"] == "cloud" and subnet["ip_range"] == CIDR
            and subnet["gateway"] == "10.247.93.1", "Unexpected subnet")
    require(not firewall["rules"] and vm["public_net"]["firewalls"] ==
            [{"id": fw_id, "status": "applied"}], "Expected one empty public firewall")
    for host, ip in ((control, LOCAL), (vm, PEER)):
        link, = host["private_net"]
        require(host["status"] == "running" and link["network"] == net_id and
                link["ip"] == ip and not link["alias_ips"], "Unexpected private attachment")
    require(route["dev"] == NIC and route["prefsrc"] == LOCAL and route["dst"] == PEER
            and route["gateway"] == subnet["gateway"]
            and mac.lower() == control["private_net"][0]["mac_address"].lower(),
            "Private interface mismatch")
    check_request(req)


def inspect(req, lookup=inventory):
    local_id = int(subprocess.check_output([
        "curl", "--noproxy", "*", "-fsS", "--max-time", "5",
        "http://169.254.169.254/hetzner/v1/metadata/instance-id"]))
    route, = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "get", PEER]))
    mac = Path(f"/sys/class/net/{NIC}/address").read_text().strip()
    verify(req, local_id, lookup, route, mac)
    for binary in ("iptables", "ip6tables"):
        subprocess.run([binary, "-w", "5", "-C", "nixos-fw", "-i", NIC, "-j", "DROP"], check=True)


def rule(req, operation):
    until = datetime.fromtimestamp(req["expires"] - 1, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return ["iptables", "-w", "5", operation, "nixos-fw", "-i", NIC, "-s", PEER,
            "-d", LOCAL, "-p", "tcp", "--dport", "8443", "-m", "time", "--datestop", until,
            "-m", "comment", "--comment", req["job"], "-j", "ACCEPT"]


def close(directory, run):
    # ExecStopPost may have no credentials. Keep only the public request
    # until deletion has been verified, including on interrupted starts.
    marker = directory / "firewall.json"
    try:
        req = json.loads(marker.read_text())
    except FileNotFoundError:
        return
    check_request(req, expired_ok=True)

    def present():
        result = run(rule(req, "-C"), check=False, stderr=subprocess.PIPE)
        require(result.returncode in (0, 1), f"Firewall check failed: {result.stderr!r}")
        return result.returncode == 0

    if present():
        run(rule(req, "-D"), check=True)
        require(not present(), "Cannot verify firewall cleanup")
    marker.unlink()


def enroll(req, directory, run=subprocess.run, verify_link=inspect, phase="identity", envelope=None):
    check_request(req)
    verified = Path(os.environ["STATE_DIRECTORY"]) / (req["job"] + ".json")
    require(phase in ("identity", "prove", "join"), "Invalid enrollment phase")
    if phase == "join":
        require(json.loads(verified.read_text()) == req and envelope, "Unverified delivery")
        verified = verified.with_suffix(".joined")
    require(not verified.exists(), "Job already verified")
    verify_link(req)
    pending = directory / "pending.json"
    job = {key: req[key] for key in ("job", "expires", "server")}
    job.update(peer=PEER, interface=NIC)
    with pending.open("x") as stream:
        json.dump(dict(job=job, phase=phase, envelope=envelope) if phase != "identity" else job, stream)
    try:
        check_request(req)
        temp = directory / "firewall.tmp"
        temp.write_text(json.dumps(req))
        temp.replace(directory / "firewall.json")
        run(rule(req, "-I"), check=True)
        run(["systemctl", "start", "sandbox-bootstrap.service"], check=True)
    finally:
        pending.unlink(missing_ok=True)
        close(directory, run)
    verify_link(req)
    check_request(req)
    with verified.open("x") as stream:
        json.dump(req, stream)


def main(action, directory):
    if action == "close":
        close(directory, subprocess.run)
    else:
        require(action == "enroll", "Unknown gate action")
        request = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "request").read_text())
        if "request" in request:
            enroll(request["request"], directory, phase=request["phase"], envelope=request.get("envelope"))
        else:
            enroll(request, directory)


if __name__ == "__main__":
    main(sys.argv[1], Path("/run/sandbox-bootstrap"))
