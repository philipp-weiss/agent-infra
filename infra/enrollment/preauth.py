"""Controller-only, Headscale registration. No long-lived secrets."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time

import gate

TAG = "tag:sandbox"


def command(*args, data=b""):
    result = sp.run(args, input=data, capture_output=True, timeout=15)
    gate.require(result.returncode == 0, f"{args[0]} failed")
    return result.stdout


def receipts(job, root):
    gate.require(re.fullmatch("enroll-[0-9a-f]{32}", job), "Invalid enrollment ID")
    req = json.loads((root / "sandbox-gate" / (job + ".json")).read_text())
    gate.check_request(req)
    proof = json.loads((root / "sandbox-bootstrap" / (job + ".json")).read_text())
    gate.require(req["job"] == job and proof["job"] == dict(
        job=job, expires=req["expires"], server=req["server"], peer=gate.PEER, interface=gate.NIC),
        "Receipts disagree")
    keys = proof["keys"]
    gate.require(set(keys) == {"age", "ssh"} and re.fullmatch("age1pq1[a-z0-9]+", keys["age"])
                 and re.fullmatch("ssh-mldsa44-ed25519 [A-Za-z0-9+/]+=*", keys["ssh"]),
                 "Invalid public identities")
    return req, keys


def nodes():
    return json.loads(command("headscale", "nodes", "list", "--output", "json")) or []


def matches(row, job, key_id):
    return (row.get("name") == job and row.get("tags") == [TAG]
            and (row.get("pre_auth_key") or {}).get("id") == key_id)


def remove_trial(job, key_id):
    rows = [n for n in nodes() if matches(n, job, key_id)]
    gate.require(len(rows) <= 1, "Ambiguous Headscale membership")
    if rows:
        node_id = rows[0]["id"]
        gate.require(type(node_id) is int and node_id > 0, "Invalid node ID")
        command("headscale", "nodes", "delete", "--identifier", str(node_id), "--force")
    gate.require(not any(n.get("name") == job or (n.get("pre_auth_key") or {}).get("id") == key_id
                         for n in nodes()), "Unverified trial node remains. Check Headscale inventory")


def issue(req, keys, directory, deliver, inspect=gate.inspect, project=None):
    gate.check_request(req)
    job = req["job"]
    name = project or job
    if project is not None:
        gate.require(re.fullmatch(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", project)
                     and project not in ("control-01", "sandbox-01"), "Invalid project")
    marker = directory / (job + ".json")
    gate.require(not marker.exists(), "Job already claimed")
    gate.require(not any(name in (n.get("name"), n.get("given_name")) for n in nodes()),
                 "Headscale name collision")
    inspect(req)
    gate.check_request(req)
    with marker.open("x") as f:
        json.dump(dict(server=req["server"], status="claimed"), f)
    response = json.loads(command("headscale", "preauthkeys", "create", "--expiration", "5m",
                                  *([] if project else ["--ephemeral"]), "--tags", TAG, "--output", "json"))
    key_id = response["id"]
    gate.require(type(key_id) is int and key_id > 0, "Invalid Headscale key ID")
    keep = False
    try:
        until = response["expiration"]["seconds"]
        gate.require(response["acl_tags"] == [TAG] and response.get("ephemeral", False) is (not bool(project))
                     and not any(response.get(k) for k in ("reusable", "used", "user"))
                     and 0 < until - time.time() <= 300, "Unexpected Headscale scope or lifetime")
        info = dict(server=req["server"], key_id=key_id, expires=until)
        marker.write_text(json.dumps(info))
        key = response["key"]
        gate.require(isinstance(key, str) and re.fullmatch(r"\S{32,512}", key), "Invalid key")
        payload = json.dumps(dict(job=job, server=req["server"], auth=key, expires=until, project=project)).encode()
        blob = command("age", "-r", keys["age"], data=payload)
        gate.require(blob.startswith(b"age-encryption.org/v1\n-> mlkem768x25519 "), "Wrong recipient")
        result = deliver(req, base64.b64encode(blob).decode())
        for _ in range(10):
            candidates = [n for n in nodes() if matches(n, name, key_id)]
            if len(candidates) == 1 and candidates[0].get("online"):
                break
            time.sleep(1)
        else:
            raise RuntimeError("No matching online Headscale node")
        node = candidates[0]
        gate.require(node["node_key"] == result["node_key"] and
                     sorted(node["ip_addresses"]) == sorted(result["ips"]) and result["ips"]
                     and not node.get("approved_routes"), "Unexpected Headscale identity or routes")
        info.update(node=node["id"], ips=result["ips"])
        if project:
            info.update(project=project, status="enrolled", ssh=keys["ssh"])
            marker.write_text(json.dumps(info))
            keep = True
    finally:
        try:
            command("headscale", "preauthkeys", "expire", "--id", str(key_id), "--force")
        finally:
            if not keep:
                remove_trial(name, key_id)
    if keep:
        print(f"Verified project {name}, node {info['node']}. Expired key {key_id}.")
        return
    marker.write_text(json.dumps(dict(info, status="verified-and-removed")))
    print(f"Verified sandbox node {info['node']}, expired key {key_id} and removed trial node.")


def deliver(req, envelope):
    # Reopen the private link for one more proof with the same keys.
    path = Path("/run/sandbox-enrollment/request.json")
    gate.require(json.loads(path.read_text()) == dict(request=req, phase="prove"), "Job changed")
    path.write_text(json.dumps(dict(request=req, phase="join", envelope=envelope)))
    sp.run(["systemctl", "start", "sandbox-gate.service"], check=True, timeout=340)
    return json.loads((Path("/var/lib/sandbox-bootstrap") / (req["job"] + ".joined")).read_text())


def main():
    gate.require(os.geteuid() == 0, "Controller admin required")
    os.umask(0o077)
    job, *options = sys.argv[1:]
    gate.require(len(options) <= 1, "Unexpected arguments")
    req, keys = receipts(job, Path("/var/lib"))
    state = Path("/var/lib/sandbox-preauth")
    state.mkdir(mode=0o700, exist_ok=True)

    def lookup(kind, resource):
        return gate.inventory(kind, resource, Path("/run/agenix/enrollment-inventory"))

    issue(req, keys, state, deliver, project=options[0] if options else None, inspect=lambda request: gate.inspect(request, lookup))


if __name__ == "__main__":
    main()
