"""Issue one sandbox key after private enrollment and hardware approval."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess as sp
import sys
import time

import gate

TAG = "tag:sandbox"


def command(*args, data=b""):
    # Never relay CLI output or errors containing key material to the journal.
    result = sp.run(args, input=data, capture_output=True, timeout=15)
    gate.require(result.returncode == 0, f"{args[0]} failed")
    return result.stdout


def encrypt(data, recipient):
    blob = command("age", "-R", recipient, data=data)
    gate.require(blob.startswith(b"age-encryption.org/v1\n-> mlkem768p256tagv2 "),
                 "Unexpected approval recipient")
    return base64.b64encode(blob).decode()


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


def expire(key_id):
    command("headscale", "preauthkeys", "expire", "--id", str(key_id), "--force")


def issue(req, keys, master, directory, exchange, inspect=gate.inspect):
    # Bind the YubiKey challenge to the exact public identities and server.
    gate.check_request(req)
    marker = directory / (req["job"] + ".json")
    gate.require(not marker.exists(), "Job already claimed")
    identity = dict(request=req, keys=keys, tag=TAG)
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    nonce = secrets.token_hex(32)
    challenge = f"sandbox-preauth-v1 {digest} {nonce}".encode()
    answer = exchange(dict(identity=identity, challenge=encrypt(challenge, master)))
    gate.require(isinstance(answer, str) and secrets.compare_digest(answer, nonce), "Approval failed")
    inspect(req)
    gate.check_request(req)
    with marker.open("x") as f:
        json.dump(dict(identity=digest, status="claimed"), f)
    raw = command("headscale", "preauthkeys", "create", "--expiration", "5m",
                  "--tags", TAG, "--output", "json")
    response = json.loads(raw)
    key_id = response["id"]
    gate.require(type(key_id) is int and key_id > 0, "Invalid Headscale key ID")
    try:
        until = response["expiration"]["seconds"]
        gate.require(response["acl_tags"] == [TAG] and not any(
            response.get(k) for k in ("reusable", "used", "ephemeral", "user"))
            and 0 < until - time.time() <= 300, "Unexpected Headscale scope or lifetime")
        key = response["key"]
        gate.require(isinstance(key, str) and re.fullmatch(r"\S{32,512}", key), "Invalid key")
        info = dict(identity=digest, key_id=key_id, expires=until)
        marker.write_text(json.dumps(info))
        ack = exchange(dict(**info, envelope=encrypt(key.encode(), master)))
        gate.require(ack == "rekeyed" and time.time() < until, "Rekey failed or timed out")
    finally:
        # This trial never authorizes a node. Revoke even on successful rekey.
        expire(key_id)
    return dict(info, expired=True)


def exchange(packet):
    print(json.dumps(packet), flush=True)
    timeout = 100 if "challenge" in packet else 185
    gate.require(select.select([sys.stdin], [], [], timeout)[0], "Approval response timed out")
    return json.loads(sys.stdin.readline(16384))


def main():
    gate.require(os.geteuid() == 0 and not sys.stdout.isatty(), "Use the WSL approval helper")
    os.umask(0o077)
    job, = sys.argv[1:]
    req, keys = receipts(job, Path("/var/lib"))
    state = Path("/var/lib/sandbox-preauth")
    state.mkdir(mode=0o700, exist_ok=True)

    def lookup(kind, resource):
        return gate.inventory(kind, resource, Path("/run/agenix/enrollment-inventory"))

    result = issue(req, keys, os.environ["ENROLLMENT_MASTER"], state, exchange,
                   inspect=lambda request: gate.inspect(request, lookup))
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"Sandbox key issuance failed ({type(error).__name__}). Check the job and key expiry.")
