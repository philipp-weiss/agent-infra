"""Workstation approval. Only ciphertext leaves the private rekey workspace."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time

import gate


def rekey(root, work, recipient, encrypted):
    for name in ("yubikey-identity.pub", "yubikey-recipient.pub"):
        shutil.copyfile(root / "secrets" / name, work / name)
    shutil.copyfile(root / "infra/enrollment/rekey.nix", work / "flake.nix")
    shutil.copyfile(root / "flake.lock", work / "flake.lock")
    (work / "out").mkdir()
    (work / "recipient.pub").write_text(recipient)
    (work / "master.age").write_bytes(encrypted)
    sp.run(["agenix", "rekey"], cwd=work, check=True, timeout=180, input=b"n\n",
           stdout=sys.stderr)
    output, = (work / "out").glob("*-headscale-enrollment.age")
    data = output.read_bytes()
    gate.require(data.startswith(b"age-encryption.org/v1\n-> mlkem768x25519 "), "Wrong rekey format")
    return data


def send(proc, value):
    proc.stdin.write(json.dumps(value).encode() + b"\n")
    proc.stdin.flush()


def read(proc):
    line = proc.stdout.readline(32768)
    if not line:
        if proc.wait(timeout=10) == 255:
            sys.exit("SSH connection failed. Check the SSH error above. "
                     "If the YubiKey was not found, check usbipd.exe list in WSL. "
                     "If a trial job ID appeared, audit that job before retrying.")
        raise EOFError("Controller closed the approval stream")
    return json.loads(line)


def approve(proc, root, split=False):
    packet = read(proc)
    identity = packet["identity"]
    req = identity["request"]
    gate.check_request(req)
    recipient = identity["keys"]["age"]
    gate.require(identity["tag"] == "tag:sandbox" and
                 re.fullmatch("age1pq1[a-z0-9]+", recipient), "Unexpected enrollment request")
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    print(f"Server {req['server']} from snapshot {req['snapshot']}, tag:sandbox, five minutes.")
    print("Approve within 100 seconds. Keep the YubiKey attached for the rekey prompt.")
    gate.require(input("Type approve to authorize this job: ") == "approve", "Cancelled")
    result = sp.run(["age", "-d", "-i", root / "secrets/yubikey-identity.pub"],
                    input=base64.b64decode(packet["challenge"], validate=True), stdout=sp.PIPE,
                    check=True, timeout=90)
    prefix, fingerprint, nonce = result.stdout.decode().split()
    gate.require(prefix == "sandbox-preauth-v1" and fingerprint == digest and
                 re.fullmatch("[a-f0-9]{64}", nonce), "Challenge binding failed")
    send(proc, nonce)
    reply = read(proc)
    envelope = base64.b64decode(reply.pop("envelope"), validate=True)
    gate.require(reply["identity"] == digest and 0 < reply["expires"] - time.time() <= 300 and
                 envelope.startswith(b"age-encryption.org/v1\n-> mlkem768p256tagv2 "), "Invalid envelope")
    with tempfile.TemporaryDirectory() as work:
        data = rekey(root, Path(work), recipient, envelope)
    gate.require(time.time() < reply["expires"], "Enrollment expired")
    gate.require(data, "Rekey produced no output")
    send(proc, "rekeyed")
    gate.require(read(proc) == dict(reply, expired=True) and proc.wait(timeout=180) == 0,
                 "Missing expiration or cleanup acknowledgment")
    if split:
        print("Key expired. Check cleanup in the controller terminal.")
    else:
        print("Rekey completed, key expired and disposable resources cleaned up. No node registered.")


if __name__ == "__main__":
    os.umask(0o077)
    job, = sys.argv[1:]
    if job == "--pending":
        gate.require(sys.stdin.isatty(), "Interactive approval required")
        with sp.Popen(["./agent-ssh", "control-approval"], stdin=sp.PIPE, stdout=sp.PIPE) as proc:
            try:
                approve(proc, Path.cwd(), split=True)
            except Exception as error:
                sys.exit(f"Approval failed ({type(error).__name__}). Check the pending trial on control-01.")
        sys.exit(0)
    gate.require(re.fullmatch("img-[0-9a-f]{16}", job) and sys.stdin.isatty(), "Expected an interactive job")
    root = Path.cwd()
    print(f"Test {job} on one billable CX23. Temporarily attach control-01 to the private network.")
    gate.require(input("Type preauth-test to create and delete the clone: ") == "preauth-test", "Cancelled")
    with sp.Popen(["./agent-ssh", "control", "sudo", "-n", "sandbox-image", "--test-preauth", job],
                  stdin=sp.PIPE, stdout=sp.PIPE) as proc:
        try:
            proc.stdin.write(b"preauth-test\n")
            proc.stdin.flush()
            approve(proc, root)
        except Exception as error:
            sys.exit(f"Trial failed ({type(error).__name__}). Check the controller journal and cleanup audit.")
