"""One private connection per pending job. Collect public identities only."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

PORT = 8443
NAMESPACE = "agent-infra-enrollment-v1"
SSH = Path("/etc/ssh/ssh_host_mldsa44_ed25519_key")
AGE = Path("/var/lib/agenix/host.agekey")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*command, data=b""):
    return subprocess.run(command, input=data, stdout=subprocess.PIPE,
                          timeout=10, check=True).stdout


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def send(stream, value):
    stream.write(encode(value) + b"\n")
    stream.flush()


def receive(stream):
    line = stream.readline(32768)
    require(line.endswith(b"\n"), "Incomplete or oversized frame")
    return json.loads(line)


def check_job(job):
    require(set(job) == {"job", "server", "expires", "peer", "interface"}, "Invalid job")
    require(re.fullmatch(r"enroll-[0-9a-f]{32}", job["job"]), "Invalid job ID")
    require(type(job["server"]) is int and job["server"] > 0, "Invalid instance ID")
    require(type(job["expires"]) is int and 0 < job["expires"] - time.time() <= 300,
            "Expired or excessive enrollment window")
    require(re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", job["interface"]), "Invalid interface")
    require(ipaddress.IPv4Address(job["peer"]) in ipaddress.ip_network("10.247.93.0/24"),
            "Unexpected peer subnet")


def transcript(job, keys, nonce):
    return encode([NAMESPACE, job, keys, nonce])


def prove(stream, server, ssh=SSH, age=AGE):
    job = receive(stream)
    check_job(job)
    require(job["server"] == server, "Unexpected instance ID")
    keys = {"ssh": run("ssh-keygen", "-y", "-f", ssh).decode().strip(),
            "age": run("age-keygen", "-y", age).decode().strip()}
    send(stream, keys)
    encrypted = base64.b64decode(receive(stream), validate=True)
    nonce = run("age", "-d", "-i", age, data=encrypted).decode()
    require(re.fullmatch("[0-9a-f]{64}", nonce), "Invalid challenge")
    signature = run("ssh-keygen", "-Y", "sign", "-q", "-f", ssh, "-n", NAMESPACE,
                    data=transcript(job, keys, nonce))
    send(stream, signature.decode())
    require(receive(stream) == "recorded", "Missing receipt")


def collect(stream, job, peer, state):
    check_job(job)
    require(peer == job["peer"], "Unexpected source address")
    receipt = state / (job["job"] + ".json")
    require(not receipt.exists(), "Job already recorded")
    send(stream, job)
    keys = receive(stream)
    require(set(keys) == {"ssh", "age"} and
            re.fullmatch(r"ssh-mldsa44-ed25519 [A-Za-z0-9+/]+=*", keys["ssh"]) and
            re.fullmatch(r"age1pq1[a-z0-9]+", keys["age"]), "Invalid public identities")
    nonce = secrets.token_hex(32)
    challenge = run("age", "-r", keys["age"], data=nonce.encode())
    send(stream, base64.b64encode(challenge).decode())
    signature = receive(stream)
    with tempfile.TemporaryDirectory(dir=state) as directory:
        tmp = Path(directory)
        (tmp / "allowed").write_text("clone " + keys["ssh"] + "\n")
        (tmp / "signature").write_text(signature)
        run("ssh-keygen", "-Y", "verify", "-f", tmp / "allowed", "-I", "clone",
            "-n", NAMESPACE, "-s", tmp / "signature", data=transcript(job, keys, nonce))
        check_job(job)
        (tmp / "receipt").write_bytes(encode({"job": job, "keys": keys}))
        os.link(tmp / "receipt", receipt)
    send(stream, "recorded")


def listen(credentials, state, address):
    job = json.loads((credentials / "pending").read_text())
    check_job(job)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(credentials / "certificate", credentials / "key")
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, job["interface"].encode())
        listener.bind((address, PORT))
        listener.listen(1)
        listener.settimeout(job["expires"] - time.time())
        conn, (peer, _) = listener.accept()
        with conn:
            require(peer == job["peer"], "Unexpected source address")
            conn.settimeout(15)
            with context.wrap_socket(conn, server_side=True) as tls, tls.makefile("rwb") as stream:
                collect(stream, job, peer, state)


def connect(address, certificate, server, ssh=SSH, age=AGE, port=PORT):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cafile=str(certificate))
    pin = ssl.PEM_cert_to_DER_cert(certificate.read_text())
    with socket.create_connection((address, port), timeout=15) as conn:
        with context.wrap_socket(conn, server_hostname=address) as tls:
            require(tls.getpeercert(binary_form=True) == pin, "Controller certificate mismatch")
            with tls.makefile("rwb") as stream:
                prove(stream, server, ssh, age)


if __name__ == "__main__":
    os.umask(0o077)
    address = "10.247.93.2"
    if sys.argv[1] == "controller":
        listen(Path(os.environ["CREDENTIALS_DIRECTORY"]), Path(os.environ["STATE_DIRECTORY"]), address)
    elif sys.argv[1] == "client":
        route, = json.loads(run("ip", "-j", "-4", "route", "get", address))
        require(route.get("prefsrc") == "10.247.93.3" and route.get("gateway") == "10.247.93.1",
                "Private enrollment route unavailable")
        instance = run("curl", "--noproxy", "*", "-fsS", "--max-time", "5",
                       "http://169.254.169.254/hetzner/v1/metadata/instance-id")
        connect(address, Path(sys.argv[2]), int(instance))
    else:
        sys.exit("Unknown role")
