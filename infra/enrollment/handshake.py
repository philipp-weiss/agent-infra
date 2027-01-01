"""One private connection per pending job. Prove identities before optional Headscale enrollment."""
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


def daemon_args(directory, persistent):
    state = Path(os.environ["STATE_DIRECTORY"]) if persistent else directory
    return ["tailscaled", "--tun=userspace-networking",
            "--state=" + (str(state / "tailscaled.state") if persistent else "mem:"),
            "--statedir=" + str(state), "--socket=" + str(directory / "tailscaled.sock"),
            "--no-logs-no-support"]


def register(job, encrypted, age, directory, url="https://headscale.pweiss.org"):
    """Use the project system daemon or an isolated trial daemon."""
    check_job(job)
    payload = json.loads(run("age", "-d", "-i", age, data=base64.b64decode(encrypted, validate=True)))
    require(payload["job"] == job["job"] and payload["server"] == job["server"]
            and 0 < payload["expires"] - time.time() <= 300, "Wrong or expired delivery")
    project = payload.get("project")
    system = project and os.environ.get("PROJECT_TAILSCALE_SOCKET")
    sock = Path(system) if system else directory / "tailscaled.sock"
    daemon = None
    if not system:
        daemon = subprocess.Popen(daemon_args(directory, bool(project)),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            require(daemon is None or daemon.poll() is None, "Trial tailscaled failed to start")
            if sock.exists():
                break
            time.sleep(0.1)
        cli = ["tailscale", "--socket=" + str(sock)]
        with os.fdopen(os.memfd_create("trial-auth"), "wb") as fd:
            fd.write(payload["auth"].encode())
            fd.flush()
            result = subprocess.run([*cli, "up", "--login-server=" + url, "--hostname=" + (project or job["job"]),
                                     "--auth-key=file:/proc/self/fd/" + str(fd.fileno()),
                                     "--accept-dns=false", "--accept-routes=false", "--ssh=false",
                                     *(["--netfilter-mode=off"] if system else []), "--timeout=45s"], pass_fds=(fd.fileno(),), timeout=55, capture_output=True)
            require(result.returncode == 0, "Headscale registration failed")
        status = json.loads(run(*cli, "status", "--json", "--peers=false"))
        me = status["Self"]
        require(status["BackendState"] == "Running" and me["Tags"] == ["tag:sandbox"],
                "Unexpected trial node state or tags")
        if project and not system:
            state = Path(os.environ["STATE_DIRECTORY"])
            require((state / "tailscaled.state").is_file(), "Missing project state")
            (state / "enrolled").touch(exist_ok=False)
        return dict(node_key=me["PublicKey"], ips=me["TailscaleIPs"]), daemon
    except BaseException:
        if daemon is not None:
            daemon.terminate()
        raise


def prove(stream, server, ssh=SSH, age=AGE, expected=None):
    job = receive(stream)
    check_job(job)
    require(expected is None or expected == job, "Enrollment job changed")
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
    reply = receive(stream)
    if reply == "reconnect":
        return job
    if isinstance(reply, dict):
        require(expected is not None, "Unexpected enrollment envelope")
        result, daemon = register(job, reply["envelope"], age, Path(os.environ["RUNTIME_DIRECTORY"]))
        send(stream, result)
        require(receive(stream) == "recorded", "Missing registration receipt")
        if daemon is None and os.environ.get("PROJECT_TAILSCALE_SOCKET"):
            state = Path(os.environ["STATE_DIRECTORY"])
            (state / "pending").write_bytes(encode(result))
            (state / "pending").replace(state / "enrolled")
        return daemon
    require(reply == "recorded", "Missing receipt")


def collect(stream, job, peer, state, phase="identity", envelope=None):
    check_job(job)
    require(peer == job["peer"], "Unexpected source address")
    receipt = state / (job["job"] + ".json")
    if phase == "join":
        first = json.loads(receipt.read_text())
        require(first["job"] == job and envelope, "Unverified delivery")
        receipt = receipt.with_suffix(".joined")
    require(not receipt.exists(), "Job already recorded")
    send(stream, job)
    keys = receive(stream)
    require(set(keys) == {"ssh", "age"} and
            re.fullmatch(r"ssh-mldsa44-ed25519 [A-Za-z0-9+/]+=*", keys["ssh"]) and
            re.fullmatch(r"age1pq1[a-z0-9]+", keys["age"]), "Invalid public identities")
    if phase == "join":
        require(first["keys"] == keys, "Clone identities changed")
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
        result = {"job": job, "keys": keys}
        if phase == "join":
            send(stream, dict(envelope=envelope))
            result = receive(stream)
            require(set(result) == {"node_key", "ips"} and isinstance(result["ips"], list)
                    and re.fullmatch("nodekey:[a-f0-9]{64}", result["node_key"]), "Invalid node proof")
        (tmp / "receipt").write_bytes(encode(result))
        os.link(tmp / "receipt", receipt)
    send(stream, "reconnect" if phase == "prove" else "recorded")


def listen(credentials, state, address):
    pending = json.loads((credentials / "pending").read_text())
    phase = pending.get("phase", "identity")
    job = pending if phase == "identity" else pending["job"]
    check_job(job)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(credentials / "certificate", credentials / "key")
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, job["interface"].encode())
        listener.bind((address, PORT))
        listener.listen(1)
        listener.settimeout(job["expires"] - time.time())
        conn, (peer, _) = listener.accept()
        with conn:
            require(peer == job["peer"], "Unexpected source address")
            conn.settimeout(15)
            with context.wrap_socket(conn, server_side=True) as tls, tls.makefile("rwb") as stream:
                tls.settimeout(85 if phase == "join" else 15)
                collect(stream, job, peer, state, phase, pending.get("envelope"))


def connect(address, certificate, server, ssh=SSH, age=AGE, port=PORT, expected=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cafile=str(certificate))
    pin = ssl.PEM_cert_to_DER_cert(certificate.read_text())
    with socket.create_connection((address, port), timeout=15) as conn:
        with context.wrap_socket(conn, server_hostname=address) as tls:
            require(tls.getpeercert(binary_form=True) == pin, "Controller certificate mismatch")
            with tls.makefile("rwb") as stream:
                return prove(stream, server, ssh, age, expected)


if __name__ == "__main__":
    os.umask(0o077)
    address = "10.247.93.2"
    if sys.argv[1] == "controller":
        listen(Path(os.environ["CREDENTIALS_DIRECTORY"]), Path(os.environ["STATE_DIRECTORY"]), address)
    elif sys.argv[1] == "client":
        state = Path(os.environ["STATE_DIRECTORY"])
        if (state / "enrolled").exists():
            if os.environ.get("PROJECT_TAILSCALE_SOCKET"):
                sys.exit(0)
            require((state / "tailscaled.state").is_file(), "Lost project state")
            os.execvp("tailscaled", daemon_args(Path(os.environ["RUNTIME_DIRECTORY"]), True))
        route, = json.loads(run("ip", "-j", "-4", "route", "get", address))
        require(route.get("prefsrc") == "10.247.93.3" and route.get("gateway") == "10.247.93.1",
                "Private enrollment route unavailable")
        instance = run("curl", "--noproxy", "*", "-fsS", "--max-time", "5",
                       "http://169.254.169.254/hetzner/v1/metadata/instance-id")
        pending = connect(address, Path(sys.argv[2]), int(instance))
        while pending:
            check_job(pending)
            time.sleep(2)
            try:
                result = connect(address, Path(sys.argv[2]), int(instance), expected=pending)
                if isinstance(result, subprocess.Popen):
                    result.wait()
                    raise RuntimeError("Tailscale daemon exited")
                pending = result
            except (ConnectionRefusedError, TimeoutError):
                continue
    else:
        sys.exit("Unknown role")
