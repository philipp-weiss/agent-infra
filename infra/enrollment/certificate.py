"""Generate the controller TLS pin without writing an unencrypted key to disk."""
import os
from pathlib import Path
import ssl
import subprocess
import tempfile

ADDRESS = "10.247.93.2"


def check_pair(cert, key):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(cert, key)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=str(cert))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    peers = (client.wrap_bio(incoming, outgoing, server_hostname=ADDRESS),
             server.wrap_bio(outgoing, incoming, server_side=True))
    for _ in range(5):
        for peer in peers:
            try:
                peer.do_handshake()
            except ssl.SSLWantReadError:
                pass
        if all(peer.version() == "TLSv1.3" for peer in peers):
            return
    raise RuntimeError("TLS self-test did not complete")


def generate(root):
    public = root / "hosts/control-01/enrollment.crt"
    secret = root / "secrets/enrollment-tls.age"
    if public.exists() or secret.exists():
        raise FileExistsError("Enrollment material already exists. Refusing rotation.")
    with tempfile.TemporaryDirectory(dir=root / "secrets") as work, \
            os.fdopen(os.memfd_create("enrollment-key"), "w+b") as key:
        cert = Path(work) / "public.pem"
        encrypted = Path(work) / "encrypted"
        path = f"/proc/self/fd/{key.fileno()}"
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ML-DSA-65",
                        "-noenc", "-days", "365", "-subj", "/CN=sandbox-enrollment",
                        "-addext", f"subjectAltName=IP:{ADDRESS}",
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "keyUsage=critical,digitalSignature",
                        "-addext", "extendedKeyUsage=serverAuth",
                        "-keyout", path, "-out", cert], pass_fds=(key.fileno(),), check=True)
        check_pair(cert, path)
        key.seek(0)
        subprocess.run(["age", "-R", root / "secrets/yubikey-recipient.pub", "-o", encrypted],
                       stdin=key, check=True)
        if not encrypted.read_bytes().startswith(b"age-encryption.org/v1\n-> mlkem768p256tagv2 "):
            raise ValueError("Unexpected age recipient format")
        if b"PRIVATE KEY" in cert.read_bytes():
            raise ValueError("Invalid public certificate")
        os.link(encrypted, secret)
        os.link(cert, public)
    subprocess.run(["openssl", "x509", "-in", public, "-noout", "-dates",
                    "-fingerprint", "-sha256"], check=True)


if __name__ == "__main__":
    os.umask(0o077)
    generate(Path.cwd())
