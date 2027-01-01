import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch

import handshake as h


class Enrollment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.job = dict(job="enroll-" + "a"*32, server=42, expires=int(time.time())+120,
                        peer="10.247.93.3", interface="enp7s0")
        self.receipt = self.root / (self.job["job"] + ".json")

    def exchange(self, corrupt=False):
        cert, key = self.root / "cert", self.root / "key"
        ssh, age = self.root / "ssh", self.root / "age"
        h.run("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ML-DSA-65",
              "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
              "-keyout", key, "-out", cert)
        h.run("ssh-keygen", "-q", "-t", "mldsa44-ed25519", "-C", "", "-N", "", "-f", ssh)
        h.run("age-keygen", "-o", age)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        with socket.socket() as sock, ThreadPoolExecutor(1) as pool:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            sock.settimeout(5)
            def server():
                conn, _ = sock.accept()
                conn.settimeout(5)
                with ctx.wrap_socket(conn, server_side=True) as tls, tls.makefile("rwb") as stream:
                    h.collect(stream, self.job, self.job["peer"], self.root)
            future = pool.submit(server)
            original = h.run
            def command(*args, **kwargs):
                if corrupt and "sign" in args:
                    kwargs["data"] = b"wrong transcript"
                return original(*args, **kwargs)
            with patch.object(h, "run", command):
                try:
                    h.connect("127.0.0.1", cert, 42, ssh, age, sock.getsockname()[1])
                finally:
                    future.result(timeout=10)

    def test_tls_and_replay(self):
        self.exchange()
        data = json.loads(self.receipt.read_text())
        self.assertEqual(data["job"], self.job)
        self.assertEqual(set(data["keys"]), {"ssh", "age"})
        with self.assertRaisesRegex(ValueError, "already recorded"):
            h.collect(None, self.job, self.job["peer"], self.root)

    def test_wrong_signature(self):
        with self.assertRaises(h.subprocess.CalledProcessError) as err:
            self.exchange(corrupt=True)
        self.assertIn("verify", err.exception.cmd)
        self.assertFalse(self.receipt.exists())

    def test_invalid_jobs(self):
        for changes in (dict(expires=0), dict(expires=int(time.time())+600),
                        dict(job="../escape"), dict(peer="10.77.0.2"), dict(interface="*")):
            with self.assertRaises(ValueError):
                h.check_job(self.job | changes)
        with self.assertRaisesRegex(ValueError, "source address"):
            h.collect(None, self.job, "10.247.93.4", self.root)
        with patch.object(h, "receive", return_value=self.job), self.assertRaisesRegex(
                ValueError, "instance ID"):
            h.prove(None, 43)


if __name__ == "__main__":
    unittest.main()
