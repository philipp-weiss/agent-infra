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

    def exchange(self, corrupt=False, phase="identity"):
        cert, key = self.root / "cert", self.root / "key"
        ssh, age = self.root / "ssh", self.root / "age"
        h.run("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ML-DSA-65",
              "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
              "-keyout", key, "-out", cert)
        if not ssh.exists():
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
                    h.collect(stream, self.job, self.job["peer"], self.root, phase,
                              "encrypted" if phase == "join" else None)
            future = pool.submit(server)
            original = h.run
            def command(*args, **kwargs):
                if corrupt and "sign" in args:
                    kwargs["data"] = b"wrong transcript"
                return original(*args, **kwargs)
            with patch.object(h, "run", command):
                try:
                    return h.connect("127.0.0.1", cert, 42, ssh, age, sock.getsockname()[1],
                                     expected=self.job if phase == "join" else None)
                finally:
                    future.result(timeout=10)

    def test_tls_and_replay(self):
        self.exchange()
        data = json.loads(self.receipt.read_text())
        self.assertEqual(data["job"], self.job)
        self.assertEqual(set(data["keys"]), {"ssh", "age"})
        with self.assertRaisesRegex(ValueError, "already recorded"):
            h.collect(None, self.job, self.job["peer"], self.root)

    def test_reconnect(self):
        self.assertEqual(self.exchange(phase="prove"), self.job)
        result = dict(node_key="nodekey:" + "a"*64, ips=["100.64.0.3"])
        with patch.dict(h.os.environ, RUNTIME_DIRECTORY=str(self.root)), patch.object(
                h, "register", return_value=(result, None)) as register:
            self.exchange(phase="join")
            register.assert_called_once_with(self.job, "encrypted", self.root / "age", self.root)
        self.assertEqual(json.loads(self.receipt.with_suffix(".joined").read_text()), result)

    def test_changed_identity(self):
        self.exchange(phase="prove")
        first = json.loads(self.receipt.read_text())
        first["keys"]["ssh"] = "different"
        self.receipt.write_text(json.dumps(first))
        with self.assertRaisesRegex(ValueError, "identities changed"):
            self.exchange(phase="join")

    def test_changed_job(self):
        with patch.object(h, "receive", return_value=self.job), self.assertRaisesRegex(
                ValueError, "job changed"):
            h.prove(None, 42, expected=self.job | dict(expires=0))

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
