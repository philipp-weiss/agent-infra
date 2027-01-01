"""Private Headscale trial tests. Integration runs only in the Nix test sandbox."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import handshake as h
import preauth as p


class Registration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.req = dict(job="enroll-" + "a"*32, server=2, network=3, firewall=4,
                        snapshot=5, expires=int(time.time()) + 240)
        self.keys = dict(age="age1pq1abc", ssh="ssh-mldsa44-ed25519 AAAA")
        self.reply = dict(id=9, key="x"*64, expiration=dict(seconds=int(time.time())+299),
                          ephemeral=True, acl_tags=["tag:sandbox"])
        self.inspect = Mock()
        self.deliver = Mock()

    def issue(self):
        return p.issue(self.req, self.keys, self.root, self.deliver, self.inspect)

    def test_controller_not_a_cleanup_target(self):
        other = dict(id=1, name=self.req["job"], tags=[p.TAG], pre_auth_key={"id": 8})
        with patch.object(p, "nodes", return_value=[other]), patch.object(p, "command") as command:
            with self.assertRaisesRegex(ValueError, "Unverified"):
                p.remove_trial(self.req["job"], 9)
            command.assert_not_called()

    def test_recheck_network_before_creation(self):
        self.inspect.side_effect = ValueError("detached")
        with patch.object(p, "nodes", return_value=[]), patch.object(p, "command") as command:
            with self.assertRaisesRegex(ValueError, "detached"):
                self.issue()
            command.assert_not_called()

    def test_expire_on_failed_delivery(self):
        self.deliver.side_effect = EOFError()
        encrypted = b"age-encryption.org/v1\n-> mlkem768x25519 fake"
        with patch.object(p, "nodes", return_value=[]), patch.object(
                p, "command", side_effect=[json.dumps(self.reply), encrypted, b""]) as command:
            with self.assertRaises(EOFError):
                self.issue()
            command.assert_called_with("headscale", "preauthkeys", "expire", "--id", "9", "--force")
            with self.assertRaisesRegex(ValueError, "already claimed"):
                self.issue()
        self.assertNotIn(self.reply["key"], str(self.deliver.mock_calls))
        self.assertNotIn(self.reply["key"], next(self.root.glob("*.json")).read_text())

    def test_scope_mismatch_revokes(self):
        self.reply["reusable"] = True
        with patch.object(p, "nodes", return_value=[]), patch.object(
                p, "command", return_value=json.dumps(self.reply)) as command:
            with self.assertRaisesRegex(ValueError, "scope"):
                self.issue()
            command.assert_called_with("headscale", "preauthkeys", "expire", "--id", "9", "--force")

    def test_receipt_mismatch(self):
        for name, data in [("sandbox-gate", self.req), ("sandbox-bootstrap", dict(job={}))]:
            (self.root / name).mkdir()
            (self.root / name / (self.req["job"] + ".json")).write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "Receipts disagree"):
            p.receipts(self.req["job"], self.root)

    @unittest.skipUnless(os.environ.get("TEST_HEADSCALE_CONFIG"), "requires disposable Headscale")
    def test_real_cli(self):
        command = p.command
        config = os.environ["TEST_HEADSCALE_CONFIG"]
        self.assertIn("unix_socket: " + os.environ["TMPDIR"] + "/headscale.sock", Path(config).read_text())
        def local(binary, *args, **kwargs):
            if binary == "headscale":
                return command(binary, "-c", config, *args)
            return command(binary, *args, **kwargs)
        age = self.root / "host.key"
        p.command("age-keygen", "-o", age)
        self.keys["age"] = h.run("age-keygen", "-y", age).decode().strip()
        def deliver(req, blob):
            job = dict(job=req["job"], expires=req["expires"], server=req["server"],
                       interface="lo", peer="10.247.93.3")
            result, daemon = h.register(job, blob, age, self.root, "http://127.0.0.1:8080")
            self.addCleanup(daemon.wait, timeout=10)
            self.addCleanup(daemon.terminate)
            return result
        self.deliver = deliver
        with patch.object(p, "command", local):
            self.issue()
            self.assertEqual(p.nodes(), [])
        row = next(r for r in json.loads(local("headscale", "preauthkeys", "list", "-o", "json")) if r.get("ephemeral"))
        self.assertLessEqual(row["expiration"]["seconds"], time.time())
        self.assertTrue(row["used"])
        self.req["job"] = "enroll-" + "b"*32
        with tempfile.TemporaryDirectory(dir=self.root) as tmp, patch.dict(
                os.environ, STATE_DIRECTORY=tmp), patch.object(p, "command", local):
            directory = Path(tmp)
            os.environ["PROJECT_TAILSCALE_SOCKET"] = str(directory / "tailscaled.sock")
            self.daemon = h.subprocess.Popen(h.daemon_args(directory, True), stderr=h.subprocess.DEVNULL)
            self.addCleanup(self.daemon.terminate)
            def persist(req, blob):
                job = dict(job=req["job"], expires=req["expires"], server=req["server"],
                           interface="lo", peer="10.247.93.3")
                proof, daemon = h.register(job, blob, age, directory, "http://127.0.0.1:8080")
                self.assertIsNone(daemon)
                return proof
            p.issue(self.req, self.keys, self.root, persist, self.inspect, project="demo")
            node, = p.nodes()
            self.assertEqual(node["name"], "demo")
            self.daemon.terminate()
            self.daemon.wait(timeout=10)
            with h.subprocess.Popen(h.daemon_args(directory, True), stderr=h.subprocess.DEVNULL) as restarted:
                try:
                    for _ in range(60):
                        time.sleep(0.2)
                        if (directory / "tailscaled.sock").exists():
                            status = json.loads(h.run("tailscale", "--socket=" + str(directory / "tailscaled.sock"),
                                                      "status", "--json"))
                            if status["BackendState"] == "Running":
                                self.assertEqual(status["Self"]["PublicKey"], node["node_key"])
                                break
                    else:
                        self.fail("Node did not resume")
                finally:
                    restarted.terminate()
            p.remove_trial("demo", node["pre_auth_key"]["id"])


if __name__ == "__main__":
    unittest.main()
