"""Approval and revocation tests. Headscale integration uses a private test socket."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import approve
import preauth as p


class Approval(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.req = dict(job="enroll-" + "a"*32, server=2, network=3, firewall=4,
                        snapshot=5, expires=int(time.time()) + 240)
        self.keys = dict(age="age1pq1abc", ssh="ssh-mldsa44-ed25519 AAAA")
        self.reply = dict(id=9, key="x"*64, expiration=dict(seconds=int(time.time())+299),
                          acl_tags=["tag:sandbox"])
        self.inspect = Mock()
        self.send = Mock(side_effect=["a"*64, "rekeyed"])
        for name, value in [("encrypt", "sealed"), ("secrets.token_hex", "a"*64)]:
            obj, _, field = name.rpartition(".")
            mock = patch.object(getattr(p, obj) if obj else p, field, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def issue(self):
        return p.issue(self.req, self.keys, None, self.root, self.send, self.inspect)

    def test_denied_before_creation(self):
        self.send.side_effect = ["b"*64]
        with patch.object(p, "command") as command, self.assertRaisesRegex(ValueError, "Approval"):
            self.issue()
        command.assert_not_called()
        self.inspect.assert_not_called()

    def test_recheck_network_before_creation(self):
        self.inspect.side_effect = ValueError("detached")
        with patch.object(p, "command") as command, self.assertRaisesRegex(ValueError, "detached"):
            self.issue()
        command.assert_not_called()

    def test_expire_on_failed_rekey(self):
        self.send.side_effect = ["a"*64, EOFError()]
        with patch.object(p, "command", return_value=json.dumps(self.reply)) as command:
            with self.assertRaises(EOFError):
                self.issue()
            command.assert_called_with("headscale", "preauthkeys", "expire", "--id", "9", "--force")
            with self.assertRaisesRegex(ValueError, "already claimed"):
                self.issue()
        self.assertNotIn(self.reply["key"], str(self.send.mock_calls))
        self.assertNotIn(self.reply["key"], next(self.root.glob("*.json")).read_text())

    def test_scope_mismatch_revokes(self):
        self.reply["reusable"] = True
        with patch.object(p, "command", return_value=json.dumps(self.reply)) as command:
            with self.assertRaisesRegex(ValueError, "scope"):
                self.issue()
            command.assert_called_with("headscale", "preauthkeys", "expire", "--id", "9", "--force")

    def test_receipt_mismatch(self):
        for name, data in [("sandbox-gate", self.req), ("sandbox-bootstrap", dict(job={}))]:
            (self.root / name).mkdir()
            (self.root / name / (self.req["job"] + ".json")).write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "Receipts disagree"):
            p.receipts(self.req["job"], self.root)

    def test_ssh_failure_before_challenge(self):
        proc = Mock(stdout=io.BytesIO())
        proc.wait.return_value = 255
        with self.assertRaisesRegex(SystemExit, "SSH connection failed"):
            approve.read(proc)
        proc.wait.return_value = 1
        with self.assertRaises(EOFError):
            approve.read(proc)

    def test_workstation(self):
        identity = dict(request=self.req, keys=self.keys, tag=p.TAG)
        digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        challenge = f"sandbox-preauth-v1 {digest} {'a'*64}".encode()
        info = dict(key_id=9, identity=digest, expires=int(time.time())+299)
        envelope = b"age-encryption.org/v1\n-> mlkem768p256tagv2 test"
        replies = [dict(identity=identity, challenge="YQ=="),
                   dict(info, envelope=base64.b64encode(envelope).decode()),
                   dict(info, expired=True)]
        proc = Mock(stdin=io.BytesIO(), stdout=io.BytesIO(
            b"".join(json.dumps(item).encode() + b"\n" for item in replies)))
        proc.wait.return_value = 0
        with patch("builtins.input", return_value="approve"), \
                patch.object(approve.sp, "run", return_value=Mock(stdout=challenge)), \
                patch.object(approve, "rekey", return_value=b"ciphertext") as rekey:
            approve.approve(proc, self.root)
            self.assertEqual(rekey.call_args.args[2:], (self.keys["age"], envelope))
            self.assertEqual([json.loads(s) for s in proc.stdin.getvalue().splitlines()],
                             ["a"*64, "rekeyed"])

    @unittest.skipUnless(os.environ.get("TEST_HEADSCALE_CONFIG"), "requires disposable Headscale")
    def test_real_cli(self):
        command = p.command
        config = os.environ["TEST_HEADSCALE_CONFIG"]
        def local(binary, *args):
            self.assertEqual(binary, "headscale")
            return command(binary, "-c", config, *args)
        with patch.object(p, "command", local):
            result = self.issue()
        self.assertTrue(result["expired"])
        row, = json.loads(local("headscale", "preauthkeys", "list", "-o", "json"))
        self.assertEqual(row["id"], result["key_id"])
        self.assertLessEqual(row["expiration"]["seconds"], time.time())
        self.assertFalse(row.get("used", False))


if __name__ == "__main__":
    unittest.main()
