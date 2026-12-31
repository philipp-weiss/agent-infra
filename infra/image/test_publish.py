"""Offline publication tests. No cloud API, SSH connection or block devices."""
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import publish as p


JOB = "img-0123456789abcdef"
META = dict(bytes=4, sha256=p.hashlib.sha256(b"test").hexdigest(), revision="a" * 40)


class Publication(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.ids = {"ssh-key": 2, "firewall": 3, "network": 4, "server": 5}
        self.ctrl = dict(id=1, name="control-01", public_net={"ipv4": {"ip": "192.0.2.1"}},
                         status="running", private_net=[])
        self.builder = dict(status="off", volumes=[], rescue_enabled=False,
                            public_net={"firewalls": [{"id": 3, "status": "applied"}]})
        self.network = dict(servers=[1, 5], routes=[], ip_range=p.SUBNET)
        self.rules = []
        self.record = {}

    def cloud(self, kind, cmd, *args, output=False):
        self.events.append((kind, cmd, *args))
        if cmd == "describe":
            if kind == "server" and args[0] in ("control-01", 1):
                return self.ctrl
            obj = dict(id=self.ids[kind], name=JOB, labels={"import-job": JOB})
            obj.update({"server": self.builder, "network": self.network,
                        "firewall": {"rules": self.rules}}.get(kind, {}))
            return obj
        if cmd == "attach-to-network":
            target = self.ctrl if args[-1] == 1 else self.builder
            target["private_net"] = [dict(ip=args[-2], network=4, alias_ips=[],
                                          mac_address="02:00:00:00:00:01")]
        if cmd == "enable-rescue":
            self.builder["rescue_enabled"] = True
        if cmd in ("poweron", "poweroff"):
            self.builder["status"] = "running" if cmd == "poweron" else "off"
        if kind == "image" and cmd == "list":
            return [dict(id=6, status="available", architecture="x86", created_from={"id": 5})]

    def run_job(self, reply=None):
        proc = Mock()
        proc.stdin = io.BytesIO()
        proc.wait.return_value = 0
        lines = ["ssh-ed25519 AAAA image-import", "ready", reply or "verified 5 " + META["sha256"]]
        with tempfile.TemporaryDirectory() as tmp, patch.object(p, "relay", return_value=proc), \
                patch.object(p, "line", side_effect=lines), patch.object(p, "read", return_value="192.0.2.1"):
            raw = Path(tmp) / "raw"
            raw.write_bytes(b"test")
            p.publish(self.cloud, raw, META, JOB, self.record)

    def test_candidate(self):
        self.run_job()
        self.assertEqual(self.record, dict(status="candidate", snapshot=6, builder=5))
        self.assertIn("--start-after-create=false", next(e for e in self.events if e[:2] == ("server", "create")))
        self.assertLess(self.events.index(("server", "poweroff", 5)),
                        next(i for i, e in enumerate(self.events) if e[1] == "create-image"))
        self.assertEqual([e for e in self.events if e[1] == "delete"],
                         [(k, "delete", self.ids[k]) for k in reversed(self.ids)])

    def test_wrong_digest(self):
        with self.assertRaisesRegex(RuntimeError, "readback"):
            self.run_job("verified 5 wrong")
        self.assertFalse(any(e[1] == "create-image" for e in self.events))
        self.assertIn(("server", "detach-from-network", "--network", 4, 1), self.events)

    def test_wrong_network(self):
        self.network["servers"].append(42)
        with self.assertRaisesRegex(RuntimeError, "membership"):
            self.run_job()

    def test_public_rule(self):
        self.rules.append({"direction": "in"})
        with self.assertRaisesRegex(RuntimeError, "firewall rules"):
            self.run_job()

    def test_wrong_controller(self):
        self.ctrl["public_net"]["ipv4"]["ip"] = "192.0.2.2"
        with self.assertRaisesRegex(RuntimeError, "local state"):
            self.run_job()
        self.assertFalse(any(e[1] == "create" for e in self.events))

    def test_ownership_change(self):
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            p.delete_owned(self.cloud, "server", 1, JOB)
        self.assertNotIn(("server", "delete", 1), self.events)


if __name__ == "__main__":
    unittest.main()
