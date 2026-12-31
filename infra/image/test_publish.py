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
        self.ctrl = dict(id=1, name="control-01",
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
                patch.object(p, "line", side_effect=lines), patch.object(p, "read", return_value="1"):
            raw = Path(tmp) / "raw"
            raw.write_bytes(b"test")
            p.publish(self.cloud, raw, META, JOB, self.record)

    def test_controller_only(self):
        with patch.object(p.socket, "gethostname", return_value="wsl"):
            with self.assertRaisesRegex(RuntimeError, "control-01"):
                p.check_controller()
        with patch.object(p.socket, "gethostname", return_value="control-01"), \
                patch.object(p.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(RuntimeError, "sudo"):
                p.check_controller()

    def test_credential_permissions(self):
        token = Mock()
        info = token.stat.return_value
        info.st_uid = 0
        info.st_mode = 0o100400
        p.check_token(token)
        info.st_mode = 0o100444
        with self.assertRaisesRegex(RuntimeError, "0400"):
            p.check_token(token)
        info.st_mode = 0o100400
        info.st_uid = 1000
        with self.assertRaisesRegex(RuntimeError, "0400"):
            p.check_token(token)

    def test_unpinned_build(self):
        with self.assertRaisesRegex(RuntimeError, "pinned"):
            p.prepare(Path("."), "")

    def test_pinned_preview(self):
        with tempfile.TemporaryDirectory() as work, patch.object(p, "read") as read:
            tmp = Path(work)
            (tmp / "sandbox-base.qcow2").write_bytes(b"qcow")
            (tmp / "sandbox.raw").write_bytes(b"test")
            read.side_effect = [work, '{"format":"qcow2","virtual-size":4}', "", ""]
            _, meta = p.prepare(tmp, META["revision"])
            build = read.call_args_list[0].args
            self.assertEqual(build[-1], "github:philipp-weiss/agent-infra/" + META["revision"] + "#sandbox-image")
            self.assertEqual(build[build.index("--max-jobs") + 1], "1")
            self.assertEqual(meta["sha256"], META["sha256"])

    def test_missing_credential(self):
        with patch.object(p, "check_controller"), patch.object(p.sys, "argv", ["sandbox-image", "--apply"]), \
                patch.object(p, "TOKEN") as token, patch.object(p, "prepare") as prepare:
            token.exists.return_value = False
            with self.assertRaisesRegex(RuntimeError, "agenix"):
                p.main()
            prepare.assert_not_called()

    def test_preview_cannot_publish(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "report"
            report.write_text(p.json.dumps(META))
            with patch.object(p, "check_controller"), patch.dict(p.os.environ, IMAGE_REVISION=META["revision"]), \
                    patch.object(p.sys, "argv", ["sandbox-image", "--preview"]), \
                    patch.object(p, "LOCK", root / "lock"), patch.object(p, "REPORT", report), \
                    patch.object(p, "WORK", root / "work"), patch.object(p, "TOKEN") as token, \
                    patch.object(p, "read", return_value="inactive"), patch.object(p.sp, "run") as run:
                run.side_effect = lambda *a, **kw: p.WORK.mkdir()
                p.main()
                run.assert_called_once_with(["systemctl", "start", "image-build.service"], check=True)
                self.assertFalse(token.mock_calls)

    def test_cancel_before_service(self):
        with patch("builtins.input", return_value="no"), patch.object(p.sp, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "Cancelled"):
                p.approve(META)
            run.assert_not_called()

    def test_approval_removed_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(p, "APPROVAL", Path(tmp) / "approval"), \
                patch("builtins.input", return_value="publish"), patch.object(p.sp, "run") as run:
            def fail(command, check):
                self.assertEqual(command, ["systemctl", "start", "image-publish.service"])
                self.assertEqual(p.json.loads(p.APPROVAL.read_text())["meta"], META)
                raise RuntimeError("failed")
            run.side_effect = fail
            with self.assertRaisesRegex(RuntimeError, "failed"):
                p.approve(META)
            self.assertFalse(p.APPROVAL.exists())

    def test_changed_artifact_rejected_before_token(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(p, "WORK", Path(tmp)):
            (p.WORK / "approval").write_text(p.json.dumps(dict(job=JOB, meta=META)))
            (p.WORK / "sandbox.raw").write_bytes(b"oops")
            with self.assertRaisesRegex(RuntimeError, "Approved image changed"):
                p.publish_worker(META["revision"], p.WORK)
            with self.assertRaisesRegex(RuntimeError, "revision"):
                p.publish_worker("b" * 40, p.WORK)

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
        self.ctrl["id"] = 42
        with self.assertRaisesRegex(RuntimeError, "local instance ID"):
            self.run_job()
        self.assertFalse(any(e[1] == "create" for e in self.events))

    def test_ownership_change(self):
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            p.delete_owned(self.cloud, "server", 1, JOB)
        self.assertNotIn(("server", "delete", 1), self.events)


if __name__ == "__main__":
    unittest.main()
