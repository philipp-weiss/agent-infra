"""Offline publication tests. No cloud API, SSH connection or block devices."""
from concurrent.futures import ThreadPoolExecutor
import io
import json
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
        self.ids = {"ssh-key": 2, "firewall": 3, "server": 5}
        self.ctrl = dict(id=1, name="control-01",
                         status="running", private_net=[], public_net={"ipv4": {"ip": "1.1.1.1"}})
        self.builder = dict(status="off", volumes=[], rescue_enabled=False,
                            private_net=[], public_net={"ipv4": {"ip": "8.8.8.8"}, "firewalls": [{"id": 3, "status": "applied"}]})
        self.leftovers = {}
        self.rules = []
        self.record = {}

    def cloud(self, kind, cmd, *args, output=False):
        self.events.append((kind, cmd, *args))
        if cmd == "describe":
            if kind == "server" and args[0] in ("control-01", 1):
                return self.ctrl
            obj = dict(id=self.ids[kind], name=JOB, labels={"import-job": JOB})
            obj.update({"server": self.builder,
                        "firewall": {"rules": self.rules}}.get(kind, {}))
            return obj
        if cmd == "add-rule":
            self.rules.append(dict(direction=args[1], protocol=args[3], port=args[5], source_ips=[args[7]]))
        if cmd == "list" and kind != "image":
            self.assertEqual(args, ("--selector", "import-job=" + JOB))
            return self.leftovers.get(kind, [])
        if cmd == "enable-rescue":
            self.builder["rescue_enabled"] = True
        if cmd in ("poweron", "poweroff", "shutdown"):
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

    def run_clone(self, reply, reachable=False):
        self.builder["image"] = {"id": 6}
        proc = Mock()
        proc.stdin = io.BytesIO()
        proc.wait.return_value = 0
        lines = ["ssh-ed25519 AAAA image-import", "ready", reply]
        with patch.object(p, "relay", return_value=proc) as relay, \
                patch.object(p, "line", side_effect=lines), patch.object(p, "read", return_value="1"), \
                patch.object(p.time, "sleep"), patch.object(p.socket, "create_connection",
                    side_effect=None if reachable else TimeoutError):
            result = p.publish(self.cloud, None, dict(META, snapshot=6), JOB, self.record, inspect=True)
            relay.assert_called_once_with("inspect-rescue.sh")
            return result

    def test_inspection(self):
        result = self.run_clone("inspected 5 100 " + "a"*64 + " " + "b"*64)
        self.assertEqual(result["root_bytes"], 100)
        self.assertIn(("server", "shutdown", 5), self.events)
        self.assertNotIn("create-image", [e[1] for e in self.events])
        self.assertEqual(self.record["cleanup"], "verified")

    def test_failed_inspection_cleans_up(self):
        with self.assertRaisesRegex(RuntimeError, "inspection failed"):
            self.run_clone("invalid")
        self.assertIn(("server", "delete", 5), self.events)
        self.assertEqual(self.record["cleanup"], "verified")

    def test_reachable_clone_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "SSH reachable"):
            self.run_clone("", reachable=True)
        self.assertNotIn("enable-rescue", [e[1] for e in self.events])
        self.assertEqual(self.record["cleanup"], "verified")

    def test_distinct_identities(self):
        image = dict(id=6, type="snapshot", status="available", architecture="x86",
                     labels={"import-job": JOB})
        for duplicate in ("age", "ssh", None):
            first = dict(server=5, age="a", ssh="b")
            second = dict(server=7, age="c", ssh="d")
            if duplicate:
                second[duplicate] = first[duplicate]
            with patch.object(p, "publish", side_effect=[first, second]):
                args = (Mock(return_value=image), dict(candidate=JOB, snapshot=6), JOB, {})
                if duplicate:
                    with self.assertRaisesRegex(RuntimeError, "Duplicate"):
                        p.validate(*args)
                else:
                    p.validate(*args)
                    self.assertEqual(args[-1]["status"], "passed")

    def run_trial(self, failure=None, project=None):
        self.ids["network"] = 7
        self.builder["image"] = {"id": 6}
        meta = dict(snapshot=6, candidate="img-" + "f"*16, enrollment="enroll-" + "b"*32)

        if project:
            meta["project"] = project

        def cloud(kind, cmd, *args, output=False):
            if project and cmd == "list" and args[-1] == "sandbox-project=" + project:
                return []
            if (kind, cmd) == ("image", "describe"):
                return dict(id=6, type="snapshot", status="available", architecture="x86",
                            labels={"import-job": meta["candidate"]})
            if cmd == "attach-to-network" and args[-1] == 1:
                self.ctrl["private_net"] = [dict(network=7)]
            if cmd == "detach-from-network":
                self.ctrl["private_net"] = []
            obj = self.cloud(kind, cmd, *args, output=output)
            if cmd == "describe" and obj is not self.ctrl:
                obj["labels"]["enroll-job"] = meta["enrollment"]
                obj["labels"]["sandbox-project"] = project
            return obj

        with patch.object(p, "read", return_value="1"), patch.object(p, "wait_private_route"), \
                patch.object(p, "request_gate", side_effect=failure) as gate:
            p.trial(cloud, meta, JOB, self.record)
            gate.assert_called_once_with(dict(server=5, network=7, firewall=3),
                                         **({"timeout": 750} if project else {}))

    def test_project(self):
        self.run_trial(project="demo")
        self.assertEqual(self.record["status"], "enrolled")
        self.assertEqual(self.record["resources"]["server"], 5)
        self.assertEqual([e[0] for e in self.events if e[1] == "delete"], ["network"])
        self.assertEqual(self.ctrl["private_net"], [])

    def test_project_failure_keeps_server(self):
        with self.assertRaisesRegex(RuntimeError, "no proof"):
            self.run_trial(RuntimeError("no proof"), project="demo")
        self.assertEqual([e[0] for e in self.events if e[1] == "delete"], ["network"])
        self.assertEqual(self.record["resources"]["firewall"], 3)
        self.assertEqual(self.ctrl["private_net"], [])

    def test_project_preflight(self):
        meta = dict(snapshot=6, candidate=JOB)
        rows = []
        with patch.object(p, "jobs", return_value=rows), patch.object(p, "read", return_value="[]") as read:
            with self.assertRaisesRegex(RuntimeError, "--test"):
                p.project_preflight("demo", meta)
            rows.append(dict(meta, status="passed", cleanup="verified", clones=[{}, {}]))
            p.project_preflight("demo", meta)
            read.return_value = '[{"given_name":"demo"}]'
            with self.assertRaisesRegex(RuntimeError, "collision"):
                p.project_preflight("demo", meta)
            rows.append(dict(project="demo", status="incomplete", job=JOB))
            with self.assertRaisesRegex(RuntimeError, "already recorded"):
                p.project_preflight("demo", meta)

    def project_fixture(self):
        item = dict(job=JOB, project="demo", status="enrolled", enrollment="enroll-" + "c"*32,
                    resources=dict(server=5, firewall=3, network=7), snapshot=6)
        labels = {"import-job": JOB, "enroll-job": item["enrollment"], "sandbox-project": "demo"}
        self.live = {
            "server": dict(self.builder, id=5, name=JOB, image=dict(id=6), labels=labels.copy()),
            "firewall": dict(id=3, name=JOB, labels=labels.copy(), rules=[],
                             applied_to=[dict(type="server", server=dict(id=5))])
        }
        def call(kind, cmd, *args, output=False):
            self.events.append((kind, cmd, *args))
            if cmd == "list":
                return [self.live[kind]] if kind in self.live else []
            if cmd == "describe":
                if args[0] == "control-01":
                    return self.ctrl
                return self.live[kind]
            self.assertEqual(cmd, "delete")
            self.assertEqual(args, (self.live[kind]["id"],))
            del self.live[kind]
            if kind == "server":
                self.live["firewall"]["applied_to"] = []
        return item, call

    def test_destroy_cloud_and_retry(self):
        item, call = self.project_fixture()
        with patch.object(p, "read", return_value="1"):
            p.destroy_cloud(call, p.target(item))
            p.destroy_cloud(call, p.target(item))
        self.assertEqual([e for e in self.events if e[1] == "delete"],
                         [("server", "delete", 5), ("firewall", "delete", 3)])

    def test_destroy_partial(self):
        item, call = self.project_fixture()
        self.live.pop("server")
        self.live["firewall"]["applied_to"] = []
        with patch.object(p, "read", return_value="1"):
            p.destroy_cloud(call, p.target(item))
        self.assertEqual([e for e in self.events if e[1] == "delete"], [("firewall", "delete", 3)])

    def test_destroy_refuses_drift(self):
        for kind, change in (("server", dict(labels={})), ("server", dict(volumes=[2])),
                             ("server", dict(id=1)), ("server", dict(image=dict(id=8))),
                             ("firewall", dict(applied_to=[dict(type="label_selector")])),
                             ("firewall", dict(rules=[{}]))):
            item, call = self.project_fixture()
            self.live[kind].update(change)
            with patch.object(p, "read", return_value="1"), self.assertRaises(RuntimeError):
                p.destroy_cloud(call, p.target(item))
        self.assertFalse(any(e[1] == "delete" for e in self.events))

    def test_node_receipt(self):
        item, _ = self.project_fixture()
        t = p.target(item)
        node = dict(id=4, name="demo", tags=["tag:sandbox"], node_key="nodekey:abc",
                    pre_auth_key=dict(id=9), ip_addresses=["100.64.0.4"], online=True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for directory, suffix, data in (
                    ("sandbox-gate", ".json", dict(t, job=t["enrollment"])),
                    ("sandbox-bootstrap", ".joined", dict(node_key=node["node_key"], ips=node["ip_addresses"])),
                    ("sandbox-preauth", ".json", dict(project="demo", server=5, node=4, status="enrolled",
                                                       ips=node["ip_addresses"], key_id=9))):
                (root / directory).mkdir()
                (root / directory / (t["enrollment"] + suffix)).write_text(json.dumps(data))
            with patch.object(p, "read", return_value=json.dumps([node])):
                self.assertEqual(p.project_node(t, root)["id"], 4)
            for changes in (dict(id=1), dict(tags=["tag:workstation"]), dict(node_key="other")):
                with patch.object(p, "read", return_value=json.dumps([node | changes])), self.assertRaises(RuntimeError):
                    p.project_node(t, root)

    def test_ssh_export(self):
        item, _ = self.project_fixture()
        job = item["enrollment"]
        key = "ssh-mldsa44-ed25519 AAAA"
        request = dict(job=job, server=5, expires=123)
        public = dict(job=dict(request, interface="enp7s0", peer=p.PEER),
                      keys=dict(age="age1pq1abc", ssh=key))
        with tempfile.TemporaryDirectory() as tmp, patch.object(p, "project_node") as node, \
                patch("sys.stdout", new_callable=io.StringIO) as output:
            root = Path(tmp)
            for directory, data in (("sandbox-gate", request), ("sandbox-bootstrap", public),
                                    ("sandbox-preauth", dict(ssh=key))):
                (root / directory).mkdir()
                (root / directory / (job + ".json")).write_text(json.dumps(data))
            node.return_value = dict(online=True, ips=["100.64.0.4", "fd7a::4"])
            p.ssh_info(item, root)
            self.assertEqual(output.getvalue(), "100.64.0.4 " + key + "\n")
            node.return_value["ips"] = ["10.77.0.1"]
            with self.assertRaisesRegex(RuntimeError, "overlay"):
                p.ssh_info(item, root)
            node.return_value["ips"] = ["100.64.0.4"]
            (root / "sandbox-preauth" / (job + ".json")).write_text("{}")
            with self.assertRaisesRegex(RuntimeError, "host pin"):
                p.ssh_info(item, root)

    def test_manage_project(self):
        item, call = self.project_fixture()
        with tempfile.TemporaryDirectory() as tmp, patch.object(p, "read", return_value="1"), \
                patch.object(p, "jobs", return_value=[item]), patch.object(p, "cloud_cli", return_value=call), \
                patch.object(p, "TOKEN", Path(tmp) / "token"), patch.object(p, "check_token"), \
                patch.object(p, "LIFECYCLE", Path(tmp) / "history"), patch.object(p.sys.stdin, "isatty", return_value=True), \
                patch.object(p, "APPROVAL", Path(tmp) / "approval"), patch.object(p.sp, "run") as run, \
                patch.object(p, "project_node", return_value=dict(id=4)) as node:
            (Path(tmp) / "enrollment-inventory").write_text("fixture")
            p.manage_project("demo", False, "rev")
            with patch("builtins.input", return_value="demo"), self.assertRaisesRegex(RuntimeError, "Cancelled"):
                p.manage_project("demo", True, "rev")
            run.assert_not_called()
            self.assertEqual(p.lifecycle_state(item), "enrolled")
            def dispatch(args, check):
                if args[0] == "headscale":
                    self.assertEqual(args, ["headscale", "nodes", "delete", "--identifier", "4", "--force"])
                    node.return_value = None
                else:
                    self.assertEqual(args, ["systemctl", "start", "image-publish.service"])
                    approval = json.loads(p.APPROVAL.read_text())
                    p.destroy_cloud(call, approval["meta"]["destroy"])
            run.side_effect = dispatch
            with patch("builtins.input", return_value="destroy demo 5"):
                p.manage_project("demo", True, "rev")
            self.assertFalse(p.APPROVAL.exists())
            self.assertEqual(p.lifecycle_state(item), "destroyed")
            self.assertEqual(list(p.projects()), [])

    def test_project_list(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(p, "INVENTORY", Path(tmp)), \
                patch("sys.stdout", new_callable=io.StringIO) as output:
            (p.INVENTORY / (JOB + ".json")).write_text(json.dumps(dict(
                project="demo", status="enrolled", resources=dict(server=5, firewall=3),
                job=JOB, enrollment="enroll-abc")))
            p.list_projects()
            self.assertIn("demo  enrolled  5  3", output.getvalue())

    def test_project_names(self):
        for name in ("control-01", "sandbox-01", "../x", "x-", "a"*64, ""):
            with self.assertRaises(RuntimeError):
                p.project_name(name)
        self.assertEqual(p.project_name("my-project"), "my-project")

    def test_private_trial(self):
        self.run_trial()
        self.assertEqual(self.record["status"], "passed")
        self.assertEqual(self.record["cleanup"], "verified")
        self.assertEqual(self.ctrl["private_net"], [])
        self.assertFalse(any(e[1] in ("enable-rescue", "add-rule") for e in self.events))
        self.assertEqual([e[0] for e in self.events if e[1] == "delete"],
                         ["server", "network", "firewall"])

    def test_private_trial_handshake_failure(self):
        with self.assertRaisesRegex(RuntimeError, "no proof"):
            self.run_trial(RuntimeError("no proof"))
        self.assertEqual(self.record["cleanup"], "verified")
        self.assertNotIn("status", self.record)
        self.assertIn(("server", "delete", 5), self.events)
        self.assertIn(("server", "detach-from-network", "--network", 7, 1), self.events)

    def test_private_trial_rejects_open_firewall(self):
        self.rules.append(dict(direction="in"))
        with self.assertRaisesRegex(RuntimeError, "Unexpected clone"):
            self.run_trial()
        self.assertNotIn(("server", "poweron", 5), self.events)
        self.assertEqual(self.record["cleanup"], "verified")

    def test_trial_socket(self):
        ids = dict(server=5, network=7, firewall=3)
        meta = dict(snapshot=6, enrollment="enroll-" + "b"*32)
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(1) as pool, \
                patch.object(p, "TRIAL", Path(tmp) / "trial"), \
                patch.object(p.pwd, "getpwnam", return_value=Mock(pw_uid=p.os.getuid())), \
                patch.object(p.sp, "Popen") as start, patch.object(p, "run_gate") as gate:
            worker = start.return_value.__enter__.return_value
            worker.poll.return_value = None
            client = None
            def connect():
                nonlocal client
                client = pool.submit(p.request_gate, ids)
                return worker
            start.return_value.__enter__.side_effect = connect
            worker.wait.return_value = 0
            p.coordinate(meta)
            client.result(timeout=5)
            gate.assert_called_once_with(meta, ids)
            self.assertFalse(p.TRIAL.exists())

    def test_trial_requires_current_image(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(p, "INVENTORY", Path(tmp)):
            data = dict(META, job=JOB, snapshot=6, status="candidate", cleanup="verified", qcow2_sha256="d"*64)
            (Path(tmp) / (JOB + ".json")).write_text(p.json.dumps(data))
            with self.assertRaisesRegex(RuntimeError, "deployed revision"):
                p.candidate_meta(JOB, "b"*40, enrollment=True)
            self.assertEqual(p.candidate_meta(JOB, META["revision"], enrollment=True)["snapshot"], 6)

            current = dict(data, revision="b"*40)
            self.assertEqual(p.candidate_meta(JOB, current["revision"], True, lambda: current)["snapshot"], 6)
            for field in ("sha256", "qcow2_sha256", "bytes"):
                with self.assertRaisesRegex(RuntimeError, "Image changed"):
                    p.candidate_meta(JOB, current["revision"], True, lambda: current | {field: 0})

    def test_matching_receipts_required(self):
        request = dict(job="enroll-" + "b"*32, server=5, network=7, firewall=3, snapshot=6, expires=60)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for service in ("sandbox-gate", "sandbox-bootstrap"):
                (root / service).mkdir()
            filename = request["job"] + ".json"
            (root / "sandbox-gate" / filename).write_text(p.json.dumps(request))
            proof = root / "sandbox-bootstrap" / filename
            receipt = dict(job=dict(job=request["job"], server=5, expires=60, interface="enp7s0",
                                    peer=p.PEER), keys=dict(age="age1pq1test", ssh="ssh-mldsa44-ed25519 test"))
            proof.write_text(p.json.dumps(receipt))
            p.verify_receipts(request, root)
            receipt["job"]["server"] = 9
            proof.write_text(p.json.dumps(receipt))
            with self.assertRaisesRegex(RuntimeError, "receipts disagree"):
                p.verify_receipts(request, root)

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

    def test_relay_waits_for_recheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            commands = {
                "hostname": "echo control-01",
                "ssh-keygen": 'echo fake > "${!#}.pub"',
                "ip": "echo '8.8.8.8 dev eth0 src 1.1.1.1 uid 1000'",
                "ssh-keyscan": "echo fake-host-key",
                "ssh": 'cat > "$RUNTIME_DIRECTORY/sent"',
            }
            for name, script in commands.items():
                target = root / name
                target.write_text("#!" + p.shutil.which("bash") + "\n" + script + "\n")
                target.chmod(0o700)
            env = dict(PATH=tmp + ":" + p.os.environ["PATH"], RUNTIME_DIRECTORY=tmp)
            header = f"5 {JOB} 4 {META['sha256']} 1.1.1.1 8.8.8.8\n"
            def relay(data):
                return p.sp.run(["bash", p.HERE / "relay.sh", "unused"], env=env,
                                input=(header + data).encode(), capture_output=True, timeout=5)
            rejected = relay("cancel\n")
            self.assertIn(b"ready", rejected.stdout)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse((root / "sent").exists())
            allowed = relay(f"send {JOB}\ntest")
            self.assertEqual(allowed.returncode, 0, allowed.stderr)
            self.assertEqual((root / "sent").read_bytes(), b"test")

    def test_candidate(self):
        self.run_job()
        self.assertEqual(self.record, dict(status="candidate", snapshot=6, builder=5, cleanup="verified", remaining={}))
        self.assertEqual(self.rules, [dict(direction="in", protocol="tcp", port="22", source_ips=["1.1.1.1/32"])])
        self.assertFalse(any(e[0] == "network" and e[1] != "list" for e in self.events))
        self.assertIn("--start-after-create=false", next(e for e in self.events if e[:2] == ("server", "create")))
        self.assertLess(self.events.index(("server", "poweroff", 5)),
                        next(i for i, e in enumerate(self.events) if e[1] == "create-image"))
        self.assertEqual([e for e in self.events if e[1] == "delete"],
                         [(k, "delete", self.ids[k]) for k in reversed(self.ids)])

    def test_wrong_digest(self):
        with self.assertRaisesRegex(RuntimeError, "readback"):
            self.run_job("verified 5 wrong")
        self.assertFalse(any(e[1] == "create-image" for e in self.events))
        self.assertEqual(self.record["cleanup"], "verified")

    def test_wrong_network(self):
        self.builder["private_net"].append({"network": 42})
        with self.assertRaisesRegex(RuntimeError, "builder configuration"):
            self.run_job()

    def test_public_rule(self):
        self.rules.append({"direction": "in"})
        with self.assertRaisesRegex(RuntimeError, "firewall rules"):
            self.run_job()
        self.assertFalse(any(e[1] == "poweron" for e in self.events))

    def test_wide_source(self):
        self.rules.append(dict(direction="in", protocol="tcp", port="22", source_ips=["0.0.0.0/0"]))
        with self.assertRaisesRegex(RuntimeError, "firewall rules"):
            p.check_link(self.cloud, 1, 5, 3, JOB, "1.1.1.1", "off")

    def test_changed_address(self):
        with patch.object(p, "check_link", side_effect=["8.8.8.8", "8.8.8.8", "8.8.4.4"]):
            with self.assertRaisesRegex(RuntimeError, "address changed"):
                self.run_job()
        self.assertFalse(any(e[1] == "create-image" for e in self.events))
        self.assertEqual(self.record["cleanup"], "verified")

    def test_leftover_server(self):
        self.leftovers["server"] = [{"id": 5}]
        with self.assertRaisesRegex(RuntimeError, "resources remain"):
            self.run_job()
        self.assertEqual(self.record["cleanup"], "incomplete")
        self.assertEqual(self.record["remaining"], {"server": [5]})

    def test_audit_legacy_network_read_only(self):
        self.leftovers["network"] = [{"id": 4}]
        with self.assertRaisesRegex(RuntimeError, "resources remain"):
            p.audit(self.cloud, JOB, self.record)
        self.assertEqual(self.record["remaining"], {"network": [4]})
        self.assertTrue(all(e[1] == "list" for e in self.events))

    def test_invalid_audit_job(self):
        with patch.object(p.sys, "argv", ["sandbox-image", "--audit", "../bad"]), patch.object(p.sp, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "Invalid import job"):
                p.main()
            run.assert_not_called()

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
