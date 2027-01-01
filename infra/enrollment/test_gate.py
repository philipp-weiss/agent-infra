"""Simulated Hetzner inventory, firewall and systemd. No provider calls."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import gate as g


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, STATE_DIRECTORY=tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.req = dict(job="enroll-" + "a"*32, server=2, network=3, firewall=4,
                        snapshot=5, expires=int(time.time()) + 240)
        self.output = self.root / (self.req["job"] + ".json")
        self.mac = "aa:bb:cc:dd:ee:ff"
        self.route = dict(dev=g.NIC, prefsrc=g.LOCAL, dst=g.PEER, gateway="10.247.93.1")
        labels = {"enroll-job": self.req["job"]}
        def host(ip):
            return dict(status="running", private_net=[dict(network=3, ip=ip,
                        alias_ips=[], mac_address=self.mac)])
        self.items = {
            ("server", 1): dict(host(g.LOCAL), name="control-01"),
            ("server", 2): dict(host(g.PEER), labels=labels, image=dict(id=5),
                                rescue_enabled=False, volumes=[], public_net=dict(
                                    firewalls=[dict(id=4, status="applied")])),
            ("network", 3): dict(labels=labels, ip_range=g.CIDR, servers=[1, 2],
                                 load_balancers=[], routes=[], expose_routes_to_vswitch=False,
                                 subnets=[dict(type="cloud", ip_range=g.CIDR, gateway="10.247.93.1")]),
            ("firewall", 4): dict(labels=labels, rules=[]),
        }
        self.active = False
        self.fail = False

    def verify(self, req):
        g.verify(req, 1, lambda kind, ref: self.items[kind, ref], self.route, self.mac)

    def run_command(self, cmd, check, **kwargs):
        if cmd[0] == "systemctl":
            self.assertTrue(self.active)
            pending = json.loads((self.root / "pending.json").read_text())
            self.assertEqual(pending["peer"], g.PEER)
            self.assertEqual(pending["interface"], g.NIC)
            if self.fail:
                raise RuntimeError("handshake failed")
        else:
            for flag, value in (("-i", g.NIC), ("-s", g.PEER), ("-d", g.LOCAL), ("--dport", "8443")):
                self.assertEqual(cmd[cmd.index(flag)+1], value)
            self.assertIn("--datestop", cmd)
            if "-C" in cmd:
                return Mock(returncode=int(not self.active))
            self.active = "-I" in cmd

    def test_stop_without_credentials(self):
        marker = self.root / "firewall.json"
        marker.write_text(json.dumps(self.req | dict(expires=100)))
        self.active = True
        with patch.dict(os.environ, {}, clear=True), patch.object(
                g.subprocess, "run", side_effect=self.run_command) as run:
            g.main("close", self.root)
            self.assertFalse(self.active)
            self.assertFalse(marker.exists())
            run.reset_mock()
            g.main("close", self.root)
            run.assert_not_called()

    def test_firewall_error_keeps_retry_marker(self):
        marker = self.root / "firewall.json"
        marker.write_text(json.dumps(self.req))
        with self.assertRaisesRegex(ValueError, "Firewall check failed"):
            g.close(self.root, Mock(return_value=Mock(returncode=2, stderr=b"failed")))
        self.assertTrue(marker.exists())

    def test_verified(self):
        g.enroll(self.req, self.root, self.run_command, self.verify)
        self.assertEqual(json.loads(self.output.read_text()), self.req)
        self.assertFalse(self.active)
        self.assertFalse((self.root / "pending.json").exists())
        with self.assertRaisesRegex(ValueError, "already verified"):
            g.enroll(self.req, self.root, self.run_command, self.verify)

    def test_failure_cleanup(self):
        self.fail = True
        with self.assertRaisesRegex(RuntimeError, "handshake failed"):
            g.enroll(self.req, self.root, self.run_command, self.verify)
        self.assertFalse(self.active)
        self.assertFalse(self.output.exists())
        self.assertFalse((self.root / "pending.json").exists())

    def test_changed_network(self):
        verify = Mock(side_effect=[None, ValueError("drift")])
        with self.assertRaisesRegex(ValueError, "drift"):
            g.enroll(self.req, self.root, self.run_command, verify)
        self.assertFalse(self.active)
        self.assertFalse(self.output.exists())

    def test_no_access_on_mismatch(self):
        net = self.items["network", 3]
        vm = self.items["server", 2]
        for target, changes in [
            (net, dict(servers=[1, 2, 6])), (net, dict(routes=["route"])),
            (net, dict(expose_routes_to_vswitch=True)), (net, dict(load_balancers=[7])),
            (vm, dict(labels={})), (vm, dict(rescue_enabled=True)),
            (vm, dict(image=dict(id=7))), (vm["private_net"][0], dict(alias_ips=["other"])),
            (self.items["firewall", 4], dict(rules=["allow"])),
            (self.route, dict(dev="wg-admin")), (self.route, dict(prefsrc="10.77.0.1")),
            (self.req, dict(expires=1)), (self.req, dict(server=1)),
        ]:
            run = Mock()
            with self.subTest(changes=changes), patch.dict(target, changes), self.assertRaises(ValueError):
                g.enroll(self.req, self.root, run, self.verify)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
