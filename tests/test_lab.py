"""Loopback only. No upstream subscription, trust store changes or public proxy."""

import contextlib
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from scripts.profiles import parse, render
from scripts.quality import Policy, health

URI = "vless://11111111-2222-4333-8444-555555555555@vpn.example.org:443?security=tls&sni=localhost.example.org&type=tcp&encryption=none"


@unittest.skipUnless(os.getenv("RUN_XRAY_TESTS") == "1", "opt in to verified Xray binaries")
class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from scripts import probe_server, xray

        cls.stack = contextlib.ExitStack()
        cls.addClassCleanup(cls.stack.close)
        cls.cores = cls.stack.enter_context(xray.cores(Path(os.getenv("XRAY_CACHE", "xray_bin"))))
        d = Path(cls.stack.enter_context(tempfile.TemporaryDirectory()))
        cls.cert = d / "tls.crt"
        key = d / "tls.key"
        openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
        subprocess.run(
            [
                openssl,
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-x509",
                "-days",
                "1",
                "-subj",
                "/CN=localhost.example.org",
                "-addext",
                "subjectAltName=DNS:localhost.example.org,IP:127.0.0.1",
                "-keyout",
                str(key),
                "-out",
                str(cls.cert),
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        cls.ctx = ssl.create_default_context(cafile=str(cls.cert))
        server = probe_server.serve(0, cls.cert, key)
        cls.server = server
        cls.stack.callback(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.stack.callback(server.shutdown)
        cls.origin = "https://127.0.0.1:" + str(server.server_port)
        cls.node = parse(URI)
        cls.port = xray.free_port()
        cls.server_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": cls.port,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": cls.node.uid}], "decryption": "none"},
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [
                                {"certificateFile": str(cls.cert), "keyFile": str(key)}
                            ]
                        },
                    },
                }
            ],
            "outbounds": [
                {"protocol": "blackhole", "tag": "deny"},
                {
                    "protocol": "freedom",
                    "tag": "local",
                    "settings": {
                        "firewall": [
                            {
                                "action": "allow",
                                "ip": ["127.0.0.1"],
                                "port": str(server.server_port),
                            },
                            {"action": "block", "network": "tcp,udp"},
                        ]
                    },
                },
            ],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "ip": ["127.0.0.1"],
                        "port": str(server.server_port),
                        "outboundTag": "local",
                    }
                ]
            },
        }
        cls.stack.enter_context(xray.running(cls.cores[True], cls.server_cfg, cls.port))
        cls.policy = Policy(
            samples=4, rounds=2, download_bytes=524288, upload_bytes=262144, timeout=2
        )

    def local(self, port=None):
        lab = self

        class Local:
            def outbound(self, tag, flat):
                out = lab.node.outbound(tag, flat)
                out["settings"].update(address="127.0.0.1", port=port or lab.port)
                out["streamSettings"]["tlsSettings"].update(
                    disableSystemRoot=True,
                    certificates=[{"usage": "verify", "certificateFile": str(lab.cert)}],
                )
                return out

        return Local()

    def test_real_vless_tls_and_https_payloads(self):
        from scripts.benchmark import measure

        s = measure(
            {"local": self.local()}, self.cores[True], self.policy, self.origin, False, self.ctx
        )["local"]
        self.assertEqual(health(s)["successes"], 4)
        self.assertEqual(len(s.down), 2)
        self.assertEqual(len(s.up), 2)
        self.assertTrue(all(v and v > 0 for v in s.down + s.up))
        print("Loopback HTTPS via VLESS/TLS", json.dumps(health(s)), "Mbps", s.down, s.up)

    def test_head_over_real_vless_tls(self):
        from unittest.mock import patch

        from scripts import benchmark
        from scripts.probe_server import Handler

        url = self.origin + "/health"

        def run():
            return benchmark.measure(
                {"local": self.local()}, self.cores[True], self.policy, url, False, self.ctx
            )["local"]

        with patch.object(benchmark, "HEAD_URL", url):
            sample = run()
            self.assertEqual(health(sample)["successes"], self.policy.quick)
            self.assertEqual(sample.down + sample.up, [])
            with patch.object(Handler, "do_HEAD", lambda h: h.answer(200)):
                self.assertEqual(health(run())["successes"], 0)

    def test_quick_no_payload_offline_and_online(self):
        from scripts.benchmark import measure
        from scripts.xray import free_port

        rows = measure(
            {"dead": self.local(free_port()), "live": self.local()},
            self.cores[True],
            self.policy,
            self.origin,
            True,
            self.ctx,
        )
        self.assertEqual(health(rows["dead"])["successes"], 0)
        self.assertEqual(health(rows["live"])["successes"], 3)
        self.assertEqual(rows["live"].down + rows["live"].up, [])

    def test_untrusted_https_fails(self):
        from scripts.benchmark import measure

        s = measure({"local": self.local()}, self.cores[True], self.policy, self.origin, False)[
            "local"
        ]
        self.assertEqual(health(s)["successes"], 0)
        self.assertEqual(s.down, [])

    def test_false_positive_responses(self):
        from unittest.mock import patch

        from scripts.benchmark import measure
        from scripts.probe_server import Handler

        # A portal returns success pages, and a broken relay echoes a wrong digest.
        with patch.object(Handler, "do_HEAD", lambda h: h.answer(200)):
            s = measure(
                {"fake": self.local()}, self.cores[True], self.policy, self.origin, False, self.ctx
            )["fake"]
            self.assertEqual(health(s)["successes"], 0)

        def fake_ack(h):
            h.rfile.read(int(h.headers["Content-Length"]))
            h.answer(200, b"0" * 64)

        with (
            patch.object(Handler, "do_POST", fake_ack),
            patch.object(Handler, "do_GET", lambda h: h.answer(200, b"short")),
        ):
            s = measure(
                {"fake": self.local()}, self.cores[True], self.policy, self.origin, False, self.ctx
            )["fake"]
            self.assertEqual(s.down, [None, None])
            self.assertEqual(s.up, [None, None])

    def test_both_versions_every_profile(self):
        from scripts import xray

        nodes = [
            self.node,
            parse(URI.replace(":443?", ":8443?").replace("type=tcp", "type=grpc&serviceName=test")),
            parse(URI.replace(":443?", ":8888?").replace("type=tcp", "type=xhttp&path=%2Fa")),
            parse(
                URI.replace(":443?", ":9443?").replace(
                    "tls", "reality&pbk=" + "A" * 43 + "&sid=abcd"
                )
            ),
        ]
        files = render(nodes, "https://probe.example.org")
        xray.verify(files, self.cores)
        with self.assertRaises(RuntimeError):
            xray.verify({**files, "sub_auto_x26.json": files["sub_auto.json"]}, self.cores)

    def test_auto_failover_and_recovery(self):
        """Only one endpoint can serve each stage. The Auto process stays alive."""
        from copy import deepcopy

        from scripts import probe_server, profiles, xray
        from scripts.benchmark import NETWORK_ERRORS, Probe

        with contextlib.ExitStack() as stack:
            local_health = stack.enter_context(probe_server.serve(0))
            threading.Thread(target=local_health.serve_forever, daemon=True).start()
            stack.callback(local_health.shutdown)
            # HTTP for the loopback observatory avoids installing an OS root.
            # Traffic sent through Auto still uses certificate-verified HTTPS.
            origin = f"http://127.0.0.1:{local_health.server_port}"
            ports = set()
            while len(ports) < 3:
                ports.add(xray.free_port())
            first, second, proxy = sorted(ports)
            cfg = profiles.config(
                [self.local(first), self.local(second)], profiles.AUTO, True, origin
            )
            cfg["inbounds"] = [
                {"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": proxy}
            ]

            def upstream(port):
                settings = deepcopy(self.server_cfg)
                settings["inbounds"][0]["port"] = port
                allowed = f"{self.server.server_port},{local_health.server_port}"
                settings["routing"]["rules"][0]["port"] = allowed
                settings["outbounds"][1]["settings"]["firewall"][0]["port"] = allowed
                return xray.running(self.cores[True], settings, port)

            probe = Probe(self.origin, 1, self.ctx)

            def wait_for_success():
                start = time.monotonic()
                while time.monotonic() - start < 105:
                    try:
                        probe.ping(proxy)
                        return round(time.monotonic() - start, 1)
                    except NETWORK_ERRORS:
                        time.sleep(1)
                self.fail("Auto did not select the only available local VLESS server")

            with upstream(second):
                stack.enter_context(xray.running(self.cores[True], cfg, proxy))
                print("Auto selected secondary after", wait_for_success(), "s", flush=True)
            with upstream(first):
                print("Auto returned to primary after", wait_for_success(), "s", flush=True)
