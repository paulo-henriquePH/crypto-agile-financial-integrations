"""Focused protocol and source checks. No pilot or statistical workload."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from bench import adapters
from bench.echo import Echo
from bench.echo_transport import transport
from bench.pilot_sources import pair
from bench.sources import validate_pair
from c1.provision import provision
from spikes.tls.certificates import lab_certificates


class EchoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = lab_certificates()
        cls.pki = cls.ctx.__enter__()
        cls.addClassCleanup(cls.ctx.__exit__, None, None, None)
        for party in ("client", "server"):
            provision(cls.pki / party, party, party + "-ec")
        cls.base = json.loads(
            (Path(__file__).resolve().parents[2] / "bench/example-manifest.json").read_text()
        )

    def settings(self, protocol, regime="new"):
        m = copy.deepcopy(self.base)
        m["security"].update(
            binding="jws" if protocol == "REST" else "wsse", keyIds=["client-ec", "server-ec"]
        )
        m["scenario"].update(protocol=protocol, connection=regime)
        return m

    def test_signed_request_response_and_separate_negatives(self):
        for protocol in ("REST", "SOAP"):
            with self.subTest(protocol=protocol):
                m = self.settings(protocol)
                client, server = (
                    Echo(self.pki, m["security"], side, "test") for side in ("client", "server")
                )
                item = adapters.operation(1, 2, 24)
                mid, wire = client.encode(item)
                self.assertEqual(server.decode(wire), (mid, item))
                rid, reply = server.encode(adapters.result(item), mid)
                self.assertEqual(client.decode(reply, mid), (rid, adapters.result(item)))
                for _, rejected in (client.encode(item, now=0), client.encode(item, run_id="other-run")):
                    with self.assertRaises(ValueError):
                        server.decode(rejected)
                with self.assertRaises(ValueError):
                    client.decode(reply, "different-request")
                if protocol == "REST":
                    from c1 import jws

                    body = json.loads(wire)
                    payload = json.loads(jws.unb64u(body["payload"]))
                    payload["payload"]["data"] = "changed"
                    body["payload"] = jws.b64u(json.dumps(payload).encode())
                    wire = json.dumps(body).encode()
                else:
                    wire = wire.replace(item["data"].encode(), b"changed")
                with self.assertRaises(ValueError):
                    server.decode(wire)

    def test_real_new_and_persistent_sources(self):
        for protocol in ("REST", "SOAP"):
            for regime in ("new", "persistent"):
                with self.subTest(protocol=protocol, regime=regime), tempfile.TemporaryDirectory() as d:
                    m = self.settings(protocol, regime)
                    path = Path(d) / "rows"
                    clients = []
                    with transport(self.pki, m, path) as send:
                        for seq in range(2):
                            clients.append(send(adapters.operation(1, seq, 24), 10))
                    servers = [json.loads(line) for line in path.read_text().splitlines()]
                    self.assertEqual(len(servers), 2)
                    m["sources"]["tcpInfoRequired"] = False
                    self.assertEqual(pair(clients, servers, m)["problems"], [])
                    self.assertTrue(pair(clients[:1], servers, m)["problems"])
                    for i, (c, s) in enumerate(zip(clients, servers, strict=True)):
                        self.assertNotEqual(c["metrics"]["process"]["pid"], s["metrics"]["process"]["pid"])
                        self.assertEqual(
                            (c["id"], c["messageId"], c["responseId"]),
                            (s["id"], s["messageId"], s["responseId"]),
                        )
                        self.assertEqual(c["seq"], i if regime == "persistent" else 0)
                        self.assertEqual(
                            validate_pair(
                                c,
                                s,
                                m["security"],
                                persistent=regime == "persistent",
                                first=c["seq"] == 0,
                                tcp_required=False,
                            ),
                            [],
                        )

    def test_handshake_only(self):
        m = self.settings("REST")
        m["scenario"]["kind"] = "tls"
        m["sources"]["tcpInfoRequired"] = False
        with tempfile.TemporaryDirectory() as area:
            path = Path(area) / "server.jsonl"
            with transport(self.pki, m, path) as send:
                row = send({"id": "one-handshake"}, 10)
            self.assertEqual(pair([row], [json.loads(path.read_text())], m)["problems"], [])

    def test_pq_and_dual_controls(self):
        from bench.echo import verify_controls
        from bench.pilot import key_ids

        for profile in ("ML_DSA", "DUAL"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                pki = Path(directory)
                for party in ("client", "server"):
                    provision(pki / party, party, party + "-ec", profile=profile)
                m = self.settings("REST")
                m["security"].update(
                    profile=profile,
                    keyIds=[k for side in ("client", "server") for k in key_ids(profile, side)],
                )
                control = verify_controls(pki, m)
                self.assertEqual(len(control["cases"]), 6)
