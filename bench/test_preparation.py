import copy
import json
from pathlib import Path
import threading
import unittest

from bench.adapters import REST, SOAP, exchange, operation, result
from bench.load import quiesce, run
from bench.manifest import order, validate
from bench.sources import validate_pair


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(Path(__file__).with_name("example-manifest.json").read_text(encoding="utf-8"))

    def test_schema_and_schedule(self):
        validate(self.manifest)
        self.assertEqual(list(order([self.manifest, self.manifest], 4)),
                         list(order([self.manifest, self.manifest], 4)))
        self.assertEqual(len(list(order([self.manifest, self.manifest], 4))), 60)

    def test_invalid_and_soap_block(self):
        changed = copy.deepcopy(self.manifest)
        changed["seed"] = -1
        with self.assertRaises(ValueError):
            validate(changed)
        changed = copy.deepcopy(self.manifest)
        changed["scenario"]["protocol"] = "SOAP"
        changed["scenario"]["cell"] = "C6"
        changed["security"]["profile"] = "DUAL"
        changed["security"]["tlsGroup"] = "X25519MLKEM768"
        changed["security"]["binding"] = "wsse"
        with self.assertRaisesRegex(ValueError, "SOAP PQ/DUAL"):
            validate(changed)
        changed["scenario"]["protocol"] = "both"
        with self.assertRaisesRegex(ValueError, "SOAP PQ/DUAL"):
            validate(changed)
        changed = copy.deepcopy(self.manifest)
        changed["unknown"] = "anything"
        with self.assertRaises(ValueError):
            validate(changed)
        changed = copy.deepcopy(self.manifest)
        changed["scenario"]["kind"] = "migration"
        with self.assertRaises(ValueError):
            validate(changed)


class AdaptersTests(unittest.TestCase):
    def test_equivalent_operation_and_response(self):
        item = operation(17, 3, 64)
        for adapter in (REST, SOAP):
            self.assertEqual(adapter.parse_request(adapter.request(item)), item)
            self.assertEqual(adapter.parse_response(adapter.response(result(item))), result(item))
        self.assertEqual(operation(17, 3, 64), item)

    def test_reject_duplicates_and_entities(self):
        with self.assertRaises(ValueError):
            REST.parse_request(b'{"id":"x","id":"y","data":"abc"}')
        with self.assertRaises(ValueError):
            SOAP.parse_request(b'<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>')

    def test_exchange_requires_transport_witness_and_exact_response(self):
        item = operation(1, 0, 12)
        for adapter in (REST, SOAP):
            def fake(_protocol, request, _timeout):
                return adapter.response(result(adapter.parse_request(request))), True
            self.assertEqual(exchange(adapter, item, fake, 1), result(item))
            with self.assertRaisesRegex(ValueError, "witness"):
                exchange(adapter, item, lambda _p, _r, _t: (adapter.response(result(item)), False), 1)
            with self.assertRaisesRegex(ValueError, "mismatch"):
                exchange(adapter, item, lambda _p, _r, _t: (
                    adapter.response({"id": item["id"], "digest": "0" * 64}), True), 1)


class LoadTests(unittest.TestCase):
    def test_drain_zero_keeps_unfinished_task_invalid_without_waiting(self):
        release = threading.Event()

        def slow(_id, _timeout):
            release.wait(.3)
            return "late"

        try:
            summary = run(run_id="test", seed=9, rate=100, duration=.01, clients=1,
                          queue_limit=0, timeout=1, drain=0, submit=slow)
            self.assertEqual(summary["counts"]["offered"], 1)
            self.assertEqual(summary["counts"]["unresolved"], 1)
            self.assertEqual(summary["counts"]["completed"], 0)
            self.assertEqual(summary["events"][0]["state"], "unresolved")
            self.assertFalse(summary["valid"])
        finally:
            release.set()
            self.assertTrue(quiesce(timeout=1))
        self.assertEqual(summary["events"][0]["state"], "unresolved")

    def test_unresolved_driver_blocks_next_independent_run(self):
        release = threading.Event()
        started = threading.Event()

        def slow(_id, _timeout):
            started.set()
            release.wait(1)
            return "late"

        settings = dict(run_id="test", seed=9, rate=100, duration=.01, clients=1,
                        queue_limit=0, timeout=1, drain=0)
        try:
            first = run(**settings, submit=slow)
            self.assertTrue(started.is_set())
            self.assertEqual(first["counts"]["unresolved"], 1)
            with self.assertRaisesRegex(RuntimeError, "not quiescent"):
                run(**settings, submit=lambda _id, _timeout: "next")
            self.assertFalse(quiesce(timeout=0))
        finally:
            release.set()
            self.assertTrue(quiesce(timeout=1))
        second = run(**{**settings, "drain": .05},
                     submit=lambda _id, _timeout: "next")
        self.assertEqual(second["counts"]["completed"], 1)

    def test_offered_and_dropped_not_hidden(self):
        blocker = threading.Event()
        summary = run(run_id="test", seed=11, rate=1000, duration=.004, clients=1,
                      queue_limit=0, timeout=.02, drain=.001,
                      submit=lambda _id, _timeout: blocker.wait(.02))
        self.assertEqual(summary["counts"]["offered"], 4)
        self.assertEqual(summary["counts"]["sent"] + summary["counts"]["generator-dropped"], 4)
        self.assertGreater(summary["counts"]["generator-dropped"], 0)
        self.assertFalse(summary["valid"])
        self.assertEqual(len({e["scheduledNs"] for e in summary["events"]}), 4)
        self.assertTrue(all("arrivalDelayNs" in e for e in summary["events"]))
        self.assertTrue(quiesce(timeout=1))

    def test_generator_failure_and_completion(self):
        def broken(_id, _timeout):
            raise RuntimeError("synthetic")
        summary = run(run_id="test", seed=11, rate=100, duration=.02, clients=1,
                      queue_limit=1, timeout=.1, drain=.1, submit=broken)
        self.assertEqual(summary["counts"]["offered"], 2)
        self.assertEqual(summary["counts"]["failed"], 2)
        self.assertFalse(summary["valid"])


class SourcesTests(unittest.TestCase):
    def test_missing_and_persistent_witness_fail_closed(self):
        security = {"profile": "ECDSA", "binding": "jws", "policyVersion": 1,
                    "tlsGroup": "X25519", "tlsSuite": "TLS_AES_256_GCM_SHA384",
                    "keyIds": ["synthetic"]}
        self.assertIn("client: missing metrics", validate_pair({}, {}, security))
        self.assertIn("persistent per-exchange TLS witness not implemented by S3-07",
                      validate_pair({}, {}, security, persistent=True))

    def test_s3_07_real_synthetic_sample_and_discrepancy(self):
        evidence = json.loads((Path(__file__).resolve().parents[1] /
                               "docs/sprint-3/evidence/s3-07.json").read_text(encoding="utf-8"))
        samples = evidence["samples"]["C6-REST"]
        client, server = copy.deepcopy(samples["success.link.client"]), copy.deepcopy(samples["success.link.server"])
        # Historical sample uses distinct keys per direction; the allowlist comes from both participants.
        keys = [i["keyId"] for line in (client, server)
                for kind in ("signed", "verified") for i in line["metrics"]["mechanisms"][kind]]
        security = {"profile": "DUAL", "binding": "jws", "policyVersion": 1,
                    "tlsGroup": "X25519MLKEM768", "tlsSuite": "TLS_AES_256_GCM_SHA384",
                    "keyIds": keys}
        self.assertEqual(validate_pair(client, server, security, tcp_required=False), [])
        self.assertTrue(any("TCP_INFO unavailable" in p for p in validate_pair(client, server, security)))
        server["metrics"]["tls"]["final"]["bytesRead"] += 1
        self.assertIn("final: TLS bytes do not pair",
                      validate_pair(client, server, security, tcp_required=False))
        for invalid in (None, "6165", True, -1, [6165, 6165]):
            broken_client, broken_server = copy.deepcopy(client), copy.deepcopy(server)
            # Both sides agreeing on a missing or malformed size must still fail.
            if invalid is None:
                del broken_client["metrics"]["sizes"]["http.bodySent"]
                del broken_server["metrics"]["sizes"]["http.bodyReceived"]
            else:
                value = invalid if isinstance(invalid, list) else [invalid]
                broken_client["metrics"]["sizes"]["http.bodySent"] = value
                broken_server["metrics"]["sizes"]["http.bodyReceived"] = value
            problems = validate_pair(broken_client, broken_server, security, tcp_required=False)
            self.assertTrue(any("HTTP body sizes missing or invalid (bytes)" in p for p in problems),
                            (invalid, problems))


if __name__ == "__main__":
    unittest.main()
