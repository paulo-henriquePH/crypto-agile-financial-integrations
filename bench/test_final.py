"""Offline schedule, gate and checkpoint checks. No measured samples."""

import copy
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from . import final, final_plan as plan, final_runtime as runtime, load, pilot_financial
from .final_sources import differences, interval, static_pair
from .final_store import Store, save

SOURCE = dict(revision="a" * 40, inputsSHA256="b" * 64, otherInputs={"fixture": "d" * 64}, dirty=True)
SHA = "c" * 64


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.data = plan.make(SOURCE, 408, 409, 8, 10, 20)

    def test_adr_volumes_and_fixed_arrivals(self):
        s = self.data["series"]
        self.assertEqual(list(self.data["seriesOrder"]), list(plan.STAGES))
        self.assertEqual(len(s["continuity"]["order"]), 45)
        self.assertEqual(sum(c["flowCycles"] for c in s["continuity"]["cells"]) * 5, 585)
        self.assertEqual(len(s["bytes"]["cells"]), 8)
        self.assertEqual(len(s["bytes"]["order"]), 9)
        self.assertEqual(len(s["bytes"]["blocked"]), 4)
        self.assertEqual(len(s["echo"]["order"]), 160)
        self.assertEqual(len(s["primitives-handshake"]["order"]), 30)
        for row in s["continuity"]["cells"]:
            self.assertEqual(row["load"]["ratePerSecond"], .2)
            self.assertEqual(row["load"]["durationSeconds"], 65)
            self.assertEqual(row["warmupFlowCycles"], 0)
            self.assertTrue(row["activateInFlight"])
        for row in s["echo"]["cells"]:
            self.assertEqual(row["warmupFlowCycles"], 100)
            self.assertEqual(row["flowCycles"], 1000)
            self.assertEqual(row["load"]["clients"], 1)
            self.assertEqual(row["load"]["ramp"], [])
            self.assertEqual(row["load"]["drainSeconds"], 20)
            self.assertEqual(row["load"]["timeoutSeconds"], 10)
        self.assertEqual([r["tlsConnections"] for r in s["primitives-handshake"]["cells"][1:]], [200, 200])
        self.assertEqual(s["primitives-handshake"]["cells"][0]["primitiveSamples"], 1000)
        self.assertEqual(plan.validate(self.data), self.data)
        self.assertEqual(plan.make(SOURCE, 408, 409, 8, 10, 20), self.data)

    def test_classic_control_before_any_profiles_and_no_new_c1_sample(self):
        for seed in range(409, 419):
            draft = plan.make(SOURCE, 408, seed, 8, 10, 20)
            steps = [step for _, step in draft["series"]["bytes"]["order"]]
            self.assertEqual(steps[:3], ["C1-v1-v2", "REST-C1", "SOAP-C1"])
            control = plan.short_job(draft, "bytes")
            self.assertEqual([case["id"] for case in control["cases"]], ["v1-classic", "v2-classic"])
            self.assertEqual({cell["id"] for cell in draft["series"]["bytes"]["cells"]
                              if cell["execution"] == "reuse-C1-control-v2"}, {"REST-C1", "SOAP-C1"})
            self.assertEqual(plan.short_job(draft, "continuity")["load"]["durationSeconds"], 65)
        swapped = copy.deepcopy(self.data)
        order = swapped["series"]["bytes"]["order"]
        order[0], order[3] = order[3], order[0]
        with self.assertRaisesRegex(ValueError, "control must precede"):
            plan.short_job(swapped, "bytes")
        with self.assertRaises(ValueError):
            plan.validate(swapped)
        with self.assertRaises(ValueError):
            plan.make(SOURCE, 408, 408, 8, 10, 20)

    def test_short_dispatch_and_analysis_expectations_use_the_schedule(self):
        with patch.multiple(runtime, authorized_window=lambda *_: None, clean_engine=lambda: None,
                            source=lambda: SOURCE), \
                patch.object(runtime, "bytes_compat", return_value={"valid": True}) as execute_bytes, \
                patch.object(runtime, "continuity", return_value={"valid": True}) as execute_continuity:
            runtime.execute(self.data, {}, {"independentVersions": {}}, "test", None, "continuity")
            execute_continuity.assert_called_once_with(self.data, plan.short_job(self.data, "continuity"), {}, "test", None)
            runtime.execute(self.data, {}, {"independentVersions": {}}, "test", None, "bytes")
            execute_bytes.assert_called_once_with(plan.short_job(self.data, "bytes"), {}, "test", None, {})
            with self.assertRaisesRegex(ValueError, "plan-only"):
                runtime.execute(self.data, {}, {}, "test", None, "echo")
        job = plan.short_job(self.data, "continuity")
        images = dict.fromkeys(runtime.LINKS, "fixture")
        manifest = runtime.continuity_manifest(self.data, job, "fixture", images)
        fixture = dict(runId="fixture", offers=dict(rate=.2, durationSeconds=65, drainSeconds=90, seed=408,
                       initial="legacy", target="C1", rotate=False, requireInflight=True,
                       events=[{"runId": "fixture"}] * 13))
        runtime.check_offers(fixture, manifest, job)
        fixture["offers"]["drainSeconds"] = 89
        with self.assertRaisesRegex(ValueError, "scheduled workload"):
            runtime.check_offers(fixture, manifest, job)

    def test_mutations_rejected(self):
        for path, value in (
            (("frozen",), True), (("officialExecution",), True), (("seed",), -1), (("orderSeed",), 408),
            (("seriesOrder", 0), "bytes"), (("timingNetwork", "rttMs"), 20),
            (("series", "continuity", "cells", 0, "flowCycles"), 12),
            (("series", "continuity", "order", 1), self.data["series"]["continuity"]["order"][0]),
            (("series", "bytes", "blocked", 0, "measured"), True),
            (("series", "echo", "cells", 0, "connection"), "persistent"),
            (("series", "echo", "cells", 0, "restart"), "same process"),
            (("series", "echo", "cells", 0, "warmupFlowCycles"), 1),
            (("series", "echo", "cells", 0, "load", "clients"), 8),
            (("series", "echo", "cells", 0, "load", "ratePerSecond"), 7),
            (("series", "echo", "cells", 0, "load", "timeoutSeconds"), 21),
            (("series", "echo", "cells", 0, "load", "drainSeconds"), 0),
            (("series", "echo", "cells", 0, "load", "ramp"), [{"ratePerSecond": 2, "durationSeconds": 1}]),
        ):
            with self.subTest(path=path):
                changed = copy.deepcopy(self.data)
                dest = changed
                for field in path[:-1]:
                    dest = dest[field]
                dest[path[-1]] = value
                with self.assertRaises(ValueError):
                    plan.validate(changed)
        for r, t, d in ((0, 10, 20), (float("nan"), 10, 20), (8, -1, 20), (8, 30, 20), (True, 10, 20)):
            with self.assertRaises(ValueError):
                plan.make(SOURCE, 408, 409, r, t, d)

    def test_now_and_reservation_are_not_authorization(self):
        q = {"confirmedAt": "2026-12-16T09:00:00-03:00", "exclusiveUntil": "2026-12-16T18:00:00-03:00"}
        runtime.authorized_window(q, datetime.fromisoformat("2026-12-16T09:03:00-03:00"))
        for now in ("2026-12-15T11:07:00-03:00", "2026-12-16T08:59:00-03:00",
                    "2026-12-16T09:11:00-03:00", "2026-12-16T17:31:00-03:00",
                    "2026-12-16T18:01:00-03:00", "2026-12-21T14:00:00-03:00"):
            with self.subTest(now=now), self.assertRaises(ValueError):
                runtime.authorized_window(q, datetime.fromisoformat(now))
        q["exclusiveUntil"] = "2026-12-17T18:00:00-03:00"
        with self.assertRaises(ValueError):
            runtime.authorized_window(q, datetime.fromisoformat("2026-12-16T09:03:00-03:00"))

    def test_final_execution_blocks_before_io(self):
        args = ("collect --mode final --stage continuity --private-root nowhere --draft no "
                "--draft-sha256 invalid --campaign missing").split()
        err = io.StringIO()
        with redirect_stderr(err), patch.object(runtime, "preflight", side_effect=AssertionError), \
                patch.object(final, "private_root", side_effect=AssertionError):
            self.assertEqual(final.main(args), 2)
        self.assertIn("protocol not frozen", err.getvalue())

    def test_image_ids_are_tied_to_reviewed_inputs(self):
        ids = {role: "sha256:" + str(n) * 64 for n, role in enumerate(runtime.ROLES, 1)}
        text = "Head `" + SOURCE["revision"] + "`\n" + "\n".join(
            f"| `{role}` | `{ids[role]}` | `sha256:{'9' * 64}` |" for role in runtime.ROLES[:-1]
        ) + f"\nPostgreSQL `.Id={ids['db']}`"
        q = dict(imageRevision=SOURCE["revision"], images=ids)
        runtime.image_evidence(text, q)
        with self.assertRaisesRegex(ValueError, "IDs recorded"):
            runtime.image_evidence(text, dict(q, images=dict(ids, peer="sha256:" + "e" * 64)))
        with self.assertRaisesRegex(ValueError, "revision evidence"):
            runtime.image_evidence(text, dict(q, imageRevision="c" * 40))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.private = Path(self.area.name).resolve() / "CAFI"
        self.private.mkdir()
        self.store = Store(self.private / "attempts", SHA, self.private)

    def test_resume_order_duplicates_failure_and_recovery(self):
        with self.store.writer():
            with self.assertRaisesRegex(ValueError, "explicit acceptance"):
                self.store.begin("bytes")
            broken, path = self.store.begin("continuity")
            save(path / "trail.json", {"runId": broken, "failure": "synthetic"})
            fail_sha = self.store.seal(broken, "failed", {"why": "synthetic"})
        with self.store.writer():
            with self.assertRaisesRegex(ValueError, "explicit retry"):
                self.store.begin("continuity")
            interrupted, _ = self.store.begin("continuity", retry=broken)
        with self.store.writer():
            self.assertEqual(self.store.read(interrupted)[1]["status"], "incomplete")
            with self.assertRaisesRegex(ValueError, "incomplete"):
                self.store.begin("continuity", retry=interrupted)
            self.store.seal(interrupted, "interrupted", {"operatorConfirmedStopped": True})
            good, _ = self.store.begin("continuity", retry=interrupted)
            good_sha = self.store.seal(good, "passed", {})
        with self.store.writer():
            with self.assertRaisesRegex(ValueError, "already passed"):
                self.store.begin("continuity", retry=good)
            with self.assertRaisesRegex(ValueError, "explicit acceptance"):
                self.store.begin("bytes", accepted=fail_sha)
            byte, _ = self.store.begin("bytes", accepted=good_sha)
            byte_sha = self.store.seal(byte, "passed", {})
        m, terminal, _ = self.store.read(broken, fail_sha)
        self.assertEqual(m["runId"], broken)
        self.assertEqual(terminal["status"], "failed")
        self.assertIn("trail.json", terminal["artifacts"])
        self.assertEqual(self.store.read(byte, byte_sha)[0]["after"], good_sha)
        self.assertEqual([x[1]["status"] for x in self.store.history()[0]],
                         ["failed", "interrupted", "passed", "passed"])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.store.read(broken, good_sha)
        with self.assertRaisesRegex(ValueError, "invalid runId"):
            self.store.read("../traversal")
        (path / "trail.json").write_text("tampered")
        with self.assertRaisesRegex(ValueError, "artifact SHA-256"):
            self.store.history()

    def test_lock_and_external_checkpoint(self):
        with self.assertRaisesRegex(ValueError, "private root"):
            Store(self.private.parent / "elsewhere", SHA, self.private)
        with self.store.writer():
            collision = Store(self.private / "different-campaign", SHA, self.private)
            with self.assertRaisesRegex(ValueError, "another writer"):
                with collision.writer():
                    self.fail("acquired a second lock")

    def test_retry_cannot_mix_images_or_resources(self):
        context = dict(source=SOURCE, expectedImages={"peer": "a"}, imageRevision="b",
                       cpuReservation=[0], memoryMiBPerContainer=384)
        with self.store.writer():
            first, _ = self.store.begin("continuity", context=context)
            self.store.seal(first, "failed", {})
            with self.assertRaisesRegex(ValueError, "mixed attempt"):
                self.store.begin("continuity", retry=first, context=dict(context, expectedImages={"peer": "z"}))

    def test_cli_prepare_validate_and_incomplete_analysis(self):
        draft = self.private / "draft.json"
        argv = ["--private-root", str(self.private)]
        out = io.StringIO()
        with redirect_stdout(out), patch.object(final, "private_root", return_value=self.private), \
                patch.object(plan, "source", return_value=SOURCE), patch.object(runtime, "call", side_effect=AssertionError):
            prepare = ["prepare", *argv, "--seed", "408", "--order-seed", "409",
                       "--rate", "8", "--timeout", "10", "--drain", "20"]
            self.assertEqual(final.main([*prepare, "--output", str(draft)]), 0)
            digest = json.loads(out.getvalue())["draftSHA256"]
            repeated = [*argv, "--draft", str(draft), "--draft-sha256", digest]
            self.assertEqual(final.main(["validate-final", *repeated]), 0)
            self.store.sha = digest
            with self.store.writer():
                run_id, attempt = self.store.begin("continuity")
                save(attempt / "offer-0000.json", {"synthetic": "offered"})
                terminal = self.store.seal(run_id, "failed", {"diagnostic": "fixture"})
            campaign = [*repeated, "--campaign", str(self.store.root)]
            recover = ["recover", *campaign, "--run-id", run_id, "--terminal-sha256", terminal]
            self.assertEqual(final.main(recover), 0)
            with redirect_stderr(io.StringIO()):
                for directory in (attempt, self.store.root):
                    self.assertEqual(final.main(["analyze", *campaign, "--output", str(directory / "analysis.json")]), 2)
                    self.assertEqual(final.main([*prepare, "--output", str(directory / "next.json")]), 2)
            self.assertFalse((attempt / "analysis.json").exists())
            self.assertFalse((attempt / "next.json").exists())
            self.assertEqual(final.main(recover), 0)
            analysis = self.private / "analysis.json"
            self.assertEqual(final.main(["analyze", *campaign, "--output", str(analysis)]), 1)
            report = json.loads(analysis.read_bytes())
            self.assertEqual(report["attempts"][0]["runId"], run_id)
            self.assertFalse(report["official"])
            self.assertFalse(report["shortComplete"])
            self.assertEqual(final.main(recover), 0)
            (attempt / "offer-0000.json").write_text("tampered")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(final.main(recover), 2)

    def test_prepare_and_analyze_reject_symlink_or_windows_junction_to_sealed_attempt(self):
        draft = self.private / "draft.json"
        save(draft, plan.make(SOURCE, 408, 409, 8, 10, 20))
        self.store.sha = final.pilot.digest(draft)
        with self.store.writer():
            run_id, dest = self.store.begin("continuity")
            sha = self.store.seal(run_id, "failed", {})
        alias = self.private / "alias"
        if os.name == "nt":
            result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(dest)],
                                    capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.addCleanup(os.rmdir, alias)
        else:
            alias.symlink_to(dest, target_is_directory=True)
        common = ["--private-root", str(self.private)]
        campaign = [*common, "--draft", str(draft), "--draft-sha256", self.store.sha,
                    "--campaign", str(self.store.root)]
        out = ["--output", str(alias / "outside.json")]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                patch.object(final, "private_root", return_value=self.private):
            self.assertEqual(final.main(["prepare", *common, *out, "--seed", "408", "--order-seed", "409",
                                         "--rate", "8", "--timeout", "10", "--drain", "20"]), 2)
            self.assertEqual(final.main(["analyze", *campaign, *out]), 2)
            self.assertEqual(final.main(["recover", *campaign, "--run-id", run_id, "--terminal-sha256", sha]), 0)
        self.assertFalse((dest / "outside.json").exists())


class SourceTests(unittest.TestCase):
    def test_interval_keeps_units_and_rejects_missing_or_cumulative_counters(self):
        counters = dict(bytesRead=1000, bytesWritten=2000, segmentsIn=50, segmentsOut=60,
                        tcpBytesReceived=1000, tcpBytesAcked=2000, tcpInfo="kernel")
        metric = dict(tls={"start": counters.copy(), "final": dict(counters, bytesRead=1010, bytesWritten=2020)},
                      sizes={"http.bodySent": [3], "http.bodyReceived": [2]},
                      process={"pid": 1, "rssKiB": 31, "maxRssKiB": 31, "exchanges": 2})
        self.assertEqual(interval(metric)["tlsBytes"], {"read": 10, "written": 20})
        self.assertEqual(interval(metric)["bodySent"], 3)
        metric["tls"]["final"]["segmentsIn"] -= 1
        with self.assertRaisesRegex(ValueError, "interval invalid"):
            interval(metric)
        metric["tls"]["final"]["tcpInfo"] = "unavailable"
        with self.assertRaisesRegex(ValueError, "snapshots are absent"):
            interval(metric)

    def test_same_boleta_and_fixed_mechanisms_required(self):
        with self.assertRaisesRegex(ValueError, "same boleta"):
            differences(dict(boletaSHA256="x"), dict(boletaSHA256="y"))
        with self.assertRaises((KeyError, ValueError)):
            static_pair({}, {}, expected=plan.classic_case("v1")["links"]["platform"])

    def test_static_bilateral_pair_and_wrong_group(self):
        def sample(role, port, peer, sent, received, write, read):
            def counters(r, w):
                return dict(bytesRead=r, bytesWritten=w, tcpInfo="kernel", segmentsIn=5, segmentsOut=5,
                            tcpBytesReceived=r, tcpBytesAcked=w)

            def sign(side):
                return [dict(keyId={"client": "GESTORA-ALFA-0", "server": "PLATFORM-0"}[side],
                             algorithm="ECDSA-P256-SHA256",
                             signatureBytes=71 if side == "client" else 72, publicKeyBytes=91)]

            return dict(metrics=dict(
                schema="cafi-s3-07-measures/1", clock="time.perf_counter_ns", totalNs=10,
                connection=dict(regime="new-connection-per-exchange", role=role, localPort=port, peerPort=peer),
                observed=dict(protocol="TLSv1.3", group="X25519", ciphersuite="TLS_AES_256_GCM_SHA384"),
                policy={d: dict(wireFormat="legacy", signatureProfile="ECDSA", version=1, tlsGroup="X25519")
                        for d in ("inbound", "outbound")},
                mechanisms=dict(signed=sign(role), verified=sign("server" if role == "client" else "client")),
                timings={"tls.handshake": {"count": 1, "ns": 5}},
                sizes={"http.bodySent": [sent], "http.bodyReceived": [received]},
                tls={"handshake": counters(100, 100), "final": counters(100 + read, 100 + write)},
                process=dict(pid=port, exchanges=1, uptimeNs=100, cpuUserNs=2, cpuSystemNs=1, maxRssKiB=4, rssKiB=4),
            ))

        client = sample("client", 123, 456, 20, 10, 70, 60)
        server = dict(sample("server", 456, 123, 10, 20, 60, 70), requestBytes=20, responseBytes=10,
                      action="CREATE_OPERATION", messageId="response", correlationId="request")
        expected = plan.classic_case("v1")["links"]["platform"]
        paired = static_pair(client, server, expected=expected)
        self.assertEqual(paired["client"]["bodySent"], 20)
        self.assertEqual(paired["client"]["tlsBytes"]["written"], 70)
        for invalid in (7, 73, "71", True):
            tampered = copy.deepcopy((client, server))
            tampered[0]["metrics"]["mechanisms"]["signed"][0]["signatureBytes"] = invalid
            with self.assertRaisesRegex(ValueError, "signatures/keys"):
                static_pair(*tampered, expected=expected)
        tampered = copy.deepcopy((client, server))
        tampered[1]["metrics"]["mechanisms"]["verified"][0]["signatureBytes"] = 70
        with self.assertRaisesRegex(ValueError, "bilateral signatures/keys"):
            static_pair(*tampered, expected=expected)
        tampered = copy.deepcopy((client, server))
        for report in tampered:
            for signatures in report["metrics"]["mechanisms"].values():
                signatures[0]["keyId"] += "-unauthorized"
        with self.assertRaisesRegex(ValueError, "signatures/keys"):
            static_pair(*tampered, expected=expected)
        server["metrics"]["observed"]["group"] = "X25519MLKEM768"
        with self.assertRaisesRegex(ValueError, "TLS mismatch"):
            static_pair(client, server, expected=expected)


class PartialTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.dest = Path(self.area.name)

    def test_offers_are_durable_before_load_returns_or_is_interrupted(self):
        journal = []

        def record(kind, event):
            journal.append(self.dest / f"{len(journal)}.json")
            save(journal[-1], {"event": kind, "observation": event})

        def abort_on_second_slot(_):
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            load.run(run_id="fixture", seed=1, rate=1, duration=2, clients=1, queue_limit=0, timeout=1,
                     drain=1, submit=lambda *_: {}, clock=lambda: 0,
                     sleep=abort_on_second_slot, on_event=record)
        self.assertTrue(load.quiesce(timeout=1))
        self.assertEqual([json.loads(p.read_bytes())["event"] for p in journal], ["offered", "dispatch"])
        self.assertEqual(json.loads(journal[0].read_bytes())["observation"]["id"], "synthetic-1-0")

    def test_partial_continuity_preserved_before_teardown_on_drain_failure(self):
        verifier = plan.matrix()
        dest = self.dest

        class Gate:
            project = "fixture"

            def compose(self, *args, **kwargs):
                if args[0] == "logs":
                    return ('{"correlationId":"first","result":"FAILED"}\n'
                            'malformed-private-fixture\n{"correlationId":"last","result":"OBSERVED"}\n')
                self.pre_down = {p.name for p in dest.iterdir()}

            def sql(self, _, link):
                if link == "custodian":
                    raise RuntimeError("not available")
                return '{"events":[{"id":"synthetic"}]}'

        gate = Gate()
        manifest = dict(transition={"fromCell": "legacy", "toCell": "C1"},
                        scenario={"operation": "binding"})
        with patch.object(pilot_financial, "scenario", side_effect=RuntimeError("drain broke")):
            with self.assertRaisesRegex(RuntimeError, "drain broke"):
                pilot_financial.run(manifest, dest, gate=gate,
                                    archive=lambda label, data: save(dest / f"{label}.json", data))
        self.assertIn(f"partial-worker-{verifier.WORKERS[0]}.json", gate.pre_down)
        for kind, service in (("worker", verifier.WORKERS[0]), ("listener", "platform")):
            raw = (dest / f"partial-{kind}-{service}.json").read_bytes()
            self.assertNotIn(b"malformed-private-fixture", raw)
            packet = json.loads(raw)["data"]
            self.assertEqual([r["correlationId"] for r in packet["rows"]], ["first", "last"])
            self.assertEqual(packet["diagnostics"], {"invalid-json": 1})
        self.assertEqual(json.loads((dest / "partial-database-custodian.json").read_bytes()),
                         {"captured": False, "error": "RuntimeError"})
        self.assertIn("partial-database-platform.json", gate.pre_down)

    def test_nominal_continuity_worker_and_listener_invalidate_after_preserving_both_rows(self):
        for kind in ("worker", "listener"):
            with self.subTest(kind=kind):
                def log(*args, **kwargs):
                    return '{"id":1}\nmalformed-private-fixture\n{"id":2}\n'
                with self.assertRaisesRegex(ValueError, f"{kind} example: invalid structured log"):
                    pilot_financial.checked_logs(
                        log, kind, "example", lambda label, data: save(self.dest / f"{label}.json", data),
                    )
                raw = (self.dest / f"{kind}-example.json").read_bytes()
                self.assertNotIn(b"malformed-private-fixture", raw)
                self.assertEqual(json.loads(raw), {"rows": [{"id": 1}, {"id": 2}], "invalidRows": 1,
                                                   "diagnostics": {"invalid-json": 1}})

    def test_partial_byte_worker_and_listener_evidence_precedes_both_teardowns(self):
        dest = self.dest
        seen = []

        class Migration:
            project = "fixture"

            def __init__(self, name):
                pass

            def compose(self, *args, **kwargs):
                if args[0] == "logs":
                    return ('{"status":202,"correlationId":"seen","sensitiveUnknownField":"not saved"}\n'
                            'malformed-private-fixture\n{"status":200,"correlationId":"second"}')
                if args[0] == "--profile":
                    seen.append("down")
                    assert len(list(dest.glob("*-before-down.json"))) == 3

            def run(self, exercise):
                try:
                    self.once(expected=(0,))
                    exercise(self)
                finally:
                    self.compose("--profile", "tools", "down", "--volumes")

        def docker(_, command, *args, **kwargs):
            if command == "wait":
                return "0"
            if command == "logs":
                return ('{"status":500,"correlationId":"worker-failed"}\n'
                        'malformed-private-fixture\n{"status":200,"correlationId":"worker-last"}')
            seen.append(command)
            assert list(dest.glob("*-worker.json"))
            return ""

        with patch.object(runtime, "pin_gate"), patch.object(runtime, "call", side_effect=docker):
            with self.assertRaisesRegex(ValueError, "invalid JSONL|one-shot worker failed"):
                runtime.byte_case(Migration, plan.classic_case("v1"), {}, "fixture", dest)
        self.assertEqual(seen, ["rm", "down"])
        attempt = json.loads(next(dest.glob("*-worker.json")).read_bytes())
        self.assertEqual((attempt["exit"], attempt["invalidRows"], attempt["rows"][0]["correlationId"]),
                         (0, 1, "worker-failed"))
        self.assertEqual([r["correlationId"] for r in attempt["rows"]], ["worker-failed", "worker-last"])
        for path in sorted(dest.glob("*-before-down.json")):
            raw = path.read_text()
            self.assertNotIn("sensitiveUnknownField", raw)
            self.assertNotIn("malformed-private-fixture", raw)
            record = json.loads(raw)
            self.assertEqual([r["correlationId"] for r in record["rows"]], ["seen", "second"])
            self.assertEqual(record["diagnostics"], {"invalid-json": 1})

    def test_byte_driver_walks_the_two_planned_cases_in_order(self):
        job = plan.short_job(plan.make(SOURCE, 408, 409, 8, 10, 20), "bytes")
        controls = runtime.final_profiles
        diagnosis = {"revision": 11, "uri": controls.XML_DRAFT, "signatureBytes": 3309,
                     "primitiveVerified": True, "signxml": "URI not recognized", "connector": "unsupported"}
        legacy, current = {}, {
            "result": "SETTLED/MATCHED", "boletaSHA256": "a" * 64,
            "independent": ["JWCrypto (both REST links)", "SignXML (SOAP read + signed Fault)"],
            "negatives": {
                "rest": {"rejected": sorted(controls.creation_controls(job["cases"][1]["links"]["platform"]))},
                "soap": {"draft": diagnosis, "rejected": sorted(controls.CLASSIC_SOAP)},
            },
        }
        with patch.object(runtime, "clean_engine"), patch.object(runtime, "differences", return_value={}), \
                patch.object(runtime, "byte_case", side_effect=[legacy, current]) as capture:
            runtime.bytes_compat(job, {}, "fixture", self.dest, {"jwcrypto": "1.6.2", "signxml": "5.3.1"})
        self.assertEqual([(args[1]["id"], args[3]) for args, _ in capture.call_args_list],
                         [("v1-classic", "fixture-v1"), ("v2-classic", "fixture-v2")])
        result = json.loads((self.dest / "compatibility.json").read_bytes())
        self.assertEqual((result["step"], result["soapPQDiagnosis"]), ("C1-v1-v2", diagnosis))
