"""Run the non-timing schedule using synthetic I/O; never start the topology."""

import copy
import io
import json
import sys
import tempfile
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from . import final, final_campaign as campaign, final_plan as plan, final_profiles as profiles, final_runtime as runtime
from .final_sources import BYTE_ACTIONS, differences
from .final_store import save
from .sources import SIGNATURES
from .test_final import SOURCE, SHA

DIAGNOSIS = {"revision": 11, "uri": profiles.XML_DRAFT, "signatureBytes": 3309, "primitiveVerified": True,
             "signxml": "URI not recognized", "connector": "unsupported"}
OPERATION = "00000000-0000-0000-0000-000000000001"
BOLETA = "d" * 64


def pair(link, expected):
    def side(role, local, peer, signs, verifies, sent, received, written, read):
        def counters(r, w):
            return dict(bytesRead=r, bytesWritten=w, tcpInfo="kernel", segmentsIn=5, segmentsOut=5,
                        tcpBytesReceived=r, tcpBytesAcked=w)

        def mechanism(ids):
            return [dict(keyId=k, algorithm=a, signatureBytes=71 if expected["binding"] == "legacy" else s,
                         publicKeyBytes=p)
                    for k, (a, s, p) in zip(ids, SIGNATURES[expected["profile"]], strict=True)]

        return dict(metrics=dict(schema="cafi-s3-07-measures/1", clock="time.perf_counter_ns", totalNs=10,
                                 connection=dict(regime="new-connection-per-exchange", role=role,
                                                 localPort=local, peerPort=peer),
                                 observed=dict(protocol="TLSv1.3", group=expected["tlsGroup"],
                                               ciphersuite=expected["tlsSuite"]),
                                 policy={d: dict(wireFormat=expected["binding"], signatureProfile=expected["profile"],
                                                 version=1, tlsGroup=expected["tlsGroup"])
                                         for d in ("inbound", "outbound")},
                                 mechanisms=dict(signed=mechanism(signs), verified=mechanism(verifies)),
                                 timings={"tls.handshake": {"count": 1, "ns": 5}},
                                 sizes={"http.bodySent": [sent], "http.bodyReceived": [received]},
                                 tls={"handshake": counters(100, 100), "final": counters(100+read, 100+written)},
                                 process=dict(pid=local, exchanges=1, uptimeNs=100, cpuUserNs=2, cpuSystemNs=1,
                                              maxRssKiB=4, rssKiB=4)))

    request, response = expected["requestKeyIds"], expected["responseKeyIds"]
    body = {"legacy": 19, "jws": 20, "wsse": 23}[expected["binding"]] + 10 * (len(request)-1)
    return dict(client=side("client", 123, 456, request, response, body, 10, 70, 60),
                server=dict(side("server", 456, 123, response, request, 10, body, 60, 70), requestBytes=body,
                            responseBytes=10, action=BYTE_ACTIONS[link], status={"platform": 201, "custodian": 202,
                            "administrator": 200}[link], operationId=OPERATION,
                            messageId="response", correlationId="request"))


def profile_fixture(case, run_id):
    policy = next(iter(case["links"].values()))
    tls, alg = policy["tlsGroup"], policy["profile"]
    data = dict(runId=run_id, operationId=OPERATION, boletaSHA256=BOLETA, policyVersion=1, group=tls, financialEffects=2)
    samples = {link: {**{k: v for k, v in pair(link, config)["server"].items()
                       if k in ("messageId", "correlationId", "requestBytes", "responseBytes")},
                      "group": tls, "keyIds": config["responseKeyIds"]}
               for link, config in case["links"].items()}
    if case["protocol"] == "REST":
        negatives = {"creation": {"rejected": sorted(profiles.creation_controls(case["links"]["platform"]))},
                     "custodianSubmit": {"rejected": sorted(profiles.directional_controls(policy, "request"))}}
        for name, code in (("manager", 200), ("custodianAbsent", 404), ("custodianResult", 200)):
            negatives[name] = dict(status=code,
                                   requests=sorted(profiles.REST_REQUESTS | profiles.directional_controls(policy, "request")),
                                   responses=sorted(profiles.directional_controls(policy, "response")))
        return dict(**data, result="SETTLED", profile=profiles.REST_LABEL[alg], operations=1, inbox=1,
                    negatives=negatives, links=samples)
    return dict(**data, profile="wsse-es256", financial="SETTLED/MATCHED", administratorSnapshots=2,
                administratorInbox=2, register=samples["administrator"], draft=DIAGNOSIS,
                negatives={"rejected": sorted(profiles.SOAP_REQUESTS)},
                signedFault={"status": 400, "requestId": "fault-request", "responseId": "fault-response",
                             "rejected": dict.fromkeys(profiles.SOAP_FAULTS, "rejected")},
                tlsNegatives={"rejected": sorted(profiles.TLS_REJECTS), "expectedGroup": tls},
                sizeBoundary={"cases": [{"maxSuccessBytes": 262144, "accepted": True},
                                        {"maxSuccessBytes": 262145, "accepted": False}]})


def byte_capture(dest, case, run_id, witness):
    save(dest / f"{case['id']}-raw.json", dict(runId=run_id, case=case["id"], witness=witness,
                                              links={link: pair(link, expected) for link, expected in case["links"].items()}))
    return runtime.replay_case(case, run_id, dest)


class CampaignTests(unittest.TestCase):
    def test_invalid_first_exchange_does_not_invent_a_second_handshake(self):
        expected = plan.classic_case("v1")["links"]["platform"]
        left, right = [], []
        for i in range(2):
            row = pair("platform", expected)
            for side, prior in (("client", left), ("server", right)):
                record = row[side]
                record.update(service="manager", messageId=f"message-{i}", correlationId=f"request-{i}")
                m = record["metrics"]
                m["connection"].update(regime="persistent", connectionId=side, admittedAt=i)
                m["tls"]["start"] = m["tls"]["handshake"].copy()
                if i:
                    del m["tls"]["handshake"]
                    del m["timings"]["tls.handshake"]
                    for field in ("bytesRead", "bytesWritten"):
                        end = prior[0]["metrics"]["tls"]["final"][field]
                        m["tls"]["final"][field] += end - m["tls"]["start"][field]
                        m["tls"]["start"][field] = end
                prior.append(record)
        direction_keys = (("request", "requestKeyIds"), ("response", "responseKeyIds"))
        docs = {1: {"directions": {logical: dict(wireProfile="legacy", tlsGroup="X25519", signingKeyIds=expected[keys])
                                    for logical, keys in direction_keys}}}
        trace = dict(databases={}, offers={"events": []}, clients=left, peers={"platform": right})
        stub = SimpleNamespace(CLIENTS={"manager": "platform"}, PROFILES={"legacy": ("legacy", "ECDSA")},
                               policies=lambda *_: {"platform": docs})
        with patch.dict(sys.modules, {"financial_trace": stub}):
            result = runtime.pilot_financial.validate_financial_sources(trace, True)
            self.assertEqual(result["problems"], [])
            self.assertEqual([r["handshake"] for r in result["intervals"]], [True, False])
            left[0]["metrics"]["mechanisms"]["signed"][0]["signatureBytes"] = 73
            result = runtime.pilot_financial.validate_financial_sources(trace, True)
            self.assertEqual(result["problems"], ["platform request-0: client: signed signatures/keys"])
            self.assertEqual([r["handshake"] for r in result["intervals"]], [False])
            left[1]["metrics"]["tls"]["start"]["bytesWritten"] += 1
            right[1]["metrics"]["tls"]["start"]["bytesRead"] += 1
            result = runtime.pilot_financial.validate_financial_sources(trace, True)
            self.assertIn("platform request-1: session counter gap", result["problems"])

    def test_jws_keeps_fixed_ecdsa_width(self):
        expected = plan.classic_case("v2")["links"]["platform"]
        samples = pair("platform", expected)
        runtime.static_pair(**samples, expected=expected)
        samples["client"]["metrics"]["mechanisms"]["signed"][0]["signatureBytes"] = 71
        with self.assertRaisesRegex(ValueError, "signatures/keys"):
            runtime.static_pair(**samples, expected=expected)

    def test_pinned_multiplatform_database_uses_qualified_reference_not_its_variant_id(self):
        class Gate:
            composed = ["docker", "compose", "-p", "old"]

            @staticmethod
            def compose(*args, **kwargs):
                return json.dumps({"services": {"db": {"image": runtime.final_images.DB},
                                                "platform": {"image": "cafi-platform:s4-live"}}})

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            q = dict(images={"db": runtime.final_images.DB_ID, "platform": "sha256:fixture"},
                     cpus=[0], memoryMiBPerContainer=256)
            runtime.pin_gate(Gate(), q, dest, "fixture")
            config = json.loads((dest / "fixture-compose.json").read_bytes())["services"]
            self.assertEqual(config["db"]["image"], runtime.PG)
            self.assertEqual(config["db"]["pull_policy"], "never")
            self.assertEqual(config["platform"]["image"], "sha256:fixture")

    def test_running_db_requires_approved_container_variant_not_just_index(self):
        class Gate:
            project = "fixture"

            @staticmethod
            def compose(*args, **kwargs):
                return "container"

            @staticmethod
            def sql(query):
                return datetime.now(UTC).isoformat()

        index = runtime.PG.rsplit("@", 1)[1]
        approved = runtime.final_images.DB_ID
        q = dict(images={"db": approved, "platform": "sha256:service"}, cpus=[2, 3], memoryMiBPerContainer=256)
        row = [index, "running", "healthy", "2,3", "268435456", runtime.PG, approved, "linux/amd64"]
        for service, change, error in (
            ("db", {}, None),
            ("db", {0: approved}, None),
            ("db", {0: "sha256:other-index"}, "identity"),
            ("db", {5: "postgres:17.7-bookworm"}, "identity"),
            ("db", {6: "", 7: ""}, "identity"),
            ("db", {0: approved, 6: ""}, "identity"),
            ("db", {6: index}, "identity"),
            ("db", {7: "linux/arm64"}, "identity"),
            ("db", {2: "unhealthy"}, "readiness"),
            ("db", {3: "0,1"}, "resource"),
            ("db", {4: "536870912"}, "resource"),
            ("platform", {}, "identity"),
            ("platform", {0: q["images"]["platform"]}, None),
        ):
            fields = [change.get(i, field) for i, field in enumerate(row)]
            with self.subTest(service=service, change=change), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(runtime, "call", return_value="|".join(fields)) as inspect:
                dest = Path(tmp)
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        runtime.ready(Gate(), (service,), q, {service: service}, dest)
                else:
                    runtime.ready(Gate(), (service,), q, {service: service}, dest)
                args = inspect.call_args.args
                self.assertEqual(args[:4], ("docker", "inspect", "--type", "container"))
                self.assertIn(".ImageManifestDescriptor", args[-2])
                evidence = json.loads((dest / f"fixture-ready-{service}.json").read_bytes())
                self.assertEqual(evidence["image"], fields[0])
                if service == "db":
                    self.assertEqual(evidence["imageManifestDigest"], fields[6] or None)
                    self.assertEqual(evidence["imageManifestPlatform"], fields[7] or None)

    def test_profile_driver_selects_existing_verified_cell_classes(self):
        draft = plan.make(SOURCE, 408, 409, 8, 10, 20)
        for label, expected_class in (("REST-C5", "RestCell"), ("SOAP-C4", "SoapCell")):
            job = next(s["job"] for s in plan.campaign_steps(draft) if s["cell"] == label)
            with tempfile.TemporaryDirectory() as tmp, \
                    patch.object(runtime, "call", side_effect=AssertionError("no real Docker I/O")):
                def capture(cls, case, _, run_id, dest):
                    self.assertEqual((cls.__name__, case["id"], run_id), (expected_class, label, "model"))
                    byte_capture(dest, case, run_id, profile_fixture(case, run_id))
                verified = runtime.capture_profile(job, {}, "model", Path(tmp), capture=capture)
            self.assertEqual(verified["runId"], "model")

    def test_live_pair_selection_refuses_wrong_operation_duplicate_and_wrong_reply(self):
        for link in runtime.LINKS:
            expected = plan.classic_case("v2")["links"][link]
            recorded = pair(link, expected)
            server, client = recorded["server"], recorded["client"]
            row = dict(client, operationId=OPERATION, service="manager" if link == "platform" else link,
                       messageId=server["messageId"], correlationId=server["correlationId"], status=server["status"])
            with self.subTest(link=link):
                self.assertEqual(runtime.select_byte_exchange(link, OPERATION, [server], [row]), recorded)
                with self.assertRaisesRegex(ValueError, "missing or ambiguous measured client"):
                    runtime.select_byte_exchange(link, OPERATION, [server], [row, row])
                with self.assertRaisesRegex(ValueError, "missing or ambiguous measured client"):
                    runtime.select_byte_exchange(link, OPERATION, [server], [dict(row, operationId="different")])
                if link != "platform":
                    with self.assertRaisesRegex(ValueError, "response identity differs"):
                        runtime.select_byte_exchange(link, OPERATION, [server], [dict(row, messageId="different")])

    def test_all_steps_restart_resume_replay_and_checkpoints_without_real_io(self):
        with tempfile.TemporaryDirectory() as tmp:
            private = Path(tmp).resolve() / "CAFI"
            private.mkdir()
            draft = plan.make(SOURCE, 408, 409, 8, 10, 20)
            path = private / "model"
            store = campaign.model(draft, private, path, SHA)
            schedule = store.schedule
            calls = []
            oracle = {"result": "PASSED", "skips": 0, "friction": {"fixture": True}}
            negative = {"result": "FAILED", "reason": "fixture-only"}
            images = dict.fromkeys(runtime.LINKS, "fixture-image")

            def capture(data, step, rid, dest):
                driver, job = step["driver"], step["job"]
                calls.append((step["repeat"], step["cell"], rid))
                if driver == "continuity":
                    m = runtime.continuity_manifest(data, job, rid, images)
                    save(dest / "workload.json", m)
                    save(dest / "trace.json", dict(runId=rid, offers=dict(
                        rate=m["load"]["ratePerSecond"], durationSeconds=m["load"]["durationSeconds"],
                        drainSeconds=m["load"]["drainSeconds"], seed=m["seed"], initial=job["initial"],
                        target=job["target"], rotate=job["rotate"], requireInflight=True,
                        events=[{"runId": rid}] * 13, counts={"offered": 13, "completed": 13},
                    )))
                    save(dest / "continuity.json", oracle)
                    save(dest / "counterproof.json", negative)
                    save(dest / "intervals.json", [{"fixture": True}])
                elif driver == "control":
                    legacy, current = [byte_capture(dest, case, f"{rid}-{case['suffix']}", {
                        "boletaSHA256": BOLETA, "operationId": OPERATION, "result": "SETTLED/MATCHED",
                        "independent": ["JWCrypto (both REST links)", "SignXML (SOAP read + signed Fault)"],
                        "negatives": {
                            "soap": {"draft": DIAGNOSIS, "rejected": sorted(profiles.CLASSIC_SOAP)},
                            "rest": {"rejected": sorted(profiles.creation_controls(case["links"]["platform"]))},
                        },
                    }) for case in job["cases"]]
                    save(dest / "compatibility.json", dict(runId=rid, step=job["id"],
                         versions={"jwcrypto": "1.6.2", "signxml": "5.3.1"},
                         bytes=differences(legacy, current), soapPQDiagnosis=DIAGNOSIS))
                elif driver == "profile":
                    byte_capture(dest, job["case"], rid, profile_fixture(job["case"], rid))
                else:
                    self.fail("derived step must not perform I/O")

            def interrupted(*args):
                save(args[-1] / "partial.json", {"fixtureOnly": True})
                raise KeyboardInterrupt()

            first = campaign.run_next(store, draft, {"continuity": interrupted})
            self.assertEqual(first["status"], "interrupted")
            self.assertIn("partial.json", store.read(first["runId"], first["terminalSHA256"])[1]["artifacts"])
            drivers = dict.fromkeys(("continuity", "control", "profile"), capture)
            with self.assertRaisesRegex(ValueError, "retry must target"):
                campaign.run_next(store, draft, drivers)
            with patch.object(plan.matrix(), "reconcile", return_value=oracle), \
                    patch.object(plan.matrix(), "counterproof", return_value=negative), \
                    patch.object(runtime.pilot_financial, "validate_financial_sources", return_value={}), \
                    patch.object(runtime, "financial_intervals", return_value=[{"fixture": True}]), \
                    patch.object(runtime, "call", side_effect=AssertionError("no real Docker I/O")):
                self.assertEqual(campaign.run_next(store, draft, drivers, retry=first["runId"])["status"], "passed")
                for _ in range(44):
                    status = campaign.run_next(store, draft, drivers)
                    self.assertEqual(status["status"], "passed", status)
                _, passed = store.history()
                gate = store.continuity_gate(passed)
                self.assertTrue(plan.hex_sha(gate))
                with self.assertRaisesRegex(ValueError, "complete continuity checkpoint"):
                    campaign.run_next(store, draft, drivers, accepted=first["terminalSHA256"])
                for _ in range(len(schedule)-45):
                    status = campaign.run_next(store, draft, drivers, accepted=gate)
                    self.assertEqual(status["status"], "passed", status)
                with self.assertRaisesRegex(ValueError, "already complete"):
                    campaign.run_next(store, draft, drivers, accepted=gate)
                store = campaign.model(draft, private, path, SHA)
                summary = campaign.analyze(store, draft)
            self.assertTrue(summary["nonTimingScheduleComplete"])
            self.assertFalse(summary["officialExecution"])
            self.assertEqual(summary["nativeTiming"], "incomplete")
            self.assertEqual(summary["orders"], 585)
            self.assertEqual(Counter(cell for _, cell, _ in calls[:45]), dict.fromkeys(plan.matrix().CASES, 5))
            self.assertEqual(calls[45][1], "C1-v1-v2")
            self.assertEqual(len({rid for _, _, rid in calls}), 52)  # 45 + control + 6 fresh profiles
            self.assertEqual(len(summary["profiles"]), 8)
            self.assertEqual({(r["cell"], r["measured"], r["fallback"]) for r in summary["blocked"]},
                             {(cell, False, False) for cell in ("C2", "C3", "C5", "C6")})
            self.assertEqual(len(summary["attempts"]), 59)
            first_valid = summary["attempts"][1]
            dest = store.root / first_valid["runId"]
            (dest / "trace.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "artifact SHA-256"):
                campaign.analyze(store, draft)


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.draft = plan.make(SOURCE, 408, 409, 8, 10, 20)
        self.jobs = {r["id"]: r for r in self.draft["series"]["bytes"]["cells"]}
        self.rid = "fixture-profile"

    def replay(self, label, tweak=lambda _: None):
        job = self.jobs[label]
        case = job["case"]
        witness = copy.deepcopy(profile_fixture(case, self.rid))
        raw = dict(runId=self.rid, case=label, witness=witness,
                   links={link: pair(link, spec) for link, spec in case["links"].items()})
        tweak(raw)
        return runtime.replay_profile(job, self.rid, None, raw_bytes=plan.wire(raw))

    def test_all_planned_cells_and_reviewer_dual_label_counterproof(self):
        for label in self.jobs:
            with self.subTest(label=label):
                self.assertEqual(self.replay(label)["runId"], self.rid)
        def spoof(raw):
            raw["witness"]["profile"] = "jws-es256"
            for row in raw["witness"]["negatives"].values():
                row.clear()
        with self.assertRaisesRegex(ValueError, "scheduled cell"):
            self.replay("REST-C3", spoof)

    def test_control_tampering_by_cell_and_direction(self):
        for label, control, direction in (
            ("REST-C3", "manager", "responses"), ("REST-C6", "custodianAbsent", "requests"),
            ("REST-C5", "custodianResult", "responses"), ("REST-C1", "manager", "requests"),
            ("REST-C4", "custodianSubmit", "rejected"),
        ):
            with self.subTest(label=label, direction=direction), self.assertRaisesRegex(ValueError, "controls differ"):
                self.replay(label, lambda raw: raw["witness"]["negatives"][control].update({direction: []}))
        with self.assertRaisesRegex(ValueError, "SOAP TLS control belongs"):
            self.replay("SOAP-C4", lambda raw: raw["witness"]["tlsNegatives"].update(expectedGroup="X25519"))
        with self.assertRaisesRegex(ValueError, "SOAP TLS: required controls"):
            self.replay("SOAP-C1", lambda raw: raw["witness"]["tlsNegatives"].update(rejected=["disjoint-group"]*3))
        with self.assertRaisesRegex(ValueError, "SOAP response/Fault"):
            self.replay("SOAP-C1", lambda raw: raw["witness"]["signedFault"].update(rejected={}))
        with self.assertRaisesRegex(ValueError, "SOAP request"):
            self.replay("SOAP-C4", lambda raw: raw["witness"]["negatives"].update(rejected=[]))
        with self.assertRaisesRegex(ValueError, "measured listener"):
            self.replay("REST-C1", lambda raw: raw["witness"]["links"]["platform"].update(correlationId="other"))

    def test_dual_algorithms_cannot_swap_their_directional_key_ids(self):
        def swap(raw):
            pair = raw["links"]["platform"]
            for endpoint, direction in (("client", "signed"), ("server", "verified")):
                first, second = pair[endpoint]["metrics"]["mechanisms"][direction]
                first["keyId"], second["keyId"] = second["keyId"], first["keyId"]
        with self.assertRaisesRegex(ValueError, "planned algorithm order"):
            self.replay("REST-C3", swap)

    def test_verify_profile_cli_reads_hash_and_never_calls_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "CAFI"
            root.mkdir()
            draft = root / "draft.json"
            save(draft, self.draft)
            case = self.jobs["REST-C3"]["case"]
            byte_capture(root, case, self.rid, profile_fixture(case, self.rid))
            path = root / "REST-C3-raw.json"
            args = ["verify-profile", "--private-root", str(root), "--draft", str(draft),
                    "--draft-sha256", sha256(draft.read_bytes()).hexdigest(), "--cell", "REST-C3",
                    "--capture", str(path), "--run-id", self.rid, "--capture-sha256"]
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()), \
                    patch.object(final, "private_root", return_value=root), \
                    patch.object(runtime, "call", side_effect=AssertionError("no Docker I/O")):
                self.assertEqual(final.main([*args, "f" * 64]), 2)
                self.assertEqual(final.main([*args, sha256(path.read_bytes()).hexdigest()]), 0)
            self.assertFalse(json.loads(out.getvalue())["official"])
