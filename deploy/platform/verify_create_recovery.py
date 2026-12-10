"""Recover a fully written manager CREATE across A before admission and after commit."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from decimal import Decimal
import json
from pathlib import Path
from secrets import token_hex
import sys
from tempfile import TemporaryDirectory
from time import sleep
from uuid import UUID

from verify_activation_recovery import Gate, ROOT, VOLUMES, db
from verify_administrator import FINANCIAL

sys.path.insert(0, str(ROOT / "scripts/verify-sprint4"))
from financial_trace import FinancialTrace, check_exchange, index
from matrix import build_images, client, source_state, write
from matrix_policy import MatrixPolicies


class Creation(Gate):
    prefix = "s408"

    def create_state(self):
        rows = self.sql("""SELECT jsonb_build_object(
            'operations', (SELECT coalesce(jsonb_agg(jsonb_build_array(id,client_order_id,encode(digest,'hex'))),'[]') FROM operations),
            'outbox', (SELECT count(*) FROM outbox),
            'receipts', (SELECT count(*) FROM message_receipts),
            'history', (SELECT coalesce(jsonb_agg(event->>'state' ORDER BY sequence),'[]') FROM operation_events))""")
        return json.loads(rows)

    def run(self, area, dest):
        from manager_replay import verify_replays

        markers = area / "markers"
        markers.mkdir()
        markers.chmod(0o777)  # private parent, only synthetic barrier files shared with the platform.
        helpers = {
            "platform": dict(
                command=["python", "-B", "-m", "tests.platform.create_barrier"], volumes=[f"{markers}:/gate"]
            ),
            "manager": dict(command=["sleep", "infinity"]),
        }
        overlay = area / "create.json"
        overlay.write_text(json.dumps(dict(services=helpers)))
        self.composed.extend(["-f", str(overlay)])
        self.compose("up", "-d", "--wait", "--wait-timeout", "90", "db")
        db.migrate(self.project)
        self.compose("exec", "-T", "db", "sh", "/opt/provision-runner.sh")
        self.runner("init", "acceptance")
        for init in ("manager-identity-init", "identity", "administrator-identity-init"):
            self.compose("run", "--rm", "-T", init)
        policies = MatrixPolicies(self, "C1", "C4")
        policies.bootstrap()
        self.compose("up", "-d", "--wait", "--wait-timeout", "90", "manager", *VOLUMES)
        start_balance = self.sql(FINANCIAL, "custodian").split("|")
        assert self.create_state() == dict(operations=[], outbox=0, receipts=0, history=[])
        activation = policies.activate(lead_seconds=30)
        (markers / "activate-at").write_text(activation.isoformat())
        cases = ("before", "after")
        logical = {case: "s408-create-" + case for case in cases}
        lead = (activation - datetime.now(UTC)).total_seconds() - 7
        assert lead > 0, "preparation consumed delivery window"
        sleep(lead)
        pending, states = {}, {}
        with ThreadPoolExecutor(max_workers=2) as pool:
            for case in cases:
                pending[case] = pool.submit(client, self, logical[case], 20, None, dest, resident=True)
                self.wait(lambda: (markers / case).is_file(), timeout=6)
                held = json.loads((markers / case).read_bytes())
                states[case] = dict(barrier=held, database=self.create_state())
                seen = states[case]["database"]
                if case == "before":
                    assert held["phase"] == "headers-before-admission"
                    assert seen == dict(operations=[], outbox=0, receipts=0, history=[])
                else:
                    assert held["phase"] == "after-commit-before-signature"
                    assert seen["outbox"] == seen["receipts"] == 1 and seen["history"] == [
                        "REGISTERED",
                        "VALIDATED",
                    ]
                    assert len(seen["operations"]) == 1 and seen["operations"][0][:2] == [
                        held["operationId"],
                        logical[case],
                    ]
            (markers / "release").touch()
            results = [pending[case].result(timeout=18) for case in cases]
        assert [r["status"] for r in results] == [201, 200]
        assert [r["clientOrderId"] for r in results] == list(logical.values())
        ids = {str(UUID(r["operationId"])) for r in results}
        after = self.create_state()
        assert len(ids) == 2 and (after["outbox"], after["receipts"]) == (2, 3)
        assert sorted(after["operations"]) == sorted(
            [r["operationId"], r["clientOrderId"], r["businessDigest"]] for r in results
        )
        assert states["after"]["barrier"]["operationId"] == results[1]["operationId"]
        assert sorted(after["history"]) == ["REGISTERED", "REGISTERED", "VALIDATED", "VALIDATED"]
        sent = self.worker(interval=0.2)
        assert {r["operationId"] for r in sent if r["result"] == "RECEIVED"} == ids
        self.runner("step", transitions=2)
        self.runner("step", transitions=2)
        monday = "2026-11-23"
        self.runner("advance", monday, day=monday)
        self.runner("step", day=monday, transitions=2)
        projected = self.worker()
        assert {
            r["operationId"] for r in projected if r["result"] == "PROJECTED" and r["state"] == "SETTLED"
        } == ids
        posted = self.once(service="administrator-worker", expected=(0,))
        assert {r["operationId"] for r in posted if r["result"] == "CONFIRMED"} == ids
        reconciled = self.once(service="reconciliation-worker", expected=(0,))
        assert {r["operationId"] for r in reconciled if r["result"] == "MATCHED"} == ids
        trace = FinancialTrace(self, self.project).collect({}, [])
        p, c, a = [trace["databases"][link] for link in VOLUMES]
        docs = {x["version"]: x["doc"] for x in p["policies"] if x["integration_id"] == "platform"}
        events = trace["peers"]["platform"]
        interrupted = [
            e for e in events if e.get("event") in ("create-headers-refused", "create-response-stopped")
        ]
        ops = index(p["operations"], "id", "created operation")
        receipts = index(p["receipts"], "message_id", "platform receipt")
        write(dest / "create-trace.json", dict(results=results, peerEvents=interrupted, peers=events,
                                              operations=ops, platformReceipts=receipts, platformPolicies=docs))
        witnesses = index(
            verify_replays(results, interrupted, receipts, ops, docs), "operationId", "recovered CREATE"
        )
        assert set(witnesses) == ids
        for records in (c["inbox"], a["inbox"], a["snapshots"]):
            assert {r["operation_id"] for r in records} == ids and len(records) == len(ids)
        assert len(c["entries"]) == 2 * len(ids)
        for case, result in zip(cases, results, strict=True):
            op = result["operationId"]
            witness = witnesses[op]
            assert witness["firstCommitted"] == (case == "after") and ops[op]["reconciliation_status"] == "MATCHED"
            (final,) = [e for e in events if "action" in e and e.get("messageId") == result["messageId"]]
            (written,) = [
                e for e in events if e.get("event") == "response-written" and e["messageId"] == result["messageId"]
            ]
            assert written["wireHash"] == result["responseHash"] and final["status"] == result["status"]
            assert check_exchange("platform", result, final, docs) == 2
            entries = index([r for r in c["entries"] if r["operation_id"] == op], "kind", "settlement entry")
            assert set(entries) == {"CASH_DEBIT", "ASSET_CREDIT"}
            boleta = ops[op]["boleta"]
            assert Decimal(entries["CASH_DEBIT"]["amount"]) == Decimal(boleta["grossAmount"])
            assert int(entries["ASSET_CREDIT"]["quantity"]) == int(boleta["quantity"])
            states[case].update(
                status=result["status"],
                finalResponseSHA256=written["wireHash"],
                entries=entries,
                reconciliation="MATCHED",
                **witness,
            )
        cash, position, kinds = self.sql(FINANCIAL, "custodian").split("|")
        assert Decimal(cash) == Decimal(start_balance[0]) - sum(
            Decimal(o["boleta"]["grossAmount"]) for o in ops.values()
        )
        assert int(position) == int(start_balance[1]) + sum(int(o["boleta"]["quantity"]) for o in ops.values())
        assert start_balance[2] == "" and kinds == "ASSET_CREDIT,ASSET_CREDIT,CASH_DEBIT,CASH_DEBIT"
        return dict(
            project=self.project,
            activation=activation.isoformat(),
            cases=states,
            afterRetry=after,
            cash=cash,
            position=position,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    dest = args.output.resolve()
    if not __debug__ or dest.is_relative_to(ROOT):
        parser.error("use assertions and an external, new output directory")
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    start = source_state()
    image_ids = build_images()
    gate = Creation("create-recovery", False)
    gate.env.update(CAFI_CONNECTION_REGIME="new", CAFI_ADMINISTRATOR_IMAGE="cafi-administrator:s4-live")
    with TemporaryDirectory(prefix="s408-create-", dir="/tmp") as tmp:
        gate.token = Path(tmp) / "token"
        gate.token.write_text(token_hex(32))
        gate.token.chmod(0o600)
        try:
            report = gate.run(Path(tmp), dest)
            assert start == source_state(), "source tree changed during capture"
            write(dest / "create-recovery.json", dict(result="PASSED", skips=0, git=start, imageIds=image_ids, **report))
            print(json.dumps(report), flush=True)
        except Exception:
            # Keep peer observations on a failed assertion before removing the isolated project.
            (dest / "platform.log").write_text(gate.compose("logs", "--no-log-prefix", "platform", capture=True))
            raise
        finally:
            gate.compose("--profile", "tools", "down", "--volumes")
    print("PASS manager CREATE recovery, two cuts, one settlement each, 0 skips")


if __name__ == "__main__":
    main()
