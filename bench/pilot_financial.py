"""Drive the S4-08 financial oracle with pilot load and activation parameters."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from secrets import token_hex
from statistics import median
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter_ns, sleep

from . import final_jsonl, load

ROOT = Path(__file__).resolve().parents[1]


def run(manifest, dest, *, gate=None, policy_factory=None, on_ready=None, archive=None):
    sys.path.insert(0, str(ROOT / "scripts/verify-sprint4"))
    import matrix

    class PilotGate(matrix.MatrixGate):
        prefix = "s409"

    # Reuse the project-local Compose helpers, signed control plane and oracle.
    # The manifest determines load. No change to candidate service tags or sources.
    transition = manifest["transition"]
    name = manifest["scenario"]["operation"]
    initial, target, rotate = matrix.CASES[name]
    if (initial, target, rotate) != (transition["fromCell"], transition["toCell"], initial == target):
        raise ValueError("transition differs from requested cell/rotation")
    if gate is None:
        gate = PilotGate("pilot-" + name.lower(), False)
        gate.env.update(
            CAFI_CONNECTION_REGIME="persistent", CAFI_ADMINISTRATOR_IMAGE="cafi-administrator:s4-live"
        )
    with TemporaryDirectory(prefix="cafi-s409-control-") as area:
        gate.token = Path(area) / "token"
        gate.token.write_text(token_hex(32))
        gate.token.chmod(0o600)
        try:
            return scenario(matrix, gate, manifest, dest, initial, target, rotate,
                            policy_factory=policy_factory, on_ready=on_ready, archive=archive)
        except (Exception, KeyboardInterrupt) as error:
            if archive is not None:
                preserve_failed_sources(matrix, gate, archive, error)
            raise
        finally:
            gate.compose("--profile", "tools", "down", "--volumes")


def log_rows(gate, service):
    rows = gate.compose("logs", "--no-log-prefix", service, capture=True).splitlines()
    return [json.loads(row) for row in rows if row.strip()]


def preserve_failed_sources(matrix, gate, archive, error):
    """Best effort before teardown, without using a partial view as an accepted trace."""
    trace = matrix.FinancialTrace(gate, gate.project)
    archive("before-teardown-error", {"type": type(error).__name__})
    for kind, names, read in (
        ("worker", matrix.WORKERS, lambda name: final_jsonl.read_logs(gate.compose, name)),
        ("listener", matrix.VOLUMES, lambda name: final_jsonl.read_logs(gate.compose, name)),
        ("database", matrix.VOLUMES, trace.database),
    ):
        for name in names:
            try:
                data = {"captured": True, "data": read(name)}
            except Exception as failure:
                data = {"captured": False, "error": type(failure).__name__}
            archive(f"partial-{kind}-{name}", data)


def checked_logs(compose, kind, name, archive):
    packet = final_jsonl.read_logs(compose, name)
    archive(f"{kind}-{name}", packet)
    if packet["invalidRows"]:
        raise ValueError(f"{kind} {name}: invalid structured log rows")
    return packet["rows"]


def scenario(matrix, gate, manifest, dest, initial, target, rotate, *, policy_factory=None, on_ready=None, archive=None):
    cfg, t = manifest["load"], manifest["transition"]
    gate.compose("up", "-d", "--wait", "--wait-timeout", "90", "db")
    matrix.db.migrate(gate.project)
    gate.compose("exec", "-T", "db", "sh", "/opt/provision-runner.sh")
    gate.compose("up", "-d", "--no-deps", "runner")
    gate.runner("init", "acceptance")
    before = matrix.balances(gate)
    gate.runner("advance", "2026-11-23", day="2026-11-23")
    for name in ("manager-identity-init", "identity", "administrator-identity-init"):
        gate.compose("run", "--rm", "-T", name)
    policies = (policy_factory or matrix.MatrixPolicies)(gate, initial=initial, target=target, rotate=rotate)
    policies.bootstrap()
    gate.compose("up", "-d", "--wait", "--wait-timeout", "90", "manager", *matrix.VOLUMES, *matrix.WORKERS)
    images = {}
    for service in (*matrix.VOLUMES, *matrix.WORKERS):
        container = gate.compose("ps", "-q", service, capture=True).strip()
        images[service] = matrix.subprocess.check_output(
            ["docker", "inspect", "--format", "{{.Image}}", container], text=True
        ).strip()
        role = service if service in matrix.VOLUMES else "platform"
        if images[service] != manifest["environment"]["images"]["cafi-" + role + ":s4-live"]:
            raise ValueError(f"{service}: running image differs from locked pilot image")
    if on_ready is not None:
        on_ready(gate)
    rate, duration, drain = cfg["ratePerSecond"], cfg["durationSeconds"], cfg["drainSeconds"]
    manager = gate.compose("ps", "-q", "manager", capture=True).strip()
    command = ["docker", "exec", "-i", manager, "python", "-B", "-m", "tests.platform.waiting_manager"]
    journal_index = count()

    def journal(kind, event):
        archive(f"offer-{next(journal_index):04}", {"event": kind, "observation": event})

    with matrix.prepared_clients(command, gate.env, int(rate * duration)) as prepared:
        activation = policies.activate(lead_seconds=t["activateAfterSeconds"] + 35)
        if archive is not None:
            archive("activation", {"activateAt": activation.isoformat(), "runId": gate.project})
        wait = (activation - datetime.now(UTC)).total_seconds() - t["activateAfterSeconds"]
        if wait <= 0:
            raise ValueError("preparation consumed observation window")
        sleep(wait)
        start = perf_counter_ns()
        deadline = start + int(((int(rate * duration) - 1) / rate + drain) * 1e9)
        stopped = Event()
        with ThreadPoolExecutor(max_workers=1) as executor:
            drive = executor.submit(matrix.step_until, gate, stopped, activation)
            try:
                seed = manifest["seed"]
                offers = load.run(
                    run_id=gate.project,
                    seed=seed,
                    rate=rate,
                    duration=duration,
                    clients=cfg["clients"],
                    queue_limit=cfg["queueLimit"],
                    timeout=cfg["timeoutSeconds"],
                    drain=drain,
                    on_event=journal if archive is not None else None,
                    submit=lambda identifier, timeout: matrix.client(
                        gate, identifier, timeout, f"synthetic-{seed}-1", dest, prepared=prepared,
                        diagnostic_text=on_ready is None,
                    ),
                )
                if archive is not None:
                    # Preserve the completed offer journal even if the financial
                    # drain, trace collection or teardown fails afterwards.
                    archive("load-journal", offers)
                if not load.quiesce(cfg["timeoutSeconds"]):
                    raise ValueError("financial generator not quiescent")
                while perf_counter_ns() < deadline:
                    if drive.done():
                        drive.result()
                    if (
                        int(gate.sql("SELECT count(*) FROM operations WHERE reconciliation_status='MATCHED'"))
                        == offers["counts"]["completed"]
                    ):
                        break
                    sleep(0.5)
                drained = perf_counter_ns()
            finally:
                stopped.set()
                drive.result()
    offers.update(
        activateAt=activation.isoformat(),
        drainDeadlineNs=deadline,
        drainedNs=drained,
        maxArrivalLagNs=250_000_000,
        initial=initial,
        target=target,
        rotate=rotate,
        seed=seed,
        rate=rate,
        durationSeconds=duration,
        drainSeconds=drain,
        requireInflight=True,
        images=images,
    )
    matrix.write(dest / "offers.json", offers)
    client_rows = []
    for worker in matrix.WORKERS:
        rows = (checked_logs(gate.compose, "worker", worker, archive) if archive is not None
                else log_rows(gate, worker))
        client_rows.extend(rows)
    trace = matrix.FinancialTrace(gate, gate.project).collect(
        offers, client_rows, archive=archive, listener_reader=(
            (lambda name: checked_logs(gate.compose, "listener", name, archive)) if archive is not None else None),
    )
    trace["accountBalances"] = {"before": before, "after": matrix.balances(gate)}
    matrix.write(dest / "trace.json", trace)
    report = matrix.reconcile(trace)
    matrix.write(dest / "continuity.json", report)
    observations = (
        validate_financial_sources(trace, manifest["sources"]["tcpInfoRequired"])
        if report["result"] == "PASSED"
        else {"problems": ["financial oracle rejected trace"], "intervals": []}
    )
    matrix.write(dest / "paired-sources.json", observations)
    keys = set()
    for db in trace["databases"].values():
        for row in db["policies"]:
            doc = row["doc"]
            if doc["version"] == 2:
                for direction in doc["directions"].values():
                    keys.update(direction["signingKeyIds"])
                if (
                    datetime.fromisoformat(doc["acceptPreviousUntil"])
                    - datetime.fromisoformat(doc["activateAt"])
                ).total_seconds() != t["acceptPreviousSeconds"]:
                    raise ValueError("overlap differs from manifest")
    if keys != set(manifest["security"]["keyIds"]):
        raise ValueError("installed target key IDs differ from locked manifest")
    valid = (
        offers["valid"]
        and drained <= deadline
        and report["result"] == "PASSED"
        and not observations["problems"]
    )
    elapsed = [e["finishedNs"] - e["sentNs"] for e in offers["events"] if e["state"] == "completed"]
    return {
        "valid": valid,
        "counts": offers["counts"],
        "medianNs": {"manager.acceptance": median(elapsed)} if elapsed else {},
    }


def validate_financial_sources(trace, tcp_required):
    """Apply the S3-07 counter/source gate to every exchange already reconciled by S4-08."""
    from financial_trace import CLIENTS, PROFILES, policies

    from .sources import validate_pair

    def tls_totals(metric, stage):
        tls = metric.get("tls")
        snapshot = tls.get(stage) if isinstance(tls, dict) else None
        values = tuple(snapshot.get(k) for k in ("bytesRead", "bytesWritten")) if isinstance(snapshot, dict) else ()
        return values if len(values) == 2 and all(type(n) is int and n >= 0 for n in values) else None

    docs = policies(trace["databases"], trace["offers"])
    clients = [*trace["clients"], *(dict(e["result"], service="manager") for e in trace["offers"]["events"])]
    issues, intervals = [], []
    for link, versions in docs.items():
        receipts = {
            r["correlationId"]: r for r in trace["peers"][link] if r.get("messageId") and not r.get("event")
        }
        rows = [r for r in clients if r.get("messageId") and CLIENTS[r["service"]] == link]
        rows.sort(key=lambda r: r["metrics"]["connection"]["admittedAt"])
        previous = {}
        for row in rows:
            server = receipts[row["correlationId"]]
            m, sm = row["metrics"], server["metrics"]
            cconn, sconn = m["connection"], sm["connection"]
            socket_ids = (cconn["connectionId"], sconn["connectionId"])
            first = socket_ids not in previous
            baseline = previous.get(socket_ids)
            # Position and counter continuity use observed exchanges, not
            # only exchanges whose signatures and other sources validated.
            previous[socket_ids] = (tls_totals(m, "final"), tls_totals(sm, "final"))
            spec = {}
            for d, logical in (("inbound", "response"), ("outbound", "request")):
                version = m["policy"][d]["version"]
                policy = versions[version]["directions"][logical]
                binding, profile = PROFILES[policy["wireProfile"]]
                spec[d] = {
                    "binding": binding,
                    "profile": profile,
                    "tlsGroup": policy["tlsGroup"],
                    "keyIds": policy["signingKeyIds"],
                    "policyVersion": version,
                }
            security = dict(spec["outbound"], tlsSuite="TLS_AES_256_GCM_SHA384")
            persistent = cconn["regime"] == "persistent"
            sides = {"client": spec, "server": {"inbound": spec["outbound"], "outbound": spec["inbound"]}}
            problems = validate_pair(
                row, server, security, persistent=persistent, first=first,
                tcp_required=tcp_required, directions=sides,
            )
            if problems:
                issues.extend(f"{link} {row['correlationId']}: {problem}" for problem in problems)
                continue
            stage = "start" if persistent else "handshake"
            if not first:
                if (tls_totals(m, stage), tls_totals(sm, stage)) != baseline:
                    issues.append(f"{link} {row['correlationId']}: session counter gap")
            intervals.append(
                {
                    "link": link,
                    "requestId": row["correlationId"],
                    "sessionId": cconn["connectionId"],
                    "handshake": first,
                    "bytesRead": m["tls"]["final"]["bytesRead"] - m["tls"][stage]["bytesRead"],
                    "bytesWritten": m["tls"]["final"]["bytesWritten"] - m["tls"][stage]["bytesWritten"],
                }
            )
    return {"problems": issues, "intervals": intervals}
