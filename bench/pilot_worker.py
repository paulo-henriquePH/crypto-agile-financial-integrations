"""Collect one non-financial pilot repetition in its own Linux container."""

import argparse
import json
from hashlib import sha256
from pathlib import Path
from statistics import median
from time import monotonic

from c1 import metrics
from c1.provision import provision
from spikes.tls.certificates import lab_certificates

from . import adapters, load
from .echo import verify_controls
from .echo_transport import transport
from .manifest import validate
from .pilot_sources import pair


def write(path, value):
    with path.open("x", encoding="utf8") as output:
        json.dump(value, output, ensure_ascii=False)
        output.write("\n")


def primitive_run(sampling, dest):
    warm_count = 0
    start = monotonic()
    while (
        warm_count < sampling["warmupPrimitiveIterations"]
        or monotonic() - start < sampling["warmupPrimitiveSeconds"]
    ):
        batch = min(100, max(1, sampling["warmupPrimitiveIterations"] - warm_count))
        metrics.primitives(batch)
        warm_count += batch
    warm = monotonic() - start
    result = metrics.primitives(sampling["primitiveSamples"])
    widths = {"ECDSA-P256-SHA256": (91, 65, [64]), "ML-DSA-65": (1974, 1952, [3309])}
    for alg, (spki, raw, signatures) in widths.items():
        row = result["algorithms"][alg]
        if (row["publicKeySpkiBytes"], row["publicKeyRawBytes"], row["signatureWireBytes"]) != (
            spki,
            raw,
            signatures,
        ) or any(
            len(row[k]) != sampling["primitiveSamples"] or min(row[k]) <= 0
            for k in ("keygenNs", "signNs", "verifyNs")
        ):
            raise ValueError("primitive source mismatch")
    write(dest / "primitives.json", dict(**result, warmupIterations=warm_count, warmupSeconds=warm))
    return {
        "valid": True,
        "medianNs": {
            f"{alg}.{key}": median(row[key])
            for alg, row in result["algorithms"].items()
            for key in ("keygenNs", "signNs", "verifyNs")
        },
    }


def echo_run(m, dest):
    s, cfg = m["sampling"], m["load"]
    tls_only = m["scenario"]["kind"] == "tls"
    warm = s["warmupTlsConnections" if tls_only else "warmupFlowCycles"]
    server = dest / "server.jsonl"
    phases = {}
    rows = []
    with lab_certificates() as pki:
        for party in ("client", "server"):
            provision(pki / party, party, party + "-ec", profile=m["security"]["profile"])
        if not tls_only:
            write(dest / "separate-controls.json", verify_controls(pki, m))
        with transport(pki, m, server) as submit:
            for i in range(warm):
                rows.append(submit(adapters.operation(m["seed"], f"warmup-{i}", 1024), cfg["timeoutSeconds"]))
            write(dest / "warmup.json", rows)
            for n, phase in enumerate([*cfg["ramp"], cfg]):
                seed = m["seed"] + n

                def send(identifier, timeout, phase_seed=seed):
                    item = adapters.operation(phase_seed, int(identifier.rsplit("-", 1)[1]), 1024)
                    return submit(item, timeout)

                series = load.run(
                    run_id=m["runId"],
                    seed=seed,
                    rate=phase["ratePerSecond"],
                    duration=phase["durationSeconds"],
                    clients=cfg["clients"],
                    queue_limit=cfg["queueLimit"],
                    timeout=cfg["timeoutSeconds"],
                    drain=cfg["drainSeconds"],
                    submit=send,
                )
                name = "nominal" if n == len(cfg["ramp"]) else f"ramp-{n}"
                write(dest / f"{name}.json", series)
                phases[name] = series
                rows.extend(e["result"] for e in series["events"] if "result" in e)
                if not load.quiesce(cfg["timeoutSeconds"] + 1):
                    # Keep SSL handles owned by live threads. The supervising container has a deadline.
                    load.quiesce()
                    raise RuntimeError("generator not quiescent")
    observed = [json.loads(line) for line in server.read_text().splitlines()]
    result = pair(rows, observed, m)
    valid = not result["problems"] and all(p["valid"] for p in phases.values())
    write(dest / "pairing.json", result)
    completed = [e["result"]["metrics"] for e in phases["nominal"]["events"] if e["state"] == "completed"]
    return {
        "valid": valid,
        "medianNs": (
            {
                "tls.handshake" if tls_only else "exchange": median(
                    row["timings"]["tls.handshake"]["ns"] if tls_only else row["totalNs"] for row in completed
                )
            }
            if completed
            else {}
        ),
        "sourceProblems": result["problems"],
        "counts": {k: v["counts"] for k, v in phases.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    m = validate(json.loads(args.manifest.read_bytes()))
    output = args.output
    try:
        report = (
            primitive_run(m["sampling"], output)
            if m["scenario"]["kind"] == "primitives"
            else echo_run(m, output)
        )
    except Exception as exc:  # noqa: BLE001 -- retain source and runtime failures
        report = {"valid": False, "error": type(exc).__name__, "detail": str(exc)}
    report["manifestSHA256"] = sha256(args.manifest.read_bytes()).hexdigest()
    write(output / "result.json", report)
    return int(not report["valid"])


if __name__ == "__main__":
    raise SystemExit(main())
