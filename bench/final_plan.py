"""Draft of the ADR 0004 schedule. Preparing it does not qualify or freeze it."""

import json
import math
import re
import sys
from hashlib import sha256

from . import pilot
from .manifest import order

STAGES = ("continuity", "bytes", "echo", "primitives-handshake")
ELIGIBLE = tuple(("REST", c) for c in pilot.GROUPS) + (("SOAP", "C1"), ("SOAP", "C4"))
BLOCKED = {("SOAP", c): pilot.GROUPS[c][1] for c in ("C2", "C3", "C5", "C6")}
SHORT = {"continuity": "binding", "bytes": "C1-v1-v2"}
# Synthetic participants and their classical IDs are provisioned by
# deploy/platform/identity.py and c1/policy.py, not supplied by a peer report.
CLASSIC_SIGNERS = {
    "platform": ("GESTORA-ALFA-0", "PLATFORM-0"),
    "custodian": ("PLATFORM-0", "CUSTODIANTE-GAMA-0"),
    "administrator": ("PLATFORM-0", "ADMINISTRADOR-DELTA-0"),
}
PENDING = [
    "S5-15 completed; S5-02 requires independently reviewed image addendum and qualified rehearsal",
    "Review the short rehearsal, sources, rate, deadlines and final protocol; no freeze in S5-02 draft",
    "Native Linux amd64 timing campaign incomplete; WSL2 is not a qualification for timing",
]


def matrix():
    path = str(pilot.ROOT / "scripts/verify-sprint4")
    if path not in sys.path:
        sys.path.insert(0, path)
    import matrix as verifier

    return verifier


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def wire(data):
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def hex_sha(value, size=64):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{size}}}", value) is not None


def source():
    base = pilot.source()
    extra = (
        ".dockerignore", "fixtures/s3-07.json", "docs/adr/0004-recorte-coleta-final.md",
        "docs/SPRINT-5.md", "README.md", "SPEC.md",
    )
    return {
        **base,
        "otherInputs": {path: pilot.digest(pilot.ROOT / path) for path in extra},
        "dirty": bool(pilot.cli("git", "--no-optional-locks", "status", "--porcelain")),
    }


def classic_case(version):
    return dict(id=f"{version}-classic", suffix=version, links={
        link: dict(binding="legacy" if version == "v1" else "wsse" if link == "administrator" else "jws",
                   profile="ECDSA", tlsGroup="X25519", tlsSuite="TLS_AES_256_GCM_SHA384", policyVersion=1,
                   requestKeyIds=[request], responseKeyIds=[response])
        for link, (request, response) in CLASSIC_SIGNERS.items()
    })


def profile_case(protocol, cell):
    group, profile = pilot.GROUPS[cell]
    chosen = ("platform", "custodian") if protocol == "REST" else ("administrator",)

    def ids(classical):
        return {"ECDSA": [classical], "ML_DSA": [classical.removesuffix("-0") + "-ml65"],
                "DUAL": [classical, classical.removesuffix("-0") + "-ml65"]}[profile]

    return dict(id=f"{protocol}-{cell}", driverCell=cell, protocol=protocol, links={
        link: dict(binding="jws" if protocol == "REST" else "wsse", profile=profile, tlsGroup=group,
                   tlsSuite="TLS_AES_256_GCM_SHA384", policyVersion=1,
                   requestKeyIds=ids(CLASSIC_SIGNERS[link][0]), responseKeyIds=ids(CLASSIC_SIGNERS[link][1]))
        for link in chosen
    })


def campaign_steps(draft):
    """The ordered non-timing portion of ADR 0004; no native work can enter it."""
    def item(stage, repeat, job, driver):
        return dict(stage=stage, repeat=repeat, cell=job["id"], driver=driver, job=job)

    continuity = draft["series"]["continuity"]
    transitions = {row["id"]: row for row in continuity["cells"]}
    result = [item("continuity", number, transitions[cell], "continuity")
              for number, cell in continuity["order"]]
    series = draft["series"]["bytes"]
    profiles = {row["id"]: row for row in series["cells"]}
    for number, cell in series["order"]:
        job = series["bindingControl"] if cell == SHORT["bytes"] else profiles[cell]
        driver = ("control" if cell == SHORT["bytes"] else
                  "reference" if job["execution"] == "reuse-C1-control-v2" else "profile")
        result.append(item("bytes", number, job, driver))
    result.extend(item("bytes", 0, cell, "blocked") for cell in series["blocked"])
    return result


def dispatch_capture(draft, step, run_id, dest, drivers):
    driver = step["driver"]
    require(driver in ("continuity", "control", "profile") and driver in drivers,
            "scheduled step has no permitted capture driver")
    return drivers[driver](draft, step, run_id, dest)


def short_job(draft, stage):
    """Select the exact scheduled slice collect and analyze both support today."""
    require(stage in SHORT, "stage is plan-only; no execution in the short rehearsal")
    series = draft["series"][stage]
    step = SHORT[stage]
    if stage == "bytes":
        require(series["order"][0] == [0, step] and series["bindingControl"]["id"] == step,
                "classical binding control must precede profile comparisons")
        control = series["bindingControl"]
        require([case["suffix"] for case in control["cases"]] == ["v1", "v2"], "control must run v1 before v2")
        return control
    require([0, step] in series["order"], "binding continuity missing from schedule")
    return next(row for row in series["cells"] if row["id"] == step)


def make(src, seed, order_seed, rate, timeout, drain):
    require(set(src) == {"revision", "inputsSHA256", "otherInputs", "dirty"} and
            hex_sha(src["revision"], 40) and hex_sha(src["inputsSHA256"]) and
            type(src["dirty"]) is bool and isinstance(src["otherInputs"], dict) and
            all(hex_sha(x) for x in src["otherInputs"].values()), "invalid source identity")
    require(all(type(s) is int and 0 <= s < 2**31 for s in (seed, order_seed)) and seed != order_seed,
            "use separate 31-bit scenario and order seeds")
    require(all(type(v) in (int, float) and math.isfinite(v) and v > 0 for v in (rate, timeout, drain))
            and rate <= 10**9 and drain >= timeout, "require 0 < rate <= 10^9, timeout > 0 and drain >= timeout")

    def workload(samples, r=rate, t=timeout, d=drain, clients=1, queue=2):
        duration = samples / r
        require(math.isfinite(duration) and int(r * duration) == samples,
                "rate does not produce the exact slot count with bench.load")
        return dict(ratePerSecond=r, durationSeconds=duration, timeoutSeconds=t, drainSeconds=d,
                    clients=clients, queueLimit=queue, ramp=[])

    def jobs(rows, repeats):
        entries = [dict(id=label, **item) for label, item in rows]
        shuffle = [{"sampling": {"independentRuns": repeats}} for _ in entries]
        return dict(repetitions=repeats, cells=entries,
                    order=[[n, entries[i]["id"]] for n, i in order(shuffle, order_seed)])

    continuity = jobs([
        (name, dict(initial=initial, target=target, rotate=rotate, flowCycles=13, warmupFlowCycles=0,
                    load=workload(13, .2, 12, 90, clients=2), activateAfterSeconds=42.5,
                    acceptPreviousSeconds=130, activateInFlight=True, connection="persistent",
                    restart="fresh Compose project, databases, policy, identities and generator"))
        for name, (initial, target, rotate) in matrix().CASES.items()
    ], 5)
    continuity.update(parameters="fixed-continuity", runnableShort=["binding"])
    byte_cells = jobs([
        (f"{proto}-{cell}", dict(protocol=proto, cell=cell, exchanges=1, baseline=f"{proto}-C1",
                                  case=profile_case(proto, cell),
                                  execution="reuse-C1-control-v2" if cell == "C1" else "plan-only",
                                  restart="fresh pair and generator"))
        for proto, cell in ELIGIBLE
    ], 1)
    # Neither protocol's C1 v2 observation is a new sample after the control.
    # Within the remaining comparisons preserve the seeded relative order.
    profile_order = [row for row in byte_cells["order"] if row[1] not in ("REST-C1", "SOAP-C1")]
    byte_cells["order"] = [[0, SHORT["bytes"]], [0, "REST-C1"], [0, "SOAP-C1"], *profile_order]
    byte_cells.update(
        blocked=[dict(id=f"{p}-{c}", protocol=p, cell=c, profile=profile, measured=False, imputed=False,
                      diagnosis="verify pinned SignXML and connector rejection of draft ML-DSA URI")
                 for (p, c), profile in BLOCKED.items()],
        bindingControl=dict(id=SHORT["bytes"], cell="C1", sameBoleta=True, sameLinkAndAction=True,
                            cases=[classic_case("v1"), classic_case("v2")]),
        runnableShort=[SHORT["bytes"]],
        compatibility=["contract", "independent interoperability", "blocks", "transition friction"],
    )
    echo = jobs([
        (f"{proto}-{cell}-{conn}", dict(protocol=proto, cell=cell, connection=conn, operation="BENCH_ECHO",
                                       flowCycles=1000, warmupFlowCycles=100, payloadBytes=1024,
                                       load=workload(1000), restart="fresh generator, peers, PKI and sockets"))
        for proto, cell in ELIGIBLE for conn in ("new", "persistent")
    ], 10)
    last = jobs([
        ("primitives", dict(primitiveSamples=1000, algorithms=["ECDSA-P256-SHA256", "ML-DSA-65"],
                            operations=["keygen", "sign", "verify"], serialization=False,
                            warmupIterations=100, warmupSeconds=1, restart="fresh process")),
        *((f"handshake-{c}", dict(cell=c, group=pilot.GROUPS[c][0], connection="new", resumption=False,
                                  tlsConnections=200, warmupTlsConnections=4, load=workload(200),
                                  restart="fresh generator, peers, PKI and sockets")) for c in ("C1", "C4")),
    ], 10)
    for series in (echo, last):
        series.update(execution="plan-only", environment="native-linux-amd64-required",
                      parameters="unverified-candidates", runnableShort=[])
    return {
        "schema": "cafi-s5-draft/4", "frozen": False, "officialExecution": False,
        "source": src, "seed": seed, "orderSeed": order_seed, "pending": PENDING.copy(),
        "draftSettings": {"rate": rate, "timeout": timeout, "drain": drain},
        "draftSettingsStatus": "native-load-candidates-not-calibrated",
        "seriesOrder": list(STAGES), "timingNetwork": {"mode": "loopback", "rttMs": 0, "clients": 1},
        "clock": "2026-11-23 before activation; 2026-11-24 from activation",
        "reviewRequiredBetweenSeries": True, "short": dict(SHORT),
        "series": dict(zip(STAGES, (continuity, byte_cells, echo, last), strict=True)),
    }


def validate(data):
    """Reject even coherent mutations of the ADR selection, order and workload."""
    try:
        expected = make(data["source"], data["seed"], data["orderSeed"], **data["draftSettings"])
        require(wire(data) == wire(expected), "plan diverges from the unfrozen ADR 0004 draft")
    except (KeyError, TypeError, OverflowError) as error:
        raise ValueError("invalid draft parameters") from error
    return data


def read(path, digest):
    raw = path.read_bytes()
    require(hex_sha(digest) and sha256(raw).hexdigest() == digest, "draft SHA-256 differs")
    data = validate(json.loads(raw))
    require(raw == wire(data), "draft must be canonical JSON from prepare")
    return data
