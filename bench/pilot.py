"""Prepare or execute one interleaved S4-09 pilot suite on a reserved Linux host."""

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from statistics import median
from uuid import uuid4

from .manifest import order, validate

ROOT = Path(__file__).resolve().parents[1]
PEER = "cafi-migration-peer:v2"
TAGS = (PEER, "cafi-platform:s4-live", "cafi-custodian:s4-live", "cafi-administrator:s4-live")
GROUPS = {
    f"C{n}": ("X25519" if n < 4 else "X25519MLKEM768", ["ECDSA", "ML_DSA", "DUAL"][(n - 1) % 3])
    for n in range(1, 7)
}


def cli(*args):
    return subprocess.check_output(args, text=True, cwd=ROOT).strip()


def write(path, value):
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write("\n")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def source():
    paths = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT).split(
        b"\0"
    )
    hash_ = sha256()
    for name in sorted(
        n
        for n in paths
        if n
        and n.startswith(
            (
                b"bench/",
                b"c1/",
                b"contracts/",
                b"deploy/",
                b"fixtures/",
                b"scripts/",
                b"services/",
                b"spikes/",
                b"tests/",
            )
        )
    ):
        hash_.update(name + b"\0" + sha256((ROOT / os.fsdecode(name)).read_bytes()).digest())
    return {"revision": cli("git", "rev-parse", "HEAD"), "inputsSHA256": hash_.hexdigest()}


def environment():
    if platform.system() != "Linux":
        raise ValueError("run on the reserved Linux host/VM of the local Docker daemon (netns and TCP_INFO)")
    images = {tag: cli("docker", "image", "inspect", "--format", "{{.Id}}", tag) for tag in TAGS}
    script = (
        "import sys,platform,json,importlib.metadata as md; from tests.contracts.signed_crypto import OpenSSL;"
        "print(json.dumps(dict(python=sys.version, openssl=OpenSSL().version, **{p:md.version(p) "
        "for p in ['h11','lxml','jsonschema','rfc8785']})))"
    )
    libraries = json.loads(
        cli(
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{ROOT}:/work:ro",
            "-w",
            "/work",
            "-e",
            "PYTHONPATH=/work",
            images[PEER],
            "python",
            "-B",
            "-c",
            script,
        )
    )
    cpu_rows = json.loads(cli("env", "LC_ALL=C", "lscpu", "--json"))["lscpu"]
    stable_cpu = {
        r["field"]: r["data"]
        for r in cpu_rows
        if r["field"]
        in {
            "Architecture:",
            "CPU(s):",
            "On-line CPU(s) list:",
            "Vendor ID:",
            "Model name:",
            "Thread(s) per core:",
            "Core(s) per socket:",
            "Socket(s):",
            "CPU max MHz:",
            "CPU min MHz:",
        }
    }
    return {
        "host": platform.node(),
        "os": platform.platform(),
        "runtime": json.dumps(
            {
                "docker": cli("docker", "version", "--format", "{{.Server.Version}}"),
                "compose": cli("docker", "compose", "version", "--short"),
                "engineArchitecture": cli("docker", "info", "--format", "{{.Architecture}}"),
                "memoryBytes": cli("docker", "info", "--format", "{{.MemTotal}}"),
                "engineCPUs": cli("docker", "info", "--format", "{{.NCPU}}"),
                "affinity": sorted(os.sched_getaffinity(0)),
            },
            sort_keys=True,
        ),
        "cpu": json.dumps(stable_cpu, sort_keys=True),
        "images": images,
        "libraries": libraries,
    }


def key_ids(profile, party):
    return [party + s for s in {"ECDSA": ["-ec"], "ML_DSA": ["-ml65"], "DUAL": ["-ec", "-ml65"]}[profile]]


def financial_keys(cell, rotate):
    parties = {
        "platform": ("GESTORA-ALFA", "PLATFORM"),
        "custodian": ("PLATFORM", "CUSTODIANTE-GAMA"),
        "administrator": ("PLATFORM", "ADMINISTRADOR-DELTA"),
    }
    return [
        kid
        for link, ends in parties.items()
        for sender in ends
        for kid in key_ids(
            "ECDSA" if link == "administrator" else GROUPS[cell][1], f"{sender}-{link}-{2 if rotate else 1}"
        )
    ]


def scenarios(env, revision, seed, runs, *, netem_20_ms=10, netem_80_ms=40):
    template = json.loads((ROOT / "bench/example-manifest.json").read_bytes())

    # The two formats use identical business data. Each independent repetition
    # recreates both peers and their credentials; seeds keep payloads comparable.
    def make(kind, cell="C1", protocol="REST", conn="new", rtt=0, clients=1, op="BENCH_ECHO"):
        import copy

        m = copy.deepcopy(template)
        group, profile = GROUPS[cell]
        m.update(
            environment=env,
            revision=revision,
            seed=seed,
            runId=f"{kind}-{cell}-{protocol}-{conn}-{rtt}-{clients}-{op}",
            scenario={"kind": kind, "cell": cell, "protocol": protocol, "connection": conn, "operation": op},
        )
        m["sampling"].update(
            independentRuns=runs,
            interleaveSeed=seed + 1,
            primitiveSamples=100,
            tlsConnections=24,
            flowCycles=24,
            warmupPrimitiveIterations=100,
            warmupPrimitiveSeconds=1,
            warmupTlsConnections=4,
            warmupFlowCycles=4,
        )
        m["security"].update(
            profile=profile,
            tlsGroup=group,
            binding="wsse" if protocol == "SOAP" else "jws",
            keyIds=[kid for side in ("client", "server") for kid in key_ids(profile, side)],
        )
        delay_ms = {0: 0, 20: netem_20_ms, 80: netem_80_ms}[rtt]
        m["network"] = {
            "mode": "emulated" if rtt else "loopback",
            "rttMs": rtt,
            "parameters": {"device": "lo", "oneWayMs": delay_ms, "qualificationAttempts": 8} if rtt else {},
        }
        m["load"].update(
            clients=clients,
            ratePerSecond=8,
            durationSeconds=3,
            drainSeconds=10,
            timeoutSeconds=10,
            ramp=[] if kind != "equivalent" else [{"ratePerSecond": 2, "durationSeconds": 1}],
        )
        m["restarts"]["procedure"] = (
            "Fresh generator and peer processes, PKI and TCP sessions per repetition."
        )
        return m

    yield make("primitives", conn="not-applicable", op="KEYGEN_SIGN_VERIFY")
    for cell in ("C1", "C4"):
        yield make("tls", cell, op="HANDSHAKE")
    for cell in GROUPS:
        for regime in ("new", "persistent"):
            yield make("equivalent", cell, conn=regime)
            if cell in ("C1", "C4"):
                yield make("equivalent", cell, "SOAP", regime)
    for rtt in (0, 20, 80):
        for clients in (1, 8, 32):
            if rtt or clients != 1:
                for protocol in ("REST", "SOAP"):
                    yield make("equivalent", "C1", protocol, "persistent", rtt, clients)
    for op, target, rotate in (("C1-C4", "C4", False), ("rotate-C1", "C1", True)):
        m = make("migration", target, "both", "persistent", op=op)
        m["security"].update(policyVersion=2, keyIds=financial_keys(target, rotate))
        m["sampling"].update(flowCycles=13, warmupFlowCycles=0)
        m["load"].update(
            ratePerSecond=0.2, durationSeconds=65, clients=8, queueLimit=2, drainSeconds=90, timeoutSeconds=12
        )
        m["transition"] = {
            "fromCell": "C1",
            "toCell": target,
            "activateAfterSeconds": 42.5,
            "acceptPreviousSeconds": 130,
            "drainDeadlineSeconds": 90,
        }
        m["financialClock"] = "2026-11-23 before activation; 2026-11-24 from activation"
        m["restarts"]["procedure"] = (
            "New disposable financial Compose project, database, identities and migration for each repetition."
        )
        yield m


def governors():
    return {
        p.parent.parent.name: p.read_text().strip()
        for p in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor")
    }


def prepare(args):
    env = environment()
    src = source()
    root = args.output.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    hashes = {}
    for m in scenarios(env, src["revision"], args.seed, args.runs,
                       netem_20_ms=args.netem_20_ms, netem_80_ms=args.netem_80_ms):
        validate(m)
        path = root / (m["runId"] + ".json")
        write(path, m)
        hashes[path.name] = digest(path)
    write(
        root / "suite.json",
        dict(
            schema="cafi-pilot-suite/1",
            **src,
            manifests=hashes,
            affinity=args.cpus,
            memory=args.memory,
            frequencyPolicy=args.frequency_policy,
            observedGovernors=governors(),
            stability={"minimumRuns": 3, "maxRelativeMedianDeviation": 0.15, "requireAllValid": True},
            payloadBytes=1024,
            arrivalRate="fixed per phase",
            pilotOnly=True,
        ),
    )
    return 0


def stability(samples, threshold):
    if len(samples) < 3 or any(not row["valid"] for row in samples):
        return {"stable": False, "reason": "invalid or fewer than three independent repetitions"}
    names = set(samples[0]["medianNs"])
    if not names or any(set(row["medianNs"]) != names for row in samples):
        return {"stable": False, "reason": "missing matching observations"}
    deviations = {}
    for name in names:
        values = [row["medianNs"][name] for row in samples]
        center = median(values)
        if center <= 0:
            return {"stable": False, "reason": "nonpositive median"}
        deviations[name] = max(abs(v - center) / center for v in values)
    return {"stable": all(v <= threshold for v in deviations.values()), "relativeMedianDeviation": deviations}


@contextmanager
def worker(m, suite, dest):
    name = "cafi-s409-" + uuid4().hex
    image = m["environment"]["images"][PEER]
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            name,
            "--network",
            "none",
            "--cpuset-cpus",
            suite["affinity"],
            "--memory",
            suite["memory"],
            "-v",
            f"{ROOT}:/work:ro",
            "-v",
            f"{dest}:/result",
            "-w",
            "/work",
            "-e",
            "PYTHONPATH=/work",
            image,
            "sleep",
            "infinity",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    try:
        pid = cli("docker", "inspect", "--format", "{{.State.Pid}}", name)
        netns = ["nsenter", "--target", pid, "--net", "--"]
        if os.readlink("/proc/self/ns/net") == os.readlink(f"/proc/{pid}/ns/net"):
            raise ValueError("require private local network namespace")
        network = m["network"]
        target = network["rttMs"]
        emulated = network["mode"] == "emulated"
        delay_us = int(network["parameters"].get("oneWayMs", 0) * 1000)
        attempts = network["parameters"].get("qualificationAttempts", 1)
        measurements = []
        lower, upper = None, None
        for attempt in range(attempts):
            if emulated:
                cli(*netns, "tc", "qdisc", "replace", "dev", "lo", "root", "netem", "delay", f"{delay_us}us")
            qdisc = json.loads(cli(*netns, "tc", "-j", "-s", "qdisc", "show", "dev", "lo"))
            if any(q["kind"] == "netem" for q in qdisc) != emulated:
                raise ValueError("effective network profile mismatch")
            probe = cli(*netns, "env", "LC_ALL=C", "ping", "-n", "-c", "5", "-i", "0.2", "127.0.0.1")
            rtts = [float(v) for v in re.findall(r"time[=<]([0-9.]+) ms", probe)]
            row = {"oneWayUs": delay_us, "probesMs": rtts, "qdisc": qdisc, "raw": probe}
            measurements.append(row)
            write(dest / f"rtt-attempt-{attempt}.json", row)
            if len(rtts) != 5:
                raise ValueError("missing RTT qualification probes")
            error_ms = target - median(rtts)
            if abs(error_ms) <= max(2, target * 0.1):
                break
            if error_ms > 0:
                lower = delay_us
            else:
                upper = delay_us
            if lower is not None and upper is not None and lower < upper:
                delay_us = (lower + upper) // 2
            else:
                delay_us = max(1, delay_us + round(error_ms * 500))
        else:
            raise ValueError("observed RTT outside declared tolerance")
        write(dest / "qdisc.json", qdisc)
        write(dest / "rtt.json", {"expectedMs": target, "probesMs": rtts, "attempts": measurements})
        yield name
    finally:
        subprocess.run(["docker", "rm", "--force", name], check=True, stdout=subprocess.DEVNULL)


def execute(args):
    from .pilot_financial import run as financial

    source_dir = args.suite.resolve()
    suite = json.loads((source_dir / "suite.json").read_bytes())
    src = source()
    if suite["inputsSHA256"] != src["inputsSHA256"] or (
        suite["revision"] != src["revision"] and not args.replay
    ):
        raise ValueError("source differs from frozen pilot inputs")
    if args.replay:
        subprocess.run(
            ["git", "merge-base", "--is-ancestor", suite["revision"], src["revision"]], cwd=ROOT, check=True
        )
    if governors() != suite["observedGovernors"]:
        raise ValueError("CPU frequency policy differs from frozen host")
    if cli("docker", "ps", "-q"):
        raise ValueError("another container is running on the reserved pilot host")
    env = environment()
    manifests = []
    for filename, sha in suite["manifests"].items():
        path = source_dir / filename
        m = validate(json.loads(path.read_bytes()))
        if digest(path) != sha or m["environment"] != env or m["revision"] != suite["revision"]:
            raise ValueError("manifest, revision or environment changed: " + filename)
        manifests.append(m)
    out = args.output.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    shutil.copytree(source_dir, out / "locked")
    write(out / "executed-source.json", src)
    samples = {m["runId"]: [] for m in manifests}
    schedule = list(order(manifests, manifests[0]["sampling"]["interleaveSeed"]))
    if args.short_replay:
        if not args.replay:
            raise ValueError("short reproduction requires --replay")
        schedule = [(repeat, index) for repeat, index in schedule if repeat == 0]
    write(out / "order.json", [[r, manifests[i]["runId"]] for r, i in schedule])
    for r, i in schedule:
        m = manifests[i]
        dest = out / f"{r:03d}-{m['runId']}"
        dest.mkdir()
        shutil.copyfile(source_dir / (m["runId"] + ".json"), dest / "manifest.json")
        try:
            if m["scenario"]["kind"] == "migration":
                report = financial(m, dest)
                write(dest / "result.json", report)
            else:
                with worker(m, suite, dest) as name:
                    proc = subprocess.run(
                        [
                            "docker",
                            "exec",
                            name,
                            "python",
                            "-B",
                            "-m",
                            "bench.pilot_worker",
                            "/result/manifest.json",
                            "/result",
                        ],
                        check=False,
                        timeout=120
                        + sum(
                            p["durationSeconds"] + m["load"]["drainSeconds"]
                            for p in [*m["load"]["ramp"], m["load"]]
                        )
                        + m["load"]["timeoutSeconds"]
                        * max(m["sampling"]["warmupTlsConnections"], m["sampling"]["warmupFlowCycles"]),
                    )
                report = json.loads((dest / "result.json").read_bytes())
                if proc.returncode != int(not report["valid"]):
                    raise ValueError("worker exit differs from report")
        except Exception as exc:  # noqa: BLE001 -- preserve every failed independent run
            report = {"valid": False, "error": type(exc).__name__, "detail": str(exc)}
            write(dest / "driver-error.json", report)
        samples[m["runId"]].append(report)
        print(f"{r} {m['runId']} valid={report['valid']}", flush=True)
    calibrated = {
        k: stability(v, suite["stability"]["maxRelativeMedianDeviation"]) for k, v in samples.items()
    }
    good = all(r["valid"] for values in samples.values() for r in values)
    write(
        out / "summary.json",
        {
            "valid": good,
            "calibration": calibrated,
            "hashes": {str(p.relative_to(out)): digest(p) for p in sorted(out.rglob("*")) if p.is_file()},
        },
    )
    return int(not good)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="command", required=True)
    prep = cmd.add_parser("prepare")
    prep.add_argument("--output", required=True, type=Path)
    prep.add_argument("--cpus", required=True)
    prep.add_argument("--memory", required=True)
    prep.add_argument("--frequency-policy", required=True)
    prep.add_argument("--seed", type=int, default=409)
    prep.add_argument("--runs", type=int, default=3)
    prep.add_argument("--netem-20-ms", type=int, choices=range(1, 11), default=10)
    prep.add_argument("--netem-80-ms", type=int, choices=range(1, 41), default=40)
    run = cmd.add_parser("run")
    run.add_argument(
        "--replay", action="store_true", help="allow an unchanged source fingerprint on a descendant revision"
    )
    run.add_argument(
        "--short-replay", action="store_true", help="one repetition per frozen scenario for S4-10"
    )
    run.add_argument("--suite", required=True, type=Path)
    run.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(ROOT):
        parser.error("choose a new output directory outside the source checkout")
    if args.command == "prepare" and args.runs < 3:
        parser.error("at least three repetitions for the predeclared stability rule")
    return prepare(args) if args.command == "prepare" else execute(args)


if __name__ == "__main__":
    sys.exit(main())
