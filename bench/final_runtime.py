"""Real short rehearsal on the reviewed Docker Desktop/WSL2 contingency only."""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from time import time_ns
from uuid import uuid4

from . import final_images, final_jsonl, final_profiles, pilot, pilot_financial
from .final_plan import classic_case, dispatch_capture, hex_sha, matrix, profile_case, require, short_job, source
from .final_sources import BYTE_ACTIONS, LINKS, differences, financial_intervals, static_pair
from .final_store import plain, save

BRT = timezone(timedelta(hours=-3))
GIB = 1024**3
PG = "docker.io/library/" + final_images.DB
ROLES = ("platform", "custodian", "administrator", "peer", "db")
CHECKS = ("currentExclusiveAuthorization", "noConcurrentHostOrGuestLoad", "windowsAndWslClocksChecked",
          "windowsAclAndReviewerAccessChecked", "dockerAndSystemStorageMarginChecked")
BYTE_STATUS = {"platform": 201, "custodian": 202, "administrator": 200}
IMAGE_INPUTS = ("c1", "contracts", "deploy", "fixtures", "scripts/verify-migration",
                "scripts/verify-sprint4/policy_lab.py", "scripts/verify-sprint4/matrix_policy.py",
                "services", "spikes", "tests", ".dockerignore")


def call(*argv, timeout=30):
    result = subprocess.run(argv, cwd=pilot.ROOT, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    if result.returncode:
        # Do not propagate arbitrary command arguments, environment or stderr to the private package.
        raise RuntimeError(f"{Path(argv[0]).name} command exit {result.returncode}")
    return result.stdout.strip()


def authorized_window(q, now):
    local = now.astimezone(BRT)
    require(local.year == 2026 and local.month == 12 and local.day in (16, 17)
            and 9 <= local.hour < 18, "outside S5-01 contingency window (16–17 Dec, 09–18 BRT)")
    start, end = [datetime.fromisoformat(q[k]) for k in ("confirmedAt", "exclusiveUntil")]
    close = local.replace(hour=18, minute=0, second=0, microsecond=0)
    require(start.utcoffset() is not None and end.utcoffset() is not None and
            timedelta(0) <= now - start <= timedelta(minutes=10) and
            now + timedelta(minutes=30) <= end <= close,
            "require current explicit authorization (10 min freshness, 30 min remaining within reservation)")


def qualification(path, private, now=None):
    require(path.absolute().resolve() == path.absolute() and path.absolute().is_relative_to(private)
            and plain(path), "qualification must be an unlinked file under the private root")
    raw = path.read_bytes()
    q = json.loads(raw)
    require(set(q) == {"schema", "confirmedAt", "exclusiveUntil", "authorizationRef", "checks", "cpus",
                       "memoryMiBPerContainer", "systemMarginGiB", "imageRevision", "images", "approvalSHA256",
                       "imageReview", "imageReviewSHA256"}
            and q["schema"] == "cafi-s5-02-qualification/2", "invalid qualification schema")
    authorized_window(q, now or datetime.now(UTC))
    require(q["checks"] == dict.fromkeys(CHECKS, True) and all(q["checks"][k] is True for k in CHECKS)
            and re.fullmatch(r"[A-Za-z0-9_-]{5,80}", q["authorizationRef"]), "active gate attestation missing")
    require(isinstance(q["cpus"], list) and q["cpus"] and all(type(n) is int and 0 <= n < 1024 for n in q["cpus"])
            and sorted(set(q["cpus"])) == q["cpus"] and type(q["memoryMiBPerContainer"]) is int and
            256 <= q["memoryMiBPerContainer"] <= 2048 and type(q["systemMarginGiB"]) is int and
            q["systemMarginGiB"] >= 5, "invalid reserved CPU, memory or storage margin")
    require(hex_sha(q["imageRevision"], 40) and set(q["images"]) == set(ROLES) and
            all(isinstance(i, str) and i.startswith("sha256:") and hex_sha(i[7:]) for i in q["images"].values())
            and hex_sha(q["approvalSHA256"]), "invalid image identity or missing S5-01 review SHA-256")
    evidence = private / "S5-01/evidencias"
    approved = evidence / "S5-01-parecer-2026-12-15.md"
    require(approved.resolve() == approved and plain(approved) and pilot.digest(approved) == q["approvalSHA256"],
            "S5-01 approved local reference differs")
    reservation = evidence / "S5-01-reserva-e-acesso-2026-12-15.md"
    require(reservation.resolve() == reservation and plain(reservation), "untrusted reservation pointer")
    pair = re.findall(r"\| `(cafi-s5-01-preparacao-local-[A-Za-z0-9-]+\.md)` \| `([a-f0-9]{64})` \|",
                      reservation.read_text(encoding="utf-8"))
    require(len(pair) == 1, "missing unique S5-01 image evidence reference")
    prep = evidence / pair[0][0]
    require(prep.resolve() == prep and plain(prep), "untrusted image evidence pointer")
    prep_raw = prep.read_bytes()
    require(sha256(prep_raw).hexdigest() == pair[0][1], "S5-01 image evidence SHA-256 differs")
    require(pair[0][1] == final_images.PREP_SHA, "S5-01 preparation pin differs")
    final_images.reviewed_addendum(private, q["imageReview"], q["imageReviewSHA256"], q["approvalSHA256"],
                                    q["imageRevision"], q["images"])
    return q, sha256(raw).hexdigest()


def image_evidence(text, q):
    digest = r"(sha256:[a-f0-9]{64})"
    ids = {}
    for role in ROLES[:-1]:
        values = re.findall(rf"^\| `{role}` \| `{digest}` \|", text, re.M)
        require(len(values) == 1, f"{role}: missing unique reviewed image evidence")
        ids[role] = values[0]
    db_ids = re.findall(rf"`\.Id={digest}`", text)
    heads = re.findall(r"Head `([a-f0-9]{40})`", text)
    require(len(db_ids) == 1 and heads == [q["imageRevision"]], "PostgreSQL or image revision evidence differs")
    ids["db"] = db_ids[0]
    require(ids == q["images"], "qualifier images differ from IDs recorded by S5-01")


def clean_engine():
    require(not call("docker", "ps", "-q"), "another container is running, or prior teardown failed")


def preflight(q, private, src):
    authorized_window(q, datetime.now(UTC))
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and
            "microsoft-standard-wsl2" in platform.release().lower(), "require WSL2 x86_64 on this contingency")
    require(not any(k.startswith(("COMPOSE_", "CAFI_")) and k != "CAFI_PRIVATE_ROOT" or
                    k in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_DEFAULT_PLATFORM") for k in os.environ)
            and not (pilot.ROOT / ".env").exists(), "unexpected inherited Compose/Docker overrides or .env")
    win_home = call("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$env:LOCALAPPDATA")
    require(Path(call("wslpath", "-u", win_home)).resolve() / "CAFI" == private,
            "destination must be the approved Windows LOCALAPPDATA/CAFI, without ACL change")
    space = shutil.disk_usage(private).free
    require(space >= (33 + q["systemMarginGiB"]) * GIB, "insufficient space for evidence + system margin")
    affinity = os.sched_getaffinity(0)
    require(set(q["cpus"]) <= affinity and
            int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]) * 1024
            >= 12 * q["memoryMiBPerContainer"] * 1024**2, "WSL resources below declared reservation")
    begin = time_ns()
    win_clock = int(call("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                         "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()")) * 1_000_000
    require(begin - 2_000_000_000 <= win_clock <= time_ns() + 2_000_000_000, "WSL and Windows clocks diverge")
    require(not call("git", "diff", "--name-only", q["imageRevision"], "--", *IMAGE_INPUTS) and
            not call("git", "ls-files", "--others", "--exclude-standard", "--", *IMAGE_INPUTS),
            "image build/runtime inputs differ from reviewed image revision")
    # Read-only Docker calls; only then execute a networkless, limited readiness probe.
    endpoint = call("docker", "context", "inspect", "--format", '{{.Endpoints.docker.Host}}')
    require(endpoint in ("unix:///var/run/docker.sock", "unix:///run/docker.sock"), "daemon is not the local WSL socket")
    info = json.loads(call("docker", "info", "--format", "{{json .}}"))
    require(info["OSType"] == "linux" and info["Architecture"] in ("x86_64", "amd64") and
            info["OperatingSystem"] == "Docker Desktop", "daemon is not Docker Desktop linux/amd64")
    require(max(q["cpus"]) < info["NCPU"] and info["MemTotal"] >= 12 * q["memoryMiBPerContainer"] * 1024**2,
            "daemon resources below declared reservation")
    clean_engine()
    for role, ident in q["images"].items():
        observed = call("docker", "image", "inspect", "--platform", "linux/amd64",
                        "--format", "{{.Id}} {{.Os}}/{{.Architecture}}",
                        PG if role == "db" else ident)
        require(observed == f"{ident} linux/amd64", f"{role}: approved image ID/platform differs")
    probe = (
        "import json,os,shutil,socket,time; "
        "s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); "
        "c=socket.create_connection(s.getsockname(), timeout=2); p,_=s.accept(); "
        "c.sendall(b'1'); assert p.recv(1)==b'1'; "
        "print(json.dumps(dict(utcNs=time.time_ns(), monotonicNs=time.monotonic_ns(), "
        "affinity=sorted(os.sched_getaffinity(0)), overlayFree=shutil.disk_usage('/').free, "
        "tcpInfoWidth=len(c.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,256)))))"
    )
    limits = docker_limits(q)
    begin = time_ns()
    data = json.loads(call("docker", "run", "--rm", *limits, "--network", "none", "--read-only",
                           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
                           q["images"]["peer"], "python", "-B", "-c", probe))
    require(begin - 2_000_000_000 <= data["utcNs"] <= time_ns() + 2_000_000_000 and data["monotonicNs"] > 0
            and data["tcpInfoWidth"] >= 144 and data["affinity"] == q["cpus"],
            "container clock, loopback, CPU affinity or TCP_INFO gate failed")
    # On Desktop, VHD and Windows may share a physical disk: the host free-space check is also mandatory.
    require(data["overlayFree"] >= q["systemMarginGiB"] * GIB, "insufficient Docker/WSL filesystem margin")
    versions = json.loads(call("docker", "run", "--rm", *limits, "--network", "none", "--read-only",
                               "--cap-drop", "ALL", "--user", "65534:65534",
                               q["images"]["peer"], "python", "-B", "/repo/peer.py", "versions"))
    clean_engine()
    models = sorted({line.partition(":")[2].strip()
                     for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")})
    require(bool(models), "WSL CPU model unavailable")
    return dict(source=src, imageRevision=q["imageRevision"], images=q["images"], platform="WSL2/Docker Desktop",
                docker=info["ServerVersion"], compose=call("docker", "compose", "version", "--short"),
                daemonCPUs=info["NCPU"], daemonMemoryBytes=info["MemTotal"], kernel=platform.release(),
                privateFreeBytes=space, windowsClockNs=win_clock, loopbackProbe=data, independentVersions=versions,
                cpuModels=models, governors=pilot.governors(), systemMarginGiB=q["systemMarginGiB"],
                affinity=q["cpus"], memoryMiBPerContainer=q["memoryMiBPerContainer"], nativeTiming=False)


def docker_limits(q):
    return ["--pull=never", "--platform", "linux/amd64", "--cpuset-cpus", ",".join(map(str, q["cpus"])),
            "--memory", f"{q['memoryMiBPerContainer']}m"]


def pin_gate(gate, q, dest, project):
    gate.project = project
    gate.composed[3] = matrix().db.project(project)
    gate.composed[2:2] = ["--env-file", "/dev/null"]
    cfg = json.loads(gate.compose("--profile", "tools", "config", "--format", "json", capture=True))
    pins = {}
    service_roles = {}
    for name, service in cfg["services"].items():
        image = service["image"]
        role = ("db" if image in (PG, final_images.DB) else "peer" if image == pilot.PEER else
                image.removeprefix("cafi-").split(":")[0])
        require(role in ROLES and not service.get("ports") and not service.get("build")
                and not service.get("privileged"), "unexpected Compose image, exposure or build")
        service_roles[name] = role
        # The multiarch PostgreSQL manifest is resolved through its fully
        # qualified digest; an amd64 image ID alone is not always addressable.
        pins[name] = dict(image=PG if role == "db" else q["images"][role], pull_policy="never",
                          cpuset=",".join(map(str, q["cpus"])), mem_limit=f"{q['memoryMiBPerContainer']}m")
    override = dest / (project + "-compose.json")
    save(override, dict(services=pins))
    gate.composed += ["-f", str(override)]
    return service_roles


def ready(gate, services, q, roles, dest):
    observed = {}
    for name in services:
        container = gate.compose("ps", "-q", name, capture=True).strip()
        img, state, health, cpus, mem, ref, variant, platform = call(
            "docker", "inspect", "--type", "container", "--format",
            "{{.Image}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}"
            "|{{.HostConfig.CpusetCpus}}|{{.HostConfig.Memory}}|{{.Config.Image}}"
            "|{{with .ImageManifestDescriptor}}{{.Digest}}{{end}}"
            "|{{with .ImageManifestDescriptor}}{{with .Platform}}{{.OS}}/{{.Architecture}}{{end}}{{end}}",
            container,
        ).split("|")
        observed[name] = dict(image=img, status=state, health=health or None, cpuset=cpus, memoryBytes=int(mem))
        role = roles[name]
        expected = q["images"][role]
        if role == "db":
            observed[name].update(imageReference=ref, imageManifestDigest=variant or None,
                                  imageManifestPlatform=platform or None)
            # Docker Desktop may report the pinned index in .Image. Only the
            # container's own descriptor proves which manifest it ran.
            image_ok = (ref == PG and img in (expected, PG.rsplit("@", 1)[1])
                        and variant == expected and platform == "linux/amd64")
        else:
            image_ok = img == expected
        save(dest / (gate.project + f"-ready-{name}.json"), observed[name])
        require(image_ok, f"{name}: running image identity differs or is unproven")
        require(state == "running" and
                (name not in (*LINKS, "db") or health == "healthy") and
                cpus == ",".join(map(str, q["cpus"])) and int(mem) == q["memoryMiBPerContainer"] * 1024**2,
                f"{name}: readiness or resource limit differs")
    before = datetime.now(UTC)
    db_time = datetime.fromisoformat(gate.sql("SELECT clock_timestamp()"))
    require(before - timedelta(seconds=2) <= db_time <= datetime.now(UTC) + timedelta(seconds=2),
            "database and WSL clocks diverge before workload")
    save(dest / (gate.project + "-ready.json"), dict(project=gate.project, services=observed, dbUTC=db_time.isoformat()))


def continuity_manifest(draft, job, run_id, images):
    return dict(
        runId=run_id, revision=draft["source"]["revision"], seed=draft["seed"], scenario={"operation": job["id"]},
        load=job["load"], security={"keyIds": pilot.financial_keys(job["target"], job["rotate"])},
        sources={"tcpInfoRequired": True},
        transition=dict(fromCell=job["initial"], toCell=job["target"], activateAfterSeconds=job["activateAfterSeconds"],
                        acceptPreviousSeconds=job["acceptPreviousSeconds"]),
        environment={"images": {f"cafi-{k}:s4-live": images[k] for k in LINKS}},
        restart=job["restart"], warmupFlowCycles=job["warmupFlowCycles"], financialClock=draft["clock"],
    )


def check_offers(trace, manifest, job):
    load = manifest["load"]
    offers = trace["offers"]
    require(trace["runId"] == manifest["runId"] and
            all(row["runId"] == trace["runId"] for row in offers["events"]) and
            (offers["rate"], offers["durationSeconds"], offers["drainSeconds"], offers["seed"],
             offers["initial"], offers["target"], offers["rotate"], offers["requireInflight"], len(offers["events"]))
            == (load["ratePerSecond"], load["durationSeconds"], load["drainSeconds"], manifest["seed"],
                job["initial"], job["target"], job["rotate"], job["activateInFlight"], job["flowCycles"]),
            "continuity trace does not match the scheduled workload")


def continuity(draft, job, q, run_id, dest):
    mtx = matrix()
    # MatrixGate retains controlled readiness, three fresh databases, signed activation and cleanup.
    gate = mtx.MatrixGate(job["id"], False)
    gate.env.update(CAFI_CONNECTION_REGIME="persistent", CAFI_ADMINISTRATOR_IMAGE="cafi-administrator:s4-live")
    roles = pin_gate(gate, q, dest, run_id)

    class Policies(mtx.MatrixPolicies):
        def command(self, *args, **kwargs):
            cmd = super().command(*args, **kwargs)
            cmd[cmd.index("cafi-platform:s4-live")] = q["images"]["platform"]
            return cmd[:2] + ["--pull=never", *docker_limits(q)[3:]] + cmd[2:]

    manifest = continuity_manifest(draft, job, run_id, q["images"])
    save(dest / "workload.json", manifest)
    report = pilot_financial.run(
        manifest, dest, gate=gate, policy_factory=Policies,
        on_ready=lambda g: ready(g, ("db", "runner", "manager", *LINKS, *mtx.WORKERS), q, roles, dest),
        archive=lambda label, value: save(dest / f"{label}.json", value),
    )
    require(report["valid"] and report["counts"]["offered"] == job["flowCycles"], "continuity or source gate failed")
    trace = json.loads((dest / "trace.json").read_bytes())
    check_offers(trace, manifest, job)
    paired = json.loads((dest / "paired-sources.json").read_bytes())
    save(dest / "intervals.json", financial_intervals(trace, paired))
    negative = mtx.counterproof(trace)
    save(dest / "counterproof.json", negative)
    require(negative["result"] == "FAILED", "missing-TLS contraproof did not fail")
    return {"valid": True, "counts": report["counts"], "counterproof": "failed-as-expected"}


def select_byte_exchange(link, operation, listeners, clients):
    status, action = BYTE_STATUS[link], BYTE_ACTIONS[link]
    matching = [r for r in listeners if r.get("action") == action and r.get("operationId") == operation
                and r.get("status") == status]
    require(len(matching) == 1, f"{link}: missing or ambiguous measured listener")
    listener = matching[0]
    matching = [r for r in clients if r.get("metrics") and r.get("operationId") == operation and
                (r.get("service") == "manager" if link == "platform" else
                 r.get("correlationId") == listener["correlationId"] and r.get("status") == status)]
    require(len(matching) == 1, f"{link}: missing or ambiguous measured client")
    client = matching[0]
    require(link == "platform" or client.get("messageId") == listener["messageId"],
            "response identity differs between client and listener")
    return dict(client={"metrics": client["metrics"]}, server={k: listener[k] for k in (
        "metrics", "action", "operationId", "status", "messageId", "correlationId", "requestBytes", "responseBytes",
    )})


def byte_case(base, case, q, run_id, dest):
    name = case["id"]
    listeners = ("platform", "custodian") if case.get("protocol") == "REST" else LINKS
    public_fields = ("metrics", "service", "action", "status", "messageId", "correlationId", "operationId",
                     "requestBytes", "responseBytes", "code", "result")

    def public_row(row):
        return {k: row[k] for k in public_fields if k in row}

    class Observed(base):
        def __init__(self):
            super().__init__(case.get("driverCell", name))
            self.records = []
            self.step = 0
            self.roles = pin_gate(self, q, dest, run_id)

        def checkpoint(self, kind, value):
            self.step += 1
            save(dest / f"{name}-{self.step:03}-{kind}.json", value)

        def snapshot(self, kind, service, text, **fields):
            packet = final_jsonl.parse(text)
            self.checkpoint(kind, dict(runId=run_id, service=service, **fields, **{
                **packet, "rows": [public_row(row) for row in packet["rows"]],
            }))
            return packet

        def compose(self, *args, **kwargs):
            if len(args) == 3 and args[:2] == ("logs", "--no-log-prefix") and args[2] in LINKS:
                text = super().compose(*args, **kwargs)
                packet = self.snapshot("listener", args[2], text)
                require(packet["invalidRows"] == 0, "listener returned malformed observations")
                return text
            if args == ("--profile", "tools", "down", "--volumes"):
                # Flow.run calls this even if create/progress failed before
                # reaching its exercise callback. Capture per listener while
                # Compose files, containers and volumes still exist.
                invalid = False
                already_failed = sys.exc_info()[0] is not None
                try:
                    for link in listeners:
                        try:
                            text = super().compose("logs", "--no-log-prefix", link, capture=True)
                        except Exception as error:
                            self.checkpoint("before-down", {"runId": run_id, "service": link, "error": type(error).__name__})
                            invalid = True
                        else:
                            invalid |= self.snapshot("before-down", link, text)["invalidRows"] > 0
                finally:
                    out = super().compose(*args, **kwargs)
                require(not invalid or already_failed, "listener evidence incomplete or invalid JSONL before teardown")
                return out
            return super().compose(*args, **kwargs)

        def manager(self, *args):
            ready(self, ("db", *listeners), q, self.roles, dest)
            return super().manager(*args)

        def once(self, *args, expected, service="worker"):
            # Keep the existing detached one-shot pattern but checkpoint logs
            # and exit before validating or removing the transient job.
            job = f"{self.project}-job-{uuid4().hex[:8]}"
            self.compose("run", "-d", "-T", "--no-deps", "--name", job, service, "--once", *args, capture=True)
            rc = None
            try:
                try:
                    rc = int(call("docker", "wait", job, timeout=50))
                finally:
                    packet = self.snapshot("worker", service, call("docker", "logs", job, timeout=50), exit=rc)
            finally:
                call("docker", "rm", "-f", job, timeout=50)
            require(rc in expected and packet["invalidRows"] == 0, "one-shot worker failed or returned malformed observations")
            rows = packet["rows"]
            self.records.extend(rows)
            return rows

        def peer(self, service, *args):
            if (service, *args) != ("manager", "manager", "create"):
                value = super().peer(service, *args)
                self.checkpoint("peer", {"runId": run_id, "service": service, "action": args, "witness": value})
                return value
            expr = ("import json,peer; from c1 import metrics; "
                    "print(json.dumps(dict(response=peer.manager('create'), metrics=metrics.take())))")
            data = json.loads(self.compose("run", "--rm", "-T", "--no-deps", service,
                                           "python", "-B", "-c", expr, capture=True))
            self.records.append(dict(service="manager", operationId=data["response"]["operationId"],
                                     metrics=data["metrics"]))
            self.checkpoint("create", {"runId": run_id, **data})
            return data["response"]

    def capture(cell):
        witness = cell.progress()
        require(witness.get("operationId", cell.operation) == cell.operation,
                "financial verifier returned a different operation")
        witness["operationId"] = cell.operation
        if "boletaSHA256" not in witness:
            boleta = json.loads(cell.sql("SELECT boleta FROM operations"))
            witness["boletaSHA256"] = sha256(json.dumps(boleta, sort_keys=True).encode()).hexdigest()
        cell.checkpoint("financial", {"runId": run_id, "witness": witness})
        raw = {}
        for link in case["links"]:
            rows = [json.loads(line) for line in cell.compose(
                "logs", "--no-log-prefix", link, capture=True).splitlines() if line.strip()]
            raw[link] = select_byte_exchange(link, cell.operation, rows, cell.records)
            cell.checkpoint("pair", {"runId": run_id, "link": link, **raw[link]})
        save(dest / (name + "-raw.json"), dict(runId=run_id, case=name, links=raw, witness=witness))
        return replay_case(case, run_id, dest)

    cell = Observed()
    result = []
    cell.run(lambda c: result.append(capture(c)))
    return result[0]


def load_verifier(name, relative):
    from importlib.util import module_from_spec, spec_from_file_location

    spec = spec_from_file_location(name, pilot.ROOT / relative)
    verifier = module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier


def profile_verifier(job):
    case = checked_profile_case(job)
    protocol = case["protocol"].lower()
    verifier = load_verifier(f"cafi_s502_{protocol}", f"scripts/verify-sprint3-{protocol}/verify.py")
    base = verifier.RestCell if protocol == "rest" else verifier.SoapCell
    return base, case


def capture_profile(job, q, run_id, dest, *, capture):
    """Route the planned job to S3 drivers and replay their artifact before accepting it."""
    base, case = profile_verifier(job)
    capture(base, case, q, run_id, dest)
    return replay_profile(job, run_id, dest)


def compatibility_diagnosis(current):
    require(current["result"] == "SETTLED/MATCHED" and hex_sha(current["boletaSHA256"]),
            "classical binding outcome or boleta differs")
    classic = classic_case("v2")
    negative = current["negatives"]
    final_profiles.exact_labels(negative["rest"]["rejected"],
                                final_profiles.creation_controls(classic["links"]["platform"]), "C1 v2 REST request")
    final_profiles.exact_labels(negative["soap"]["rejected"], final_profiles.CLASSIC_SOAP, "C1 v2 SOAP request")
    require(current["independent"] == ["JWCrypto (both REST links)", "SignXML (SOAP read + signed Fault)"],
            "C1 v2 independent response/Fault verification absent")
    return final_profiles.expected_xml_rejection(negative["soap"]["draft"])


def compatibility_versions(versions):
    require((versions.get("jwcrypto"), versions.get("signxml")) == ("1.6.2", "5.3.1"),
            "unexpected independent library versions")


def bytes_compat(job, q, run_id, dest, versions):
    compatibility_versions(versions)
    base = load_verifier("cafi_s502_migration", "scripts/verify-migration/verify.py")
    samples = []
    for case in job["cases"]:
        clean_engine()
        samples.append(byte_case(base.Migration, case, q, f"{run_id}-{case['suffix']}", dest))
    legacy, current = samples
    draft = compatibility_diagnosis(current)
    data = dict(
        valid=True, runId=run_id, step=job["id"],
        measuredScope="C1 ECDSA/X25519, one v1/v2 comparison per financial link",
        bytes=differences(legacy, current), versions=versions,
        changes=dict(rest="v1 paths + JSON envelope → v2 paths + application/jose+json + JWS General JSON",
                     soap="/soap → /v2/soap, urn:cafi:administrator:v1:* → v2:*, WS-Security signature",
                     keyScope="ECDSA held fixed; pinned public signer IDs are recorded per direction",
                     nonMigratedPeer="legacy-on-v2 rejected; no fallback"),
        interoperability=dict(rest="CAFI→JWCrypto and JWCrypto→CAFI for signed query on both REST links",
                              soap="SignXML request and independent verification of SOAP response and Fault",
                              note="C1 only; not a DUAL policy witness"),
        soapPQDiagnosis=draft, officialCellsCompleted=0,
        notCovered=["remaining profile cells", "DUAL incomplete and disjoint TLS group controls",
                    "native operation/primitives/handshake timings"],
    )
    save(dest / "compatibility.json", data)
    return {"valid": True, "scope": data["measuredScope"]}


def replay_continuity(draft, job, run_id, dest, images=None):
    manifest = json.loads((dest / "workload.json").read_bytes())
    images = images if images is not None else {
        link: manifest["environment"]["images"][f"cafi-{link}:s4-live"] for link in LINKS
    }
    require(manifest == continuity_manifest(draft, job, run_id, images), "continuity workload differs from plan")
    trace = json.loads((dest / "trace.json").read_bytes())
    check_offers(trace, manifest, job)
    mtx = matrix()
    check = mtx.reconcile(trace)
    require(check["result"] == "PASSED" and check["skips"] == 0 and
            check == json.loads((dest / "continuity.json").read_bytes()), "financial replay differs")
    negative = mtx.counterproof(trace)
    require(negative == json.loads((dest / "counterproof.json").read_bytes()), "contraproof differs on replay")
    paired = pilot_financial.validate_financial_sources(trace, True)
    require(financial_intervals(trace, paired) == json.loads((dest / "intervals.json").read_bytes()),
            "bilateral sources differ on replay")
    return dict(counts=trace["offers"]["counts"], oracle=check, counterproof=negative)


def replay_case(case, run_id, dest, *, raw_bytes=None):
    raw = json.loads(raw_bytes if raw_bytes is not None else (dest / (case["id"] + "-raw.json")).read_bytes())
    require(raw["runId"] == run_id and raw["case"] == case["id"] and
            set(raw["links"]) == set(case["links"]), "byte capture identity differs")
    witness = raw["witness"]
    result = {}
    for link, expected in case["links"].items():
        pair = raw["links"][link]
        server = pair["server"]
        require(server["action"] == BYTE_ACTIONS[link] and server["operationId"] == witness["operationId"] and
                server["status"] == BYTE_STATUS[link],
                "captured response action, operation or status differs")
        result[link] = static_pair(**pair, expected=expected)
    return dict(witness, samples=result)


def replay_control(job, run_id, dest):
    previous, current = [replay_case(case, f"{run_id}-{case['suffix']}", dest) for case in job["cases"]]
    result = json.loads((dest / "compatibility.json").read_bytes())
    compatibility_versions(result["versions"])
    require(result["runId"] == run_id and result["step"] == job["id"] and
            result["bytes"] == differences(previous, current) and
            result["soapPQDiagnosis"] == compatibility_diagnosis(current),
            "controlled bytes or compatibility witnesses differ on replay")
    return dict(report=result, current=current)


def replay_profile(job, run_id, dest, *, raw_bytes=None):
    case = checked_profile_case(job)
    return final_profiles.profile_witness(case, replay_case(case, run_id, dest, raw_bytes=raw_bytes), run_id)


def checked_profile_case(job):
    protocol, cell = job["protocol"], job["cell"]
    require(protocol == "REST" or (protocol == "SOAP" and cell in ("C1", "C4")), "unsupported profile cell")
    expected = profile_case(protocol, cell)
    require(job["case"] == expected and job["id"] == expected["id"], "job does not match its planned profile policy")
    return expected


def execute(draft, q, environment, run_id, dest, stage):
    job = short_job(draft, stage)
    authorized_window(q, datetime.now(UTC))
    clean_engine()
    require(source() == draft["source"], "source changed after prepare")
    try:
        step = {"driver": "continuity" if stage == "continuity" else "control", "job": job}
        return dispatch_capture(draft, step, run_id, dest, {
            "continuity": lambda d, s, rid, target: continuity(d, s["job"], q, rid, target),
            "control": lambda _, s, rid, target: bytes_compat(s["job"], q, rid, target, environment["independentVersions"]),
        })
    finally:
        clean_engine()
        require(source() == draft["source"], "source changed during rehearsal")
