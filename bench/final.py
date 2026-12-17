"""Prepare, collect a nonofficial short rehearsal, and replay its private evidence."""

import argparse
import json
import os
import signal
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from multiprocessing import get_context
from pathlib import Path
from traceback import extract_tb

from . import final_campaign, final_plan as plan, final_runtime as runtime, pilot
from .final_store import Store, offline_output, plain, private_path, save, writer_lock


def private_root(path):
    root = path.resolve(strict=True)
    plan.require(path.absolute() == root and root.name == "CAFI" and root.is_dir() and plain(root)
                 and not root.is_relative_to(pilot.ROOT.resolve()), "use the existing private CAFI root")
    if os.name == "nt":
        plan.require(root == Path(os.environ["LOCALAPPDATA"]).resolve() / "CAFI",
                     "private root must be LOCALAPPDATA/CAFI")
    return root


def private_file(path, root):
    return private_path(path, root)


def diagnostic(error):
    frame = extract_tb(error.__traceback__)[-1]
    detail = {"type": type(error).__name__, "location": f"{Path(frame.filename).name}:{frame.name}:{frame.lineno}"}
    if (Path(frame.filename).name == "final_runtime.py" and isinstance(error, (ValueError, RuntimeError)) or
            Path(frame.filename).name == "final_plan.py" and isinstance(error, ValueError)):
        detail["diagnostic"] = str(error)
    if isinstance(error, KeyboardInterrupt):
        detail["diagnostic"] = "operator interrupted; verify teardown before explicitly retrying"
    return detail


def analyze(store, data):
    rows, last = store.history()
    report = dict(schema="cafi-s5-short-analysis/2", official=False, draftSHA256=store.sha,
                  order=list(plan.SHORT), adrOrder=plan.STAGES, attempts=[], continuity=None, bytes=None,
                  nativeTiming="incomplete", officialCampaign="not started")
    for m, result, sha in rows:
        run_id = m["runId"]
        report["attempts"].append(dict(runId=run_id, stage=m["stage"], status=result["status"],
                                       terminalSHA256=sha, retryOf=m["retryOf"], report=result.get("report")))
        if result["status"] != "passed":
            continue
        job = plan.short_job(data, m["stage"])
        plan.require(m["context"]["job"] == job, "attempt job differs from the prepared schedule")
        dest = store.root / run_id
        if m["stage"] == "continuity":
            replay = runtime.replay_continuity(data, job, run_id, dest, m["context"]["expectedImages"])
            report["continuity"] = dict(runId=run_id, terminalSHA256=sha, **replay)
        else:
            result = runtime.replay_control(job, run_id, dest)["report"]
            report["bytes"] = dict(terminalSHA256=sha, afterContinuity=m["after"], **result)
    complete = all(stage in last and last[stage][1]["status"] == "passed" for stage in plan.SHORT)
    report["shortComplete"] = complete
    return report


def bounded_work(data, q, environment, run_id, dest, stage):
    """Bound the whole stage (including legacy verifiers whose DB CLI is unbounded)."""
    ctx = get_context("fork")  # preflight requires Linux WSL2 before reaching this function
    read_end, write_end = ctx.Pipe(duplex=False)
    remaining = (datetime.fromisoformat(q["exclusiveUntil"]) - datetime.now(UTC)).total_seconds()
    plan.require(remaining >= 30 * 60, "not enough exclusive window remains before workload")

    def work():
        read_end.close()
        os.setsid()
        write_end.send(("ready", None))
        try:
            result = runtime.execute(data, q, environment, run_id, dest, stage)
            plan.require(result["valid"] is True, "invalid short rehearsal")
            write_end.send(("passed", result))
        except Exception as error:
            write_end.send(("failed", diagnostic(error)))
        finally:
            write_end.close()

    process = ctx.Process(target=work)
    process.start()
    write_end.close()
    isolated = False
    try:
        plan.require(read_end.poll(5) and read_end.recv() == ("ready", None), "failed to isolate stage process")
        isolated = True
        plan.require(read_end.poll(min(20 * 60, remaining - 5 * 60)),
                     "stage watchdog expired; verify Compose teardown before retry")
        status, report = read_end.recv()
        process.join(5)
        plan.require(process.exitcode == 0, "stage supervisor did not exit cleanly")
        return status, report
    finally:
        if process.is_alive():
            if isolated:
                # Only terminate descendants of this stage, never other workloads.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                process.kill()
            process.join(5)
        read_end.close()


def collect(args, data, store):
    # First validate the current human authorization. No Docker even if all the
    # draft inputs are valid but the reservation is not open.
    q, qualification_sha = runtime.qualification(args.qualification, store.private)
    plan.require(plan.source() == data["source"], "source differs from the prepared rehearsal")
    job = plan.short_job(data, args.stage)
    with store.writer():
        run_id, dest = store.begin(args.stage, retry=args.retry, accepted=args.accept_continuity, context={
            "source": data["source"], "qualificationSHA256": qualification_sha,
            "approvalSHA256": q["approvalSHA256"], "authorizationRef": q["authorizationRef"],
            "imageReviewSHA256": q["imageReviewSHA256"],
            "confirmedAt": q["confirmedAt"], "exclusiveUntil": q["exclusiveUntil"],
            "checks": q["checks"], "expectedImages": q["images"], "imageRevision": q["imageRevision"],
            "cpuReservation": q["cpus"], "memoryMiBPerContainer": q["memoryMiBPerContainer"],
            "systemMarginGiB": q["systemMarginGiB"],
            "job": job,
        })
        print(f"started {run_id} {dest}", flush=True)
        try:
            environment = runtime.preflight(q, store.private, data["source"])
            save(dest / "environment.json", environment)
            status, report = bounded_work(data, q, environment, run_id, dest, args.stage)
        except (Exception, KeyboardInterrupt) as error:  # keep failed attempts and their sanitized artifacts
            report = diagnostic(error)
            status = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
        sha = store.seal(run_id, status, report)
        print(json.dumps(dict(runId=run_id, status=status, terminalSHA256=sha, report=report), ensure_ascii=False))
        return int(status != "passed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prep = sub.add_parser("prepare", help="offline unfrozen draft; no Docker")
    prep.add_argument("--output", type=Path, required=True)
    prep.add_argument("--seed", type=int, required=True)
    prep.add_argument("--order-seed", type=int, required=True)
    prep.add_argument("--rate", type=float, required=True)
    prep.add_argument("--timeout", type=float, required=True)
    prep.add_argument("--drain", type=float, required=True)
    check = sub.add_parser("validate-final", help="offline validation of the ADR schedule, not a freeze")
    check.add_argument("--private-root", type=Path, required=True)
    check.add_argument("--draft", type=Path, required=True)
    check.add_argument("--draft-sha256", required=True)
    profile = sub.add_parser("verify-profile", help="offline replay of one existing profile capture; never starts I/O")
    profile.add_argument("--private-root", type=Path, required=True)
    profile.add_argument("--draft", type=Path, required=True)
    profile.add_argument("--draft-sha256", required=True)
    profile.add_argument("--cell", choices=[f"{proto}-{cell}" for proto, cell in plan.ELIGIBLE], required=True)
    profile.add_argument("--capture", type=Path, required=True)
    profile.add_argument("--capture-sha256", required=True)
    profile.add_argument("--run-id", required=True)
    for command in ("collect", "analyze", "recover", "interrupt"):
        p = sub.add_parser(command)
        p.add_argument("--private-root", type=Path, required=True)
        p.add_argument("--draft", type=Path, required=True)
        p.add_argument("--draft-sha256", required=True)
        p.add_argument("--campaign", type=Path, required=True)
        if command != "collect":
            p.add_argument("--model", action="store_true", help="read an offline model checkpoint, not a live rehearsal")
        if command == "collect":
            p.add_argument("--mode", choices=("short", "final"), required=True)
            p.add_argument("--stage", choices=plan.STAGES, required=True)
            p.add_argument("--qualification", type=Path)
            p.add_argument("--retry")
            p.add_argument("--accept-continuity", metavar="TERMINAL_SHA256")
        elif command in ("recover", "interrupt"):
            p.add_argument("--run-id", required=True)
            if command == "recover":
                p.add_argument("--terminal-sha256", required=True)
            else:
                p.add_argument("--attest-stopped", action="store_true", required=True)
        else:
            p.add_argument("--output", type=Path, required=True)
    prep.add_argument("--private-root", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        plan.require(__debug__, "verification requires assertions enabled")
        if args.command == "collect":
            plan.require(args.mode != "final",
                         "official collection blocked: protocol not frozen; independent image review and rehearsal pending")
            plan.require(args.stage in plan.SHORT and args.qualification is not None,
                         "short rehearsal requires continuity or bytes and current qualification")
        private = private_root(args.private_root)
        if args.command == "prepare":
            with writer_lock(private):
                out = offline_output(args.output, private)
                data = plan.make(plan.source(), args.seed, args.order_seed, args.rate, args.timeout, args.drain)
                save(out, data)
            print(json.dumps(dict(path=str(out), draftSHA256=pilot.digest(out), frozen=False, official=False)))
            return 0

        data = plan.read(private_file(args.draft, private), args.draft_sha256)
        if args.command == "verify-profile":
            raw = private_file(args.capture, private).read_bytes()
            plan.require(sha256(raw).hexdigest() == args.capture_sha256, "profile capture SHA-256 differs")
            job = next(row for row in data["series"]["bytes"]["cells"] if row["id"] == args.cell)
            result = runtime.replay_profile(job, args.run_id, None, raw_bytes=raw)
            print(json.dumps(dict(valid=True, official=False, cell=job["id"], runId=args.run_id,
                                  captureSHA256=args.capture_sha256, links=list(result["samples"]),
                                  qualification="offline-replay-not-capture-authentication")))
            return 0
        if args.command == "validate-final":
            print(json.dumps(dict(order=plan.STAGES, officialExecution=False, frozen=False,
                                  scheduleSteps={k: len(v["order"]) for k, v in data["series"].items()},
                                  byteOrder=data["series"]["bytes"]["order"],
                                  eligibleByteCells=len(data["series"]["bytes"]["cells"]),
                                  short={k: plan.short_job(data, k)["id"] for k in plan.SHORT},
                                  nativeExecution="plan-only",
                                  blockedCells=len(data["series"]["bytes"]["blocked"]),
                                  pending=data["pending"]), ensure_ascii=False))
            return 0
        modeled = getattr(args, "model", False)
        store = (final_campaign.model(data, private, args.campaign, args.draft_sha256) if modeled else
                 Store(args.campaign, args.draft_sha256, private))
        if args.command == "collect":
            return collect(args, data, store)
        plan.require(store.root.is_dir(), "campaign not found")
        store.init(create=False)
        if args.command == "analyze":
            with writer_lock(private):
                out = offline_output(args.output, private)
                report = final_campaign.analyze(store, data) if modeled else analyze(store, data)
                save(out, report)
            status_key = "nonTimingScheduleComplete" if modeled else "shortComplete"
            print(json.dumps(dict(path=str(out), sha256=pilot.digest(out), **{status_key: report[status_key]})))
            return int(not report[status_key])
        if args.command == "recover":
            manifest, terminal, sha = store.read(args.run_id, args.terminal_sha256)
            print(json.dumps(dict(directory=str(store.root / args.run_id), terminalSHA256=sha,
                                  manifest=manifest, terminal=terminal), ensure_ascii=False))
            return 0
        with store.writer():
            store.history()
            sha = store.seal(args.run_id, "interrupted", {"operatorConfirmedStopped": args.attest_stopped})
        print(json.dumps(dict(runId=args.run_id, status="interrupted", terminalSHA256=sha)))
        return 0
    except (ValueError, OSError, KeyError, TypeError, IndexError, AttributeError, subprocess.SubprocessError) as error:
        print(f"blocked: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
