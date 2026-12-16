"""Offline-testable ADR scheduling, collection transactions and non-timing replay.

There is no executable campaign entrypoint in this unfrozen revision. Only the
short runner is exposed to real I/O; tests inject captures at the same boundary.
"""

import json

from . import final_runtime as runtime
from .final_plan import campaign_steps, dispatch_capture, require, validate
from .final_store import Store, save


def model(draft, private, directory, draft_sha):
    return Store(directory, draft_sha, private, schedule=campaign_steps(validate(draft)))


def project_approved_cell(protocol, control):
    links = ("platform", "custodian") if protocol == "REST" else ("administrator",)
    return {"boletaSHA256": control["current"]["boletaSHA256"],
            "samples": {link: control["current"]["samples"][link] for link in links},
            "source": "C1-v1-v2/v2", "measuredAgain": False}


def profile_delta(row, reference):
    require(row["boletaSHA256"] == reference["boletaSHA256"] and
            set(row["samples"]) == set(reference["samples"]), "profile and C1 baseline differ in boleta or link")
    result = {}
    for link, current in row["samples"].items():
        c1 = reference["samples"][link]
        require(current["action"] == c1["action"] and current["binding"] == c1["binding"],
                "profile and C1 baseline differ in action or binding")
        result[link] = dict(action=current["action"], referenceGroup=c1["tlsGroup"], tlsGroup=current["tlsGroup"],
                            referenceSignature=c1["signature"], signature=current["signature"],
                            httpBodyDeltaBytes={k: current["client"][k] - c1["client"][k]
                                                for k in ("bodySent", "bodyReceived")},
                            tlsIntervalDeltaBytes={k: current["client"]["tlsBytes"][k] - c1["client"]["tlsBytes"][k]
                                                   for k in ("written", "read")})
    return result


def replay_real(draft, step, run_id, dest):
    """Reuse the financial/paired-source oracles; never open services."""
    driver, job = step["driver"], step["job"]
    if driver == "continuity":
        return runtime.replay_continuity(draft, job, run_id, dest)
    if driver == "control":
        return runtime.replay_control(job, run_id, dest)
    if driver == "profile":
        return runtime.replay_profile(job, run_id, dest)
    raise ValueError("derived steps have no raw capture")


def derive(draft, step, run_id, dest, prior, replay):
    driver, job = step["driver"], step["job"]
    if driver == "continuity":
        result = replay(draft, step, run_id, dest)
        require(result["counts"]["offered"] == result["counts"]["completed"] == job["flowCycles"] and
                result["oracle"]["result"] == "PASSED" and result["oracle"]["skips"] == 0 and
                result["counterproof"]["result"] == "FAILED", "nominal continuity or contraproof invalid")
        return result
    if driver == "control":
        return replay(draft, step, run_id, dest)
    control = prior["C1-v1-v2"]
    if driver == "reference":
        return project_approved_cell(job["protocol"], control)
    if driver == "profile":
        row = replay(draft, step, run_id, dest)
        return {"capture": row, "baseline": job["baseline"],
                "deltas": profile_delta(row, prior[job["baseline"]])}
    require(driver == "blocked", "not a non-timing ADR step")
    c1 = control["report"]["soapPQDiagnosis"]
    c4 = prior["SOAP-C4"]["capture"]["draft"]
    require((c1["uri"], c1["signxml"], c1["connector"]) == (c4["uri"], c4["signxml"], c4["connector"]) and
            (c1["signxml"], c1["connector"], control["report"]["versions"]["signxml"])
            == ("URI not recognized", "unsupported", "5.3.1"), "pinned SOAP block not witnessed at C1 and C4")
    return dict(cell=job["cell"], profile=job["profile"], status="compatibility-blocked",
                measured=False, imputed=False, fallback=False, diagnosis=c1, witnessedBy=["C1-v1-v2", "SOAP-C4"])


def previous_results(store, passed):
    return {m["cell"]: json.loads((store.root / m["runId"] / "derived.json").read_bytes())
            for m, _, _ in passed.values() if m["stage"] == "bytes"}


def run_next(store, draft, drivers, *, replay=replay_real, retry=None, accepted=None):
    """One transaction with injected I/O. Model artifacts cannot enter short/official stores."""
    require(store.schedule == campaign_steps(validate(draft)), "model schedule differs from draft")
    with store.writer():
        _, passed = store.history()
        run_id, dest = store.begin_model(retry=retry, accepted=accepted)
        step = store.schedule[len(passed)]
        save(dest / "scheduled.json", step)
        try:
            if step["driver"] in ("continuity", "control", "profile"):
                dispatch_capture(draft, step, run_id, dest, drivers)
            row = derive(draft, step, run_id, dest, previous_results(store, passed), replay)
            save(dest / "derived.json", row)
        except (Exception, KeyboardInterrupt) as error:
            status = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
            terminal = store.seal(run_id, status, {"diagnostic": type(error).__name__})
            return dict(runId=run_id, status=status, terminalSHA256=terminal)
        terminal = store.seal(run_id, "passed", {"modelOnly": True})
        return dict(runId=run_id, status="passed", terminalSHA256=terminal)


def analyze(store, draft, *, replay=replay_real):
    require(store.schedule == campaign_steps(validate(draft)), "model schedule differs from draft")
    rows, passed = store.history()
    prior, continuity, profile, blocked, attempts = {}, [], [], [], []
    for m, terminal, digest in rows:
        run_id = m["runId"]
        attempts.append(dict(step=m["step"], runId=run_id, status=terminal["status"],
                             retryOf=m["retryOf"], terminalSHA256=digest))
        if terminal["status"] != "passed":
            continue
        dest = store.root / run_id
        step = store.schedule[m["step"]]
        require(step == json.loads((dest / "scheduled.json").read_bytes()), "scheduled artifact differs")
        row = derive(draft, step, run_id, dest, prior, replay)
        require(row == json.loads((dest / "derived.json").read_bytes()), "derived witness differs on replay")
        identity = dict(runId=run_id, terminalSHA256=digest)
        if step["stage"] == "continuity":
            continuity.append(dict(**identity, cell=m["cell"], repeat=m["repeat"], **row))
        else:
            prior[m["cell"]] = row
            if step["driver"] in ("reference", "profile"):
                profile.append(dict(**identity, configuration=m["cell"], **row))
            elif step["driver"] == "blocked":
                blocked.append(dict(**identity, **row))
    return dict(schema="cafi-s5-offline-model-analysis/1", official=False, modelOnly=True, attempts=attempts,
                continuity=continuity, continuityGateSHA256=store.continuity_gate(passed),
                orders=sum(row["counts"]["offered"] for row in continuity),
                control=prior.get("C1-v1-v2"), profiles=profile, blocked=blocked,
                nonTimingScheduleComplete=len(passed) == len(store.schedule),
                nativeTiming="incomplete", officialExecution=False)
