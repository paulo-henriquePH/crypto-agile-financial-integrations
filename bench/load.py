"""Monotonic open-loop scheduler. Slots never shift when a sender runs late.

The driver is injected: integration must provide TLS/authenticated I/O and
verified response; a local fake can only test accounting, not benchmark services.
"""
from collections import deque
from concurrent.futures import ThreadPoolExecutor, wait
from threading import Lock
import time


_run_lock = Lock()
_unfinished = set()


def quiesce(timeout=None):
    """Prove that prior drivers have stopped before starting another run."""
    with _run_lock:
        pending = tuple(future for future in _unfinished if not future.done())
    if pending:
        wait(pending, timeout=timeout)
    with _run_lock:
        _unfinished.difference_update({future for future in _unfinished if future.done()})
        return not _unfinished


def run(*, run_id, seed, rate, duration, clients, queue_limit, timeout, drain,
         submit, clock=time.perf_counter_ns, sleep=time.sleep, on_event=None):
    if rate <= 0 or duration <= 0 or clients <= 0 or queue_limit < 0 or timeout <= 0 or drain < 0:
        raise ValueError("invalid open-loop settings")
    count = int(rate * duration)
    if count < 1:
        raise ValueError("duration offers no slots")
    if not _run_lock.acquire(blocking=False):
        raise RuntimeError("another run is active; independent runs cannot overlap")
    if any(not future.done() for future in _unfinished):
        _run_lock.release()
        raise RuntimeError("prior run not quiescent; stop its drivers before starting another")
    _unfinished.clear()
    try:
        return _run_locked(run_id, seed, rate, duration, clients, queue_limit,
                            timeout, drain, submit, clock, sleep, on_event)
    finally:
        _run_lock.release()


def _run_locked(run_id, seed, rate, duration, clients, queue_limit, timeout, drain,
                 submit, clock, sleep, on_event):
    count = int(rate * duration)
    interval = 1_000_000_000 / rate
    start = clock()
    pending = deque()
    active = {}
    events = []
    max_queue = 0
    finish_limit = start + int((duration + drain) * 1_000_000_000)

    def journal(kind, event):
        if on_event is not None:
            on_event(kind, event.copy())

    def invoke(identifier):
        try:
            value = submit(identifier, timeout)
            return clock(), "completed", value
        except Exception as exc:
            return clock(), "failed", type(exc).__name__

    def reap():
        for future, event in list(active.items()):
            if not future.done():
                continue
            finished, outcome, value = future.result()
            event["finishedNs"] = finished
            event["state"] = outcome if finished <= finish_limit else f"late-{outcome}"
            if outcome == "completed":
                event["result"] = value
            else:
                event["error"] = value
            del active[future]
            journal("settled", event)

    def dispatch():
        while pending and len(active) < clients:
            event = pending.popleft()
            event["sentNs"] = clock()
            event["queueDelayNs"] = event["sentNs"] - event["scheduledNs"]
            event["state"] = "sent"
            journal("dispatch", event)
            try:
                future = pool.submit(invoke, event["id"])
            except Exception as exc:
                event["state"], event["error"] = "generator-failed", type(exc).__name__
                journal("settled", event)
                continue
            active[future] = event

    pool = ThreadPoolExecutor(max_workers=clients)
    try:
        for index in range(count):
            scheduled = start + int(index * interval)
            now = clock()
            if now < scheduled:
                sleep((scheduled - now) / 1_000_000_000)
            now = clock()
            reap()
            dispatch()
            event = {"runId": run_id, "id": f"synthetic-{seed}-{index}", "scheduledNs": scheduled,
                     "arrivalDelayNs": max(0, now - scheduled)}
            events.append(event)
            journal("offered", event)
            if now >= finish_limit or len(active) >= clients and len(pending) >= queue_limit:
                event["state"] = "generator-dropped"
                if now >= finish_limit:
                    event["reason"] = "drain-deadline"
                journal("settled", event)
            else:
                event["state"] = "queued"
                pending.append(event)
                max_queue = max(max_queue, len(pending))
                dispatch()
        while (pending or active) and clock() < finish_limit:
            reap()
            dispatch()
            if pending or active:
                sleep(min(0.001, max(0, (finish_limit - clock()) / 1_000_000_000)))
        reap()  # classify completions by their actual time, not by when the generator observed them
        for event in pending:
            event["state"] = "drain-expired"
            journal("settled", event)
        for event in active.values():
            event["state"] = "unresolved"  # future may complete later; no fabricated outcome
            journal("settled", event)
    finally:
        # A non-cooperative driver cannot be stopped by Python threads. Return a frozen
        # unresolved record at the deadline. Retain active futures as a process-wide
        # quiescence gate: a later run must not overlap their external I/O.
        _unfinished.update(active)
        pool.shutdown(wait=False, cancel_futures=True)
    counts = {state: sum(e["state"] == state for e in events)
              for state in ("completed", "failed", "generator-failed", "generator-dropped",
                            "drain-expired", "unresolved", "late-completed", "late-failed")}
    counts["offered"] = len(events)
    counts["sent"] = sum("sentNs" in e for e in events)
    counts["arrivalLate"] = sum(e["arrivalDelayNs"] > 0 for e in events)
    counts["maxQueueDelayNs"] = max((e["queueDelayNs"] for e in events if "queueDelayNs" in e), default=0)
    counts["maxQueueDepth"] = max_queue
    counts["offeredRatePerSecond"] = count / duration
    counts["sentRatePerSecond"] = counts["sent"] / duration
    counts["firstFailureId"] = next((e["id"] for e in events if e["state"] not in ("completed",)), None)
    return {"counts": counts, "events": events, "valid": not any(
        counts[state] for state in ("failed", "generator-failed", "generator-dropped", "drain-expired",
                                    "unresolved", "late-completed", "late-failed"))}
