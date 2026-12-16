"""Durable, sanitized point observations around a local build, not isolation proof."""

import json
import os
import subprocess
from datetime import UTC, datetime
from hashlib import sha256
from time import monotonic_ns

from .final_plan import require, wire
from .final_store import plain

PS = ("ps", "--format", "{{println 1}}")
PERIOD_SECONDS = 3
# A finite recording tolerance, not a continuous isolation assertion.
MAX_GAP_NS = 5_000_000_000
QUERY_NS = 12_000_000_000
SCHEMA = "cafi-s502-build-idle/1"


class Receipt:
    def __init__(self, path, role, batch, command, env, *, runner=subprocess.run, clock=monotonic_ns):
        self.path = path
        self.role, self.batch, self.command, self.env = role, batch, [*command, *PS], env
        self.runner, self.clock = runner, clock
        self.sequence = 0

    def __enter__(self):
        self.file = self.path.open("xb")
        return self

    def __exit__(self, *_):
        self.file.close()

    def observe(self, phase):
        self.sequence += 1
        before, begin = datetime.now(UTC), self.clock()
        exit_code, count, shape = None, None, "unavailable"
        try:
            result = self.runner(self.command, env=self.env, capture_output=True, timeout=10)
            exit_code = result.returncode
            tokens = result.stdout.split()
            if all(token == b"1" for token in tokens):
                shape, count = "constant-ones", len(tokens)
            else:
                shape = "unexpected-output"
        except subprocess.TimeoutExpired:
            shape = "timeout"
        except OSError:
            shape = "os-error"
        after, end = datetime.now(UTC), self.clock()
        # Only the count of a fixed marker is retained. No raw stdout/stderr,
        # Docker names, or stderr/exception strings enter the evidence.
        row = dict(schema=SCHEMA, role=self.role, batch=self.batch, seq=self.sequence, phase=phase,
                   query=list(PS), startedAt=before.isoformat(), finishedAt=after.isoformat(),
                   startedNs=begin, finishedNs=end, exit=exit_code, stdout=shape, activeCount=count)
        self.file.write(wire_line(row))
        self.file.flush()
        os.fsync(self.file.fileno())
        require(exit_code == 0 and count == 0 and shape == "constant-ones" and
                0 <= end - begin <= QUERY_NS and after >= before,
                f"{self.role}/{phase}: concurrent activity or invalid daemon observation")


def wire_line(row):
    return (json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def review_role(dest, role, batch, evidence):
    receipt, command = dest / f"{role}-idle.jsonl", dest / f"{role}-command.json"
    require(receipt.is_file() and command.is_file() and plain(receipt) and plain(command),
            f"{role}: contemporaneous idle receipts and command are required")
    require(evidence == {"receiptsSHA256": digest(receipt), "commandSHA256": digest(command)},
            f"{role}: idle receipt or command digest differs")
    build = json.loads(command.read_bytes())
    begin, end = build["startedNs"], build["finishedNs"]
    start_utc, end_utc = (datetime.fromisoformat(build[k]) for k in ("startedAt", "finishedAt"))
    require(build["exit"] == 0 and (build["role"], build["batch"]) == (role, batch) and
            type(begin) is int and type(end) is int and 0 <= begin <= end and
            start_utc.tzinfo is not None and end_utc.tzinfo is not None and start_utc <= end_utc,
            f"{role}: failed or unbounded build command")
    raw = receipt.read_bytes()
    rows = [json.loads(line) for line in raw.splitlines()]
    require(len(rows) >= 2 and raw == b"".join(map(wire_line, rows)), f"{role}: incomplete receipt stream")
    phases = ["pre", *["watchdog"] * (len(rows) - 2), "post"]
    prev_ns, prev_utc = None, None
    for n, (event, phase) in enumerate(zip(rows, phases, strict=True), 1):
        require(set(event) == {"schema", "role", "batch", "seq", "phase", "query", "startedAt", "finishedAt",
                               "startedNs", "finishedNs", "exit", "stdout", "activeCount"} and
                (event["schema"], event["role"], event["batch"], event["seq"], event["phase"], event["query"])
                == (SCHEMA, role, batch, n, phase, list(PS)) and
                all(type(event[k]) is int for k in ("seq", "exit", "activeCount", "startedNs", "finishedNs")) and
                (event["exit"], event["activeCount"], event["stdout"]) == (0, 0, "constant-ones"),
                f"{role}: invalid idle phase, sequence or daemon result")
        a, b = event["startedNs"], event["finishedNs"]
        x, y = (datetime.fromisoformat(event[k]) for k in ("startedAt", "finishedAt"))
        require(x.tzinfo is not None and y.tzinfo is not None and x <= y and 0 <= a <= b <= a + QUERY_NS and
                (prev_ns is None or (prev_utc <= x and 0 <= a - prev_ns <= MAX_GAP_NS)),
                f"{role}: unordered/sparse idle observations")
        if phase == "pre":
            require(y <= start_utc and 0 <= begin - b <= MAX_GAP_NS, f"{role}: pre receipt does not bracket build")
        elif phase == "watchdog":
            require(start_utc <= x <= y <= end_utc and begin <= a <= b <= end,
                    f"{role}: watchdog receipt not taken during build")
        else:
            require(end_utc <= x and 0 <= a - end <= MAX_GAP_NS and 0 <= end - prev_ns <= MAX_GAP_NS,
                    f"{role}: missing watchdog or post receipt")
        prev_ns, prev_utc = b, y
    return rows[0]["startedNs"], rows[-1]["finishedNs"], len(rows)-2


def review_batch(dest, candidate, roles):
    require(candidate.get("schema") == "cafi-s502-image-candidate/2" and
            candidate.get("idleScope") == "point-observations-not-continuous-isolation",
            "candidate has no contemporaneous build receipts; rebuild instead of backfilling")
    evidence = candidate.get("idleEvidence", {})
    require(set(evidence) == set(roles) and sha256(wire(evidence)).hexdigest() == candidate.get("idleEvidenceSHA256"),
            "complete build-receipt index is required")
    counts, prev = {}, -1
    for role in roles:
        first, last, count = review_role(dest, role, candidate["batch"], evidence[role])
        require(first > prev, "build role receipt streams overlap or are out of order")
        prev, counts[role] = last, count
    return counts
