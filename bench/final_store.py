"""Append-only local rehearsal checkpoints (one writer, no Git or ACL changes)."""

import json
import os
import re
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from . import pilot
from .final_plan import SHORT, hex_sha, require, wire


def save(path, data):
    with path.open("xb") as stream:
        stream.write(wire(data))
        stream.flush()
        os.fsync(stream.fileno())


def plain(path):
    return (not path.is_symlink() and not getattr(path, "is_junction", lambda: False)()
            and not (getattr(path.lstat(), "st_file_attributes", 0) & 0x400))


def private_path(path, root):
    path = path.absolute()
    require(path.is_relative_to(root) and path.resolve() == path,
            "path must be under the private root without links or redirections")
    # Check every component, even when a reparse point happens to resolve
    # to an equivalent spelling on the current platform.
    current = root
    for name in path.relative_to(root).parts:
        current /= name
        if os.path.lexists(current):
            require(plain(current), "path includes a link or reparse point")
    return path


def outside_checkpoints(directory, root):
    for parent in (directory, *directory.parents):
        if not parent.is_relative_to(root):
            break
        require(not any(os.path.lexists(parent / marker) for marker in ("campaign.json", "terminal.json"))
                and not (re.fullmatch(r"s502-[0-9a-f]{16}", parent.name, re.I)
                         and os.path.lexists(parent / "manifest.json")),
                "output cannot modify a campaign or attempt checkpoint directory")


def offline_output(path, private):
    out = private_path(path, private)
    require(out != private and out.parent.is_dir(), "output needs an existing private parent directory")
    outside_checkpoints(out.parent, private)
    return out


@contextmanager
def writer_lock(private):
    lock = private / ".s5-02-collector.lock"
    try:
        save(lock, dict(pid=os.getpid(), openedAt=datetime.now(UTC).isoformat()))
    except FileExistsError as error:
        raise ValueError("another writer or stale collector lock; inspect before recovery") from error
    try:
        yield
    finally:
        lock.unlink()


def inventory(root):
    files = {}
    for directory, dirs, leaves in os.walk(root, followlinks=False):
        for name in dirs + leaves:
            path = Path(directory) / name
            require(plain(path), "checkpoints cannot include links/reparse points")
            if name in leaves and path != root / "terminal.json":
                require(path.is_file(), "checkpoint includes a nonregular file")
                files[path.relative_to(root).as_posix()] = pilot.digest(path)
    return files


class Store:
    @staticmethod
    def conditions(context):
        return {k: context[k] for k in ("source", "expectedImages", "imageRevision", "cpuReservation",
                                        "memoryMiBPerContainer")} if context is not None else None

    def __init__(self, campaign, draft_sha, private, *, schedule=None):
        self.private = private.resolve(strict=True)
        require(private.absolute() == self.private and plain(private) and self.private.name == "CAFI",
                "use the existing private CAFI root, without links")
        self.root = private_path(campaign, self.private)
        require(self.root != self.private and not self.root.is_relative_to(pilot.ROOT.resolve()),
                "campaign must be an unlinked subdirectory of the authorized private root")
        outside_checkpoints(self.root.parent, self.private)
        require(hex_sha(draft_sha), "invalid draft SHA-256")
        self.sha = draft_sha
        self.schedule = schedule

    def init(self, *, create=True):
        if create:
            self.root.mkdir(mode=0o700, exist_ok=True)
        path = self.root / "campaign.json"
        schema = "cafi-s5-short/1" if self.schedule is None else "cafi-s5-offline-model/1"
        identity = dict(schema=schema, official=False, draftSHA256=self.sha,
                        access="existing local authorized Windows account; no ACL expansion or publication")
        if self.schedule is not None:
            identity["scheduleSHA256"] = sha256(wire(self.schedule)).hexdigest()
        if create and not path.exists():
            require(not list(self.root.iterdir()), "campaign directory is not empty")
            save(path, identity)
        require(path.is_file() and plain(path) and path.read_bytes() == wire(identity), "campaign identity changed")

    @contextmanager
    def writer(self):
        with writer_lock(self.private):
            outside_checkpoints(self.root.parent, self.private)
            self.init()
            yield

    def read(self, run_id, expected_sha=None):
        require(isinstance(run_id, str) and re.fullmatch(r"s502-[0-9a-f]{16}", run_id),
                "invalid runId")
        path = self.root / run_id
        require(path.is_dir() and plain(path), "runId not found or linked")
        manifest = path / "manifest.json"
        require(plain(manifest) and manifest.is_file(), "incomplete manifest; preserve for review")
        metadata = json.loads(manifest.read_bytes())
        require(metadata["runId"] == run_id and metadata["draftSHA256"] == self.sha
                and metadata["official"] is False and metadata["stage"] in SHORT, "attempt identity changed")
        if self.schedule is None:
            require(metadata["cell"] == SHORT[metadata["stage"]], "short attempt cell differs")
        else:
            step = metadata["step"]
            require(type(step) is int and 0 <= step < len(self.schedule) and
                    (metadata["stage"], metadata["cell"], metadata["repeat"]) ==
                    tuple(self.schedule[step][key] for key in ("stage", "cell", "repeat")),
                    "model attempt does not match its scheduled step")
        terminal = path / "terminal.json"
        if not terminal.exists():
            require(not terminal.is_symlink() and expected_sha is None, "terminal checkpoint missing")
            return metadata, {"status": "incomplete"}, None
        require(plain(terminal) and terminal.is_file(), "terminal checkpoint is not a regular file")
        digest = pilot.digest(terminal)
        require(expected_sha is None or (hex_sha(expected_sha) and expected_sha == digest),
                "terminal SHA-256 differs")
        result = json.loads(terminal.read_bytes())
        require(result["runId"] == run_id and result["status"] in ("passed", "failed", "interrupted")
                and result["artifacts"] == inventory(path), "checkpoint or artifact SHA-256 differs")
        return metadata, result, digest

    def history(self):
        rows = [self.read(p.name) for p in self.root.iterdir() if p.name != "campaign.json"]
        rows.sort(key=lambda row: row[0]["sequence"])
        if self.schedule is not None:
            return rows, self.model_history(rows)
        last = {}
        for i, (m, result, sha) in enumerate(rows, 1):
            stage = m["stage"]
            prev = last.get(stage)
            require(type(m["sequence"]) is int and m["sequence"] == i, "duplicate or missing attempt sequence")
            require(self.conditions(m["context"]) == self.conditions(rows[0][0]["context"]),
                    "mixed attempt sources, images or resource limits")
            parent = last.get("continuity") if stage == "bytes" else None
            require(stage == "continuity" and "bytes" not in last and m["after"] is None or
                    stage == "bytes" and parent is not None and parent[1]["status"] == "passed"
                    and m["after"] == parent[2], "checkpoint violates ADR order or continuity SHA-256")
            require(m["retryOf"] == (None if prev is None else prev[0]["runId"])
                    and (prev is None or prev[1]["status"] in ("failed", "interrupted")),
                    "duplicated repetition or unreviewed failure")
            last[stage] = (m, result, sha)
        return rows, last

    def continuity_gate(self, passed):
        if self.schedule is None:
            raise ValueError("ordered model required for a series checkpoint")
        order = [n for n, step in enumerate(self.schedule) if step["stage"] == "continuity"]
        if not order or any(n not in passed for n in order):
            return None
        entries = [[n, passed[n][0]["runId"], passed[n][2]] for n in order]
        return sha256(wire({"draftSHA256": self.sha, "series": "continuity", "terminals": entries})).hexdigest()

    def model_history(self, rows):
        current, passed, prior = 0, {}, None
        for sequence, (manifest, result, digest) in enumerate(rows, 1):
            require(type(manifest["sequence"]) is int and manifest["sequence"] == sequence and manifest["step"] == current,
                    "model attempts must follow the schedule without duplicating or skipping a step")
            gate = self.continuity_gate(passed) if manifest["stage"] == "bytes" else None
            require(manifest["after"] == gate and (manifest["stage"] != "bytes" or gate is not None),
                    "bytes attempt lacks the full continuity checkpoint")
            require(manifest["retryOf"] == (prior[0]["runId"] if prior else None) and
                    (prior is None or prior[1]["status"] in ("failed", "interrupted")),
                    "duplicate step or retry of an open attempt")
            prior = (manifest, result, digest)
            if result["status"] == "passed":
                passed[current] = prior
                current += 1
                prior = None
        return passed

    def begin_model(self, *, retry=None, accepted=None):
        require(self.schedule is not None, "offline model schedule required")
        rows, passed = self.history()
        index = len(passed)
        require(index < len(self.schedule), "schedule already complete")
        step = self.schedule[index]
        gate = self.continuity_gate(passed) if step["stage"] == "bytes" else None
        require(accepted == gate and (step["stage"] != "bytes" or gate is not None),
                "bytes requires explicit acceptance of the complete continuity checkpoint")
        previous = rows[-1] if rows and rows[-1][0]["step"] == index else None
        require(retry == (previous[0]["runId"] if previous else None) and
                (previous is None or previous[1]["status"] in ("failed", "interrupted")),
                "retry must target the latest failed/interrupted attempt explicitly")
        return self.open_attempt(step["stage"], step["cell"], len(rows)+1, retry, accepted,
                                 step=index, repeat=step["repeat"])

    def begin(self, stage, *, retry=None, accepted=None, context=None):
        require(self.schedule is None and stage in SHORT, "short rehearsal has only continuity and bytes/compatibility")
        rows, last = self.history()
        require(not rows or self.conditions(rows[0][0]["context"]) == self.conditions(context),
                "mixed attempt sources, images or resource limits; prepare a separate campaign")
        if stage == "bytes":
            prev = last.get("continuity")
            require(prev and prev[1]["status"] == "passed" and accepted == prev[2],
                    "bytes requires explicit acceptance of the passing continuity terminal SHA-256")
        else:
            require(accepted is None and "bytes" not in last, "continuity already closed")
        prior = last.get(stage)
        if prior is None:
            require(retry is None, "new cell cannot be a retry")
        else:
            require(prior[1]["status"] in ("failed", "interrupted") and retry == prior[0]["runId"],
                    "already passed, incomplete or missing explicit retry of the last failed attempt")
        return self.open_attempt(stage, SHORT[stage], len(rows)+1, retry, accepted, context=context)

    def open_attempt(self, stage, cell, sequence, retry, accepted, **extra):
        run_id = "s502-" + uuid4().hex[:16]
        dest = self.root / run_id
        dest.mkdir(mode=0o700)
        save(dest / "manifest.json", dict(runId=run_id, sequence=sequence, draftSHA256=self.sha,
                                          official=False, stage=stage, cell=cell, retryOf=retry,
                                          after=accepted, startedAt=datetime.now(UTC).isoformat(), **extra))
        return run_id, dest

    def seal(self, run_id, status, report):
        path = self.root / run_id
        _, state, _ = self.read(run_id)
        require(state["status"] == "incomplete" and status in ("passed", "failed", "interrupted"),
                "cannot replace an attempt terminal")
        save(path / "terminal.json", dict(runId=run_id, status=status, report=report,
                                         endedAt=datetime.now(UTC).isoformat(), artifacts=inventory(path)))
        return pilot.digest(path / "terminal.json")
