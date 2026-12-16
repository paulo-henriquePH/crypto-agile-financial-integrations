"""Build receipt and builder-selection tests, with no Docker I/O."""

import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from . import final_idle, final_images
from .final_plan import wire
from .final_store import save


class IdleTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.dest = Path(self.area.name)
        self.role, self.batch = "platform", "fixture-batch"

    def fixture(self, *, needs_watch=True):
        def iso(ns):
            return (datetime(2026, 12, 15, 22, 20, tzinfo=UTC) + timedelta(microseconds=ns // 1000)).isoformat()

        end = 7_500_000_000 if needs_watch else 2_500_000_000
        samples = [("pre", 0), *([("watchdog", 3_300_000_000), ("watchdog", 6_600_000_000)]
                                 if needs_watch else []), ("post", end+100_000_000)]
        rows = [dict(schema=final_idle.SCHEMA, role=self.role, batch=self.batch, seq=i, phase=phase,
                     query=list(final_idle.PS), startedAt=iso(n), finishedAt=iso(n+10_000_000),
                     startedNs=n, finishedNs=n+10_000_000, exit=0, stdout="constant-ones", activeCount=0)
                for i, (phase, n) in enumerate(samples, 1)]
        save(self.dest / f"{self.role}-command.json",
             dict(role=self.role, batch=self.batch, argv=["fake"], exit=0, startedNs=100_000_000,
                  finishedNs=end, startedAt=iso(100_000_000), finishedAt=iso(end)))
        return rows

    def candidate(self, rows):
        receipt = self.dest / f"{self.role}-idle.jsonl"
        receipt.write_bytes(b"".join(map(final_idle.wire_line, rows)))
        index = {self.role: dict(receiptsSHA256=final_idle.digest(receipt),
                                commandSHA256=final_idle.digest(self.dest / f"{self.role}-command.json"))}
        return dict(schema="cafi-s502-image-candidate/2", idleScope="point-observations-not-continuous-isolation",
                    batch=self.batch, idleEvidence=index, idleEvidenceSHA256=sha256(wire(index)).hexdigest())

    def test_complete_and_short_receipts_then_absence_and_digest_tampering(self):
        candidate = self.candidate(self.fixture(needs_watch=False))
        self.assertEqual(final_idle.review_batch(self.dest, candidate, (self.role,)), {self.role: 0})
        receipt = self.dest / f"{self.role}-idle.jsonl"
        receipt.unlink()
        with self.assertRaisesRegex(ValueError, "contemporaneous idle receipts"):
            final_idle.review_batch(self.dest, candidate, (self.role,))
        receipt.write_bytes(b'{"untrusted":1}\n')
        with self.assertRaisesRegex(ValueError, "digest differs"):
            final_idle.review_batch(self.dest, candidate, (self.role,))
        stale = dict(candidate, schema="cafi-s502-image-candidate/1")
        with self.assertRaisesRegex(ValueError, "rebuild instead of backfilling"):
            final_idle.review_batch(self.dest, stale, (self.role,))

    def test_bad_order_missing_post_or_watchdog_and_concurrency_are_rejected_even_if_rehashed(self):
        rows = self.fixture()
        self.assertEqual(final_idle.review_batch(self.dest, self.candidate(rows), (self.role,)), {self.role: 2})
        for label, bad in (
            ("order", [rows[0], rows[2], rows[1], rows[-1]]),
            ("post", rows[:-1]),
            ("sparse", [rows[0], dict(rows[-1], seq=2)]),
            ("concurrency", [rows[0], dict(rows[1], activeCount=1), *rows[2:]]),
            ("failed query", [rows[0], dict(rows[1], exit=1), *rows[2:]]),
        ):
            with self.subTest(label=label), self.assertRaises(ValueError):
                final_idle.review_batch(self.dest, self.candidate(bad), (self.role,))
        with self.assertRaisesRegex(ValueError, "complete build-receipt index"):
            final_idle.review_batch(self.dest, self.candidate(rows), (self.role, "peer"))

    def test_records_concurrency_and_failed_query_without_leaking_output(self):
        for name, stdout, expected in (("concurrency", b"1\r\n\r\n1\r\n", 2),
                                       ("format", b"secret-container-name\n", None)):
            with self.subTest(name=name):
                f = self.dest / f"{name}.jsonl"
                def invoke(argv, **_):
                    self.assertEqual(argv[-3:], list(final_idle.PS))
                    return subprocess.CompletedProcess(argv, 0, stdout, b"secret-token")
                with final_idle.Receipt(f, self.role, self.batch, ["fake"], {}, runner=invoke) as receipts:
                    with self.assertRaisesRegex(ValueError, "concurrent activity or invalid daemon"):
                        receipts.observe("pre")
                raw = f.read_bytes()
                self.assertNotIn(b"secret", raw)
                row = json.loads(raw)
                self.assertEqual((row["phase"], row["activeCount"], row["exit"]), ("pre", expected, 0))
                with self.assertRaises(FileExistsError):
                    with final_idle.Receipt(f, self.role, self.batch, [], {}):
                        self.fail("cannot overwrite evidence")

    def test_builder_cannot_switch_driver_even_if_version_string_still_matches(self):
        v = b"github.com/docker/buildx v0.38.1 0dbe87f36ed472fe36b6796c3f70b4210a731fc5"
        suspect = b"Driver: docker-container\nEndpoint: default\nStatus: inactive\nBuildKit version: v0.34.2\nPlatforms: linux/amd64\n"
        with self.assertRaisesRegex(ValueError, "driver, node or version"):
            final_images.verify_builder(v, suspect)
        final_images.verify_builder(v, suspect.replace(b"docker-container", b"docker").replace(b"inactive", b"running"))
