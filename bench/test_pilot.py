"""Validate scheduling and exclusion decisions, without executing pilot traffic."""

import unittest

from .manifest import validate
from .pilot import scenarios, stability


class PilotTests(unittest.TestCase):
    def test_frozen_cells_and_sizing(self):
        env = {"host": "test", "os": "test", "cpu": "test", "runtime": "test", "images": {}, "libraries": {}}
        rows = list(scenarios(env, "1" * 40, 19, 3))
        for m in rows:
            self.assertIs(validate(m), m)
            if m["scenario"]["kind"] not in ("tls", "equivalent", "migration"):
                continue
            count = m["sampling"]["tlsConnections" if m["scenario"]["kind"] == "tls" else "flowCycles"]
            self.assertEqual(count, int(m["load"]["ratePerSecond"] * m["load"]["durationSeconds"]))
        self.assertEqual(len({m["runId"] for m in rows}), len(rows))
        self.assertEqual(
            {m["scenario"]["operation"] for m in rows if m["scenario"]["kind"] == "migration"},
            {"C1-C4", "rotate-C1"},
        )
        self.assertEqual({m["network"]["rttMs"] for m in rows}, {0, 20, 80})
        self.assertEqual({m["load"]["clients"] for m in rows}, {1, 8, 32})

    def test_calibrated_delay_keeps_rtt_targets(self):
        rows = scenarios({}, "1" * 40, 19, 3, netem_20_ms=9, netem_80_ms=37)
        settings = {m["network"]["rttMs"]: m["network"]["parameters"].get("oneWayMs") for m in rows}
        self.assertEqual(settings, {0: None, 20: 9, 80: 37})

    def test_unstable_invalid_and_missing_runs_preserved(self):
        def sample(val):
            return {"valid": True, "medianNs": {"handshake": val}}

        self.assertTrue(stability([sample(10), sample(11), sample(10)], 0.15)["stable"])
        self.assertFalse(stability([sample(10), sample(20), sample(10)], 0.15)["stable"])
        self.assertFalse(stability([sample(10), sample(10)], 0.15)["stable"])
        self.assertFalse(stability([sample(10), {"valid": False}, sample(10)], 0.15)["stable"])
