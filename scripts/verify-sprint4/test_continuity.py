"""Focused, dependency-free S4-05 synthetic tests."""
import copy
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from continuity import emit, identifier, reconcile, schedule
from fixtures import trace


class Continuity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = json.loads((Path(__file__).parent / 'fixtures/scenarios.json').read_text(encoding='utf-8'))
        s = cls.spec
        cls.plan = schedule(s['runId'], s['count'], s['intervalMs'], s['activateMs'], s['drainMs'])

    def test_deterministic_fixed_rate_and_cross_activation(self):
        a = schedule('same', 9, 100, 350, 1000)
        self.assertEqual(a, schedule('same', 9, 100, 350, 1000))
        self.assertNotEqual(a, schedule('other', 9, 100, 350, 1000))
        self.assertEqual([o['dueMs'] for o in a['operations']], list(range(0, 900, 100)))
        self.assertEqual(len({o['operationId'] for o in a['operations']}), 9)
        self.assertEqual(identifier('same', 'operation', 0), a['operations'][0]['operationId'])
        with self.assertRaises(ValueError):
            schedule('same', 2, 100, 100, 100)

    def test_nominal_fixture_and_inflight(self):
        rows = trace(self.plan)
        self.assertEqual(reconcile(self.plan, rows)['result'], 'PASSED')
        op = self.plan['operations'][3]['operationId']
        admission = next(r for r in rows if r['operationId'] == op and r['kind'] == 'admitted')
        receipt = next(r for r in rows if r['operationId'] == op and r['kind'] == 'receipt')
        self.assertLess(admission['at'], self.plan['activateMs'])
        self.assertGreaterEqual(receipt['at'], self.plan['activateMs'])

    def test_empty_schedule_fixture_fails_closed(self):
        empty = json.loads((Path(__file__).parent / 'fixtures/empty-schedule.json').read_text(encoding='utf-8'))
        result = reconcile(empty, [])
        self.assertEqual(result['result'], 'FAILED')
        self.assertEqual(result['offered'], 0)
        self.assertEqual(result['skips'], 0)
        self.assertIn('empty schedule: no planned operations', result['problems'])
        self.assertEqual(reconcile({**self.plan, 'operations': []}, [])['result'], 'FAILED')

    def test_controlled_faults(self):
        for name, case in self.spec['cases'].items():
            with self.subTest(name=name):
                result = reconcile(self.plan, trace(self.plan, case['fault']))
                self.assertEqual(int(result['result'] == 'FAILED'), case['expectedExit'])
                self.assertEqual(result['skips'], 0)
                if name != 'nominal':
                    self.assertTrue(result['problems'])

    def test_missing_witness_and_unknown_or_extra_effects(self):
        rows = trace(self.plan)
        modified = copy.deepcopy(rows)
        next(r for r in modified if r['kind'] == 'receipt').pop('requestMessageId')
        self.assertIn('missing witness', str(reconcile(self.plan, modified)['problems']))
        modified = copy.deepcopy(rows)
        modified.append(dict(modified[-1], operationId='unplanned'))
        self.assertIn('unexpected run/kind/operation', str(reconcile(self.plan, modified)['problems']))
        modified = copy.deepcopy(rows)
        next(r for r in modified if r['kind'] == 'credit')['effectId'] = 'wrong'
        self.assertIn('effect identity mismatch', str(reconcile(self.plan, modified)['problems']))

    def test_cross_operation_id_collision_and_wrong_policy(self):
        rows = trace(self.plan)
        attempts = [r for r in rows if r['kind'] == 'attempt']
        attempts[1]['messageId'] = attempts[0]['messageId']
        self.assertIn('reused', str(reconcile(self.plan, rows)['problems']))
        rows = trace(self.plan)
        late = next(r for r in rows if r['kind'] == 'admitted' and r['at'] > self.plan['activateMs'])
        late['policyVersion'] = 'previous'
        self.assertIn('old policy admitted after activation', str(reconcile(self.plan, rows)['problems']))

    def test_open_loop_emitter_and_generator_miss(self):
        plan = schedule('paced', 3, 2, 3, 100)
        stream = StringIO()
        # The fixture's later events use virtual time, so pace its offers on the same clock.
        now = 0
        def advance(seconds):
            nonlocal now
            now += round(seconds * 1_000_000_000)
        with redirect_stdout(stream), patch('continuity.monotonic_ns', side_effect=lambda: now), \
                patch('continuity.sleep', side_effect=advance):
            emit(plan, 1000)
        rows = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([r['dueMs'] for r in rows], [0, 2, 4])
        self.assertEqual(len({r['operationId'] for r in rows}), 3)
        self.assertTrue(all(r['lagMs'] == r['at'] - r['dueMs'] for r in rows))
        nominal = trace(plan)
        for row in nominal:
            if row['kind'] == 'offered':
                row.update(next(r for r in rows if r['operationId'] == row['operationId']))
        self.assertEqual(reconcile(plan, nominal)['result'], 'PASSED')
        next(r for r in nominal if r['kind'] == 'offered')['generatorMiss'] = True
        self.assertIn('generator missed deadline', str(reconcile(plan, nominal)['problems']))


if __name__ == '__main__':
    unittest.main()
