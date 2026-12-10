"""A SOAP snapshot must fit the response binding in force when it is admitted."""
from dataclasses import replace
import json
from unittest import TestCase

from c1.policy import direction
from c1.runtime import ROOT, body
from services.administrator.messages import SIZE_ID, SIZE_TIME, RESULT_TYPES, fits_snapshot, response_template


class ResponseBudget(TestCase):
    def test_wsse_overhead_at_the_legacy_limit(self):
        old = direction('administrator', response=True, signing_key_id='admin-0', trusted_key_ids=['admin-0'])
        current = replace(old, version=2, wire='wsse')
        snapshot = dict(managerId='GESTORA-ALFA', boleta=json.loads((ROOT / 'fixtures/boletas/valid.json').read_bytes()),
                        state='SETTLED', sequence='1')
        length = max(len(response_template(old, kind, SIZE_ID, snapshot, correlation=SIZE_ID,
                                           message_id=SIZE_ID, issued=SIZE_TIME)) for kind in RESULT_TYPES)
        snapshot['sequence'] = '1' * (1 + body.MAX_BYTES - length)
        self.assertTrue(fits_snapshot(old, SIZE_ID, snapshot))
        self.assertFalse(fits_snapshot(current, SIZE_ID, snapshot))
