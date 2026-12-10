"""The policy and byte observations must come from the failing sender itself."""
from datetime import UTC, datetime
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from c1.security import Boundary, EmissionPolicyChanged
from tests.platform import interrupted_response as witness


class InterruptedEmissionTest(unittest.TestCase):
    def test_only_current_emission_before_any_write(self):
        current = SimpleNamespace(version=2)
        signer = object.__new__(Boundary)
        signer.policy=SimpleNamespace(version=1)
        signer.resolve=lambda: SimpleNamespace(emission=current)
        admission=SimpleNamespace(connection_id='socket',policy_version=1,admitted_at=datetime.now(UTC))
        ctx=SimpleNamespace(message='req',operation='op',action='QUERY_INSTRUCTION')
        link=SimpleNamespace(active=admission)
        session=SimpleNamespace(link=link)
        serve=SimpleNamespace(transact=lambda *args:(ctx,'outcome'))
        witness.observe_transactions(serve,'custodian')
        serve.transact(b'original',None,session,None)
        with patch.object(witness,'output_bytes',return_value=12), patch.object(witness.metrics,'take',return_value={}), \
             patch.object(witness,'parse',return_value=(None,dict(requestMessageId='req',operationId='op',messageId='res',
                                                                  messageType='QUERY_INSTRUCTION_RESULT'),None)):
            try:
                signer.require_current_emission()
            except EmissionPolicyChanged as exc:
                args=(exc,session,signer,SimpleNamespace(soap=False),ctx,'template',200)
                self.assertIsNone(witness.interrupted(*args,12,1,'custodian'))
                self.assertIsNone(witness.interrupted(*args,9,0,'custodian'))
                captured=witness.interrupted(*args,12,0,'custodian')
            else:
                self.fail('expected a real Boundary.require_current_emission exception')
            cutoff = datetime.now(UTC)
            signer.clock = lambda: cutoff
            signer.resolve = lambda: SimpleNamespace(emission=signer.policy, emission_until=cutoff)
            try:
                signer.require_current_emission()
            except EmissionPolicyChanged as exc:
                stale = witness.interrupted(exc, session, signer, SimpleNamespace(soap=False),
                                            ctx, 'template', 200, 12, 0, 'custodian')
            else:
                self.fail('expected the stale reading to stop emission at the cutoff')
        self.assertEqual(stale['snapshotVersion'], 1)
        self.assertEqual(stale['currentVersion'], 2)
        self.assertEqual(stale['emissionCutoffAt'], cutoff.isoformat())
        self.assertEqual(captured['currentVersion'],2)
        self.assertEqual(captured['requestBytes'],8)
        self.assertEqual(captured['candidateResponseId'],'res')
