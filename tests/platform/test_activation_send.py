"""No request may put an obsolete prepared message on a locally admitted session."""
from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch

from c1.policy import direction
from c1.security import Boundary, EmissionPolicyChanged
from c1.transport import send_request
from services.platform import administrator, custody, custody_worker


class ActivationBeforeSend(TestCase):
    def setUp(self):
        self.session = SimpleNamespace(link=Mock(connection_version=1), observation={})

    def boundary(self, link):
        old = direction(link, response=False, signing_key_id='old', trusted_key_ids=['old'])
        self.decision = SimpleNamespace(emission=old, keys={})
        return Boundary(old, {}, resolve=lambda: self.decision)

    def activate(self, *_):
        self.decision.emission = replace(self.decision.emission, version=2)

    def test_manager_rechecks_after_signing(self):
        out = self.boundary('platform')

        def sign(*args, **kwargs):
            self.activate()
            return b'old wire', object()

        with patch.object(out, 'sign', side_effect=sign), self.assertRaises(EmissionPolicyChanged):
            send_request(self.session, out, out.route('CREATE_OPERATION', None), b'', 'unused')
        self.session.link.send.assert_not_called()

    def test_prepared_rest_cannot_use_a_new_session(self):
        client = custody.Client.__new__(custody.Client)
        client.out = self.boundary('custodian')
        self.session.link.connection_version = 2
        with self.assertRaises(EmissionPolicyChanged):
            client.send_verified(self.session, client.out.route('SUBMIT_INSTRUCTION', None), b'old wire', None)
        self.session.link.send.assert_not_called()

    def test_soap_keeps_reserved_policy_and_rechecks_after_journal(self):
        out = self.boundary('administrator')
        client = Mock(directory='unused', secret='unused', connect_timeout=1, exchange_timeout=1)
        scope, = out.policy.scopes
        with (patch.object(out, 'sign', return_value=(b'old wire', object())),
              patch.object(administrator, 'client_session', return_value=nullcontext(self.session)),
              self.assertRaises(EmissionPolicyChanged)):
            administrator.Client.exchange(client, 'op', scope, before_send=self.activate, request_boundary=out)
        client.refresh_request.assert_not_called()
        self.session.link.send.assert_not_called()

    def test_first_preparation_rolls_back_but_consumed_grant_requires_query(self):
        for status in ('PENDING', 'UNKNOWN'):
            with self.subTest(status=status):
                out = self.boundary('custodian')
                client = Mock(out=out)
                client.prepare_submission.side_effect = EmissionPolicyChanged('emission policy changed')
                worker = custody_worker.Worker(client)
                db = MagicMock()
                with (patch.object(custody_worker, 'store') as store,
                      patch.object(worker, 'record_failure', return_value={'code': 'EMISSION_POLICY_CHANGED'}) as fail,
                      patch.object(custody_worker, 'log')):
                    job = store.lock.return_value
                    job.delivery = status
                    store.latest.return_value = {'state': 'VALIDATED' if status == 'PENDING' else 'SENT'}
                    store.TERMINAL = set()
                    store.unfinished.return_value = None
                    store.action_for.return_value = store.KIND
                    if status == 'PENDING':
                        with self.assertRaises(EmissionPolicyChanged):
                            worker.run_job(db, 'op')
                        self.assertIs(db.transaction.return_value.__exit__.call_args.args[0], EmissionPolicyChanged)
                        fail.assert_not_called()
                    else:
                        self.assertFalse(worker.run_job(db, 'op'))
                        self.assertEqual(fail.call_args.args[-2:], ('EMISSION_POLICY_CHANGED', True))
                    store.prepare_versioned.assert_not_called()
                    client.submit.assert_not_called()
