"""Negative controls for accounting all operations in the loaded-loss trace."""
from copy import deepcopy
from pathlib import Path
import sys
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy/platform'))
from verify_loaded_recovery import verify_deliveries, verify_held_request
from test_financial_trace import OP, REQUEST, RESPONSE, exchange


class LoadedDeliveries(TestCase):
    def fixture(self, link):
        operation, req, res = OP, REQUEST, RESPONSE
        docs, client, server = exchange()
        administrator = link == 'administrator'
        worker = 'platform-administrator' if administrator else 'platform-custody'
        action = 'REGISTER_OPERATION' if administrator else 'SUBMIT_INSTRUCTION'
        outcome = 'CONFIRMED' if administrator else 'RECEIVED'
        for direction in docs[1]['directions'].values():
            direction['wireProfile'] = 'legacy'
        for record in (client, server):
            for direction in record['metrics']['policy'].values():
                direction['wireFormat'] = 'legacy'
            record['action'] = action
        client['metrics']['observed']['peerDnsSan'] = link + '.cafi.test'
        policies = [dict(version=1, integration_id=link, doc=docs[1])]
        now = '2026-12-09T15:00:10+00:00'
        attempt = dict(id=1, integration_id=link, direction='request', instruction_version=1,
                       business_digest='f'*64, binding='v1', response_binding='v1', policy_version=1,
                       response_policy_version=1, operation_id=operation, action=action, request_id=req, correlation_id=req,
                       request_hash='a'*64, response_id=res, response_hash='b'*64, authority_id=None,
                       outcome=outcome, started_at=now, finished_at='2026-12-09T15:00:11Z')
        end = dict(attemptId=1, service=worker, operationId=operation, correlationId=req,
                   messageId=res, action=action, result=outcome, metrics=client['metrics'],
                   requestWrite=dict(attemptId=1, operationId=operation, messageId=req, wireHash='a'*64,
                                     beforeWrite=now, afterWrite=now, admittedAt=now,
                                     connectionId=client['metrics']['connection']['connectionId']))
        receipt = dict(kind='ADMINISTRATOR_RESPONSE' if administrator else 'CUSTODY_RESPONSE',
                       operation_id=operation, correlation=req, digest=attempt['response_hash'])
        trace = dict(databases={'platform': {link + '_attempts': [attempt], 'absence_proofs': [], 'policies': policies,
                                             'reconciliations': []},
                                link: {'policies': policies, 'receipts': [dict(message_id=req, digest=attempt['request_hash'])],
                                       'inbox': [dict(operation_id=operation, digest=attempt['business_digest'])]}},
                     clients=[dict(end, result='SENDING' if administrator else 'SENT', messageId=None), end],
                     peers={link: [dict(server, responseBytes=123)]})
        return trace, {res: receipt}, operation

    def test_background_reissue_is_rejected_even_if_only_one_effect(self):
        for link in ('custodian', 'administrator'):
            trace, receipts, op = self.fixture(link)
            self.assertEqual(verify_deliveries(link, trace, {op}, receipts, 'injected-request'), set(receipts))
            rows = trace['databases']['platform'][link + '_attempts']
            rows.append(dict(rows[0], id=2, request_id='second-prepared', correlation_id='second-prepared'))
            trace['clients'].extend(dict(ev, attemptId=2, correlationId='second-prepared')
                                    for ev in trace['clients'][:2])
            with self.assertRaisesRegex(ValueError, 'reissue without latest unused'):
                verify_deliveries(link, trace, {op}, receipts, 'injected-request')

    def test_background_requires_tls_at_both_endpoints(self):
        for link in ('administrator', 'custodian'):
            for side in ('client', 'server'):
                trace, receipts, op = self.fixture(link)
                end = trace['clients'][-1] if side == 'client' else trace['peers'][link][-1]
                del end['metrics']['observed']
                with self.assertRaises(KeyError):
                    verify_deliveries(link, trace, {op}, receipts, 'injected-request')

    def test_withheld_response_requires_authenticated_request_on_target_socket(self):
        link = 'custodian'
        trace, _, _ = self.fixture(link)
        first = trace['databases']['platform']['custodian_attempts'][0]
        client, server = trace['clients'][-1], trace['peers'][link][0]
        socket = server['metrics']['connection']
        held = dict(operationId=OP, action=first['action'], requestMessageId=REQUEST,
                    connectionId=socket['connectionId'], admittedAt=socket['admittedAt'],
                    committedBefore='2026-12-09T15:00:10Z', activateAt='2026-12-09T15:00:11Z',
                    requestMetrics=server['metrics'])
        verify_held_request(link, trace, first, held, client)
        server['metrics']['mechanisms']['verified'] = []
        with self.assertRaisesRegex(ValueError, 'signatures'):
            verify_held_request(link, trace, first, held, client)

    def test_reservation_without_bytes_needs_documented_failure_and_no_receipt(self):
        trace, receipts, op = self.fixture('custodian')
        attempts = trace['databases']['platform']['custodian_attempts']
        failed = dict(attempts[0], id=2, action='QUERY_INSTRUCTION', request_id=None, correlation_id=None,
                      request_hash=None, response_id=None, response_hash=None, response_binding=None,
                      response_policy_version=None, code='EMISSION_POLICY_CHANGED', outcome='RETRY')
        attempts.append(failed)
        trace['clients'].append(dict(trace['clients'][-1], attemptId=2, action='QUERY_INSTRUCTION',
                                     correlationId=None, messageId=None, result='FAILED', code=failed['code']))
        self.assertEqual(verify_deliveries('custodian', trace, {op}, receipts, 'injected-request'), set(receipts))
        orphan = deepcopy(trace)
        orphan['databases']['custodian']['receipts'].append(dict(message_id='extra', digest='c'*64))
        with self.assertRaisesRegex(ValueError, 'remote receipt origins'):
            verify_deliveries('custodian', orphan, {op}, receipts, 'injected-request')
        extra = dict(receipts[RESPONSE], correlation='unoffered-request')
        with self.assertRaisesRegex(ValueError, 'verified receipt origins'):
            verify_deliveries('custodian', trace, {op}, dict(receipts, extra=extra), 'injected-request')
        failed['response_hash'] = 'd'*64
        with self.assertRaises(AssertionError):
            verify_deliveries('custodian', trace, {op}, receipts, 'injected-request')
