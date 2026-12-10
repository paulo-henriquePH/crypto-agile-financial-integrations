"""Synthetic unit evidence for an independent reconciliation read that lost its response."""
from copy import deepcopy
import unittest
from uuid import UUID

from interrupted_response import reconciliation_stop
from test_financial_trace import exchange


def stamp(second):
    return f'2026-12-09T15:00:{second:02}+00:00'


def fixture():
    op, req, unsent, retry, reply, c1, s1, c2, s2 = [str(UUID(int=n)) for n in range(1, 10)]
    docs, client, server = exchange()
    docs[2] = dict(directions=deepcopy(docs[1]['directions']), activateAt=stamp(15))
    cm, sm = client['metrics'], server['metrics']
    cm['observed']['peerDnsSan'] = 'administrator.cafi.test'
    cm['connection']['connectionId'], sm['connection']['connectionId'] = c1, s1
    del cm['policy']['inbound'], cm['mechanisms']['verified'], sm['mechanisms']['signed']
    cm['sizes'], sm['sizes'] = {'http.bodySent': [123]}, {'http.bodyReceived': [123]}
    cm['timings'], sm['timings'] = {'transport.read': {'count': 1}, 'transport.write': {'count': 1}}, {}
    cm['tls'] = {'start': {'bytesWritten': 1000, 'bytesRead': 900}, 'final': {
        'bytesWritten': 1250, 'bytesRead': 900, 'tcpBytesAcked': 1226, 'tcpInfo':'kernel'}}
    sm['tls'] = {'start': {'bytesWritten': 900, 'bytesRead': 1000}, 'final': {
        'bytesWritten': 900, 'bytesRead': 1226, 'tcpBytesReceived': 1226, 'tcpInfo':'kernel'}}
    event = dict(service='administrator', event='response-stopped-by-activation', action='QUERY_ADMIN_RECORD',
                 operationId=op, requestId=req, requestHash='a'*64, requestBytes=123, candidateResponseId=unsent,
                 candidateType='ERROR', candidateStatus=400, candidateVersion=1, currentVersion=2,
                 admittedAt=stamp(10), committedBy=stamp(14), stoppedAt=stamp(16), transportCalls=0,
                 tlsOutputBefore=900, tlsOutputAfter=900, cause='Boundary.require_current_emission',
                 reason='emission policy changed', metrics=sm, connectionId=s1)
    failure = dict(service='platform-reconciliation', action='QUERY_ADMIN_RECORD', operationId=op, instructionVersion=1,
                   result='FAILED', code='CONNECTION_LOST', blocked=False, retryDelaySeconds=1, at=stamp(17), metrics=cm)
    _, recovered, peer = exchange()
    for obj, cid in ((recovered,c2), (peer,s2)):
        m = obj['metrics']
        m['connection'].update(connectionId=cid, admittedAt=stamp(20), admittedPolicyVersion=2)
        for policy in m['policy'].values():
            policy['version'] = 2
        obj.update(operationId=op, correlationId=retry, messageId=reply, action='QUERY_ADMIN_RECORD', instructionVersion=1)
    recovered['metrics']['observed']['peerDnsSan'] = 'administrator.cafi.test'
    recovered.update(service='platform-reconciliation', result='MATCHED', at=stamp(25))
    peer.update(service='administrator', status=200, code=None, write=dict(
        messageId=reply, correlationId=retry, operationId=op, connectionId=s2,
        version=2, beforeWrite=stamp(22), wireHash='c'*64))
    receipts = {
        req: dict(message_id=req, digest='a'*64, received_at=stamp(13), status=400, kind=None, operation_id=None,
                  fault_code='NOT_FOUND', fault_retryable=False, fault_correlation=req),
        retry: dict(message_id=retry, digest='b'*64, received_at=stamp(21), status=200, kind=None),
    }
    returns = {reply: dict(message_id=reply, digest='c'*64, received_at=stamp(23), correlation=retry,
                           operation_id=op, kind='ADMINISTRATOR_RESPONSE')}
    snapshot = dict(operation_id=op, status='MATCHED', administrator_response_id=reply, differences=[], checked_at=stamp(24))
    return event, [failure,recovered], {retry:recovered}, {retry:peer}, receipts, returns, [snapshot], docs


class IndependentRead(unittest.TestCase):
    def test_receipt_joins_authenticated_interrupted_read_to_later_matched_snapshot(self):
        args = fixture()
        proof = reconciliation_stop(*args)
        self.assertEqual(proof['source'], 'platform-reconciliation')
        self.assertEqual(proof['candidateCode'], 'NOT_FOUND')
        self.assertEqual(proof['recoveryResponseId'], args[6][0]['administrator_response_id'])

    def test_refuses_unexplained_fault_conflicting_stream_or_unrelated_retry(self):
        args = fixture()
        req, retry = args[0]['requestId'], args[1][1]['correlationId']
        for n, mutate in enumerate([
            lambda x: x[4][req].pop('fault_code'),
            lambda x: x[4][req].update(fault_code='FORBIDDEN'),
            lambda x: x[4][req].update(fault_code='INVALID_SCHEMA'),
            lambda x: x[4][req].update(fault_retryable=True),
            lambda x: x[4][req].update(fault_correlation=retry),
            lambda x: x[4][req].update(digest='0'*64),
            lambda x: x[0].update(candidateStatus=401),
            lambda x: x[0].update(transportCalls=1),
            lambda x: x[1][0].update(operationId=x[0]['requestId']),
            lambda x: x[1][0]['metrics']['connection'].update(localPort=443),
            lambda x: x[1][0]['metrics']['tls']['final'].update(bytesRead=901),
            lambda x: x[1][0]['metrics']['tls']['final'].update(tcpBytesAcked=1500),
            lambda x: x[1][0]['metrics']['observed'].update(peerDnsSan='other.test'),
            lambda x: x[0]['metrics']['mechanisms'].update(verified=[]),
            lambda x: x[1][1]['metrics']['mechanisms'].update(verified=[]),
            lambda x: x[1][1].update(service='platform-administrator'),
            lambda x: x[1][1].update(at=stamp(16)),
            lambda x: x[3][retry]['write'].update(wireHash='0'*64),
            lambda x: x[6][0].update(administrator_response_id=req),
            lambda x: x[1].append(deepcopy(x[1][0])),
        ]):
            with self.subTest(case=n):
                changed = deepcopy(args)
                mutate(changed)
                with self.assertRaises((ValueError, KeyError)):
                    reconciliation_stop(*changed)

    def test_stale_snapshot_uses_the_committed_activation_as_its_cutoff(self):
        args = fixture()
        args[0].update(snapshotVersion=1, emissionCutoffAt=args[-1][2]['activateAt'])
        self.assertIsNotNone(reconciliation_stop(*args))
        args[0]['emissionCutoffAt'] = stamp(14)
        with self.assertRaisesRegex(ValueError, 'unproven emission cutoff'):
            reconciliation_stop(*args)

    def test_signed_legacy_candidate_is_valid_only_with_its_legacy_binding(self):
        args = fixture()
        sm = args[0]['metrics']
        response = args[-1][1]['directions']['response']
        response.update(wireProfile='legacy', signingKeyIds=['admin-key'])
        sm['policy']['outbound'] = dict(wireFormat='legacy', signatureProfile='ECDSA', tlsGroup='X25519', version=1)
        sm['timings'].update({'crypto.sign': {'count':1}, 'message.serialize': {'count':1}})
        sm['mechanisms']['signed'] = [dict(algorithm='ECDSA-P256-SHA256', keyId='admin-key', signatureBytes=71, publicKeyBytes=91)]
        self.assertTrue(reconciliation_stop(*args)['candidateSigned'])
        sm['mechanisms']['signed'][0]['signatureBytes'] = 73
        with self.assertRaisesRegex(ValueError, 'incomplete local candidate signature'):
            reconciliation_stop(*args)

    def test_unsigned_candidate_can_have_the_same_client_teardown_counters(self):
        args = fixture()
        counters = args[1][0]['metrics']['tls']['final']
        counters.update(tcpBytesAcked=1250, tcpBytesReceived=901)
        result = reconciliation_stop(*args)
        self.assertIs(result['candidateSigned'], False)
        self.assertEqual(result['encryptedResponseBytes'], 0)
        self.assertEqual(result['clientAckBeyondReceiverRead'], 24)
        counters.update(tcpBytesReceived=902)
        with self.assertRaises(ValueError):
            reconciliation_stop(*args)

    def test_signed_candidate_stopped_at_guard_before_write(self):
        base = fixture()
        event, clients, _, _, _, _, _, docs = base
        sm = event['metrics']
        docs[1]['directions']['response'] = dict(wireProfile='wsse-es256', tlsGroup='X25519', signingKeyIds=['admin-key'])
        sm['policy']['outbound'] = dict(wireFormat='wsse', signatureProfile='ECDSA', tlsGroup='X25519', version=1)
        sm['timings'].update({'crypto.sign': {'count':1}, 'message.serialize':{'count':1}})
        sm['mechanisms']['signed'] = [dict(algorithm='ECDSA-P256-SHA256', keyId='admin-key', signatureBytes=64, publicKeyBytes=91)]
        clients[0]['metrics']['tls']['final'].update(tcpBytesAcked=1250, tcpBytesReceived=901)
        proof = reconciliation_stop(*base)
        self.assertIs(proof['candidateSigned'], True)
        self.assertEqual((proof['encryptedResponseBytes'], proof['clientAckBeyondReceiverRead']),(0,24))
        for n,mutate in enumerate([
            lambda e,m,c,ret: m['mechanisms']['signed'][0].update(keyId='unknown'),
            lambda e,m,c,ret: m['mechanisms']['signed'][0].update(algorithm='ML-DSA-65'),
            lambda e,m,c,ret: m['mechanisms']['signed'][0].update(signatureBytes=1),
            lambda e,m,c,ret: m['policy']['outbound'].update(wireFormat='legacy'),
            lambda e,m,c,ret: m['policy']['outbound'].update(version=2),
            lambda e,m,c,ret: m['mechanisms'].update(signed=[]),
            lambda e,m,c,ret: m['timings']['crypto.sign'].update(count=2),
            lambda e,m,c,ret: m['timings'].update({'transport.write':{'count':1}}),
            lambda e,m,c,ret: e.update(tlsOutputAfter=1000),
            lambda e,m,c,ret: e.update(cause='other guard'),
            lambda e,m,c,ret: c['sizes'].update({'http.bodyReceived':[23]}),
            lambda e,m,c,ret: c['tls']['final'].update(bytesRead=930),
            lambda e,m,c,ret: c['tls']['final'].update(tcpBytesAcked=1249),
            lambda e,m,c,ret: ret.update({e['candidateResponseId']:{'correlation':e['requestId']}}),
        ]):
            with self.subTest(n=n):
                args = deepcopy(base)
                mutate(args[0],args[0]['metrics'],args[1][0]['metrics'],args[5])
                with self.assertRaises((ValueError,KeyError)):
                    reconciliation_stop(*args)

    def test_successful_first_lookup_needs_durable_prior_register_and_independent_snapshot(self):
        from hashlib import sha256
        import json
        args = list(fixture())
        event, clients, endpoints, peers, receipts, returns, matched, docs = args
        op,first = event['operationId'],event['requestId']
        event.update(candidateStatus=200,candidateType='QUERY_ADMIN_RECORD_RESULT')
        receipts[first].update(status=200,fault_code=None,fault_retryable=None,fault_correlation=None)
        req,reply=[str(UUID(int=x)) for x in (15,16)]
        _,client,peer=exchange()
        for r in (client,peer):
            r.update(operationId=op,action='REGISTER_OPERATION',correlationId=req,messageId=reply)
        client.update(result='CONFIRMED',attemptId=5,service='platform-administrator',requestWrite={'wireHash':'7'*64})
        client['metrics']['observed']['peerDnsSan']='administrator.cafi.test'
        peer.update(status=200,code=None,write={'wireHash':'6'*64})
        endpoints[req],peers[req]=client,peer
        receipts[req]=dict(status=200,digest='7'*64,received_at=stamp(11))
        returns[reply]=dict(kind='ADMINISTRATOR_RESPONSE',operation_id=op,correlation=req,digest='6'*64)
        snap=dict(state='SETTLED',sequence='4',managerId='M',boleta={'clientOrderId':'synthetic-test'})
        sha=sha256(json.dumps(snap,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        row=dict(operation_id=op,action='REGISTER_OPERATION',request_id=req,response_id=reply,outcome='CONFIRMED',
                 code=None,correlation_id=req,id=5,request_hash='7'*64,response_hash='6'*64,business_digest=sha)
        matched[0]['administrator_snapshot']=deepcopy(snap)
        args.append(([row],[dict(digest=sha,operation_id=op)],[dict(snapshot=deepcopy(snap),operation_id=op)]))
        result=reconciliation_stop(*args)
        self.assertEqual((result['candidateStatus'],result['candidateCode'],result['registrationRequestId']),(200,None,req))
        recovered = deepcopy(args)
        recovered[2].pop(req)
        recovered[3].pop(req)
        recovered[5].pop(reply)
        recovered[8][0][0].update(outcome='RETRY', code='CONNECTION_LOST', response_id=None, response_hash=None)
        stop = dict(operationId=op, action='REGISTER_OPERATION', requestHash='7'*64)
        self.assertEqual(reconciliation_stop(*recovered, delivery_stops={req:stop})['registrationRequestId'], req)
        with self.assertRaisesRegex(ValueError, 'lacks independently verified v2 recovery'):
            reconciliation_stop(*recovered)
        for n,mutate in enumerate([
                lambda a: a[8][0][0].update(operation_id=req),
                lambda a: a[4][first].update(status=400),
                lambda a: a[4][first].update(fault_code='NOT_FOUND'),
                lambda a: a[4][req].update(received_at=stamp(14)),
                lambda a: a[4][req].update(digest='2'*64),
                lambda a: a[5][reply].update(correlation=first),
                lambda a: a[8][0][0].update(outcome='RETRY'),
                lambda a: a[8][1][0].update(digest='1'*64),
                lambda a: a[8][2][0]['snapshot'].update(sequence='9'),
                lambda a: (a[8][2][0]['snapshot'].update(sequence='9'),a[6][0]['administrator_snapshot'].update(sequence='9')),
                lambda a: a[8][0].append(deepcopy(a[8][0][0])),
                lambda a: a[0].update(transportCalls=1),
                lambda a: a[3][req]['metrics']['mechanisms'].update(verified=[]),
        ]):
            with self.subTest(n=n):
                changed=deepcopy(args)
                mutate(changed)
                with self.assertRaises((ValueError,KeyError)):
                    reconciliation_stop(*changed)
