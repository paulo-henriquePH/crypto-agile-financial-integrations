"""S4-04 store guards with synthetic wire and the real JSON/XML parsers."""
import base64
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
import unittest
from uuid import uuid4

import rfc8785

from c1.soap import envelope
from services.platform import administrator_store as admin, custody_store as custody


class Cursor:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class DB:
    def __init__(self, *rows):
        self.rows = iter(rows)
        self.calls = []

    def execute(self, sql, args=()):
        self.calls.append((sql, args))
        return Cursor(next(self.rows, None))


def stamp(time):
    return time.isoformat(timespec='microseconds').replace('+00:00', 'Z')


def wire(op, request, response, *, soap, expires, retryable=False, payload=None,
         action='ERROR', peer='PEER', binding='v1', policy_version=1):
    if soap:
        policy = SimpleNamespace(sender=peer if action == 'ERROR' else 'PLATFORM',
                                   recipient='PLATFORM' if action == 'ERROR' else peer,
                                  signing_key_id='synthetic', environment='test', version=1)
        raw = envelope(policy, action, str(op),
                       payload if payload is not None else dict(code='NOT_FOUND', message='NOT_FOUND',
                                                                 correlationId=str(request),
                                                                 retryable=retryable, details=[]),
                       correlation=str(request) if action == 'ERROR' else None,
                       issued=expires-timedelta(seconds=30), lifetime=30,
                       message_id=str(response))
        if binding == 'v2':
            from lxml import etree
            from c1 import wsse
            from c1.runtime import body
            root = etree.fromstring(raw)
            content = root.find('.//' + body.C + 'SignedContent')
            content.find(body.C + 'Protected/' + body.C + 'PolicyVersion').text = str(policy_version)
            return wsse.encode(content, lambda _: bytes(64))
        return raw
    p = dict(messageId=str(response), operationId=str(op), messageType=action,
              senderId=peer if action == 'ERROR' else 'PLATFORM',
              recipientId='PLATFORM' if action == 'ERROR' else peer,
             instructionVersion=1, policyVersion=2, expiresAt=stamp(expires))
    if action == 'ERROR':
        p['requestMessageId'] = str(request)
    content = dict(protected=p, payload=payload if payload is not None else
                   dict(code='NOT_FOUND', correlationId=str(request), retryable=retryable))
    return rfc8785.dumps(dict(payload=base64.urlsafe_b64encode(rfc8785.dumps(content))
                              .rstrip(b'=').decode(), signatures=[{'protected': 'AA', 'signature': 'AA'}]))


class JournalTest(unittest.TestCase):
    def test_soap_v2_fault_and_command_project_version_without_c1_downgrade(self):
        op, request, response = uuid4(), uuid4(), uuid4()
        expires = datetime.now(timezone.utc) + timedelta(seconds=30)
        for action, payload in (('ERROR', None),
                                (admin.REGISTER, {'managerId': 'GESTORA-ALFA', 'boleta': {}})):
            raw = wire(op, request, response, soap=True, expires=expires,
                       action=action, payload=payload, binding='v2', policy_version=2)
            protected, content = admin.unpack_wire(raw, 'v2', soap=True)
            self.assertEqual((protected['policyVersion'], protected['instructionVersion']), (2, 1))
            self.assertEqual(content['code'] if action == 'ERROR' else content,
                             'NOT_FOUND' if action == 'ERROR' else payload)
            with self.assertRaises(ValueError):
                admin.unpack_wire(raw, 'v1', soap=True)

    def test_unknown_requires_correlated_absence_both_links(self):
        op, proof = uuid4(), uuid4()
        for module, action in ((custody, custody.KIND), (admin, admin.REGISTER)):
            kw = dict(integration_id='link', binding='v2', policy_version=2)
            with self.assertRaisesRegex(ValueError, 'query required'):
                module.begin_versioned(DB(({'synthetic': True}, 1, None, None, 'UNKNOWN')),
                                       op, 'PEER', action, **kw)
            with self.assertRaisesRegex(ValueError, 'absence expired or uncorrelated'):
                module.begin_versioned(DB(({'synthetic': True}, 1, proof,
                                           datetime.now(timezone.utc), 'UNKNOWN'), None),
                                       op, 'PEER', action, **kw)
            with self.assertRaisesRegex(ValueError, 'query required'):
                module.begin_versioned(DB(({'synthetic': True}, 1, proof,
                                           datetime.now(timezone.utc), 'CONFIRMED')),
                                       op, 'PEER', action, **kw)

    def test_proof_consumption_and_digest(self):
        op, proof = uuid4(), uuid4()
        payload = {'synthetic': True}
        for module, action in ((custody, custody.KIND), (admin, admin.REGISTER)):
            expires = datetime.now(timezone.utc) + timedelta(seconds=30)
            db = DB((payload, 1, proof, expires, 'UNKNOWN'), (42,), (19,))
            attempt = module.begin_versioned(db, op, 'PEER', action,
                                             integration_id='link', binding='v2', policy_version=2)
            self.assertEqual(attempt, 19)
            self.assertIn('delivery_absence_proofs', db.calls[1][0])
            self.assertIn('proof.signed_expires_at > clock_timestamp()', db.calls[1][0])
            self.assertEqual(db.calls[2][1][-1], sha256(rfc8785.dumps(payload)).digest())
            self.assertEqual(db.calls[2][1][3], proof)
            self.assertIn('absence_id=NULL', db.calls[3][0])

    def test_new_query_invalidates_an_unused_prior_absence(self):
        op, proof = uuid4(), uuid4()
        expires = datetime.now(timezone.utc)+timedelta(seconds=30)
        for module, query in ((custody, custody.QUERY), (admin, admin.GET)):
            db = DB(({'synthetic': True}, 1, proof, expires, 'UNKNOWN'), (19,))
            self.assertEqual(module.begin_versioned(db, op, 'PEER', query,
                                                    integration_id='link', binding='v2',
                                                    policy_version=2), 19)
            self.assertIsNone(db.calls[1][1][3], 'query cannot consume proof as a submission')
            self.assertIn('absence_id=NULL', db.calls[2][0])

    def test_custody_confirmed_can_query_but_not_submit(self):
        row = ({'synthetic': True}, 1, None, None, 'CONFIRMED')
        kw = dict(integration_id='link', binding='v2', policy_version=2)
        self.assertEqual(custody.begin_versioned(DB(row, (42,)), uuid4(), 'PEER',
                                                custody.QUERY, **kw), 42)
        with self.assertRaisesRegex(ValueError, 'query required'):
            custody.begin_versioned(DB(row), uuid4(), 'PEER', custody.KIND, **kw)

    def test_absence_expiry_comes_from_verified_bytes_not_argument(self):
        op, query, request, response = uuid4(), 9, uuid4(), uuid4()
        expires = datetime.now(timezone.utc) + timedelta(seconds=30)
        for module, soap, kind, status in (
                (custody, False, 'CUSTODY_RESPONSE', 404),
                (admin, True, 'ADMINISTRATOR_RESPONSE', 400)):
            raw = wire(op, request, response, soap=soap, expires=expires)
            receipt = dict(kind=kind, messageType='ERROR', code='NOT_FOUND', status=status,
                           operationId=str(op), requestMessageId=str(request))
            db = DB((request, response, 'NOT_FOUND', receipt, sha256(raw).digest()),
                    (None, 'UNKNOWN'), (True,))
            module.record_absence(db, op, 'PEER', query, raw)
            self.assertEqual(db.calls[-2][1][-1], expires)
            self.assertEqual(db.calls[-2][1][2], request)
            self.assertIn('delivery_absence_proofs', db.calls[-2][0])
            self.assertEqual(str(db.calls[-1][1][0]), str(response))
            with self.assertRaisesRegex(ValueError, 'verified against receipt'):
                module.record_absence(
                    DB((request, response, 'NOT_FOUND', receipt, bytes(32))), op, 'PEER', query, raw)
            bad = wire(op, uuid4(), response, soap=soap, expires=expires)
            with self.assertRaisesRegex(ValueError, 'absence correlation'):
                module.record_absence(
                    DB((request, response, 'NOT_FOUND', receipt, sha256(bad).digest())),
                    op, 'PEER', query, bad)
            retry = wire(op, request, response, soap=soap, expires=expires, retryable=True)
            with self.assertRaisesRegex(ValueError, 'absence correlation'):
                module.record_absence(
                    DB((request, response, 'NOT_FOUND', receipt, sha256(retry).digest())),
                    op, 'PEER', query, retry)

    def test_prepare_rejects_wire_mismatch_before_any_write(self):
        op, request = uuid4(), uuid4()
        for module, action, soap, policy in ((custody, custody.KIND, False, 2),
                                             (admin, admin.REGISTER, True, 1)):
            payload = {'managerId': 'GESTORA-ALFA', 'boleta': {}} if soap else {'synthetic': True}
            raw = wire(op, uuid4(), request, soap=soap,
                       expires=datetime.now(timezone.utc)+timedelta(seconds=30),
                       action=action, payload=payload)
            for mismatch in ('id', 'binding', 'business'):
                row = (action, 'v2' if soap and mismatch == 'binding' else
                       'v1' if soap or mismatch == 'binding' else 'v2', policy,
                       sha256(rfc8785.dumps({'changed': True} if mismatch == 'business'
                                             else payload)).digest())
                db = DB(row, (payload,))
                with self.assertRaises(ValueError):
                    module.prepare_versioned(db, op, 'PEER', 7,
                                             uuid4() if mismatch == 'id' else request,
                                              raw)
                self.assertEqual(len(db.calls), 2)
            # A valid signed-content projection (without claiming signature verification)
            db = DB((action, 'v1' if soap else 'v2', policy,
                     sha256(rfc8785.dumps(payload)).digest()), (payload,),
                    (1,) if not soap else None, (2,) if not soap else None)
            module.prepare_versioned(db, op, 'PEER', 7, request, raw)
            self.assertIn('request_wire=%s', db.calls[2][0])
            self.assertEqual(db.calls[2][1][1], raw)


if __name__ == '__main__':
    unittest.main()
