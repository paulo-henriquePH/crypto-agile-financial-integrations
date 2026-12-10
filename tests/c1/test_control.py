"""Isolated S4-02 control tests; no assertion of real peer/TLS integration."""
import hashlib
import json
import sqlite3
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from c1.control import Control, stamp
from c1.policy import LINKS, PARTICIPANTS
from c1.provision import provision
from c1.runtime import ECDSA, OpenSSL, private_sign


SCHEMA = """
CREATE TABLE control_operators (actor TEXT PRIMARY KEY, salt TEXT, token_hash TEXT, enabled INTEGER);
CREATE TABLE control_keys (key_id TEXT PRIMARY KEY, spki TEXT UNIQUE, record TEXT, state TEXT);
CREATE TABLE control_policies (integration_id TEXT, version INTEGER, previous_version INTEGER,
 document TEXT, digest TEXT, state TEXT, PRIMARY KEY(integration_id,version));
CREATE TABLE control_acks (integration_id TEXT, version INTEGER, peer TEXT, direction TEXT,
 digest TEXT, at_utc TEXT, PRIMARY KEY(integration_id,version,peer,direction));
CREATE TABLE control_audit (id INTEGER PRIMARY KEY, at_utc TEXT, actor TEXT, command TEXT,
 integration_id TEXT, version INTEGER, result TEXT, detail TEXT);
CREATE TABLE control_resume_requests (integration_id TEXT, attempt_id TEXT, actor TEXT, requested_at TEXT,
 PRIMARY KEY(integration_id,attempt_id));
"""


class ControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'admin.db'
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(SCHEMA)
        salt = b'\x01' * 16  # synthetic test credential, never production
        self.db.execute('INSERT INTO control_operators VALUES (?,?,?,1)',
                        ('operator', salt.hex(),
                         hashlib.scrypt(b'synthetic-test-token', salt=salt, n=16384, r=8, p=1).hex()))
        self.now = datetime(2026, 11, 19, 12, tzinfo=UTC)
        self.probe_calls = []
        def probe(peer, direction, candidate, keys):
            self.probe_calls.append((peer, direction))
            return True
        self.probe = probe
        self.control = Control(self.db, actor='operator', token='synthetic-test-token',
                               clock=lambda: self.now, probe=probe)
        source = Path(__file__).resolve().parents[2] / 'contracts/vectors/signed/corpus/trust.json'
        rows = json.loads(source.read_text())['keys']
        for row in rows:
            if row['senderId'] in ('GESTORA-ALFA', 'PLATFORM'):
                self.control.register_key(dict(row, usage='MESSAGE'))
        self.initial = self.policy(1, 0, 'legacy')
        self.control.install_initial(self.initial)

    def policy(self, version, previous, profile):
        rows = self.db.execute('SELECT record FROM control_keys').fetchall()
        keys = [json.loads(row[0]) for row in rows]
        def direction(sender, recipient):
            alg = 'ML-DSA-65' if profile == 'jws-ml65' else 'ECDSA-P256-SHA256'
            kid = next(k['keyId'] for k in keys if k['senderId'] == sender and k['algorithm'] == alg)
            return dict(senderId=sender, recipientId=recipient, wireProfile=profile,
                        tlsGroup='X25519', signingKeyIds=[kid], trustedKeyIds=[kid],
                        scopes=[['GESTORA-ALFA', 'FUNDO-ALFA']])
        return dict(integrationId='platform', version=version, previousVersion=previous,
                    directions={'request': direction('GESTORA-ALFA', 'PLATFORM'),
                                'response': direction('PLATFORM', 'GESTORA-ALFA')},
                    activateAt=stamp(self.now + timedelta(seconds=20)),
                    acceptPreviousUntil=stamp(self.now + timedelta(seconds=150)),
                    clockSkewSeconds=5, maxMessageAgeSeconds=120)

    def test_emission_rechecks_activation_and_directional_validity(self):
        from c1.security import Boundary

        def resolve():
            return self.control.resolve('platform', 'request', 'GESTORA-ALFA')

        initial = resolve()
        old = Boundary(initial.emission, initial.keys, resolve=resolve)
        old.require_current_emission()
        candidate = dict(self.policy(2, 1, 'jws-es256'), clockSkewSeconds=0, maxMessageAgeSeconds=30)
        self.control.prepare(candidate)
        self.control.schedule('platform', 2)
        self.now += timedelta(seconds=20)
        with self.assertRaisesRegex(ValueError, 'emission policy changed'):
            old.require_current_emission()
        current = resolve()
        new = Boundary(current.emission, current.keys)
        p = dict(policyVersion=2, senderId='GESTORA-ALFA', recipientId='PLATFORM', environment='LAB',
                 issuedAt=stamp(self.now), expiresAt=stamp(self.now + timedelta(seconds=30)))
        new._direction_time(p, self.now)
        with self.assertRaisesRegex(ValueError, 'validity'):
            new._direction_time(dict(p, expiresAt=stamp(self.now+timedelta(seconds=31))), self.now)
        with self.assertRaisesRegex(ValueError, 'validity'):
            new._direction_time(dict(p, issuedAt=stamp(self.now+timedelta(milliseconds=1))), self.now)

    def test_emission_rejects_snapshot_that_crossed_scheduled_activation(self):
        from c1.security import Boundary, EmissionPolicyChanged

        candidate = self.policy(2, 1, 'jws-es256')
        self.control.prepare(candidate)
        self.control.schedule('platform', 2)
        lookup = ('platform', 'response', 'PLATFORM')
        snapshot = self.control.resolve(*lookup)
        activation = datetime.fromisoformat(candidate['activateAt'])
        self.assertEqual(snapshot.emission_until, activation)
        boundary = Boundary(snapshot.emission, snapshot.keys, resolve=lambda: snapshot,
                            clock=lambda: self.now)
        self.now = activation - timedelta(microseconds=1)
        self.assertIs(boundary.require_current_emission(), snapshot)
        self.now = activation
        with self.assertRaises(EmissionPolicyChanged):
            boundary.require_current_emission()
        current = self.control.resolve(*lookup)
        self.assertEqual(current.emission.version, 2)
        self.assertIsNone(current.emission_until)

    def test_delayed_response_must_reference_admitted_or_current_version(self):
        from time import monotonic
        from types import SimpleNamespace
        from unittest.mock import patch
        from services.platform.messages import boundary

        self.control.prepare(self.policy(2, 1, 'jws-es256'))
        self.control.schedule('platform', 2)
        admission = SimpleNamespace(policy_version=1, admitted_at=self.now, group='x25519',
                                    deadline=monotonic() + 10)
        self.now += timedelta(seconds=20)
        decision = self.control.resolve('platform', 'response', 'PLATFORM')
        def select(version):
            wire = json.dumps(dict(protected=dict(policyVersion=version))).encode()
            return boundary(True, admission=admission, received=wire).policy.version
        with patch('c1.live_policy.enabled', return_value=True), patch('c1.live_policy.resolve', return_value=decision):
            self.assertEqual(select(1), 1)
            self.assertEqual(select(2), 2)
            with self.assertRaisesRegex(ValueError, 'unaccepted response version'):
                select(3)
            admission.deadline = monotonic() - 1
            with self.assertRaisesRegex(ValueError, 'admission timeout'):
                select(1)

    def test_prepare_ack_schedule_recovery_and_window(self):
        candidate = self.policy(2, 1, 'jws-ml65')
        self.control.prepare(candidate)
        self.assertEqual(len(self.probe_calls), 4)
        self.assertEqual(self.control.resolve('platform', 'request', 'GESTORA-ALFA').emission.version, 1)
        self.control.schedule('platform', 2)
        a = self.now + timedelta(seconds=20)
        self.now = a
        restarted = Control(sqlite3.connect(self.path), actor='operator', token='synthetic-test-token',
                            clock=lambda: self.now)
        self.addCleanup(restarted.db.close)
        decision = restarted.resolve('platform', 'request', 'GESTORA-ALFA')
        self.assertEqual((decision.state, decision.emission.version,
                          [d.version for d in decision.accepted]), ('ACTIVE', 2, [2, 1]))
        self.now = a - timedelta(seconds=10)
        self.assertEqual((restarted.resolve('platform', 'request', 'GESTORA-ALFA').state,
                          restarted.resolve('platform', 'request', 'GESTORA-ALFA').emission.version),
                         ('ACTIVE', 2))
        self.assertEqual(restarted.db.execute(
            'SELECT state FROM control_policies WHERE integration_id=? AND version=?',
            ('platform', 2)).fetchone()[0], 'ACTIVE')
        self.now = a
        self.assertTrue(decision.accepts_previous(
            issued_at=a + timedelta(seconds=4, microseconds=999999),
            expires_at=a + timedelta(seconds=30), admitted_at=a - timedelta(microseconds=1), now=a))
        self.assertFalse(decision.accepts_previous(
            issued_at=a + timedelta(seconds=5),
            expires_at=a + timedelta(seconds=30), admitted_at=a - timedelta(microseconds=1), now=a))
        self.assertFalse(decision.accepts_previous(
            issued_at=a, expires_at=a + timedelta(seconds=30), admitted_at=a, now=a))
        u = a + timedelta(seconds=130)
        # Isolate U from message expiry; this controlled decision is not an
        # admissible production max-age and is never used for emission.
        focused = replace(decision, max_age_seconds=200)
        self.assertTrue(focused.accepts_previous(
            issued_at=a + timedelta(seconds=4), expires_at=u + timedelta(seconds=1),
            admitted_at=a - timedelta(seconds=1), now=u - timedelta(microseconds=1)))
        self.assertFalse(focused.accepts_previous(
            issued_at=a + timedelta(seconds=4), expires_at=u + timedelta(seconds=1),
            admitted_at=a - timedelta(seconds=1), now=u))
        self.assertFalse(decision.accepts_previous(
            issued_at=a - timedelta(seconds=1), expires_at=a + timedelta(seconds=30),
            admitted_at=a - timedelta(seconds=1), now=a, revoked=True))
        self.now = a + timedelta(seconds=130)
        self.assertEqual(restarted.resolve('platform', 'request', 'GESTORA-ALFA').state,
                         'PREVIOUS_CLOSED')
        self.assertEqual(len(restarted.resolve('platform', 'request', 'GESTORA-ALFA').accepted), 1)
        self.now = a - timedelta(seconds=10)
        after_restart = Control(sqlite3.connect(self.path), actor='operator',
                                token='synthetic-test-token', clock=lambda: self.now)
        self.addCleanup(after_restart.db.close)
        closed = after_restart.resolve('platform', 'request', 'GESTORA-ALFA')
        self.assertEqual((closed.state, closed.emission.version, len(closed.accepted)),
                         ('PREVIOUS_CLOSED', 2, 1))
        self.assertFalse(closed.accepts_previous(
            issued_at=a, expires_at=a + timedelta(seconds=30),
            admitted_at=a - timedelta(seconds=1), now=self.now))

    def test_failure_is_audited_and_keeps_current(self):
        candidate = self.policy(2, 1, 'jws-ml65')
        self.control.probe = lambda peer, direction, doc, keys: peer != 'PLATFORM'
        with self.assertRaises(ValueError):
            self.control.prepare(candidate)
        self.assertIsNone(self.db.execute('SELECT 1 FROM control_policies WHERE version=2').fetchone())
        self.assertEqual(self.db.execute("SELECT result FROM control_audit ORDER BY id DESC LIMIT 1").fetchone()[0],
                         'REJECTED')
        with self.assertRaises(ValueError):
            self.control.schedule('platform', 2)
        bad = Control(self.db, actor='operator', token='wrong', clock=lambda: self.now)
        with self.assertRaises(PermissionError):
            bad.revoke(candidate['directions']['request']['signingKeyIds'][0])
        self.assertEqual(self.db.execute("SELECT result FROM control_audit ORDER BY id DESC LIMIT 1").fetchone()[0],
                         'DENIED')

    def test_revocation_and_version_scope(self):
        candidate = self.policy(2, 1, 'jws-ml65')
        candidate['directions']['request']['scopes'] = [['GESTORA-ALFA', 'OTHER']]
        with self.assertRaises(ValueError):
            self.control.prepare(candidate)
        candidate = self.policy(2, 1, 'jws-ml65')
        self.control.prepare(candidate)
        self.control.schedule('platform', 2)
        self.now += timedelta(seconds=20)
        kid = candidate['directions']['request']['signingKeyIds'][0]
        self.control.revoke(kid)
        with self.assertRaises(ValueError):
            self.control.resolve('platform', 'request', 'GESTORA-ALFA')
        self.assertEqual(self.control.resolve('platform', 'response', 'PLATFORM').keys[kid].state,
                         'REVOKED')
        with self.assertRaises(ValueError):
            self.control.prepare(self.policy(4, 1, 'jws-ml65'))
        with self.assertRaises(ValueError):
            self.control.resolve('platform', 'response', 'GESTORA-ALFA')

    def test_resume_only_authorized(self):
        called = []
        def resume(link, attempt):
            called.append(attempt)
            return True
        self.control.resume('custodian', 'synthetic-attempt', resume)
        with self.assertRaises(PermissionError):
            Control(self.db, actor='operator', token='bad').resume(
                'platform', 'another', lambda *_: called.append('bad'))
        self.assertEqual(called, ['synthetic-attempt'])

    def test_resume_queue_is_scoped_and_survives_restart(self):
        with self.assertRaisesRegex(ValueError, 'resume scope'):
            self.control.resume('platform', 'synthetic-attempt')
        with self.assertRaises(PermissionError):
            Control(self.db, actor='operator', token='bad').resume('custodian', 'denied')
        self.control.resume('administrator', 'synthetic-attempt')
        with self.assertRaises(sqlite3.IntegrityError):
            self.control.resume('administrator', 'synthetic-attempt')
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        self.assertEqual(db.execute('SELECT integration_id,attempt_id,actor FROM control_resume_requests')
                         .fetchall(), [('administrator', 'synthetic-attempt', 'operator')])

    def test_dual_rotation_keeps_algorithms_and_revokes_old_key_in_window(self):
        self.now = datetime.now(UTC)
        crypto = OpenSSL()
        payload = b'synthetic rotation proof'

        def rotated_policy(version, suffix):
            keys = {}
            candidate = self.policy(version, version - 1, 'jws-es256')
            for direction in candidate['directions'].values():
                sender = direction['senderId']
                target = Path(self.tmp.name)/f'{sender}-{suffix}'
                provision(target, sender, f'{sender}-{suffix}-ec', profile='DUAL')
                rows = json.loads((target/'registry.json').read_text())
                ids = []
                for row in rows:
                    ec = row['algorithm'] == ECDSA
                    kid = row['keyId'] if ec else f'{sender}-{suffix}-ml65'
                    self.control.register_key(dict(row, keyId=kid))
                    keys[kid] = target/('message-private.pem' if ec else 'message-ml65.pem')
                    ids.append(kid)
                direction.update(wireProfile='jws-dual', signingKeyIds=ids, trustedKeyIds=ids)
            return candidate, keys

        older, old_secrets = rotated_policy(2, 'old')
        self.control.prepare(older)
        self.control.schedule('platform', 2)
        self.now += timedelta(seconds=150)
        before = self.control.resolve('platform', 'request', 'GESTORA-ALFA')
        old_ids = tuple(kid for _, kid in before.emission.signers)
        old_signatures = {kid: private_sign(crypto, old_secrets[kid], before.keys[kid].spki, payload, alg)
                          for alg, kid in before.emission.signers}
        newer, new_secrets = rotated_policy(3, 'new')
        self.control.prepare(newer)
        self.control.schedule('platform', 3)
        self.assertEqual(self.control.resolve('platform', 'request', 'GESTORA-ALFA').emission.version, 2)
        self.now += timedelta(seconds=20)
        at = self.control.resolve('platform', 'request', 'GESTORA-ALFA')
        self.assertEqual((at.emission.wire, at.emission.tls_group, at.emission.profile),
                         (before.emission.wire, before.emission.tls_group, before.emission.profile))
        self.assertEqual([d.version for d in at.accepted], [3, 2])
        self.assertEqual([alg for alg, _ in at.emission.signers], [alg for alg, _ in before.emission.signers])
        for (alg, kid), old in zip(at.emission.signers, old_ids, strict=True):
            self.assertNotEqual(kid, old)
            self.assertEqual(at.keys[old].state, 'VERIFY_ONLY')
            self.assertTrue(crypto.verify(alg, at.keys[old].spki, payload, old_signatures[old]))
            self.assertTrue(crypto.verify(alg, at.keys[kid].spki, payload,
                                          private_sign(crypto, new_secrets[kid], at.keys[kid].spki, payload, alg)))
        self.control.revoke(old_ids[1])
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        restarted = Control(db, actor='operator', token='synthetic-test-token', clock=lambda: self.now)
        self.assertEqual(restarted.resolve('platform', 'request', 'GESTORA-ALFA').keys[old_ids[1]].state,
                         'REVOKED')
        self.now += timedelta(seconds=130)
        self.assertEqual([d.version for d in restarted.resolve('platform', 'request',
                                                               'GESTORA-ALFA').accepted], [3])


if __name__ == '__main__':
    unittest.main()
