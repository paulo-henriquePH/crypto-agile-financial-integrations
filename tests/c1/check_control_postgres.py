"""Disposable PostgreSQL gate for the S4-02 control state machine.

Run against a dedicated lab scenario; neither the probe nor keys are production
credentials. This does not claim remote ACK or TLS capability.
"""
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg

from c1.control import Control, stamp
from tests.c1.test_control_probe import CapabilityProbe


def main():
    password = Path(os.environ['CAFI_DB_PASSWORD_FILE']).read_text().strip()
    bootstrap_password = Path(os.environ['CAFI_DB_BOOTSTRAP_FILE']).read_text().strip()
    rows = json.loads(Path('contracts/vectors/signed/corpus/trust.json').read_text())['keys']
    keys = [dict(row, usage='MESSAGE') for row in rows
            if row['senderId'] in ('GESTORA-ALFA', 'PLATFORM')]
    now = datetime(2026, 12, 8, 12, tzinfo=UTC)
    a, u = now + timedelta(seconds=20), now + timedelta(seconds=150)
    calls = []

    def direction(sender, recipient, profile):
        alg = 'ML-DSA-65' if profile == 'jws-ml65' else 'ECDSA-P256-SHA256'
        kid = next(k['keyId'] for k in keys if k['senderId'] == sender and k['algorithm'] == alg)
        return dict(senderId=sender, recipientId=recipient, wireProfile=profile,
                    tlsGroup='X25519', signingKeyIds=[kid], trustedKeyIds=[kid],
                    scopes=[['GESTORA-ALFA', 'FUNDO-ALFA']])

    def policy(version, previous, profile):
        return dict(integrationId='platform', version=version, previousVersion=previous,
                    directions={'request': direction('GESTORA-ALFA', 'PLATFORM', profile),
                                'response': direction('PLATFORM', 'GESTORA-ALFA', profile)},
                    activateAt=stamp(a), acceptPreviousUntil=stamp(u),
                    clockSkewSeconds=5, maxMessageAgeSeconds=120)

    def probe(peer, direction, candidate, trusted):
        calls.append((peer, direction))
        return True  # synthetic; a real bilateral adapter remains required

    salt = b'\x02' * 16
    token = 'synthetic-control-test-token'
    with psycopg.connect(host='db', dbname='platform', user='postgres',
                         password=bootstrap_password) as root:
        # Offline actor enrollment: the operator cannot enroll itself.
        root.execute('INSERT INTO control_operators (actor,salt,token_hash) VALUES (%s,%s,%s)',
                     ('synthetic-operator', salt.hex(),
                      hashlib.scrypt(token.encode(), salt=salt, n=16384, r=8, p=1).hex()))
    with psycopg.connect(host='db', dbname='platform', user='platform',
                         password=Path(os.environ['CAFI_DB_SERVICE_FILE']).read_text().strip()) as financial:
        try:
            with financial.transaction():
                financial.execute('SELECT 1 FROM control_policies')
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError('financial service could read operator control state')
    with psycopg.connect(host='db', dbname='platform', user='control_operator', password=password) as db:
        try:
            with db.transaction():
                db.execute("INSERT INTO control_operators (actor,salt,token_hash) VALUES "
                           "('self-enrolled','00','00')")
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError('operator could enroll itself')
        control = Control(db, actor='synthetic-operator', token=token,
                          clock=lambda: now, probe=probe, placeholders='%s')
        for key in keys:
            control.register_key(key)
        control.install_initial(policy(1, 0, 'legacy'))
        candidate = policy(2, 1, 'jws-ml65')
        control.prepare(candidate)
        assert len(calls) == 4
        control.schedule('platform', 2)
        control.resume('administrator', 'synthetic-blocked-attempt')
        assert control.resolve('platform', 'request', 'GESTORA-ALFA').emission.version == 1
        with psycopg.connect(host='db', dbname='platform', user='control_operator',
                             password=password) as restarted:
            active = Control(restarted, actor='synthetic-operator', token=token,
                             clock=lambda: a, placeholders='%s')
            assert active.resolve('platform', 'request', 'GESTORA-ALFA').emission.version == 2
            assert active.resolve('platform', 'request', 'GESTORA-ALFA').state == 'ACTIVE'
            # The document and ACKs cannot be rewritten even by the DB owner.
            for sql in (
                "UPDATE control_policies SET document='{}' WHERE integration_id='platform' AND version=2",
                "DELETE FROM control_acks WHERE integration_id='platform' AND version=2",
            ):
                try:
                    with restarted.transaction():
                        restarted.execute(sql)
                except (psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException):
                    pass
                else:
                    raise AssertionError('control record was mutable')
            active.revoke(candidate['directions']['request']['signingKeyIds'][0])
            try:
                active.resolve('platform', 'request', 'GESTORA-ALFA')
            except ValueError:
                pass
            else:
                raise AssertionError('revoked emission key accepted')
        with psycopg.connect(host='db', dbname='platform', user='control_operator',
                             password=password) as reopened:
            closed = Control(reopened, actor='synthetic-operator', token=token,
                             clock=lambda: u, placeholders='%s')
            assert closed.resolve('platform', 'response', 'PLATFORM').state == 'PREVIOUS_CLOSED'
            assert len(closed.resolve('platform', 'response', 'PLATFORM').accepted) == 1
            assert reopened.execute("SELECT count(*) FROM control_audit WHERE command='advance'").fetchone()[0] >= 2
    with psycopg.connect(host='db', dbname='platform', user='postgres',
                         password=bootstrap_password) as root:
        assert root.execute('SELECT integration_id,attempt_id,actor FROM control_resume_requests').fetchall() == [
            ('administrator', 'synthetic-blocked-attempt', 'synthetic-operator')]
    print('PASS PostgreSQL control: prepare/schedule, restart, immutable ACK, revocation and window')
    print('PASS PostgreSQL control: audited resume request survived reconnect')
    # A second participant database keeps newly provisioned keys and the live
    # proof independent of the deterministic state-machine fixture above.
    with psycopg.connect(host='db', dbname='custodian', user='postgres',
                         password=bootstrap_password) as root:
        root.execute('INSERT INTO control_operators (actor,salt,token_hash) VALUES (%s,%s,%s)',
                     ('synthetic-operator', salt.hex(),
                      hashlib.scrypt(token.encode(), salt=salt, n=16384, r=8, p=1).hex()))
    with psycopg.connect(host='db', dbname='custodian', user='control_operator', password=password) as db:
        CapabilityProbe().trial('custodian', 'jws-dual', control=True,
                                postgres=(db, 'synthetic-operator', token))
    print('PASS PostgreSQL control: live bilateral TLS and DUAL proof persisted before scheduling')


if __name__ == '__main__':
    main()
