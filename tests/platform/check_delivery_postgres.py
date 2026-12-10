"""Disposable PostgreSQL gate for S4-04; run inside the reference peer image.

CAFI_DB_PASSWORD_FILE points to the platform credential mounted from a
dedicated lab scenario. Only synthetic operations are inserted.
"""
import os
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import psycopg
import rfc8785
from psycopg.types.json import Jsonb

from services.platform import administrator_store as admin, custody_store as custody
from tests.platform.test_delivery_journal import wire


def check(condition, label):
    if not condition:
        raise AssertionError(label)


def run(db, module, recipient, command, query, *, soap):
    op, request, response = uuid4(), uuid4(), uuid4()
    original_id, original_wire = uuid4(), b'synthetic-original-wire-' + uuid4().bytes
    payload = {'managerId': 'GESTORA-ALFA', 'boleta': {'clientOrderId': str(op)}}
    raw = wire(op, request, response, soap=soap, expires=datetime.now(timezone.utc) +
               timedelta(seconds=100), peer=recipient, binding='v2', policy_version=2)
    receipt = dict(kind='ADMINISTRATOR_RESPONSE' if soap else 'CUSTODY_RESPONSE',
                   messageType='ERROR', code='NOT_FOUND', status=400 if soap else 404,
                   operationId=str(op), requestMessageId=str(request))
    with db.transaction():
        db.execute("""INSERT INTO operations(id,manager_id,boleta,digest,delivery_status)
                      VALUES (%s,'GESTORA-ALFA',%s,%s,'UNKNOWN')""",
                   (op, Jsonb(payload['boleta']), sha256(b'synthetic').digest()))
        db.execute("""INSERT INTO outbox(operation_id,recipient,message_type,instruction_version,
                       payload,attempts,administrator_status,prepared_envelope)
                       VALUES (%s,%s,%s,1,%s,1,%s,%s)""",
                    (op, recipient, command, Jsonb(payload), 'UNKNOWN' if soap else None,
                     original_wire))
        original_attempt, = db.execute(f"""INSERT INTO
                  {'administrator_attempts' if soap else 'custody_attempts'}
                  (operation_id,recipient,action,request_id,request_wire,prepared_envelope,
                   integration_id,direction,binding,policy_version,business_digest,
                   finished_at,outcome)
                  VALUES (%s,%s,%s,%s,%s,%s,%s,'request','v1',1,%s,clock_timestamp(),%s)
                  RETURNING id""",
                  (op, recipient, command, original_id, original_wire, original_wire,
                   'administrator' if soap else 'custodian',
                   sha256(rfc8785.dumps(payload)).digest(),
                   'RETRY' if soap else 'UNKNOWN')).fetchone()
        db.execute("""INSERT INTO message_receipts(message_id,digest,result)
                      VALUES (%s,%s,%s)""", (response, sha256(raw).digest(), Jsonb(receipt)))
        request_binding, request_version = ('v1', 1) if soap else ('v2', 2)
        attempt = module.begin_versioned(db, op, recipient, query,
                                         integration_id='administrator' if soap else 'custodian',
                                         binding=request_binding, policy_version=request_version)
        request_wire = wire(op, uuid4(), request, soap=soap, expires=datetime.now(timezone.utc) +
                            timedelta(seconds=100), peer=recipient, action=query, payload={},
                            binding=request_binding, policy_version=request_version)
        module.prepare_versioned(db, op, recipient, attempt, request, request_wire)
        module.finish_verified(db, attempt, 'NOT_FOUND', raw, 'v2')
        saved = db.execute(f"""SELECT request_wire,response_wire,response_binding,response_policy_version
                       FROM {'administrator_attempts' if soap else 'custody_attempts'} WHERE id=%s""",
                           (attempt,)).fetchone()
        check(saved == (request_wire, raw, 'v2', 2),
              'response wire or response policy not preserved independently')
        module.record_absence(db, op, recipient, attempt, raw)
        proof, proof_request = db.execute(
            'SELECT response_id,request_id FROM delivery_absence_proofs '
            'WHERE query_attempt=%s AND response_id=%s', (attempt, response)).fetchone()
        check((str(proof), str(proof_request)) == (str(response), str(request)),
              f'verified proof correlation: {proof!r}/{proof_request!r} != {response!r}/{request!r}')
    # The same persisted proof survives reconnect; reissuing the original
    # command consumes it, without modifying the prior attempt or its bytes.
    return op, response, raw, original_attempt, original_id, original_wire


def consume(db, module, recipient, command, *, op, response, raw, original_attempt,
            original_id, original_wire, soap):
    with db.transaction():
        attempt = module.begin_versioned(db, op, recipient, command,
                                         integration_id='administrator' if soap else 'custodian',
                                          binding='v2', policy_version=2)
        proof, = db.execute(f'SELECT authority_id FROM '
                            f'{"administrator_attempts" if soap else "custody_attempts"} '
                            'WHERE id=%s', (attempt,)).fetchone()
        check(proof == response, 'single-use authority')
        old = db.execute(f"""SELECT request_id,request_wire,policy_version FROM
                        {'administrator_attempts' if soap else 'custody_attempts'}
                        WHERE id=%s""", (original_attempt,)).fetchone()
        check(old == (original_id, original_wire, 1), 'original attempt bytes/policy mutated')
        new_id = uuid4()
        new_wire = wire(op, original_id, new_id, soap=soap,
                        expires=datetime.now(timezone.utc)+timedelta(seconds=60),
                        peer=recipient, action=command, payload={'managerId': 'GESTORA-ALFA',
                                                                   'boleta': {'clientOrderId': str(op)}},
                        binding='v2', policy_version=2)
        module.prepare_versioned(db, op, recipient, attempt, new_id, new_wire)
        check(db.execute(f"""SELECT request_id,request_wire FROM
                        {'administrator_attempts' if soap else 'custody_attempts'}
                        WHERE id=%s""", (attempt,)).fetchone() == (new_id, new_wire),
              'new attempt did not pin distinct wire')
        check(new_id != original_id, 'new attempt reused original messageId')
        check(db.execute('SELECT count(*) FROM delivery_absence_proofs WHERE response_id=%s',
                         (response,)).fetchone()[0] == 1, 'proof retained')
    try:
        with db.transaction():
            module.begin_versioned(db, op, recipient, command,
                                   integration_id='administrator' if soap else 'custodian',
                                    binding='v2', policy_version=2)
    except ValueError as exc:
        check('query required' in str(exc), 'repeat must require query')
    else:
        raise AssertionError('absence proof reused')
    check(db.execute('SELECT count(*) FROM delivery_absence_proofs WHERE response_id=%s',
                      (response,)).fetchone()[0] == 1, 'proof was changed')
    try:
        with db.transaction():
            db.execute(f"""UPDATE {'administrator_attempts' if soap else 'custody_attempts'}
                         SET request_wire=%s WHERE id=%s""", (b'rewritten', original_attempt))
    except psycopg.errors.RaiseException as exc:
        check('immutable' in str(exc), 'wrong failure when rewriting old attempt')
    else:
        raise AssertionError('persisted original wire could be rewritten')


def found(db, module, recipient, command, query, *, soap):
    """A persisted found result closes UNKNOWN without granting a resend."""
    op, request, response = uuid4(), uuid4(), uuid4()
    payload = {'managerId': 'GESTORA-ALFA', 'boleta': {'clientOrderId': str(op)}}
    with db.transaction():
        db.execute("""INSERT INTO operations(id,manager_id,boleta,digest,delivery_status)
                      VALUES (%s,'GESTORA-ALFA',%s,%s,'UNKNOWN')""",
                   (op, Jsonb(payload['boleta']), sha256(b'synthetic-found').digest()))
        db.execute("""INSERT INTO outbox(operation_id,recipient,message_type,instruction_version,
                      payload,attempts,administrator_status)
                      VALUES (%s,%s,%s,1,%s,1,%s)""",
                   (op, recipient, command, Jsonb(payload), 'UNKNOWN' if soap else None))
        if not soap:
            db.execute("""INSERT INTO operation_events(operation_id,event) VALUES (%s,%s)""",
                       (op, Jsonb(dict(operationId=str(op), sequence=1, state='SENT',
                                       previousState='VALIDATED', eventId=str(uuid4()),
                                       instructionVersion=1, occurredAt=datetime.now(timezone.utc).isoformat(),
                                       origin='PLATFORM'))))
        db.execute("""INSERT INTO message_receipts(message_id,digest,result)
                      VALUES (%s,%s,%s)""",
                   (response, sha256(b'synthetic-found-response').digest(),
                    Jsonb(dict(kind='ADMINISTRATOR_RESPONSE' if soap else 'CUSTODY_RESPONSE',
                               operationId=str(op), requestMessageId=str(request),
                               messageType='RESULT'))))
        attempt, = db.execute(f"""INSERT INTO {'administrator_attempts' if soap else 'custody_attempts'}
                      (operation_id,recipient,action,request_id,response_id,finished_at,outcome)
                      VALUES (%s,%s,%s,%s,%s,clock_timestamp(),%s) RETURNING id""",
                              (op, recipient, query, request, response,
                               'CONFIRMED' if soap else 'PROJECTED')).fetchone()
        if soap:
            module.confirm(db, op, recipient)
        else:
            module.receive(db, str(op), recipient, 1)
    with psycopg.connect(**dict(host='db', dbname='platform', user='platform',
                                password=Path(os.environ['CAFI_DB_PASSWORD_FILE']).read_text().strip())) as restarted:
        with restarted.transaction():
            try:
                module.begin_versioned(restarted, op, recipient, command,
                                       integration_id='administrator' if soap else 'custodian',
                                       binding='v1' if soap else 'v2', policy_version=1 if soap else 2)
            except ValueError as exc:
                check('query required' in str(exc), 'found record did not prohibit resend')
            else:
                raise AssertionError('found record authorized a second submission')
            check(restarted.execute(f"""SELECT count(*) FROM
                  {'administrator_attempts' if soap else 'custody_attempts'}
                  WHERE operation_id=%s AND action=%s""", (op, command)).fetchone()[0] == 0,
                  'found case generated a submission attempt')
            check(restarted.execute('SELECT count(*) FROM delivery_absence_proofs WHERE operation_id=%s',
                                    (op,)).fetchone()[0] == 0,
                  'found case created an absence proof')


def main():
    password = Path(os.environ['CAFI_DB_PASSWORD_FILE']).read_text().strip()
    args = dict(host='db', dbname='platform', user='platform', password=password)
    for module, recipient, command, query, soap in (
            (custody, 'CUSTODIANTE-GAMA', custody.KIND, custody.QUERY, False),
            (admin, 'ADMINISTRADOR-DELTA', admin.REGISTER, admin.GET, True)):
        with psycopg.connect(**args) as db:
            op, response, raw, original_attempt, original_id, original_wire = run(
                db, module, recipient, command, query, soap=soap)
        with psycopg.connect(**args) as db:
            consume(db, module, recipient, command,
                    op=op, response=response, raw=raw, original_attempt=original_attempt,
                    original_id=original_id, original_wire=original_wire, soap=soap)
        with psycopg.connect(**args) as db:
            found(db, module, recipient, command, query, soap=soap)
    print('PASS PostgreSQL: correlated absence, found result, reconnect and single-use proof on REST/SOAP')


if __name__ == '__main__':
    main()
