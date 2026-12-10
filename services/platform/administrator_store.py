"""Durable SOAP work on the platform database, without financial state writes."""
from datetime import datetime
from hashlib import sha256
from typing import NamedTuple
from uuid import UUID

import rfc8785
from psycopg.types.json import Jsonb

from c1.runtime import require
from .store import state_fields

REGISTER, GET = 'REGISTER_OPERATION', 'QUERY_ADMIN_RECORD'
KEY = "operation_id=%s AND recipient=%s AND message_type='REGISTER_OPERATION' AND instruction_version=1"


def unpack_wire(wire, binding=None, *, soap):
    """Read only the exact signed-content location; authentication is upstream.

    The bytes must also match a previously verified response receipt when used
    as absence evidence. Never use this parser to establish trust by itself.
    """
    require(type(wire) is bytes and 0 < len(wire) <= 262144, 'delivery wire size')
    if not soap:
        from c1.runtime import body
        document = body.json_document(wire)
        actual = 'v2' if set(document) == {'payload', 'signatures'} else 'v1'
        require(binding is None or binding == actual, 'delivery binding mismatch')
        binding = actual
        if binding == 'v2':
            from c1.jws import unb64u
            require(set(document) == {'payload', 'signatures'}
                    and type(document['signatures']) is list
                    and bool(document['signatures']), 'delivery JWS shape')
            document = body.json_document(unb64u(document['payload']))
        else:
            require(binding == 'v1' and set(document) == {'protected', 'payload', 'signatures'}
                    and type(document['signatures']) is list
                    and bool(document['signatures']), 'delivery JSON shape')
        if binding == 'v2':
            require(set(document) == {'protected', 'payload'}, 'delivery JWS content')
        return document['protected'], document['payload']
    from lxml import etree
    from c1.runtime import body
    from c1.security import fields
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    root = etree.fromstring(wire, parser)
    require(root.tag == body.S + 'Envelope' and not root.getroottree().docinfo.doctype,
            'delivery SOAP shape')
    head = root.find(body.S + 'Header')
    target = root.find(body.S + 'Body')
    require(target is not None and len(target) == 1, 'delivery SOAP Body')
    content = target[0]
    if content.tag == body.S + 'Fault':
        detail = content.find(body.S + 'Detail')
        require(detail is not None and len(detail) == 1, 'delivery SOAP Fault detail')
        content = detail[0]
    actual = 'v2' if head is not None else 'v1'
    require(binding is None or binding == actual, 'delivery binding mismatch')
    binding = actual
    if binding == 'v2':
        require(head is not None and head.find('{http://docs.oasis-open.org/wss/2004/01/'
                                              'oasis-200401-wss-wssecurity-secext-1.0.xsd}Security') is not None,
                'delivery WS-Security')
        signed = content
    else:
        require(binding == 'v1' and head is None and content.tag == body.C + 'Message'
                and len(content) == 2, 'delivery SOAP v1')
        signed = content[0]
    require(signed.tag == body.C + 'SignedContent' and len(signed) == 2
            and signed[0].tag == body.C + 'Protected' and signed[1].tag == body.C + 'Payload',
            'delivery signed content')
    # The C1 projector intentionally rejects policy versions other than 1.
    # Only this protected field varies in a versioned delivery journal; do not
    # weaken C1 parsing or infer authorization from the extracted value.
    if binding == 'v1':
        protected = fields(signed[0])
    else:
        protected = {}
        for child in signed[0]:
            name = etree.QName(child).localname
            key = name[0].lower() + name[1:]
            if name == 'Signers':
                value = [dict(n.attrib) for n in child]
            elif name in ('PolicyVersion', 'InstructionVersion'):
                text = body.text(child)
                require(text.isdecimal() and str(int(text)) == text, 'delivery SOAP integer')
                value = int(text)
            else:
                value = body.text(child)
            require(key not in protected, 'duplicate protected field')
            protected[key] = value
        require(type(protected.get('policyVersion')) is int and protected['policyVersion'] > 0
                and protected.get('instructionVersion') == 1, 'delivery SOAP version')
    return protected, fields(signed[1])


def check_prepared(p, payload, *, operation, recipient, action, request_id,
                   policy_version, expected):
    require(p.get('messageId') == str(request_id)
            and p.get('operationId') == str(operation)
            and p.get('messageType') == action
             and p.get('senderId') == 'PLATFORM'
            and p.get('recipientId') == recipient
            and p.get('instructionVersion') == 1
            and p.get('policyVersion') == policy_version
            and 'requestMessageId' not in p
             and payload == expected, 'prepared wire/intent mismatch')


def wire_binding(policy):
    return policy.binding


def business(manager, boleta, fact):
    return dict(managerId=manager, boleta=boleta, **{**state_fields(fact), 'sequence': str(fact['sequence'])})


def enqueue(db, operation, manager, boleta, fact):
    # Called only when applying a new verified terminal custody fact; neither
    # a local rejection nor a replay or old terminal projection calls this.
    db.execute("""INSERT INTO outbox(operation_id,recipient,message_type,instruction_version,payload,administrator_status)
                  VALUES (%s,%s,%s,1,%s,'PENDING')""",
               (operation, boleta['administratorId'], REGISTER, Jsonb(business(manager, boleta, fact))))


def owner(db, operation):
    return db.execute("""SELECT manager_id,boleta->>'portfolioId',boleta->>'administratorId'
                         FROM operations WHERE id=%s AND instruction_version=1""", (operation,)).fetchone()


class Job(NamedTuple):
    payload: dict
    status: str
    due: bool
    failures: int
    authority: UUID | None
    expires: datetime | None
    manager: str
    boleta: dict
    fact: dict | None

    @property
    def scope(self):
        return (self.manager, self.boleta['portfolioId'])

    def check(self, recipient):
        require(self.fact is not None and self.fact['origin'] == 'CUSTODIAN'
                and self.fact['state'] in ('SETTLED', 'SETTLEMENT_FAILED', 'REJECTED')
                and self.boleta['administratorId'] == recipient
                and self.payload == business(self.manager, self.boleta, self.fact), 'administrator outbox intent')


def reserve(db, operation, recipient):
    return db.execute('SELECT pg_try_advisory_lock(212,hashtext(%s))',
                      (f'{recipient}/{operation}',)).fetchone()[0]


def ready(db, recipient):
    return db.execute("""SELECT operation_id FROM outbox WHERE recipient=%s AND message_type=%s
        AND instruction_version=1 AND administrator_status IN ('PENDING','UNKNOWN')
        AND next_attempt_at<=now() ORDER BY operation_id""", (recipient, REGISTER)).fetchall()


def lock(db, operation, recipient):
    row = db.execute("""SELECT q.payload,q.administrator_status,q.next_attempt_at<=now(),q.recovery_failures,
        q.absence_id,CASE WHEN q.absence_expires_at>clock_timestamp() AND EXISTS
        (SELECT FROM delivery_absence_proofs p WHERE p.response_id=q.absence_id AND p.link='administrator')
        THEN q.absence_expires_at END,
        o.manager_id,o.boleta,(SELECT event FROM custody_facts WHERE operation_id=o.id ORDER BY sequence DESC LIMIT 1)
        FROM outbox q JOIN operations o ON o.id=q.operation_id
        WHERE q.operation_id=%s AND q.recipient=%s AND q.message_type=%s AND q.instruction_version=1
        FOR UPDATE OF q""", (operation, recipient, REGISTER)).fetchone()
    return Job(*row) if row else None


def unfinished(db, operation, recipient):
    return db.execute("""SELECT id,action,request_id FROM administrator_attempts
        WHERE operation_id=%s AND recipient=%s AND finished_at IS NULL""", (operation, recipient)).fetchone()


def begin(db, operation, recipient, action, proof):
    attempt, = db.execute("""INSERT INTO administrator_attempts(operation_id,recipient,action,authority_id)
        VALUES (%s,%s,%s,%s) RETURNING id""", (operation, recipient, action, proof)).fetchone()
    db.execute(f'UPDATE outbox SET absence_id=NULL,absence_expires_at=NULL WHERE {KEY}', (operation, recipient))
    return attempt


def record_absence(db, operation, recipient, query_attempt, response_wire):
    """Only a wire matching the verified receipt supplies signed absence expiry."""
    from c1.security import utc
    require(type(response_wire) is bytes, 'absence wire')
    response_digest = sha256(response_wire).digest()
    p, payload = unpack_wire(response_wire, soap=True)
    response_id = p.get('messageId')
    row = db.execute("""SELECT a.request_id,a.response_id,a.outcome,m.result,m.digest
        FROM administrator_attempts a JOIN message_receipts m ON m.message_id=%s
        WHERE a.id=%s AND a.operation_id=%s AND a.recipient=%s
          AND a.action=%s FOR UPDATE OF a""",
        (response_id, query_attempt, operation, recipient, GET)).fetchone()
    require(row is not None and row[0] is not None and str(row[1]) == response_id
            and row[2] == 'NOT_FOUND' and row[4] == response_digest,
            'absence not verified against receipt')
    result = row[3]
    require(result.get('kind') == 'ADMINISTRATOR_RESPONSE' and result.get('messageType') == 'ERROR'
            and result.get('code') == 'NOT_FOUND' and str(result.get('status')) == '400'
            and result.get('operationId') == str(operation)
            and result.get('requestMessageId') == str(row[0])
            and p.get('messageId') == str(response_id)
            and p.get('requestMessageId') == str(row[0])
            and p.get('operationId') == str(operation)
            and p.get('messageType') == 'ERROR'
             and p.get('senderId') == recipient and p.get('recipientId') == 'PLATFORM'
            and payload.get('code') == 'NOT_FOUND'
            and payload.get('retryable') is False
            and payload.get('correlationId') == str(row[0]), 'absence correlation')
    request_id = row[0]
    expires = utc(p['expiresAt'])
    row = db.execute(f"""SELECT absence_id,administrator_status FROM outbox
        WHERE {KEY} FOR UPDATE""", (operation, recipient)).fetchone()
    require(row is not None and row[0] is None and row[1] == 'UNKNOWN', 'absence not eligible')
    require(db.execute('SELECT %s > clock_timestamp()', (expires,)).fetchone()[0],
            'absence expired')
    db.execute("""INSERT INTO delivery_absence_proofs
        (response_id,link,query_attempt,request_id,operation_id,recipient,response_digest,signed_expires_at)
        VALUES (%s,'administrator',%s,%s,%s,%s,%s,%s)""",
        (response_id, query_attempt, request_id, operation, recipient, response_digest, expires))
    db.execute(f"""UPDATE outbox SET absence_id=%s,absence_expires_at=%s,
        next_attempt_at=clock_timestamp() WHERE {KEY}""", (response_id, expires, operation, recipient))


def begin_versioned(db, operation, recipient, action, *, integration_id, binding, policy_version):
    """Reserve one publication/query in a transaction; never repeat an inconclusive write."""
    require(action in (REGISTER, GET) and integration_id and binding in ('v1', 'v2')
            and type(policy_version) is int and policy_version > 0, 'attempt policy')
    row = db.execute(f"""SELECT payload,attempts,absence_id,absence_expires_at,administrator_status
        FROM outbox WHERE {KEY} FOR UPDATE""", (operation, recipient)).fetchone()
    require(row is not None, 'missing delivery intent')
    payload, count, proof, expires, status = row
    require(status in ('PENDING', 'UNKNOWN') and
            (action == GET and status == 'UNKNOWN'
             or action == REGISTER and (status == 'PENDING' and count == 0
                                         or status == 'UNKNOWN' and proof is not None)),
            'query required before resend')
    if action == REGISTER and status == 'UNKNOWN':
        valid = db.execute("""SELECT a.id FROM administrator_attempts a
            JOIN message_receipts m ON m.message_id=a.response_id
            JOIN delivery_absence_proofs proof ON proof.response_id=m.message_id
            WHERE a.operation_id=%s AND a.recipient=%s AND a.action=%s
              AND a.outcome='NOT_FOUND' AND a.response_id=%s
              AND proof.link='administrator' AND proof.query_attempt=a.id
              AND proof.request_id=a.request_id AND proof.operation_id=a.operation_id
              AND proof.recipient=a.recipient AND proof.response_digest=m.digest
              AND proof.signed_expires_at=%s
              AND m.result->>'kind'='ADMINISTRATOR_RESPONSE'
              AND m.result->>'requestMessageId'=a.request_id::text
              AND m.result->>'operationId'=%s
              AND m.result->>'code'='NOT_FOUND'
              AND m.result->>'status'='400'
              AND proof.signed_expires_at > clock_timestamp()""",
            (operation, recipient, GET, proof, expires, str(operation))).fetchone()
        require(valid is not None, 'absence expired or uncorrelated')
    digest = sha256(rfc8785.dumps(payload)).digest()
    attempt, = db.execute("""INSERT INTO administrator_attempts
        (operation_id,recipient,action,authority_id,integration_id,direction,binding,
         policy_version,business_digest) VALUES (%s,%s,%s,%s,%s,'request',%s,%s,%s)
        RETURNING id""", (operation, recipient, action, proof if action == REGISTER else None,
                           integration_id, binding, policy_version, digest)).fetchone()
    # A new query supersedes earlier evidence. A failed query must not leave an
    # older authorization usable for the next write.
    db.execute(f'UPDATE outbox SET absence_id=NULL,absence_expires_at=NULL WHERE {KEY}',
               (operation, recipient))
    return attempt


def prepare_versioned(db, operation, recipient, attempt, request_id, wire, correlation_id=None):
    """Pin the bytes of either the SOAP command or its recovery query."""
    require(type(wire) is bytes and wire and request_id, 'prepared request')
    row = db.execute("""SELECT action,binding,policy_version,business_digest FROM administrator_attempts
        WHERE id=%s AND operation_id=%s AND recipient=%s AND request_id IS NULL
          AND finished_at IS NULL FOR UPDATE""", (attempt, operation, recipient)).fetchone()
    require(row is not None, 'attempt already prepared or closed')
    payload, = db.execute(f'SELECT payload FROM outbox WHERE {KEY}',
                          (operation, recipient)).fetchone()
    require(sha256(rfc8785.dumps(payload)).digest() == row[3], 'business intent changed')
    p, content = unpack_wire(wire, row[1], soap=True)
    check_prepared(p, content, operation=operation, recipient=recipient, action=row[0],
                   request_id=request_id, policy_version=row[2],
                   expected=payload if row[0] == REGISTER else {})
    db.execute("""UPDATE administrator_attempts SET request_id=%s,request_wire=%s,
        prepared_envelope=CASE WHEN action=%s THEN %s ELSE NULL END,correlation_id=%s
        WHERE id=%s""", (request_id, wire, REGISTER, wire, correlation_id, attempt))
    if row[0] == REGISTER:
        db.execute(f'UPDATE outbox SET prepared_envelope=%s,attempts=attempts+1 WHERE {KEY}',
                   (wire, operation, recipient))


def prepared(db, operation, recipient, attempt, action, request, wire):
    saved = wire if action == REGISTER else None
    db.execute('UPDATE administrator_attempts SET request_id=%s,prepared_envelope=%s WHERE id=%s',
               (request, saved, attempt))
    if saved is not None:
        db.execute(f'UPDATE outbox SET prepared_envelope=%s,attempts=attempts+1 WHERE {KEY}',
                   (saved, operation, recipient))


def finish(db, attempt, outcome, *, code=None, response=None, delay=None):
    return db.execute("""UPDATE administrator_attempts SET finished_at=clock_timestamp(),
        outcome=%s,code=%s,response_id=%s,retry_delay_seconds=%s WHERE id=%s RETURNING finished_at""",
        (outcome, code, response, delay, attempt)).fetchone()[0]


def _finish_verified(db, table, attempt, outcome, wire, binding, *, code=None, delay=None):
    """Close a versioned attempt in the verified receipt/effect transaction."""
    require(table in ('administrator_attempts', 'custody_attempts'), 'attempt table')
    soap = table == 'administrator_attempts'
    kind = 'ADMINISTRATOR_RESPONSE' if soap else 'CUSTODY_RESPONSE'
    require(binding in ('v1', 'v2'), 'verified response binding')
    p, _ = unpack_wire(wire, binding, soap=soap)
    version = p.get('policyVersion')
    require(p.get('recipientId') == 'PLATFORM' and type(version) is int and version > 0,
            'response policy or recipient')
    row = db.execute(f"""UPDATE {table} a
        SET finished_at=clock_timestamp(),outcome=%s,code=%s,response_id=m.message_id,
            retry_delay_seconds=%s,response_wire=%s,response_binding=%s,response_policy_version=%s
        FROM message_receipts m
        WHERE a.id=%s AND a.finished_at IS NULL AND a.integration_id IS NOT NULL
            AND a.request_wire IS NOT NULL
            AND a.request_id::text=%s AND a.operation_id::text=%s
            AND a.recipient=%s AND m.message_id::text=%s AND m.digest=%s
            AND m.result->>'kind'=%s AND m.result->>'operationId'=a.operation_id::text
            AND m.result->>'requestMessageId'=a.request_id::text
            AND m.result->>'messageType'=%s
        RETURNING a.finished_at""", (outcome, code, delay, wire, binding, version, attempt,
                                    p.get('requestMessageId'), p.get('operationId'), p.get('senderId'),
                                    p.get('messageId'), sha256(wire).digest(), kind,
                                    p.get('messageType'))).fetchone()
    require(row is not None, 'verified response receipt mismatch')
    return row[0]


def finish_verified(db, attempt, outcome, wire, binding, *, code=None, delay=None):
    return _finish_verified(db, 'administrator_attempts', attempt, outcome, wire, binding,
                            code=code, delay=delay)


def fail(db, operation, recipient, job, attempt, code, *, retry, delays, response=None,
         verified=None):
    failures = job.failures + int(retry)
    delay = delays(failures) if retry else None
    status = 'UNKNOWN' if retry and failures < 5 else 'BLOCKED'
    outcome = 'RETRY' if status == 'UNKNOWN' else status
    finished = (finish_verified(db, attempt, outcome, *verified, code=code, delay=delay)
                if verified is not None else
                finish(db, attempt, outcome, code=code, response=response, delay=delay))
    db.execute(f"""UPDATE outbox SET administrator_status=%s,recovery_failures=%s,
        next_attempt_at=%s::timestamptz+%s*interval '1 second' WHERE {KEY}""",
        (status, failures, finished, delay or 0, operation, recipient))
    return status, delay


def allow_register(db, operation, recipient, proof_id, expires):
    db.execute(f"""UPDATE outbox SET absence_id=%s,absence_expires_at=%s,next_attempt_at=clock_timestamp()
                   WHERE {KEY}""", (proof_id, expires, operation, recipient))


def confirm(db, operation, recipient):
    row = db.execute(f"""UPDATE outbox SET administrator_status='CONFIRMED',recovery_failures=0
        WHERE {KEY} AND administrator_status IN ('PENDING','UNKNOWN') RETURNING instruction_version""",
        (operation, recipient)).fetchone()
    if row:
        # A new confirmation can wake a reader waiting on a signed absence once.
        # Only the reader's next independent SOAP query can produce a conclusion.
        db.execute("""UPDATE reconciliation_jobs SET next_attempt_at=least(next_attempt_at,clock_timestamp())
            WHERE operation_id=%s AND instruction_version=%s AND work_status='PENDING'
              AND failures=0 AND last_code='NOT_FOUND'""", (operation, row[0]))
