"""Exercise both publication/absence commit orders against a disposable migrated platform database."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import monotonic, sleep
from types import SimpleNamespace
from uuid import uuid4

import psycopg
from psycopg.types.json import Jsonb

from services.platform import administrator_store as publisher, reconciliation_store as reader

RECIPIENT = 'ADMINISTRADOR-DELTA'


def seed(db, status='PENDING'):
    operation, source = str(uuid4()), str(uuid4())
    boleta = json.loads((Path(__file__).resolve().parents[2] / 'fixtures/boletas/valid.json').read_bytes())
    boleta.update(clientOrderId=operation, administratorId=RECIPIENT)
    snapshot = dict(boleta=boleta, sequence=1, state='SETTLED')
    with db.transaction():
        db.execute("INSERT INTO operations(id,manager_id,boleta,digest) VALUES (%s,'GESTORA-ALFA',%s,%s)",
                   (operation, Jsonb(boleta), bytes(32)))
        db.execute("INSERT INTO message_receipts(message_id,digest,result) VALUES (%s,%s,'{}')", (source, bytes(32)))
        reader.capture(db, operation, 1, snapshot, source, terminal=True)
        db.execute("""INSERT INTO outbox(operation_id,recipient,instruction_version,message_type,payload,administrator_status)
                      VALUES (%s,%s,1,'REGISTER_OPERATION','{}',%s)""", (operation, RECIPIENT, status))
    return operation


def absence(db, operation, job):
    # Only the post-verification store interface is exercised here.
    mid = str(uuid4())
    response = SimpleNamespace(status=400, digest=sha256(mid.encode()).digest(),
                               content=dict(protected=dict(operationId=operation, instructionVersion=1,
                               messageType='ERROR', requestMessageId=str(uuid4()), messageId=mid),
                               payload=dict(code='NOT_FOUND')))
    assert reader.record(db, operation, 1, job, response) == 'NOT_READY'
    reader.defer_absence(db, operation, 1, job, 16)


def slot(db, operation):
    return db.execute("""SELECT next_attempt_at,work_status,last_code,failures FROM reconciliation_jobs
                      WHERE operation_id=%s AND instruction_version=1""", (operation,)).fetchone()


def history(db, operation):
    return db.execute("""SELECT administrator_response_id,checked_at,status FROM reconciliation_results
                      WHERE operation_id=%s ORDER BY checked_at""", (operation,)).fetchall()


def audit(dsn):
    with (psycopg.connect(dsn, autocommit=True) as first, psycopg.connect(dsn, autocommit=True) as second,
          ThreadPoolExecutor(max_workers=1) as threads):
        for db in (first, second):
            db.execute("SET statement_timeout TO '5s'")
        other = seed(first)
        with first.transaction():
            absence(first, other, reader.due(first, other, 1, RECIPIENT))
        untouched = slot(first, other)
        # An ACK which subsequently rolls back cannot move the reader's schedule.
        with first.transaction(force_rollback=True):
            publisher.confirm(first, other, RECIPIENT)
            assert slot(first, other)[0] < untouched[0]
        assert slot(first, other) == untouched

        for ack_first in (True, False):
            op = seed(first, 'UNKNOWN' if ack_first else 'PENDING')
            job = reader.due(first, op, 1, RECIPIENT)
            assert not job.publication_confirmed

            def confirm(db):
                publisher.confirm(db, op, RECIPIENT)

            def missing(db):
                absence(db, op, job)

            leader, follower = (confirm, missing) if ack_first else (missing, confirm)

            def follow():
                with second.transaction():
                    follower(second)

            with first.transaction():
                leader(first)
                concurrent = threads.submit(follow)
                until = monotonic() + 3
                while not first.execute("SELECT pg_backend_pid()=ANY(pg_blocking_pids(%s))",
                                        (second.info.backend_pid,)).fetchone()[0]:
                    if concurrent.done():
                        concurrent.result()
                        raise AssertionError('transactions did not serialize on the publication')
                    if monotonic() >= until:
                        raise TimeoutError('no lock contention observed')
                    sleep(.01)
            concurrent.result(timeout=5)
            first_absence = history(first, op)
            assert len(first_absence) == 1 and first_absence[0][2] == 'NOT_READY'
            job = reader.due(first, op, 1, RECIPIENT)
            assert job is not None and job.publication_confirmed
            with first.transaction():
                started, = first.execute("SELECT clock_timestamp()").fetchone()
                absence(first, op, job)
            repeat = slot(first, op)
            assert repeat[1:] == ('PENDING', 'NOT_FOUND', 0)
            assert (repeat[0] - started).total_seconds() >= 16
            with first.transaction():
                confirm(first)
            assert slot(first, op) == repeat and history(first, op)[:1] == first_absence
            assert reader.due(first, op, 1, RECIPIENT) is None
            assert first.execute("SELECT reconciliation_status FROM operations WHERE id=%s", (op,)).fetchone() == ('NOT_READY',)
        for state, code, failures in [('PENDING', 'TIMEOUT', 2), ('PENDING', 'NOT_FOUND', 1), ('BLOCKED', 'NOT_FOUND', 5), ('DONE', None, 0)]:
            op = seed(first)
            first.execute("""UPDATE reconciliation_jobs SET last_code=%s,failures=%s,work_status=%s,
                          next_attempt_at=now()+interval '16 seconds' WHERE operation_id=%s""", (code, failures, state, op))
            before = slot(first, op)
            with first.transaction():
                publisher.confirm(first, op, RECIPIENT)
            assert slot(first, op) == before
        assert slot(first, other) == untouched
        return first.execute('SHOW server_version').fetchone()[0]


if __name__ == '__main__':
    print('PASS both commit orders, one wakeup, preserved absence and other schedules on PostgreSQL', audit(sys.argv[1]))
