"""A partial transport failure must not turn into evidence of zero bytes or a complete write."""
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from tests.platform import write_witness


class WriteWitness(TestCase):
    def observe(self, outcome):
        body, req, op = b'synthetic body', 'request', 'operation'
        records = []
        admission = SimpleNamespace(admitted_at=datetime.now(UTC), connection_id='socket')

        def send(headers, wire):
            if outcome == 'partial':
                raise OSError('private input must stay out of diagnostics')
            return len(wire)

        lower = SimpleNamespace(send=send)
        session = SimpleNamespace(link=SimpleNamespace(link=lower, connection_id='socket', active=admission))

        @contextmanager
        def open_session():
            yield session

        client = SimpleNamespace(client_session=open_session)

        class Worker:
            def run_job(self, db, operation):
                worker.store.prepare_versioned(db, operation, 'participant', 1, req, body, req)
                try:
                    with client.client_session() as active:
                        if outcome == 'stopped':
                            raise ValueError('private input must stay out of diagnostics')
                        active.link.link.send(None, body)
                        raise TimeoutError('private input must stay out of diagnostics')
                except (OSError, ValueError) as exc:
                    worker.failure(exc)
                    worker.log(operation, 'SUBMIT', 'FAILED', attemptId=1, code='FAILED')

        worker = SimpleNamespace(Worker=Worker, store=SimpleNamespace(prepare_versioned=lambda *args: None),
                                 failure=lambda exc: None, log=lambda *args, **fields: records.append(fields))
        with patch.object(write_witness, 'import_module', return_value=client):
            write_witness.install(worker, 'custodian')
        Worker().run_job(None, op)
        self.assertEqual(len(records), 1)
        self.assertNotIn('private input', str(records))
        return records[0]

    def test_write_survives_read_failure(self):
        result = self.observe('complete')
        write = result['requestWrite']
        self.assertEqual((write['connectionId'], write['attemptId'], write['wireHash']),
                         ('socket', 1, sha256(b'synthetic body').hexdigest()))
        self.assertLessEqual(write['beforeWrite'], write['afterWrite'])
        self.assertEqual(result['localFailures'][0][0]['type'], 'TimeoutError')

    def test_stopped_before_lower_transport(self):
        witness = self.observe('stopped')
        self.assertNotIn('requestWrite', witness)
        self.assertEqual(witness['requestPreWrite']['transportCalls'], 0)

    def test_ambiguous_transport_write(self):
        witness = self.observe('partial')
        self.assertNotIn('requestWrite', witness)
        self.assertNotIn('requestPreWrite', witness)
        self.assertEqual(witness['localFailures'][0][0]['type'], 'OSError')
        failed = witness['requestWriteFailure']
        self.assertEqual(failed['wireHash'], sha256(b'synthetic body').hexdigest())
        self.assertLessEqual(failed['beforeWrite'], failed['raisedAt'])
