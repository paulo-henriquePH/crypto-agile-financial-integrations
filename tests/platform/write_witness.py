"""Observe persisted request bytes and the admitted TLS write in a serial lab worker."""
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from traceback import extract_tb
from unittest.mock import patch


def error_chain(error):
    """Record locations and known protocol errors only. Exceptions can contain a full request."""
    result, seen = [], set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        frames = []
        for frame in extract_tb(error.__traceback__):
            parts = Path(frame.filename).parts
            relative = '/'.join(parts[parts.index('repo') + 1:]) if 'repo' in parts else parts[-1]
            frames.append(dict(source=relative, function=frame.name, line=frame.lineno))
        item = dict(type=type(error).__name__, frames=frames)
        if error.args in (('TLS handshake not finished',), ('connection policy no longer current',),
                          ('emission policy changed',)):
            item['reason'] = error.args[0]
        detail = getattr(error, 'detail', None)
        if isinstance(detail, dict):
            item['tls'] = {k: detail[k] for k in ('stage', 'return', 'sslError', 'verifyCode') if k in detail}
        result.append(item)
        error = error.__cause__ or error.__context__
    return result


def install(worker, role):
    client_module = import_module('services.platform.custody' if role == 'custodian' else
                                  'services.platform.administrator')
    run_job = worker.Worker.run_job
    prepare = worker.store.prepare_versioned
    classifier = 'failure' if role == 'custodian' else 'classify'
    classify = getattr(worker, classifier)

    def observed_job(self, db, operation):
        connect, log = client_module.client_session, worker.log
        prepared = None
        completed = interrupted = None
        connection = None
        calls = 0
        failures = []

        def observed_failure(error):
            failures.append(error_chain(error))
            return classify(error)

        def observed_prepare(db, op, recipient, attempt, request_id, wire, correlation_id=None):
            nonlocal prepared
            result = prepare(db, op, recipient, attempt, request_id, wire, correlation_id)
            prepared = dict(attemptId=attempt, operationId=op, messageId=request_id,
                            wireHash=sha256(wire).hexdigest())
            return result

        @contextmanager
        def observed_connection(*args, **kwargs):
            nonlocal connection
            with connect(*args, **kwargs) as session:
                admission_link = session.link
                connection = admission_link.connection_id
                transport = admission_link.link
                send = transport.send
                def observe_write(headers, wire, **kwargs):
                    nonlocal calls, completed, interrupted
                    calls += 1
                    assert calls == 1 and prepared and prepared['wireHash'] == sha256(wire).hexdigest()
                    admission = admission_link.active
                    assert admission and admission.connection_id == connection
                    before = datetime.now(UTC)
                    try:
                        result = send(headers, wire, **kwargs)
                    except Exception:
                        interrupted = dict(**prepared, connectionId=connection, beforeWrite=before.isoformat(),
                                           raisedAt=datetime.now(UTC).isoformat(),
                                           admittedAt=admission.admitted_at.isoformat())
                        raise
                    after = datetime.now(UTC)
                    completed = dict(**prepared, connectionId=connection, beforeWrite=before.isoformat(),
                                     afterWrite=after.isoformat(), admittedAt=admission.admitted_at.isoformat())
                    return result
                with patch.object(transport, 'send', observe_write):
                    yield session

        def observed_log(op, action, result, **fields):
            if result == 'FAILED' and failures:
                fields['localFailures'] = failures
            if prepared and result not in ('SENT', 'QUERY', 'SENDING'):
                assert fields['attemptId'] == prepared['attemptId'] and op == prepared['operationId']
                if completed:
                    fields['requestWrite'] = completed
                elif interrupted:
                    fields['requestWriteFailure'] = interrupted
                elif calls == 0:
                    fields['requestPreWrite'] = dict(**prepared, connectionId=connection, transportCalls=0,
                                                     stoppedAt=datetime.now(UTC).isoformat(), reason=fields['code'])
                # A failed lower-layer send may be partial. Preserve the failure without asserting zero bytes.
            return log(op, action, result, **fields)
        with patch.object(worker.store, 'prepare_versioned', observed_prepare), \
             patch.object(client_module, 'client_session', observed_connection), patch.object(worker, 'log', observed_log), \
             patch.object(worker, classifier, observed_failure):
            return run_job(self, db, operation)

    worker.Worker.run_job = observed_job
