"""Test-only barrier between the remote transaction commit and its HTTP response."""

from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from time import monotonic, sleep

from c1 import metrics
from c1.live_policy import resolve
from c1.transport import AdmissionLink, send_response
from services.platform.messages import CREDENTIAL


def delayed_client(role):
    """Hold the client's response read until PostgreSQL activates v2 on its endpoint."""
    if role == 'platform':
        from tests.platform.activation_manager import main as run
        directory = CREDENTIAL
    elif role == 'custodian':
        from services.platform.custody_worker import CREDENTIAL as directory, main as run
    else:
        from services.platform.administrator import CREDENTIAL as directory
        from services.platform.administrator_worker import main as run

    original = AdmissionLink.receive
    observations = []

    def receive(link, header_type):
        admitted = link.active
        assert not link.server and admitted.policy_version == 1 and not observations
        while monotonic() < admitted.deadline:
            decision = resolve(directory, role, True)
            if decision.emission.version == 2:
                break
            sleep(0.05)
        else:
            raise TimeoutError('client did not observe activation within admission deadline')
        start = datetime.now(UTC)
        assert admitted.admitted_at < decision.activate_at <= start < decision.previous_until
        result = original(link, header_type)
        observations.append((admitted, decision, start, datetime.now(UTC)))
        return result

    AdmissionLink.receive = receive
    del sys.argv[1:3]
    try:
        assert run() in (None, 0)
    finally:
        AdmissionLink.receive = original
    (observation,) = observations
    admitted, decision, start, received = observation
    finished = datetime.now(UTC)
    remaining = admitted.deadline - monotonic()
    assert remaining > 0 and finished < decision.previous_until
    print(json.dumps(dict(event='delayed-read', connectionId=admitted.connection_id,
                          activateAt=decision.activate_at.isoformat(), readStartedAt=start.isoformat(),
                          receivedAt=received.isoformat(), verifiedBefore=finished.isoformat(),
                          previousUntil=decision.previous_until.isoformat(), remainingSeconds=remaining)), flush=True)


def main(role):
    if role == 'platform':
        from services.platform import serve

        command = 'CREATE_OPERATION'
    elif role == 'custodian':
        from services.custodian import serve

        command = 'SUBMIT_INSTRUCTION'
    else:
        from services.administrator import serve

        command = 'REGISTER_OPERATION'

    transact = serve.transact

    def crossing(*args):
        result = transact(*args)
        request = result[0]
        hold_error = request.action.startswith('QUERY_') and Path('/tmp/error-after-activation').exists()
        if hold_error:
            assert request.error_only == 'NOT_FOUND' and result[1][-1]['code'] == 'NOT_FOUND'
        if hold_error or (request.action == command and Path('/tmp/return-after-activation').exists()):
            session = args[-1] if role == 'administrator' else args[2]
            admission = session.link.active
            committed = datetime.now(UTC)
            limit = monotonic() + 10
            while monotonic() < limit:
                decision = resolve(CREDENTIAL, role, True)
                if decision.emission.version == 2:
                    assert (
                        admission.policy_version == 1
                        and admission.admitted_at <= committed < decision.activate_at
                    )
                    print(
                        json.dumps(
                            dict(
                                event='crossing-error' if hold_error else 'crossing-response',
                                decisionBefore=committed.isoformat(),
                                operationId=request.operation,
                                requestMessageId=request.message,
                                admittedAt=admission.admitted_at.isoformat(),
                                activateAt=decision.activate_at.isoformat(),
                            )
                        ),
                        flush=True,
                    )
                    break
                sleep(0.05)
            else:
                raise RuntimeError('activation not observed before response')
        return result

    serve.transact = crossing

    def reply(session, signer, route, request, template, secret, status):
        if request.action.startswith('QUERY_') and Path('/tmp/error-after-activation').exists():
            wire = send_response(session, signer, route, request, template, secret, status)
            print(json.dumps(dict(event='sent-error', requestMessageId=request.message,
                                  responseHash=sha256(wire).hexdigest())), flush=True)
            return wire
        marker = Path('/tmp/drop-at-activation')
        try:
            target = marker.read_text().strip()
        except FileNotFoundError:
            target = None
        if request.action != command or target is None or (target and target != request.operation):
            return send_response(session, signer, route, request, template, secret, status)
        assert status == (202 if role == 'custodian' else 200)
        admission = session.link.active
        committed = datetime.now(UTC)
        assert admission.policy_version == signer.policy.version == 1
        end = monotonic() + 10
        while monotonic() < end:
            decision = resolve(CREDENTIAL, role, True)
            if decision.emission.version == 2:
                assert admission.admitted_at <= committed < decision.activate_at <= datetime.now(UTC)
                print(
                    json.dumps(
                        dict(
                            event='response-withheld',
                            action=command,
                            operationId=request.operation,
                            requestMessageId=request.message,
                            committedBefore=committed.isoformat(),
                            activateAt=decision.activate_at.isoformat(),
                            admittedAt=admission.admitted_at.isoformat(),
                            connectionId=admission.connection_id,
                            requestMetrics=dict(connection=metrics._current().connection,
                                                observed=metrics._current().observed,
                                                policy=dict(inbound=metrics._current().policy['inbound']),
                                                mechanisms=dict(verified=metrics._current().mechanisms['verified'])),
                            group=admission.group,
                            protocol=session.observation['protocol'],
                        )
                    ),
                    flush=True,
                )
                sleep(11)  # no response bytes before the client's total deadline
                return
            sleep(0.05)
        raise RuntimeError('activation not observed within exchange')

    if role in ('custodian', 'administrator') and os.getenv('CAFI_TEST_OBSERVE_COMMIT') == '1':
        from tests.platform.interrupted_response import observe_transactions
        def record_commit(tx):
            m = metrics._current()
            print(json.dumps(dict(event='authenticated-commit', service=role, **tx,
                                  metrics=dict(connection=m.connection, observed=m.observed,
                                               policy=dict(inbound=m.policy['inbound']),
                                               mechanisms=dict(verified=m.mechanisms['verified'])))), flush=True)
        observe_transactions(serve, role, after_commit=record_commit)
    serve.send_response = reply
    with serve.Server(('0.0.0.0', 8443), serve.Handler) as server:
        server.serve_forever()


if __name__ == '__main__':
    if sys.argv[1] == 'delayed-client':
        delayed_client(sys.argv[2])
    else:
        main(sys.argv[1])
