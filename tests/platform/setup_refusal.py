"""Inspect a local policy refusal before the authenticated session reaches the application."""
from datetime import UTC, datetime
from uuid import UUID

import h11
from c1 import runtime
from c1.transport import AdmissionLink, AdmissionRefused, PolicyConnections
from c1.security import Boundary, EmissionPolicyChanged, parse


def socket_opened(sock):
    local, peer = sock.getsockname(), sock.getpeername()
    return dict(openedAt=datetime.now(UTC).isoformat(), localHost=local[0], localPort=local[1],
                peerHost=peer[0], peerPort=peer[1])


def setup_refusal(error, opened, peer, *, entered, transport_calls):
    if type(error) is not AdmissionRefused or opened is None or entered or transport_calls:
        return None
    last = error.__traceback__
    if last is None:
        return None
    frames = []
    while last.tb_next:
        frames.append(last.tb_frame)
        last = last.tb_next
    frame = last.tb_frame
    state = frame.f_locals
    if frame.f_code is runtime.connect.__wrapped__.__code__ and str(error) == 'activation during handshake':
        link, obs = state['managed'], state['observation']
        old, new = state['live_open'].version, link.connection_version
        stage = 'ACTIVATION_DURING_HANDSHAKE'
    elif frame.f_code is AdmissionLink.__init__.__code__ and str(error) == 'connection group differs from current policy':
        callers = [f for f in frames if f.f_code is runtime.connect.__wrapped__.__code__]
        if len(callers) != 1 or callers[0].f_locals.get('live_open') is None:
            return None
        link, obs = state['self'], state['observation']
        old, new = callers[0].f_locals['live_open'].version, state['decision'].version
        stage = 'GROUP_CHANGED_AFTER_HANDSHAKE'
    elif frame.f_code is PolicyConnections.register.__code__ and str(error) == 'session policy changed before registration':
        link, obs = state['link'], state['session'].observation
        old, new = link.connection_version, state['key'].version
        stage = 'POLICY_CHANGED_BEFORE_REGISTRATION'
    else:
        return None
    if (link.last_admission is not None or link.active is not None or new <= old
            or link.http.our_state is not h11.IDLE or link.http.their_state is not h11.IDLE
            or link.http.trailing_data[0] or obs['peerDnsSan'] != peer or obs['verifyCode'] != 0):
        return None
    return dict(**opened, reason=stage, at=datetime.now(UTC).isoformat(), tls=obs,
                connectionId=str(UUID(link.connection_id)), policyBefore=old, policyAfter=new,
                admitted=False, transportCalls=transport_calls, sessionYielded=entered, wireBytes=0)


def worker_guard_stop(exc, session, endpoint, prior, calls):
    link = session.link
    if calls or link.active is not None or prior is not link.last_admission:
        return None
    stack = []
    tb = exc.__traceback__
    while tb:
        stack.append(tb.tb_frame)
        tb = tb.tb_next
    frame = stack[-1]
    state = frame.f_locals
    if type(exc) is EmissionPolicyChanged and frame.f_code is Boundary.require_current_emission.__code__:
        old = state['self'].policy.version
        new = state['decision'].emission.version
        if new <= old:
            return None
        reason = 'EMISSION_POLICY_CHANGED'
    elif type(exc) is AdmissionRefused and frame.f_code is AdmissionLink.admit.__code__ and str(exc) == 'connection policy no longer current':
        old, new = link.connection_version, state['decision'].version
        if new <= old:
            return None
        reason = 'ADMISSION_REFUSED_AT_SEND'
    else:
        return None
    template_id = template_action = template_operation = None
    from services.platform.administrator import Client as Administrator
    for frame in stack:
        if frame.f_code in (Boundary.sign.__code__, Administrator.exchange.__code__) and 'template' in frame.f_locals:
            args = frame.f_locals
            _, protected, _ = parse(args['template'], args['route'].soap, old)
            template_id = protected['messageId']
            template_operation, template_action = protected['operationId'], protected['messageType']
    return dict(**endpoint, at=datetime.now(UTC).isoformat(), reason=reason, policyBefore=old, policyAfter=new,
                connectionId=str(UUID(link.connection_id)), connectionPolicy=link.connection_version,
                lastAdmittedAt=prior.admitted_at.isoformat() if prior else None, tls=session.observation,
                sessionYielded=True, transportCalls=calls, admitted=False, wireBytes=0, templateId=template_id,
                templateOperation=template_operation, templateAction=template_action)


def manager_session(session_factory, directory, witness):
    return policy_session(session_factory, witness, directory, 'manager', 'platform.cafi.test', 4, 10)


def policy_session(session_factory, witness, directory, role, peer, connect_timeout, timeout):
    """Observe the TCP peer before context unwinding closes the socket."""
    from contextlib import contextmanager
    from unittest.mock import patch
    import socket

    connect, send = socket.create_connection, runtime.TimedLink.send
    opened = None
    entered = False
    calls = 0

    def observe_tcp(*args, **kwargs):
        nonlocal opened
        sock = connect(*args, **kwargs)
        opened = socket_opened(sock)
        return sock

    def observe_write(*args, **kwargs):
        nonlocal calls
        calls += 1
        return send(*args, **kwargs)

    @contextmanager
    def session():
        nonlocal entered
        stopped = stopped_socket = None
        with patch.object(socket, 'create_connection', observe_tcp), patch.object(runtime.TimedLink, 'send', observe_write):
            try:
                with session_factory(directory, role, peer, connect_timeout, timeout) as current:
                    entered = True
                    prior = current.link.last_admission
                    try:
                        endpoint = socket_opened(current.link.sock)
                        endpoint["acquiredAt"] = endpoint.pop("openedAt")
                    except OSError:
                        endpoint = None
                    try:
                        yield current
                    except (EmissionPolicyChanged, AdmissionRefused) as exc:
                        if role != 'manager' and endpoint is not None:
                            evidence = worker_guard_stop(exc, current, endpoint, prior, calls)
                            if evidence:
                                stopped, stopped_socket = evidence, current.link.sock
                                witness.append(evidence)
                        raise
            except AdmissionRefused as exc:
                evidence = setup_refusal(exc, opened, peer, entered=entered, transport_calls=calls)
                if evidence:
                    witness.append(evidence)
                raise
            finally:
                if stopped is not None:
                    # The real client session has finished unwinding. Observe actual ownership release.
                    stopped['sessionExit'] = dict(at=datetime.now(UTC).isoformat(), descriptor=stopped_socket.fileno(),
                                                  connectionId=stopped['connectionId'])
    return session()


def install_worker(worker, role):
    from importlib import import_module
    from unittest.mock import patch
    participant = 'custody' if role == 'custodian' else 'administrator'
    client = import_module('services.platform.' + participant)
    original = worker.Worker.run_job

    def observed_job(self, db, operation, *args):
        stops = []
        connect, log = client.client_session, worker.log
        def observe_connection(*args, **kwargs):
            return policy_session(connect, stops, *args, **kwargs)
        def observe_log(op, action, result, **fields):
            if stops:
                assert result == 'FAILED' and len(stops) == 1 and op == operation
                attempted = 'QUERY_ADMIN_RECORD' if role == 'reconciliation' else action
                prepared_id = fields.get('correlationId') or fields.get('request')
                fields['policyStop'] = dict(**stops[0], operationId=op, action=attempted,
                                            attemptId=fields.get('attemptId'), preparedId=prepared_id)
            return log(op, action, result, **fields)
        with patch.object(client, 'client_session', observe_connection), patch.object(worker, 'log', observe_log):
            return original(self, db, operation, *args)
    worker.Worker.run_job = observed_job
