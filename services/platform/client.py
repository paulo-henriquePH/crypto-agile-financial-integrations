"""Synthetic manager CLI. A committed CREATE is idempotent by manager and clientOrderId."""
import argparse
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
import json
import socket
from uuid import UUID, uuid4

from c1 import metrics
from c1.financial_transport import client_session
from c1.runtime import ROOT, http, require
from c1.transport import prepare_request, receive_response_wire
from .messages import CREDENTIAL, SECRET, boundary, envelope


@dataclass
class Reply:
    status: int
    content: dict
    request: object
    request_hash: str
    response_hash: str
    recovered_creates: list


class UnsentDuringActivation(Exception):
    """Raised only by a caller with direct evidence that no request was written."""


class CreateReplyLost(Exception):
    """A complete authenticated CREATE write followed by a proven TLS read EOF."""
    def __init__(self, evidence, cause):
        super().__init__('CREATE response lost')
        self.evidence, self.cause = evidence, cause


def tls_input(link):
    api = metrics._tls()
    return api['BIO_number_read'](api['SSL_get_rbio'](link.ssl))


def socket_state(sock):
    if sock.fileno() < 0:
        return 'closed-locally'
    try:
        return 'queued-input' if sock.recv(1, socket.MSG_DONTWAIT | socket.MSG_PEEK) else 'peer-eof'
    except BlockingIOError:
        return 'empty'
    except OSError:
        return 'unavailable'


def loss_evidence(error, session, baseline):
    read = getattr(error, 'response_read', None)
    if not read or read['operation'] != 'SSL_read_ex' or session.observation.get('verifyCode') != 0:
        return None
    link = session.link
    api = metrics._tls()
    witness = dict(read, socketState=socket_state(link.sock), tlsInputBefore=baseline,
                   tlsInputAfter=tls_input(link), pendingTlsBytes=api['SSL_pending'](link.ssl),
                   bufferedTls=bool(api['SSL_has_pending'](link.ssl)))
    if (witness['receivedHttpBytes'] or witness['responseHeadersReceived'] or witness['pendingHttpBytes']
            or witness['pendingTlsBytes'] or witness['bufferedTls'] or witness['tlsInputAfter'] < baseline):
        return None
    unchanged = witness['tlsInputAfter'] == baseline
    state = witness['socketState']
    if isinstance(error, http.TLSFailure):
        fields = {k:error.detail[k] for k in ('stage','return','sslError','verifyCode','reason')}
        if (fields['stage'], fields['return'], fields['verifyCode']) != ('read', 0, 0):
            return None
        if (fields['sslError'], fields['reason']) == (6, None):
            # The authenticated close_notify itself may have advanced the encrypted byte counter.
            return (fields, witness) if state in ('empty', 'peer-eof') else None
        if (fields['sslError'], fields['reason']) in ((1, 'unexpected eof while reading'), (5, None)):
            return (fields, witness) if state == 'peer-eof' and unchanged else None
    elif (type(error) is TimeoutError and error.args == ('SSL_read_ex exceeded the per-connection I/O deadline',)
            and read['deadlineMonotonic'] <= read['observedMonotonic'] and state == 'empty' and unchanged):
        return dict(stage='read',type='TimeoutError',reason='SSL_read_ex deadline'), witness
    return None


def open_attempt(out, message_id, fresh):
    return client_session(CREDENTIAL, 'manager', 'platform.cafi.test', 5, 10, fresh=fresh)


def create_boundary(out, session, allow_transition):
    """Choose the local emission policy on the authenticated socket, before signing."""
    link = session.link
    version = getattr(link, 'connection_version', None)
    if version is None:
        require(out.resolve is None, 'live CREATE requires a policy-bound connection')
        return out
    require(out.resolve is not None and getattr(link, 'active', None) is None,
            'CREATE requires an idle policy-bound connection')
    if version != out.policy.version:
        require(allow_transition and (out.policy.version, version) == (1, 2),
                'activation during request preparation')
        out = boundary(False)  # Read the active policy from this manager's own database.
    observed = session.observation
    require(out.resolve is not None and out.policy.version == version and observed['verifyCode'] == 0
            and observed['peerDnsSan'] == out.policy.recipient_dns and observed['protocol'] == 'TLSv1.3'
            and observed['group'].casefold() == link.group.casefold() == out.policy.tls_group.casefold(),
            'CREATE policy does not match authenticated connection')
    return out


def exchange(out, action, payload, op, sessions, *, previous=None):
    message_id = str(uuid4())
    with sessions(out, message_id, previous is not None) as session:
        link = session.link
        if action == 'CREATE_OPERATION':
            out = create_boundary(out, session, previous is None)
        else:
            require(getattr(link, 'connection_version', out.policy.version) == out.policy.version,
                    'activation during request preparation')
        route = out.route(action, op)
        template = envelope(out.policy, action, payload, op, messageId=message_id)
        # All authenticated checks precede PREPARED -> written. Failure inside send is ambiguous.
        ctx, head, wire = prepare_request(session, out, route, template, SECRET,
                                          lookup=lambda _: ('GESTORA-ALFA', 'FUNDO-ALFA'))
        if previous is not None:
            require(ctx.message != previous['messageId'] and previous['businessDigest'] == ctx.create_digest.hex()
                    and previous['connectionId'] != link.connection_id, 'invalid create recovery identity')
        # Record the write after AdmissionLink has actually admitted this request.
        # A timeout or partial write never reaches the response-loss handler.
        write_times = []
        baseline = None
        @contextmanager
        def observe_write():
            nonlocal baseline
            baseline = tls_input(link)
            write_times.append(datetime.now(UTC))
            yield
            write_times.append(datetime.now(UTC))

        if action == 'CREATE_OPERATION' and getattr(link, 'connection_id', None):
            link.send(head, wire, observe_write=observe_write)
            local, peer = link.sock.getsockname(), link.sock.getpeername()
        else:
            link.send(head, wire)
        try:
            status, message, response = receive_response_wire(
                session, lambda admission, received: boundary(True, admission=admission, received=received), route, ctx)
        except (http.TLSFailure, TimeoutError) as error:
            # Only a verified transport EOF may trigger policy-aware recovery; never trust a partial UUID.
            admission = getattr(link, 'last_admission', None)
            if (action != 'CREATE_OPERATION' or previous is not None or baseline is None
                    or admission is None or admission.policy_version != 1 or out.resolve is None):
                raise
            failed = datetime.now(UTC)
            evidence = loss_evidence(error, session, baseline)
            if evidence is None:
                raise
            failure, witness = evidence
            before, after = write_times
            raise CreateReplyLost(dict(clientOrderId=payload['clientOrderId'], operationId=None, messageId=ctx.message,
                  requestHash=sha256(wire).hexdigest(), businessDigest=ctx.create_digest.hex(), requestBytes=len(wire), requestWireHex=wire.hex(),
                  localHost=local[0], localPort=local[1], peerHost=peer[0], peerPort=peer[1], connectionId=link.connection_id,
                  admittedAt=admission.admitted_at.isoformat(), previousVersion=admission.policy_version,
                  beforeWrite=before.isoformat(), afterWrite=after.isoformat(), failedAt=failed.isoformat(),
                  tlsFailure=failure, readWitness=witness), error) from error
    return Reply(status, message, ctx, sha256(wire).hexdigest(), sha256(response).hexdigest(), [])


def create_operation(payload, *, operation_id=None, sessions=open_attempt):
    # Preserve identical logical bytes even if a caller mutates its original data while the first request is in flight.
    boleta = deepcopy(payload)
    if operation_id is not None:
        op = str(UUID(operation_id))
        reply = exchange(boundary(False), 'QUERY_OPERATION', {}, op, sessions)
        if reply.status < 400:
            require(reply.content['payload'].get('boleta') == boleta, 'query does not match the known order')
        return reply
    out = boundary(False)
    try:
        try:
            return exchange(out, 'CREATE_OPERATION', boleta, None, sessions)
        except UnsentDuringActivation:
            # The original admission/transport never wrote a request. Refresh at most once.
            metrics.take()
            out = boundary(False)
            return exchange(out, 'CREATE_OPERATION', boleta, None, sessions)
    except CreateReplyLost as failure:
        lost = failure.evidence
        # client_session has retired the failed socket before we take its measurements.
        lost['metrics'] = metrics.take()
        target = boundary(False)
        decision = target.resolve() if target.resolve else None
        if (decision is None or decision.activate_at is None or decision.emission != target.policy
                or (lost['previousVersion'], out.policy.version, target.policy.version) != (1, 1, 2)
                or not datetime.fromisoformat(lost['admittedAt']) <= datetime.fromisoformat(lost['beforeWrite']) < decision.activate_at
                or not datetime.fromisoformat(lost['beforeWrite']) <= datetime.fromisoformat(lost['afterWrite']) <= datetime.fromisoformat(lost['failedAt'])
                or not decision.activate_at <= datetime.fromisoformat(lost['failedAt'])):
            raise failure.cause from None
        lost['targetVersion'] = target.policy.version
        lost['activateAt'] = decision.activate_at.isoformat()
    # Only one new signed CREATE under the successor policy; return either its authenticated result or its failure.
    reply = exchange(target, 'CREATE_OPERATION', boleta, None, sessions, previous=lost)
    reply.recovered_creates.append(lost)
    return reply


def main():
    p = argparse.ArgumentParser()
    commands = p.add_subparsers(dest='command', required=True)
    create = commands.add_parser('create')
    create.add_argument('client_order_id')
    create.add_argument('--operation-id', help='known operation UUID; recover by authenticated query')
    commands.add_parser('query').add_argument('operation_id')
    args = p.parse_args()
    if args.command == 'create':
        payload = json.loads((ROOT / 'fixtures/boletas/valid.json').read_bytes())
        payload['clientOrderId'] = args.client_order_id
        reply = create_operation(payload, operation_id=args.operation_id)
    else:
        reply = exchange(boundary(False), 'QUERY_OPERATION', {}, args.operation_id, open_attempt)
    message = reply.content
    print(json.dumps(dict(status=reply.status, operationId=message['protected'].get('operationId'),
                          state=message['payload'].get('state'), code=message['payload'].get('code'))))
    return int(reply.status >= 400)


if __name__ == '__main__':
    raise SystemExit(main())
