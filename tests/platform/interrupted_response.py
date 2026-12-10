"""Observe the exact receiver commit and a policy stop before response transport."""
from datetime import UTC, datetime
from hashlib import sha256

from c1 import metrics
from c1.security import Boundary, EmissionPolicyChanged, parse


def observe_transactions(serve, role, *, after_commit=None):
    transact = serve.transact
    def observed(*args):
        # The service returns outside ExitStack; the receiver transaction has committed.
        ctx, outcome = transact(*args)
        wire, session = (args[2], args[4]) if role == 'administrator' else (args[0], args[2])
        op = ctx.operation
        creation = {}
        if role == 'platform':
            status, op, payload = outcome
            session.link.matrix_transaction = None
            if ctx.action != 'CREATE_OPERATION' or ctx.operation is not None or status != 201:
                return ctx, outcome
            creation = dict(clientOrderId=payload['boleta']['clientOrderId'], businessDigest=ctx.create_digest.hex(),
                            managerId=ctx.sender)
        session.link.matrix_transaction = dict(requestId=ctx.message, operationId=op, **creation,
            action=ctx.action, requestHash=sha256(wire).hexdigest(), requestBytes=len(wire),
            committedBy=datetime.now(UTC).isoformat())
        if after_commit:
            after_commit(session.link.matrix_transaction)
        return ctx, outcome
    serve.transact = observed


def output_bytes(link):
    api = metrics._tls()
    return api['BIO_number_written'](api['SSL_get_wbio'](link.ssl))


def interrupted(error, session, signer, route, request, template, status, before, calls, role):
    if type(error) is not EmissionPolicyChanged or error.args != ('emission policy changed',) or calls:
        return None
    tb = error.__traceback__
    while tb.tb_next:
        tb = tb.tb_next
    frame = tb.tb_frame
    if frame.f_code is not Boundary.require_current_emission.__code__ or frame.f_locals['self'] is not signer:
        return None
    # Preserve the very decision that raised. No second policy lookup after the failure.
    decision = frame.f_locals['decision']
    current = decision.emission
    stopped = datetime.now(UTC)
    cutoff = frame.f_locals.get('cutoff')
    stale_snapshot = current == signer.policy and cutoff is not None and cutoff <= stopped
    current_version = current.version + int(stale_snapshot)
    tx = getattr(session.link,'matrix_transaction',None)
    admission = session.link.active
    after = output_bytes(session.link)
    if (not tx or tx['requestId'] != request.message or tx['action'] != request.action
            or admission is None or before != after or signer.policy.version != admission.policy_version
            or current_version != signer.policy.version + 1):
        return None
    _, p, _ = parse(template, route.soap, signer.policy.version)
    if p.get('requestMessageId') != request.message or p['operationId'] != tx['operationId']:
        return None
    name = 'create-response-stopped' if role == 'platform' else 'response-stopped-by-activation'
    endpoints = {}
    if role == 'platform':
        local, peer = session.link.sock.getsockname(), session.link.sock.getpeername()
        endpoints = dict(localHost=local[0], localPort=local[1], peerHost=peer[0], peerPort=peer[1])
    return dict(service=role,event=name, **tx, **endpoints, candidateResponseId=p['messageId'],
                candidateType=p['messageType'], candidateStatus=status, currentVersion=current_version,
                snapshotVersion=current.version, emissionCutoffAt=cutoff.isoformat() if stale_snapshot else None,
                candidateVersion=signer.policy.version, connectionId=admission.connection_id,
                admittedAt=admission.admitted_at.isoformat(), stoppedAt=stopped.isoformat(),
                cause='Boundary.require_current_emission', reason='emission policy changed', transportCalls=calls,
                tlsOutputBefore=before,tlsOutputAfter=after,metrics=metrics.take())
