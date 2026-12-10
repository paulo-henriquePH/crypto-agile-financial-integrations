"""S4-08 only: identify idle TLS reads after a server completed an authenticated exchange."""

import ctypes
from datetime import UTC, datetime
from hashlib import sha256
from functools import cache
from importlib import import_module
import json
import socket
import sys
import traceback
from time import monotonic
from unittest.mock import patch

import h11
from c1 import metrics
from c1.runtime import http
from c1.security import EmissionPolicyChanged, parse
from tests.platform.interrupted_response import interrupted, observe_transactions, output_bytes
from spikes.tls.proof import LIBSSL, OpenSSL
from c1.transport import AdmissionLink, AdmissionRefused
from tests.platform.refused_headers import refused_headers
from tests.platform.setup_refusal import setup_refusal, socket_opened


@cache
def pending_api(name):
    method = getattr(ctypes.CDLL(str(LIBSSL)), name)
    method.argtypes, method.restype = [ctypes.c_void_p], ctypes.c_int
    return method


def tls_input(link):
    api = metrics._tls()
    encrypted = api["BIO_number_read"](api["SSL_get_rbio"](link.ssl))
    return encrypted, pending_api("SSL_pending")(link.ssl)


def socket_status(sock):
    if sock.fileno() == -1:
        return "locally-closed"
    try:
        return "queued-input" if sock.recv(1, socket.MSG_DONTWAIT | socket.MSG_PEEK) else "peer-eof"
    except BlockingIOError:
        return "empty"
    except OSError:
        return "unknown"


def read_state(link):
    encrypted, pending = tls_input(link)
    local, remote = {}, {}
    try:
        sock = link.sock.getsockname()
        local = dict(localHost=sock[0], localPort=sock[1])
        peer = link.sock.getpeername()
        remote = dict(peerHost=peer[0], peerPort=peer[1])
    except (OSError, IndexError):
        pass
    def admission(a):
        return a.admitted_at.isoformat() if a else None
    return dict(at=datetime.now(UTC).isoformat(), monotonic=monotonic(), descriptor=link.sock.fileno(),
                states=[str(link.http.our_state), str(link.http.their_state)], active=admission(link.active),
                lastAdmittedAt=admission(link.last_admission), encryptedInput=encrypted, encryptedOutput=output_bytes(link),
                pendingTlsBytes=pending, bufferedTls=bool(pending_api("SSL_has_pending")(link.ssl)),
                pendingHttpBytes=len(link.http.trailing_data[0]), httpEOF=bool(link.http.trailing_data[1]),
                deadlineMonotonic=link.deadline, **local, **remote)


def timeout_deadline(exc, link):
    if type(exc) is TimeoutError:
        tb = exc.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        frame = tb.tb_frame
        local = frame.f_locals
        now = monotonic()
        if (frame.f_code is OpenSSL.io.__code__ and local['sock'] is link.sock and local['ssl'] == link.ssl
                and getattr(local['operation'], '__name__', None) == 'SSL_read_ex'
                and local['deadline'] == link.deadline <= now):
            return dict(expiredOperation='SSL_read_ex', deadlineMonotonic=link.deadline, checkedMonotonic=now,
                        socketDescriptor=link.sock.fileno())
    return {}


def watch_drain(original, link):
    """Record an actual policy drain of a never-admitted socket. A TLS syscall error alone is ambiguous."""
    eligible = link.server and link.active is None and link.last_admission is None and link.sock.fileno() >= 0
    location = None
    if eligible and link.sock.family in (socket.AF_INET, socket.AF_INET6):
        try:
            location = socket_opened(link.sock)
        except OSError:
            pass
    closed = original(link)
    closed_by = monotonic() if closed else None
    if (closed and location and link.sock.fileno() == -1 and link.active is None and link.last_admission is None):
        link.matrix_drain = dict(**location, at=datetime.now(UTC).isoformat(), monotonic=closed_by, connectionId=link.connection_id,
                                 beforeAdmission=True, closedDescriptor=link.sock.fileno())
    return closed


def observed_handle(session, handle, role, *, emit=print, ended=None, baseline=None):
    link = session.link
    admission = link.last_admission
    protocol = link.http
    states_before = (protocol.our_state, protocol.their_state)
    initial = admission is None and states_before == (h11.IDLE, h11.IDLE)
    completed = admission is not None and states_before == (h11.DONE, h11.DONE)
    if link.active is not None or not (initial or completed):
        return handle(session)
    baseline = baseline or read_state(link)
    endpoints = {key: baseline[key] for key in ("localHost", "localPort", "peerHost", "peerPort") if key in baseline}
    before, pending = baseline["encryptedInput"], baseline["pendingTlsBytes"]
    idle_observable = not pending and not protocol.trailing_data[0]
    observe_headers = (role == "administrator" and completed) or (role == "platform" and initial)
    if not idle_observable and not observe_headers:
        return handle(session)
    before_output = baseline["encryptedOutput"] if observe_headers else None
    try:
        return handle(session)
    except (http.TLSFailure, TimeoutError, OSError, ValueError) as exc:
        if before_output is not None and ended is not None and isinstance(exc, AdmissionRefused):
            refused = refused_headers(exc, link, admission, session.observation, endpoints, before_output, role)
            if refused:
                ended.append(dict(service=role, **refused))
                emit(json.dumps(ended[-1]), flush=True)
                raise
        if not idle_observable:
            raise
        after, pending = tls_input(link)
        if (
            link.active is not None
            or link.last_admission is not admission
            or not link.poisoned
            or (protocol.our_state, protocol.their_state) != (h11.IDLE, h11.IDLE)
            or protocol.trailing_data[0]
            or pending
            or before != after
        ):
            raise
        state = socket_status(link.sock)
        detail = exc.detail if isinstance(exc, http.TLSFailure) else {}
        deadline_evidence = timeout_deadline(exc, link)
        if state == "peer-eof" and detail.get("sslError") in (1, 5) and (
            detail.get("stage"),
            detail.get("return"),
            detail.get("verifyCode"),
        ) == ("read", 0, 0):
            reason = "peer-eof"
        elif completed and state == "peer-eof" and deadline_evidence:
            if output_bytes(link) != baseline["encryptedOutput"]:
                raise
            reason = "peer-eof-at-idle-deadline"
            deadline_evidence["tlsOutputDelta"] = 0
        elif state in ("empty", "locally-closed") and deadline_evidence:
            reason = "idle-read-deadline" if state == "empty" else "idle-deadline-after-local-close"
        elif state == "locally-closed" and (
            (detail.get("stage"), detail.get("sslError")) == ("read", 5)
            or isinstance(exc, OSError)
            and exc.errno == 9
            or isinstance(exc, ValueError)
            and str(exc) == "file descriptor cannot be a negative integer (-1)"
        ):
            reason = "local-socket-closed"
        else:
            raise
        drain = None
        if initial and reason != "peer-eof":
            drain = getattr(link, "matrix_drain", None)
            syscall_eof = (detail.get("stage"), detail.get("return"), detail.get("sslError"), detail.get("verifyCode")) == ("read", 0, 5, 0)
            if state != "locally-closed" or not drain or not (syscall_eof or deadline_evidence):
                raise
            reason = "policy-drain-before-admission"
            if deadline_evidence:
                finish = read_state(link)
                if (not baseline['monotonic'] <= drain['monotonic'] <= deadline_evidence['deadlineMonotonic']
                        or baseline['descriptor'] < 0 or baseline['encryptedOutput'] != finish['encryptedOutput']
                        or baseline['bufferedTls'] or finish['bufferedTls'] or baseline['httpEOF'] or finish['httpEOF']):
                    raise
                reason = "read-deadline-after-pre-admission-drain"
                deadline_evidence = dict(**deadline_evidence, beforeRead=baseline, afterRead=finish,
                                         connectionPolicy=link.connection_version)
            endpoints = {k: drain[k] for k in ("localHost", "localPort", "peerHost", "peerPort")}
        event = dict(
            service=role,
            event="session-ended-before-admission" if initial else "idle-session-ended",
            at=datetime.now(UTC).isoformat(),
            reason=reason,
            connectionId=link.connection_id,
            lastAdmittedAt=admission.admitted_at.isoformat() if admission else None,
            statesBefore=[str(state) for state in states_before],
            statesAfter=["IDLE", "IDLE"],
            tlsInputDelta=after - before,
            pendingTlsBytes=pending,
            pendingHttpBytes=len(protocol.trailing_data[0]),
            newAdmission=False,
            socketStatus=state,
            tlsReadFailure=detail.get("sslError"),
            tlsRead={k: detail[k] for k in ("stage", "return", "sslError", "verifyCode") if k in detail},
            policyDrain=drain,
            observed=session.observation,
            **deadline_evidence,
            **endpoints,
        )
        emit(json.dumps(event), flush=True)
        if ended is not None:
            ended.append(event)


def diagnose_socket(serve_socket, directory, role, sock, peer, handle, timeout, *, emit=print):
    ended = []
    entered = False
    opened = socket_opened(sock) if sock.family in (socket.AF_INET, socket.AF_INET6) else None

    def inspect(session):
        nonlocal entered
        entered = True
        baseline = read_state(session.link)
        try:
            return observed_handle(session, handle, role, emit=emit, ended=ended, baseline=baseline)
        except (http.TLSFailure, TimeoutError, OSError, ValueError) as exc:
            tb, framing = exc.__traceback__, None
            while tb:
                if tb.tb_frame.f_code is http.Channel.receive.__code__:
                    fields = tb.tb_frame.f_locals
                    framing = dict(headersParsed=fields.get('head') is not None, bodyRead=len(fields.get('body', b'')),
                                   contentLength=fields.get('length'))
                tb = tb.tb_next
            if framing is not None:
                link = session.link
                exc.matrix_read_diagnostic = dict(connectionId=link.connection_id, connectionPolicy=link.connection_version,
                    observed=session.observation, beforeRead=baseline, afterRead=read_state(link), socketStatus=socket_status(link.sock),
                    policyDrain=getattr(link, 'matrix_drain', None), framing=framing, **timeout_deadline(exc, link))
            raise

    try:
        return serve_socket(directory, role, sock, peer, inspect, timeout)
    except AdmissionRefused as exc:
        if len(ended) == 1 and ended[0]["event"] in ("registration-headers-refused", "create-headers-refused"):
            return
        # The server sends financial HTTP only from its handler; it has never run on this socket.
        evidence = setup_refusal(exc, opened, peer, entered=entered, transport_calls=0)
        if evidence is None:
            raise
        emit(json.dumps(dict(service=role, event="policy-refused-before-admission", **evidence)), flush=True)
    except RuntimeError as exc:
        frames = []
        tb = exc.__traceback__
        while tb:
            frames.append(tb.tb_frame.f_code)
            tb = tb.tb_next
        if (
            len(ended) != 1
            or ended[0]["reason"] != "peer-eof"
            or str(exc) != "TLS handshake not finished"
            or http.channel.__wrapped__.__code__ not in frames
            or OpenSSL.observed.__code__ not in frames
        ):
            raise
        event = ended[0]
        emit(
            json.dumps(
                dict(
                    service=role,
                    event="post-eof-tls-observation",
                    connectionId=event["connectionId"],
                    lastAdmittedAt=event["lastAdmittedAt"],
                    at=datetime.now(UTC).isoformat(),
                    reason=str(exc),
                    origin="channel.exit.observed",
                    verifiedPeer=peer,
                )
            ),
            flush=True,
        )


def main(role):
    if role not in ("platform", "custodian", "administrator"):
        raise ValueError("unknown server")
    serve = import_module(f"services.{role}.serve")
    serve_socket = serve.serve_socket

    def observed_socket(directory, role, sock, peer, handle, timeout=10):
        return diagnose_socket(serve_socket, directory, role, sock, peer, handle, timeout)

    def report_error(server, sock, client_address):
        exc = sys.exception()
        if type(exc) is EmissionPolicyChanged and getattr(exc, "matrix_response_stop_reported", False):
            return  # The failure propagated through the normal socket teardown; its evidence was already emitted.
        frames = traceback.extract_tb(exc.__traceback__)
        print(json.dumps(dict(service=role, event="exchange_failed", peerHost=client_address[0],
                              peerPort=client_address[1], at=datetime.now(UTC).isoformat(),
                              errorType=type(exc).__name__, detail=getattr(exc, "detail", None),
                              readDiagnostic=getattr(exc, "matrix_read_diagnostic", None),
                              frames=[(f.filename.rsplit("/", 1)[-1], f.name, f.lineno) for f in frames])),
              flush=True)

    serve.Server.handle_error = report_error
    serve.serve_socket = observed_socket
    observe_transactions(serve, role)
    send_response = serve.send_response

    def observed_response(session, signer, route, request, template, secret, status):
        admission = session.link.active
        send = session.link.send
        stamps = []
        calls = 0
        baseline = output_bytes(session.link)

        def write(headers, data, **kwargs):
            nonlocal calls
            calls += 1
            before = datetime.now(UTC)
            result = send(headers, data, **kwargs)
            stamps.append((before, datetime.now(UTC)))
            return result

        with patch.object(session.link, "send", write):
            try:
                wire = send_response(session, signer, route, request, template, secret, status)
            except EmissionPolicyChanged as exc:
                event = interrupted(exc, session, signer, route, request, template, status, baseline, calls, role)
                if event is not None:
                    print(json.dumps(event), flush=True)
                    exc.matrix_response_stop_reported = True
                raise
        ((before, after),) = stamps
        _, protected, _ = parse(template, route.soap, signer.policy.version)
        print(
            json.dumps(
                dict(
                    service=role,
                    event="response-written",
                    messageId=protected["messageId"],
                    correlationId=request.message,
                    operationId=protected.get("operationId"),
                    version=signer.policy.version,
                    connectionId=admission.connection_id,
                    admittedAt=admission.admitted_at.isoformat(),
                    beforeWrite=before.isoformat(),
                    afterWrite=after.isoformat(),
                    wireHash=sha256(wire).hexdigest(),
                )
            ),
            flush=True,
        )
        return wire

    serve.send_response = observed_response
    original_drain = AdmissionLink.drain
    with patch.object(AdmissionLink, "drain", lambda link: watch_drain(original_drain, link)), \
         serve.Server(("0.0.0.0", 8443), serve.Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main(sys.argv[1])
