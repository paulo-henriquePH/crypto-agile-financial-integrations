"""Observe a reused mTLS receiver refusing HTTP headers before body admission."""
from datetime import UTC, datetime
from c1.runtime import http
from c1.security import Route
from c1.transport import AdmissionLink, AdmissionRefused
from tests.platform.interrupted_response import output_bytes


def refused_headers(exc, link, prior, peer_tls, endpoints, before_output, role="administrator"):
    if (type(exc) is not AdmissionRefused or str(exc) != 'connection policy no longer current'
            or link.last_admission is not prior or link.active is not None or not link.poisoned):
        return None
    frames = []
    tb = exc.__traceback__
    while tb:
        frames.append(tb.tb_frame)
        tb = tb.tb_next
    if [f.f_code for f in frames[-2:]] != [http.Channel.receive.__code__, AdmissionLink.admit.__code__]:
        return None
    receive, guard = [f.f_locals for f in frames[-2:]]
    decision = guard['decision']
    after_output = output_bytes(link)
    if (guard['self'] is not link or guard['headers'] is not receive['head'] or receive['body']
            or (link.connection_version, decision.version) != (1, 2)
            or decision.activate_at is None or datetime.now(UTC) < decision.activate_at or before_output != after_output):
        return None
    route = Route.from_request(receive['head'])
    if role == 'platform' and prior is None and route in (
            Route.expected('CREATE_OPERATION', None, 'legacy'), Route.expected('CREATE_OPERATION', None, 'jws')):
        name = 'create-headers-refused'
    elif role == 'administrator' and prior and route == Route.expected('REGISTER_OPERATION', None, 'wsse'):
        name = 'registration-headers-refused'
    else:
        return None
    return dict(event=name, connectionId=link.connection_id, **endpoints,
                previousAdmittedAt=prior.admitted_at.isoformat() if prior else None, connectionVersion=link.connection_version,
                decisionVersion=decision.version, activateAt=decision.activate_at.isoformat(),
                checkedFrom=guard['now'].isoformat(), refusedAt=datetime.now(UTC).isoformat(), tls=peer_tls,
                method=route.method, target=route.path, media=route.media, contentLength=receive['length'],
                bodyRead=len(receive['body']), tlsOutputBefore=before_output, tlsOutputAfter=after_output)
