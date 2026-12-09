"""Query one synthetic missing UUID through the configured financial mTLS session."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys
from uuid import UUID

from c1 import metrics, soap
from c1.financial_transport import client_session
from c1.policy import LINKS
from c1.runtime import body
from c1.security import fields
from c1.transport import receive_response_wire, request_headers
from services.platform.messages import boundary, envelope


def query(link, operation):
    directory = Path({'platform': '/identity', 'custodian': '/custody-identity',
                      'administrator': '/administrator-identity'}[link])
    role, _, action = LINKS[link]
    outgoing = boundary(False, link, directory=directory)
    policy = outgoing.policy
    assert policy.version == 1
    route = outgoing.route(action, operation)
    scope, = policy.scopes
    template = (soap.envelope(policy, action, operation, {}) if route.soap else
                envelope(policy, action, {}, operation))
    with client_session(directory, role, policy.recipient_dns, 3, 10) as session:
        request, context = outgoing.sign(template, route, directory / 'message/message-private.pem',
                                         session, lookup=lambda _: scope)
        outgoing.require_current_emission(session)
        session.link.send(request_headers(route, session, request), request)
        status, content, wire = receive_response_wire(session, lambda admission, received:
            boundary(True, link, directory=directory, admission=admission, received=received), route, context)
    protected, payload = ((fields(content.find(body.C + 'Protected')), fields(content.find(body.C + 'Payload')))
                          if route.soap else (content['protected'], content['payload']))
    assert status == (400 if route.soap else 404) and protected['messageType'] == 'ERROR'
    assert protected['operationId'] == operation and protected['policyVersion'] == 2
    assert context.message == protected['requestMessageId'] == payload['correlationId']
    assert protected['messageId'] != context.message and payload['code'] == 'NOT_FOUND' and payload['retryable'] is False
    print(json.dumps(dict(operationId=operation, action=action, status=status, code=payload['code'],
                          correlationId=context.message, messageId=protected['messageId'],
                          issuedAt=protected['issuedAt'], verifiedAt=datetime.now(UTC).isoformat(),
                          requestHash=sha256(request).hexdigest(), responseHash=sha256(wire).hexdigest(),
                          metrics=metrics.take())), flush=True)


if __name__ == '__main__':
    query(sys.argv[1], str(UUID(sys.argv[2])))
