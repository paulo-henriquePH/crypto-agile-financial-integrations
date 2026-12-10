"""Direct mTLS listener for the manager integration."""
from contextlib import ExitStack
from dataclasses import replace
import json
from pathlib import Path
import socketserver
from uuid import UUID

import h11
import psycopg

from c1.financial_transport import serve_socket
from c1 import metrics
from c1.runtime import body
from c1.security import Absent, Forbidden, InvalidRoute, Request, Route
from c1.transport import send_response
from .messages import CREDENTIAL, SECRET, boundary, envelope
from . import store


def empty(session, status, service='platform', error=None):
    session.link.send(h11.Response(status_code=status, headers=[('Content-Length', '0')]), b'')
    # Unsigned refusal: no trusted context, so no operation/status keys of a signed result.
    print(json.dumps(dict(service=service, event='exchange_refused', httpStatus=status,
                          refusal='AUTHENTICATION' if status == 401 else 'REQUEST',
                          error=type(error).__name__ if error else None, metrics=metrics.take())), flush=True)


def error_context(wire, route, session, code, incoming):
    """Recover only error correlation, never a grant or business content."""
    parsed, p, _ = incoming.parse_wire(wire, route, validate=False)
    action, op = p['messageType'], p.get('operationId')
    incoming.check_route(route, action, op)
    body.require(action in incoming.policy.actions and parsed.profile == incoming.policy.profile
                 and str(UUID(p['messageId'])) == p['messageId']
                 and ((action == 'CREATE_OPERATION' and op is None) or
                      (action == 'QUERY_OPERATION' and str(UUID(op)) == op)), 'invalid context')
    incoming.authenticate(parsed, p, session)
    return Request(action, p['messageId'], op, p['senderId'], p['recipientId'], p['environment'],
                   None, error_only=code)


def handle(session):
    head, wire = session.link.receive(h11.Request)
    incoming = boundary(False, 'platform', admission=getattr(session.link, 'active', None))
    route = Route.from_request(head)
    try:
        ctx, outcome = transact(wire, route, session, incoming)
    except InvalidRoute as exc:
        # No scope resolver has run. Sign for the authenticated attempt, not
        # for the UUID supplied in the HTTP path.
        ctx, route = exc.request, exc.protected_route
        outcome = store.error(ctx, 400, 'INVALID_SCHEMA')
    except psycopg.Error:
        # Includes permission lookup, final receipt INSERT, and commit failures.
        ctx = error_context(wire, route, session, 'UNAVAILABLE', incoming)
        outcome = store.error(ctx, 503, 'UNAVAILABLE')
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        if str(exc) == 'envelope schema':
            try:
                ctx = error_context(wire, route, session, 'INVALID_SCHEMA', incoming)
            except (ValueError, KeyError, TypeError, AttributeError) as error:
                empty(session, 400, error=error)
                return
            outcome = store.error(ctx, 400, 'INVALID_SCHEMA')
        else:
            auth = str(exc) in ('invalid signature', 'validity', 'direction', 'unauthorized key', 'inactive key')
            empty(session, 401 if auth else 400, error=exc)
            return
    outgoing = boundary(True, 'platform')
    status, op, payload = outcome
    typ = 'ERROR' if status >= 400 else ctx.action + '_RESULT'
    template = envelope(outgoing.policy, typ, payload, op, ctx.message)
    response_route = outgoing.route(ctx.action, ctx.operation)
    response_wire = send_response(session, outgoing, response_route, ctx, template, SECRET, status)
    protected = json.loads(template)['protected']
    print(json.dumps(dict(service='platform', at=store.stamp(), correlationId=ctx.message,
        messageId=protected['messageId'], operationId=op, instructionVersion=1, sender=ctx.sender,
         action=ctx.action, policyVersion=outgoing.policy.version, keyId=outgoing.policy.signers[0][1],
         keyIds=[kid for _, kid in outgoing.policy.signers], requestBytes=len(wire), responseBytes=len(response_wire),
         group=session.observation['group'], protocol=session.observation['protocol'],
         ciphersuite=session.observation['ciphersuite'], wireFormat=outgoing.policy.wire,
         signatureProfile=outgoing.policy.profile, status=status, code=payload.get('code'),
         metrics=metrics.take())), flush=True)


def transact(wire, route, session, incoming):
    with ExitStack() as stack:
        db = None
        def lookup(ref):
            nonlocal db
            with metrics.segment('persistence'):
                db = stack.enter_context(psycopg.connect(host='db', user='platform', dbname='platform',
                    password=Path('/credentials/platform/password').read_text(), connect_timeout=3))
                return store.owner(db, ref)
        try:
            content, ctx = incoming.receive(wire, route, session, lookup=lookup)
            # Catalog access applies on every attempt, even after an earlier grant.
            with metrics.segment('persistence'):
                if not db.execute("SELECT 1 FROM portfolio_access WHERE manager_id=%s AND portfolio_id=%s",
                                  ctx.scope).fetchone():
                    raise Forbidden('catalog access', replace(ctx, scope=None, error_only='FORBIDDEN'))
                outcome = store.apply(db, ctx, content['payload'], wire)
        except Forbidden as exc:
            ctx = exc.request
            outcome = store.error(ctx, 403, 'FORBIDDEN')
        except Absent as exc:
            ctx = exc.request
            with metrics.segment('persistence'):
                outcome = store.absence(db, ctx, wire)
            if outcome[0] == 409:
                ctx = replace(ctx, error_only='IDEMPOTENCY_CONFLICT')
    return ctx, outcome


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        serve_socket(CREDENTIAL, 'platform', self.request, 'manager.cafi.test', handle)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    def handle_error(self, request, client_address):
        print('{"service":"platform","event":"exchange_failed"}', flush=True)


if __name__ == '__main__':
    with Server(('0.0.0.0', 8443), Handler) as server:
        server.serve_forever()
