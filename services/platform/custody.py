"""Platform-side C1 exchanges. The caller supplies local ownership for queries."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
from time import monotonic
from uuid import UUID

from c1.financial_transport import client_session
from c1.runtime import configured_client_spki, http, require
from c1.security import Request, Route, utc
from c1.transport import receive_response_wire, request_headers
from .messages import CREDENTIAL, boundary, envelope

DNS = 'custodian.cafi.test'
ERROR_STATUSES = {'INVALID_SCHEMA': 400, 'FORBIDDEN': 403, 'NOT_FOUND': 404,
                  'IDEMPOTENCY_CONFLICT': 409, 'RATE_LIMITED': 429, 'UNAVAILABLE': 503}
TRANSIENT_STATUS = (429, 503)


class PreparationExpired(ValueError):
    """The worker resumed too late to put the prepared submission on the wire."""


@dataclass(frozen=True)
class PreparedSubmission:
    route: Route
    wire: bytes
    context: Request
    local_spki: bytes
    expires: datetime


@dataclass(frozen=True)
class VerifiedResponse:
    status: int
    content: dict
    digest: bytes
    wire: bytes
    binding: str


@contextmanager
def connection(directory=CREDENTIAL, *, connect_timeout=3, exchange_timeout=10):
    with client_session(directory, 'platform', DNS, connect_timeout, exchange_timeout) as session:
        yield session


class Client:
    def __init__(self, directory=CREDENTIAL, *, connect_timeout=3, exchange_timeout=10):
        self.directory = directory
        self.secret = directory / 'message/message-private.pem'
        self.out = boundary(False, 'custodian', directory=directory)
        self.back = boundary(True, 'custodian', directory=directory)
        self.connect_timeout, self.exchange_timeout = connect_timeout, exchange_timeout

    def refresh_request(self):
        self.out = boundary(False, 'custodian', directory=self.directory)

    def response_boundary(self, admission, received):
        self.back = boundary(True, 'custodian', directory=self.directory, admission=admission, received=received)
        return self.back

    def prepare_submission(self, operation, business):
        route = self.out.route('SUBMIT_INSTRUCTION', operation)
        local_spki = configured_client_spki(self.directory, 'platform')
        template = envelope(self.out.policy, 'SUBMIT_INSTRUCTION', business, operation)
        wire, ctx = self.out.prepare_rest(template, route, self.secret, local_spki)
        return PreparedSubmission(route, wire, ctx, local_spki, utc(json.loads(template)['protected']['expiresAt']))

    def connection(self):
        return connection(self.directory, connect_timeout=self.connect_timeout,
                          exchange_timeout=self.exchange_timeout)

    def submit(self, prepared, *, proof_expires=None):
        deadline = min(prepared.expires, proof_expires) if proof_expires else prepared.expires
        if self.out.clock() >= deadline:
            raise PreparationExpired()
        with self.connection() as session:
            require(session.local_spki == prepared.local_spki and
                    session.observation['peerDnsSan'] == self.out.policy.recipient_dns,
                    'prepared envelope link binding')
            # Project UTC validity to a monotonic limit used by SSL_write_ex.
            before_clock = monotonic()
            remaining = (deadline - self.out.clock()).total_seconds()
            if remaining <= 0:
                raise PreparationExpired()
            try:
                return self.send_verified(session, prepared.route, prepared.wire, prepared.context,
                                          write_deadline=before_clock + remaining)
            except http.WriteDeadlineExpired as exc:
                raise PreparationExpired() from exc

    def prepare(self, session, operation, payload, lookup, **metadata):
        action = 'QUERY_INSTRUCTION' if payload is None else 'SUBMIT_INSTRUCTION'
        route = self.out.route(action, operation)
        wire, ctx = self.out.sign(envelope(self.out.policy, action, payload or {}, operation, **metadata),
                                  route, self.secret, session, lookup=lookup)
        return route, wire, ctx

    def send(self, session, route, wire, ctx):
        response = self.send_verified(session, route, wire, ctx)
        return response.status, response.content

    def send_verified(self, session, route, wire, ctx, *, write_deadline=None):
        self.out.require_current_emission(session)
        session.link.send(request_headers(route, session, wire), wire, write_deadline=write_deadline)
        status, content, received_wire = receive_response_wire(session, self.response_boundary, route, ctx)
        payload = content['payload']
        if status >= 400:
            require(ERROR_STATUSES.get(payload['code']) == status
                    and payload['retryable'] == (status in TRANSIENT_STATUS), 'custodian error status')
        elif ctx.action == 'QUERY_INSTRUCTION':
            events = payload['events']
            require(events and all(type(e['sequence']) is int and e['sequence'] > 0
                            and e['operationId'] == ctx.operation
                            and type(e['instructionVersion']) is int and e['instructionVersion'] == 1
                            and str(UUID(e['eventId'])) == e['eventId']
                            and e['origin'] == 'CUSTODIAN'
                            and ('reason' not in e or bool(e['reason'].strip()))
                            and (e['sequence'] != 1 or
                                 (e['state'], e.get('previousState')) == ('RECEIVED', 'SENT'))
                            and (i == 0 or (e['sequence'] > events[i-1]['sequence'] and
                                 (e['sequence'] > events[i-1]['sequence'] + 1 or
                                  e.get('previousState') == events[i-1]['state'])))
                             for i, e in enumerate(events))
                     and len({e['eventId'] for e in events}) == len(events)
                     and type(payload['sequence']) is int and payload['sequence'] == events[-1]['sequence']
                    and all(payload.get(k) == events[-1].get(k)
                            for k in ('state', 'reason', 'rejectionOrigin')),
                    'inconsistent custodian snapshot')
            for e in events:
                utc(e['occurredAt'])
        else:
            require(payload == dict(state='RECEIVED', sequence=1) and type(payload['sequence']) is int,
                    'invalid custodian receipt')
        return VerifiedResponse(status, content, sha256(received_wire).digest(), received_wire, self.back.policy.binding)

    def exchange(self, operation, payload, lookup):
        self.refresh_request()
        with self.connection() as session:
            return self.send(session, *self.prepare(session, operation, payload, lookup))
