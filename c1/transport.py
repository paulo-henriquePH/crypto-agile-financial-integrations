"""Direct HTTP/1.1 exchanges and optional policy-bound persistent sessions."""
from dataclasses import dataclass
from datetime import datetime, timezone
from time import monotonic
from threading import Condition, Event, Thread
import h11

from . import metrics
from .security import JSON, JWS, SOAP, Route, fields, body, parse, require


@dataclass(frozen=True)
class Admission:
    connection_id: str
    admitted_at: datetime
    policy_version: str
    group: str
    deadline: float


class AdmissionRefused(ValueError):
    """A connection cannot accept a new request under the current local policy."""


class AdmissionLink:
    """Opt-in bridge for S4-07: policy() returns the current *local* decision.

    The decision has version, tls_group and (optionally) activate_at attributes.
    It must be re-resolved from durable state for every request, in both peers.
    The peer's headers/body never select the TLS group or policy. One request is
    outstanding per connection; the owner serializes access across threads.
    A refusal poisons this link (caller closes it).
    The caller supplies separate listeners/pools for each policy/group and must
    not retry a failed handshake using a weaker group.
    """

    def __init__(self, link, observation, *, server, policy, connection_id, timeout,
                 clock=lambda: datetime.now(timezone.utc)):
        self.link, self.server, self.policy = link, server, policy
        self.connection_id, self.timeout, self.clock = connection_id, timeout, clock
        self.group = observation['group']
        require(observation['protocol'] == 'TLSv1.3'
                and observation['ciphersuite'] == 'TLS_AES_256_GCM_SHA384'
                and not any(observation[k] for k in ('sessionReused', 'sessionHasTicket',
                                                      'sessionResumable'))
                and observation['earlyDataStatus'] == 'SSL_EARLY_DATA_NOT_SENT',
                'persistent TLS controls')
        self.last_admission = None
        self.active = None
        self.poisoned = False
        # The original policy is the identity of this connection, not a claim
        # made by an HTTP request. A post-activation session must use the target.
        decision = policy()
        if decision.tls_group.casefold() != self.group.casefold():
            raise AdmissionRefused('connection group differs from current policy')
        self.connection_version = decision.version
        self.opened_before_activation = (decision.activate_at is not None
                                         and self.clock() < decision.activate_at)

    def __getattr__(self, name):
        return getattr(self.link, name)

    def drain(self):
        """Retire an idle stale session, or an in-flight session past its deadline.

        The listener/pool owner calls this when its persisted policy changes and
        on its timer; I/O itself is bounded by the same deadline. No request
        arriving after activation can keep this connection alive.
        """
        decision = self.policy()
        obsolete = (decision.version != self.connection_version or
                    decision.tls_group.casefold() != self.group.casefold() or
                    (self.opened_before_activation and decision.activate_at is not None
                     and self.clock() >= decision.activate_at))
        expired = self.active is not None and monotonic() >= self.active.deadline
        if (obsolete and self.active is None) or expired:
            self.poisoned = True
            self.link.sock.close()
            return True
        return False

    def retire(self):
        """Abort a session whose local policy cannot be resolved or whose owner stops."""
        self.poisoned = True
        self.link.sock.close()

    def admit(self, headers):
        if self.poisoned or self.active is not None:
            raise AdmissionRefused('connection unavailable')
        now = self.clock()
        decision = self.policy()
        if (decision.version != self.connection_version or
                decision.tls_group.casefold() != self.group.casefold() or
                (self.opened_before_activation and decision.activate_at is not None
                 and now >= decision.activate_at)):
            self.poisoned = True
            raise AdmissionRefused('connection policy no longer current')
        self.active = Admission(self.connection_id, now, decision.version, self.group,
                                monotonic() + self.timeout)
        self.last_admission = self.active
        metrics.admission(self.active)
        return self.active.deadline

    def send(self, headers, data, **kwargs):
        if self.server:
            require(isinstance(headers, h11.Response) and self.active is not None,
                    'response without admitted request')
            try:
                require(monotonic() < self.active.deadline, 'admission timeout')
                result = self.link.send(headers, data, **kwargs)
                metrics.finish_exchange()
                return result
            except BaseException:
                self.poisoned = True
                raise
            finally:
                self.active = None
        require(isinstance(headers, h11.Request), 'expected client request')
        self.admit(headers)
        try:
            caller_deadline = kwargs.pop('write_deadline', self.active.deadline)
            if caller_deadline is not None:
                caller_deadline = min(caller_deadline, self.active.deadline)
            observe = kwargs.pop('observe_write', None)
            if observe is not None:
                with observe():
                    return self.link.send(headers, data, write_deadline=caller_deadline, **kwargs)
            return self.link.send(headers, data, write_deadline=caller_deadline, **kwargs)
        except BaseException:
            self.poisoned = True
            raise

    def receive(self, header_type):
        if self.server:
            require(header_type is h11.Request, 'expected server request')
            try:
                return self.link.receive(header_type, on_headers=self.admit)
            except BaseException:
                self.poisoned = True
                raise
        require(header_type is h11.Response and self.active is not None,
                'response without admitted request')
        try:
            result = self.link.receive(header_type, deadline=self.active.deadline)
            # Capture counters before policy drain can close the now-idle socket.
            metrics.finish_exchange()
            return result
        except BaseException:
            self.poisoned = True
            raise
        finally:
            self.active = None


@dataclass(frozen=True)
class SessionKey:
    integration_id: str
    direction: str
    peer: str
    version: str
    group: str


class PolicyConnections:
    """Opt-in owner of isolated idle sessions and listener sockets.

    resolve(integration_id, direction) must read the durable current decision.
    register() receives a fully authenticated Session from runtime.connect;
    a listener is registered *after* binding to the chosen policy/group.
    The timer drains sessions and closes obsolete listeners even without traffic.
    Call changed() after an activation to wake it immediately; this is not a
    source of policy truth. Context/SSL ownership remains with the caller.
    """

    def __init__(self, resolve, *, interval=0.05, clock=lambda: datetime.now(timezone.utc), close_idle=None):
        require(interval > 0, 'positive drain interval')
        self.resolve, self.clock, self.interval = resolve, clock, interval
        self.close_idle = close_idle
        self._condition = Condition()
        self._wake = Event()
        self._stopped = False
        self._sessions = {}  # connectionId -> (key, Session, checked_out)
        self._listeners = {}  # key -> bound socket
        self._thread = Thread(target=self._run, name='cafi-policy-drain', daemon=True)
        self._thread.start()

    def key(self, integration_id, direction, peer):
        require(direction in ('request', 'response'), 'policy direction')
        decision = self.resolve(integration_id, direction)
        return SessionKey(integration_id, direction, peer, decision.version,
                          decision.tls_group.casefold())

    def register(self, session, integration_id, direction, peer, *, idle=False):
        key = self.key(integration_id, direction, peer)
        link = session.link
        require(isinstance(link, AdmissionLink) and session.observation['peerDnsSan'] == peer,
                'session identity mismatch')
        if link.connection_version != key.version or link.group.casefold() != key.group:
            raise AdmissionRefused('session policy changed before registration')
        with self._condition:
            require(not self._stopped and link.connection_id not in self._sessions,
                    'session owner stopped or duplicate')
            self._sessions[link.connection_id] = (key, session, not idle)
        self._wake.set()
        return link.connection_id

    def register_listener(self, sock, integration_id, direction, peer, version, group):
        key = self.key(integration_id, direction, peer)
        require((version, group.casefold()) == (key.version, key.group),
                'listener policy/group mismatch')
        with self._condition:
            require(not self._stopped and key not in self._listeners, 'listener owner stopped or duplicate')
            self._listeners[key] = sock
        self._wake.set()
        return key

    def checkout(self, integration_id, direction, peer):
        """Borrow only an idle session in the exact current policy/group bucket."""
        key = self.key(integration_id, direction, peer)
        self.sweep()
        with self._condition:
            for identifier, (stored, session, busy) in tuple(self._sessions.items()):
                if stored == key and not busy and not session.link.poisoned:
                    self._sessions[identifier] = (stored, session, True)
                    return session
        return None

    def discard(self, session):
        with self._condition:
            self._sessions.pop(session.link.connection_id, None)
            self._condition.notify_all()

    def release(self, session):
        identifier = session.link.connection_id
        with self._condition:
            if identifier not in self._sessions and session.link.poisoned:
                return False
            key, owned, busy = self._sessions[identifier]
            require(owned is session and busy and session.link.active is None,
                    'cannot release an active or foreign session')
            self._sessions[identifier] = (key, session, False)
        self._wake.set()
        return True

    def changed(self):
        self._wake.set()

    def wait_closed(self, identifier, timeout):
        """Condition wait for a registered socket's closure; useful to owners/tests."""
        with self._condition:
            return self._condition.wait_for(lambda: identifier not in self._sessions, timeout)

    def sweep(self):
        with self._condition:
            if self._stopped:
                return
            for identifier, (key, session, busy) in tuple(self._sessions.items()):
                try:
                    current = self.key(key.integration_id, key.direction, key.peer)
                    obsolete = current != key
                    closed = session.link.drain()
                    if obsolete and not busy and session.link.active is None:
                        session.link.retire()
                        closed = True
                except Exception:
                    session.link.retire()  # no policy truth: fail closed
                    closed = True
                if closed or session.link.poisoned and session.link.active is None:
                    session.link.retire()
                    del self._sessions[identifier]
                    if not busy and self.close_idle:
                        self.close_idle(session)
                    self._condition.notify_all()
            for key, sock in tuple(self._listeners.items()):
                try:
                    current = self.key(key.integration_id, key.direction, key.peer)
                    obsolete = current != key
                except Exception:
                    obsolete = True
                if obsolete:
                    sock.close()
                    del self._listeners[key]
            self._condition.notify_all()

    def _run(self):
        while not self._stopped:
            self._wake.wait(self.interval)
            self._wake.clear()
            self.sweep()

    def close(self):
        with self._condition:
            self._stopped = True
            for _, session, busy in self._sessions.values():
                session.link.retire()
                if not busy and self.close_idle:
                    self.close_idle(session)
            self._sessions.clear()
            for sock in self._listeners.values():
                sock.close()
            self._listeners.clear()
            self._condition.notify_all()
        self._wake.set()
        self._thread.join(timeout=self.interval * 2 + 1)


def request_headers(route, session, wire):
    return h11.Request(method=route.method, target=route.path, headers=[
        ('Host', session.observation['peerDnsSan']), ('Content-Type', route.media),
        ('Content-Length', str(len(wire)))])


def receive_request(session, boundary, *, lookup=None):
    head, wire = session.link.receive(h11.Request)
    route = Route.from_request(head)
    content, ctx = boundary.receive(wire, route, session, lookup=lookup)
    return route, content, ctx


def prepare_request(session, boundary, route, template, secret, *, lookup=None):
    wire, ctx = boundary.sign(template, route, secret, session, lookup=lookup)
    boundary.require_current_emission(session)
    return ctx, request_headers(route, session, wire), wire


def send_request(session, boundary, route, template, secret, *, lookup=None):
    ctx, headers, wire = prepare_request(session, boundary, route, template, secret, lookup=lookup)
    session.link.send(headers, wire)
    return ctx


def receive_response(session, boundary, route, request):
    status, content, _ = receive_response_wire(session, boundary, route, request)
    return status, content


def receive_response_wire(session, boundary, route, request):
    """Return original bytes only after all response checks have passed."""
    head, wire = session.link.receive(h11.Response)
    if callable(boundary):
        boundary = boundary(getattr(session.link, 'last_admission', None), wire)
        route = boundary.route(request.action, request.operation)
    media = SOAP if route.soap else JWS if boundary.policy.wire == 'jws' else JSON
    require([v for k, v in head.headers if k == b'content-type'] == [media.encode()], 'response media')
    content, _ = boundary.receive(wire, route, session, request=request)
    p, payload = ((content['protected'], content['payload']) if media != SOAP else
                  (fields(content.find(body.C + 'Protected')), fields(content.find(body.C + 'Payload'))))
    location = response_metadata(request, p, payload, media, head.status_code)
    if location:
        require([v for k, v in head.headers if k == b'location'] == [location.encode()], 'result Location')
    return head.status_code, content, wire


def response_metadata(request, p, payload, media, status):
    if p['messageType'] == 'ERROR':
        if media != SOAP:
            require(status in (400, 401, 403, 404, 409, 422, 429, 503), 'REST error status')
            require((payload['code'] == 'NOT_FOUND') == (status == 404), 'absence status')
            require((payload['code'] == 'FORBIDDEN') == (status == 403), 'authorization status')
            if payload['code'] == 'INVALID_SCHEMA':
                require(status == 400, 'schema status')
            if payload['code'] == 'IDEMPOTENCY_CONFLICT':
                require(status == 409, 'conflict status')
        else:
            require(400 <= status < 600, 'SOAP Fault status')
    else:
        statuses = {'CREATE_OPERATION': (201, 200), 'SUBMIT_INSTRUCTION': (202,)}
        require(status in statuses.get(request.action, (200,)), 'result status')
        if request.action == 'CREATE_OPERATION':
            return ('/v2' if media == JWS else '/v1') + '/operations/' + p['operationId']


def send_response(session, boundary, route, request, template, secret, status):
    media = SOAP if route.soap else JWS if boundary.policy.wire == 'jws' else JSON
    _, p, payload = parse(template, media == SOAP, boundary.policy.version)
    location = response_metadata(request, p, payload, media, status)
    wire, _ = boundary.sign(template, route, secret, session, request=request)
    headers = [('Content-Type', media), ('Content-Length', str(len(wire)))]
    if location:
        headers.append(('Location', location))
    boundary.require_current_emission()
    session.link.send(h11.Response(status_code=status, headers=headers), wire)
    return wire
