"""C1 policy boundary. No deduplication, persistence or financial state here."""
import base64
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from functools import cache
from hashlib import sha256
import json
import re
from threading import Lock, local
from types import MappingProxyType
from uuid import UUID

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.validators import extend
from lxml import etree
from referencing import Registry, Resource
import rfc8785

from . import metrics
from .runtime import ROOT, ECDSA, ML_DSA, OpenSSL, body, private_sign, require

JSON = 'application/json'
JWS = 'application/jose+json'
SOAP = 'application/soap+xml'
ACTION = SOAP + '; action="urn:cafi:administrator:v1:'
# (path template, request media). No normalization of untrusted paths.
ROUTES = {
    'CREATE_OPERATION': ('/v1/operations', JSON),
    'QUERY_OPERATION': ('/v1/operations/{id}/status-queries', JSON),
    'SUBMIT_INSTRUCTION': ('/v1/instructions', JSON),
    'QUERY_INSTRUCTION': ('/v1/instructions/{id}/status-queries', JSON),
    'REGISTER_OPERATION': ('/soap', ACTION + 'RegisterOperation"'),
    'QUERY_ADMIN_RECORD': ('/soap', ACTION + 'GetOperation"'),
}


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    media: str

    @classmethod
    def from_request(cls, head):
        media = [v for k, v in head.headers if k == b'content-type']
        require(len(media) == 1, 'request media')
        return cls(head.method.decode('ascii'), head.target.decode('ascii'), media[0].decode('ascii'))

    @classmethod
    def expected(cls, action, operation, wire='legacy'):
        path, media = ROUTES[action]
        if wire == 'jws':
            require(media == JSON, 'wire/transport')
            path, media = '/v2' + path.removeprefix('/v1'), JWS
        elif wire == 'wsse':
            require(path == '/soap', 'wire/transport')
            path, media = '/v2/soap', media.replace(':v1:', ':v2:')
        else:
            require(wire == 'legacy', 'wire format')
        return cls('POST', path.format(id=operation), media)

    def check(self, action, operation):
        require(self == self.expected(action, operation), 'route/action')

    @property
    def soap(self):
        return self.path in ('/soap', '/v2/soap')


@dataclass(frozen=True)
class Direction:
    sender: str
    recipient: str
    sender_dns: str
    recipient_dns: str
    environment: str
    key_ids: frozenset
    signing_key_id: str
    actions: frozenset  # underlying request types, even on response direction
    scopes: frozenset  # (managerId, portfolioId)
    wire: str = 'legacy'
    profile: str = 'ECDSA'
    pq_key_id: str | None = None
    version: int = 1
    tls_group: str = 'X25519'
    max_age_seconds: int = 120
    skew_seconds: int = 5

    @property
    def binding(self):
        return {'legacy': 'v1', 'jws': 'v2', 'wsse': 'v2'}[self.wire]

    @property
    def signers(self):
        classical = ((ECDSA, self.signing_key_id),)
        postquantum = ((ML_DSA, self.pq_key_id),)
        return {'ECDSA': classical, 'ML_DSA': postquantum, 'DUAL': classical + postquantum}[self.profile]


@dataclass(frozen=True)
class Key:
    sender: str
    algorithm: str
    usage: str
    state: str
    start: datetime
    end: datetime
    spki: bytes


def registry(records):
    """Load locally provisioned metadata only. Duplicate identifiers/material fail closed."""
    keys, seen = {}, set()
    for r in records:
        kid = r['keyId']
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', kid) and kid not in keys, 'duplicate/invalid keyId')
        spki = base64.b64decode(r['public'], validate=True)
        key = Key(r['senderId'], r['algorithm'], r['usage'], r['state'],
                  utc(r['notBefore']), utc(r['notAfter']), spki)
        require(key.start < key.end and key.algorithm in (ECDSA, ML_DSA) and key.usage == 'MESSAGE'
                 and key.state in ('ACTIVE', 'VERIFY_ONLY', 'REVOKED') and spki not in seen, 'key metadata')
        with OpenSSL().public(key.algorithm, spki):
            keys[kid] = key
        seen.add(spki)
    return MappingProxyType(keys)


@dataclass(frozen=True)
class Request:
    action: str
    message: str
    operation: str | None
    sender: str
    recipient: str
    environment: str
    scope: tuple | None
    error_only: str | None = None
    create_digest: bytes | None = None


@dataclass(frozen=True)
class ScopeRef:
    """Selector for an ownership-only read; never a snapshot or cached outcome."""
    action: str
    sender: str
    recipient: str
    operation: str | None
    client_order: str | None  # CREATE_OPERATION only


class Absent(LookupError):
    """Authenticated query of an unknown operation. Only emit a correlated ERROR."""
    def __init__(self, request):
        super().__init__('unknown operation')
        self.request = request


class Forbidden(ValueError):
    """Signature valid; caller may emit a correlated denial, never a snapshot."""
    def __init__(self, reason, request):
        super().__init__(reason)
        self.request = request


class InvalidRoute(ValueError):
    """Authenticated request; only the protected route can correlate an error."""
    def __init__(self, request, protected_route):
        super().__init__('route/action')
        self.request = request
        self.protected_route = protected_route


def utc(value):
    require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z', value),
            'UTC timestamp')
    return datetime.fromisoformat(value)


def _soap_integer(checker, value):
    if isinstance(value, Decimal):
        return value.is_finite() and value == value.to_integral_value()
    return Draft202012Validator.TYPE_CHECKER.is_type(value, 'integer')


_SOAPValidator = extend(Draft202012Validator,
                        type_checker=Draft202012Validator.TYPE_CHECKER.redefine('integer', _soap_integer))


def json_validator(*, xml=False):
    files = ['messages/envelope.schema.json', 'schemas/boleta.schema.json', 'schemas/event.schema.json']
    docs = [json.loads((ROOT / 'contracts' / f).read_bytes()) for f in files]
    registry = Registry().with_resources((d['$id'], Resource.from_contents(d)) for d in docs)
    validator = _SOAPValidator if xml else Draft202012Validator
    return validator(docs[0], registry=registry, format_checker=FormatChecker())


_validators = local()
_xml_lock = Lock()


@cache
def _soap_schema():
    # Called only inside _xml_lock, including the first compilation.
    return body.soap_schema(ROOT / 'contracts')


def fields(node):
    """Project an XSD-checked tree; SOAP sequence is exact canonical decimal text."""
    result = {}
    for child in node:
        if not isinstance(child.tag, str):  # comments do not contribute to C14N
            continue
        name = etree.QName(child).localname
        if name == 'Boleta':
            value = fields(child)
        elif name in ('Signers', 'Details'):
            value = [dict(n.attrib) for n in child if isinstance(n.tag, str)]
        else:
            value = body.text(child)
            if name == 'PolicyVersion':
                require(re.fullmatch(r'[1-9][0-9]*', value), 'policy version')
                value = int(value)
            elif name == 'InstructionVersion':
                require(value == '1', 'C1 version')
                value = 1
            elif name == 'Sequence':
                require(re.fullmatch(r'[1-9][0-9]*', value), 'XML sequence')
            elif name == 'Retryable':
                value = value in ('true', '1')
        result[name[0].lower() + name[1:]] = value
    return result


def parse(wire, xml, policy_version=1):
    if xml:
        # The shared libxml2 validator (including its error log) is never used
        # concurrently. XMLParser and parsed trees remain local to each call.
        with _xml_lock:
            parsed = body.parse_xml(wire, _soap_schema())
    else:
        parsed = body.parse_json(wire)
    require(parsed.profile == 'ECDSA', 'C1 profile')
    if xml:
        node = parsed.content
        p, payload = fields(node.find(body.C + 'Protected')), fields(node.find(body.C + 'Payload'))
        fault = node.getparent().getparent().tag == body.S + 'Detail'
        require(fault == (p['messageType'] == 'ERROR'), 'SOAP Fault/type')
    else:
        p, payload = parsed.content['protected'], parsed.content['payload']
    validate_logical(p, payload, parsed.signatures, xml, policy_version)
    return parsed, p, payload


def validate_logical(p, payload, signatures, xml, policy_version=1):
    # Keep the exact digits for business and emission. The logical schema alone
    # sees an exact Decimal integer; constructing it from digits doesn't round.
    schema_payload = {**payload, 'sequence': Decimal(payload['sequence'])} if xml and 'sequence' in payload else payload
    logical = dict(protected=p, payload=schema_payload, signatures=[
        dict(algorithm=alg, keyId=kid, value=base64.b64encode(raw).decode()) for alg, kid, raw in signatures])
    key = 'soap' if xml else 'json'
    validator = getattr(_validators, key, None)
    if validator is None:
        validator = json_validator(xml=xml)
        setattr(_validators, key, validator)
    require(validator.is_valid(logical), 'envelope schema')
    require(type(p['instructionVersion']) is int and p['instructionVersion'] == 1
            and type(p['policyVersion']) is int and p['policyVersion'] == policy_version, 'C1 version')
    for field in ('messageId', 'operationId', 'requestMessageId'):
        if field in p:
            require(str(UUID(p[field])) == p[field], 'canonical UUID')


class EmissionPolicyChanged(ValueError):
    """A prepared message no longer has its original local emission policy."""


class Boundary:
    def __init__(self, direction, keys, *, clock=lambda: datetime.now(UTC),
                 key_lookup=None, resolve=None, admission=None, key_directory=None, admitted_group=None):
        self.policy, self.keys, self.clock = direction, keys, clock
        self.key_directory = key_directory
        self.admitted_group = admitted_group
        self.resolve, self.admission = resolve, admission
        self.key_lookup = key_lookup
        require(type(direction.version) is int and direction.version > 0 and direction.tls_group in ('X25519', 'X25519MLKEM768'),
                'unsupported static policy')
        self.crypto = OpenSSL()

    def route(self, action, operation):
        return Route.expected(action, operation, self.policy.wire)

    def check_route(self, route, action, operation):
        require(route == self.route(action, operation), 'route/action')

    def parse_wire(self, wire, route, *, validate=True):
        with metrics.segment('message.parse'):
            if not validate and not route.soap:
                parsed = body.parse_json(wire)
                return parsed, parsed.content['protected'], parsed.content['payload']
            return parse(wire, route.soap, self.policy.version)

    def signing_path(self, kid, default):
        return self.key_directory / (kid + '.pem') if self.key_directory is not None else default

    def key(self, kid, tls_spki, now, signing, algorithm=ECDSA):
        d = self.policy
        if signing and self.resolve:
            current = self.require_current_emission().keys
        else:
            current = self.key_lookup() if self.key_lookup is not None else self.keys
        require(kid in d.key_ids and kid in current, 'unauthorized key')
        key = current[kid]
        if signing:
            require((algorithm, kid) in d.signers, 'wrong emission key')
        require(key.sender == d.sender and key.algorithm == algorithm and key.usage == 'MESSAGE'
                and key.start <= now <= key.end and
                key.state in (('ACTIVE',) if signing else ('ACTIVE', 'VERIFY_ONLY')), 'inactive key')
        require(tls_spki and tls_spki != key.spki, 'TLS/message key reuse')
        return key

    def receive(self, wire, route, session, *, request=None, lookup=None):
        """Return (signed content, correlation). Call for EVERY attempt before effects/cache."""
        metrics.policy('inbound', self.policy)
        parsed, p, payload = self.parse_wire(wire, route)
        self.authenticate(parsed, p, session)
        ctx = self._context(p, payload, route, request, lookup, incoming=True)
        return parsed.content, ctx

    def authenticate(self, parsed, p, session):
        """Verify the channel and signed bytes; this alone does not authorize processing."""
        d = self.policy
        observation = session.observation
        require(observation['peerDnsSan'] == d.sender_dns and observation['verifyCode'] == 0
                and observation['group'].upper() == (self.admitted_group or d.tls_group).upper() and observation['protocol'] == 'TLSv1.3'
                and observation['ciphersuite'] == 'TLS_AES_256_GCM_SHA384', 'authenticated link')
        now = self.clock()
        require(parsed.profile == d.profile, 'unexpected profile')
        self._direction_time(p, now)
        if self.resolve:
            decision = self.resolve()
            if decision.emission.version != d.version:
                require(self.admission is not None, 'missing previous admission')
                self.check_previous(decision, p, admitted_at=self.admission.admitted_at)
        self._verify(parsed, session, now)

    def _verify(self, parsed, session, now):
        alg, kid, sig = parsed.signatures[0]
        key = self.key(kid, session.peer_spki, now, False)
        with metrics.segment('crypto.verify'):
            valid = self.crypto.verify(alg, key.spki, parsed.canonical, sig)
        require(valid, 'invalid signature')
        metrics.mechanism('verified', alg, kid, len(sig), len(key.spki))

    def _direction_time(self, p, now):
        d = self.policy
        require(type(p['policyVersion']) is int and p['policyVersion'] == d.version, 'policy version')
        require((p['senderId'], p['recipientId'], p['environment']) ==
                (d.sender, d.recipient, d.environment), 'direction')
        issued, expires = utc(p['issuedAt']), utc(p['expiresAt'])
        require(timedelta() < expires-issued <= timedelta(seconds=d.max_age_seconds)
                and issued <= now + timedelta(seconds=d.skew_seconds) and expires >= now - timedelta(seconds=d.skew_seconds), 'validity')

    def check_previous(self, decision, protected, *, admitted_at):
        """Previous-version verification requires an earlier admission, never a new send."""
        now = self.clock()
        issued, expires = utc(protected['issuedAt']), utc(protected['expiresAt'])
        require(protected['policyVersion'] in
                {d.version for d in decision.accepted[1:]}, 'previous policy version')
        require(decision.accepts_previous(issued_at=issued, expires_at=expires,
                                          admitted_at=admitted_at, now=now),
                'previous policy window/admission')

    def _context(self, p, payload, route, request, lookup, *, incoming):
        d = self.policy
        typ, op = p['messageType'], p.get('operationId')
        action = typ if request is None else request.action
        require(action in ROUTES, 'unknown request type')
        expected = self.route(action, op if request is None else request.operation)
        if route != expected:
            if incoming and request is None and action in d.actions:
                raise InvalidRoute(Request(action, p['messageId'], op, d.sender, d.recipient,
                                           d.environment, None, error_only='INVALID_SCHEMA'), expected)
            raise ValueError('route/action')
        if request is not None:
            require(action in d.actions or (request.scope is None and typ == 'ERROR'), 'action permission')
            require(typ in ('ERROR', action + '_RESULT') and
                    (d.sender, d.recipient, d.environment) ==
                    (request.recipient, request.sender, request.environment) and
                    p['requestMessageId'] == request.message != p['messageId'] and
                    (request.operation is None or op == request.operation), 'response correlation')
            if typ == 'ERROR':
                require(payload['correlationId'] == request.message, 'error correlation')
                if payload['code'] == 'NOT_FOUND':
                    require(action.startswith('QUERY_') and payload['retryable'] is False, 'absence context')
            elif 'boleta' in payload:
                require((payload['managerId'], payload['boleta']['portfolioId']) == request.scope,
                        'result scope')
                if typ == 'CREATE_OPERATION_RESULT':
                    require(sha256(rfc8785.dumps(payload['boleta'])).digest() == request.create_digest,
                            'creation snapshot differs from request')
            if request.scope is None:
                require(typ == 'ERROR', 'missing query scope')
                if request.error_only:
                    require(payload['code'] == request.error_only, 'unexpected error for authorization context')
            else:
                require(request.scope in d.scopes, 'portfolio permission')
            return request
        base = Request(action, p['messageId'], op, d.sender, d.recipient, d.environment, None)
        denied = replace(base, error_only='FORBIDDEN')
        if action not in d.actions or not d.scopes:
            raise Forbidden('action permission' if action not in d.actions else 'portfolio permission', denied)
        resource = ScopeRef(action, d.sender, d.recipient, op, payload.get('clientOrderId'))
        if typ == 'CREATE_OPERATION':
            scope = (d.sender, payload['portfolioId'])
        elif typ.startswith('QUERY_'):
            require(lookup is not None, 'scope lookup required')
            scope = lookup(resource)
        else:
            scope = (payload['managerId'], payload['boleta']['portfolioId'])
        if scope is None:
            raise Absent(replace(base, error_only='NOT_FOUND') if incoming else base)
        if scope not in d.scopes or (typ == 'QUERY_OPERATION' and scope[0] != d.sender):
            raise Forbidden('portfolio permission', denied)
        if incoming and not typ.startswith('QUERY_'):
            require(lookup is not None, 'scope lookup required')
            stored = lookup(resource)
            if stored is not None and stored != scope and stored not in d.scopes:
                raise Forbidden('stored portfolio permission', denied)
        digest = sha256(rfc8785.dumps(payload)).digest() if typ == 'CREATE_OPERATION' else None
        return replace(base, scope=scope, create_digest=digest)

    def sign(self, template, route, secret, session, *, request=None, lookup=None):
        """Trusted local envelope with placeholder signature ('AA=='); sign approved bytes."""
        require(session.observation['peerDnsSan'] == self.policy.recipient_dns, 'signing destination')
        return self._sign(template, route, secret, session.local_spki, request=request, lookup=lookup)

    def prepare_rest(self, template, route, secret, local_spki):
        """Prepare a REST submit against local policy, without asserting peer authentication."""
        require(route == self.route('SUBMIT_INSTRUCTION', None), 'offline route')
        return self._sign(template, route, secret, local_spki)

    def require_current_emission(self, session=None):
        decision = self.resolve() if self.resolve else None
        cutoff = getattr(decision, 'emission_until', None)
        if decision is not None and (decision.emission != self.policy or
                                     (cutoff is not None and self.clock() >= cutoff)):
            raise EmissionPolicyChanged('emission policy changed')
        if session is not None and getattr(session.link, 'connection_version', self.policy.version) != self.policy.version:
            raise EmissionPolicyChanged('session policy differs from prepared message')
        return decision

    def _sign(self, template, route, secret, local_spki, *, request=None, lookup=None):
        self.require_current_emission()
        xml = route.soap
        metrics.policy('outbound', self.policy)
        with metrics.segment('message.template'):
            parsed, p, payload = parse(template, xml, self.policy.version)
        now = self.clock()
        self._direction_time(p, now)
        try:
            ctx = self._context(p, payload, route, request, lookup, incoming=False)
        except Absent as absent:
            # Outbound query without local ownership metadata: accept only ERROR.
            ctx = absent.request
        wire = self._encode(parsed, xml, secret, local_spki, now)
        require(len(wire) <= body.MAX_BYTES, 'outbound size')
        return wire, ctx

    def _encode(self, parsed, xml, secret, local_spki, now):
        kid = parsed.signatures[0][1]
        key = self.key(kid, local_spki, now, True)
        raw = private_sign(self.crypto, self.signing_path(kid, secret), key.spki, parsed.canonical)
        metrics.mechanism('signed', ECDSA, kid, len(raw), len(key.spki))
        sig = base64.b64encode(raw).decode()
        with metrics.segment('message.serialize'):
            if xml:
                node = parsed.content
                node.getparent().find(body.C + 'Signatures/' + body.C + 'Signature').text = sig
                wire = etree.tostring(node.getroottree(), encoding='utf-8')
            else:
                alg, kid, _ = parsed.signatures[0]
                wire = json.dumps({**parsed.content, 'signatures': [dict(algorithm=alg, keyId=kid, value=sig)]},
                                  ensure_ascii=False, separators=(',', ':')).encode()
        return wire
