"""Lab C1 JSON envelope factory; no request-controlled policy choices."""
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
from uuid import uuid4

from c1.policy import LINKS, PARTICIPANTS, direction, load_static, wire_policy
from c1.security import Boundary, ECDSA, body, registry, require

CREDENTIAL = Path('/identity')
SECRET = CREDENTIAL / 'message/message-private.pem'


def response_version(wire, soap):
    # An untrusted reference indexes only the locally permitted versions. The selected
    # verifier then validates the entire envelope, signature, expiry and correlation.
    if soap:
        from c1.wsse import read_envelope
        nodes = read_envelope(wire).findall('.//' + body.C + 'Protected/' + body.C + 'PolicyVersion')
        require(len(nodes) == 1 and nodes[0].text is not None and nodes[0].text.isascii()
                and nodes[0].text.isdecimal(), 'response policy reference')
        return int(nodes[0].text)
    from c1.jws import unb64u
    doc = body.json_document(wire)
    require(isinstance(doc, dict), 'response policy reference')
    if isinstance(doc.get('payload'), str):
        doc = body.json_document(unb64u(doc['payload']))
    require(isinstance(doc, dict) and isinstance(doc.get('protected'), dict), 'response policy reference')
    version = doc['protected'].get('policyVersion')
    require(type(version) is int, 'response policy reference')
    return version


def boundary(response, integration='platform', *, directory=CREDENTIAL, admission=None, received=None):
    sender = PARTICIPANTS[integration if response else LINKS[integration][0]]
    from c1 import live_policy
    if live_policy.enabled():
        def resolve():
            return live_policy.resolve(directory, integration, response)
        decision = resolve()
        policy = decision.emission
        admitted_group = None
        if admission is not None and admission.policy_version != policy.version:
            old = next((p for p in decision.accepted[1:] if p.version == admission.policy_version), None)
            require(old is not None and decision.activate_at is not None
                    and admission.admitted_at < decision.activate_at
                    and old.tls_group.casefold() == admission.group.casefold(), 'admitted policy retired')
            if response:
                from time import monotonic
                require(monotonic() < admission.deadline, 'admission timeout')
                version = response_version(received, integration == 'administrator')
                require(version in (old.version, policy.version), 'unaccepted response version')
                if version == old.version:
                    policy = old
                admitted_group = admission.group
            else:
                policy = old
        from c1.standard import StandardBoundary
        cls = Boundary if policy.wire == 'legacy' else StandardBoundary
        return cls(policy, decision.keys, key_lookup=lambda: resolve().keys,
                   resolve=resolve, admission=admission,
                   key_directory=directory / 'message/by-id', admitted_group=admitted_group)
    kid, pq = sender + '-0', sender + '-ml65'
    config = body.json_document((directory / 'public.json').read_bytes())
    if isinstance(config, dict) and 'directions' in config:
        policy, keys = load_static(integration, response, config)
        wire = policy.wire
    elif isinstance(config, dict):
        require(set(config) == {'wireProfile', 'keys'} and config['wireProfile'] != 'legacy', 'wire policy schema')
        wire, profile = wire_policy(integration, config['wireProfile'])
        keys = registry(config['keys'])
    else:
        wire, profile = 'legacy', 'ECDSA'
        keys = registry(config)
    if not (isinstance(config, dict) and 'directions' in config):
        policy = direction(integration, response=response, signing_key_id=kid,
                            trusted_key_ids={'ECDSA': [kid], 'ML_DSA': [pq], 'DUAL': [kid, pq]}[profile],
                            wire=wire, profile=profile, pq_key_id=pq)
    if wire == 'legacy':
        return Boundary(policy, keys)
    from c1.standard import StandardBoundary
    return StandardBoundary(policy, keys)


def envelope(policy, typ, payload, op=None, correlation=None, **overrides):
    now = datetime.now(UTC)
    signer = dict(algorithm=ECDSA, keyId=policy.signing_key_id)
    def stamp(t):
        return t.isoformat().replace('+00:00', 'Z')
    p = dict(schemaVersion='1.0', messageId=str(uuid4()), messageType=typ, senderId=policy.sender,
             recipientId=policy.recipient, environment=policy.environment, instructionVersion=1,
             issuedAt=stamp(now), expiresAt=stamp(now + timedelta(seconds=policy.max_age_seconds)), policyVersion=policy.version,
             signatureProfile='ECDSA', canonicalization='JCS', signers=[signer])
    if op:
        p['operationId'] = op
    if correlation:
        p['requestMessageId'] = correlation
    return json.dumps(dict(protected={**p, **overrides}, payload=payload,
                           signatures=[dict(**signer, value='AA==')])).encode()
