"""Lab C1 JSON envelope factory; no request-controlled policy choices."""
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
from uuid import uuid4

from c1.policy import LINKS, PARTICIPANTS, direction, load_static, wire_policy
from c1.security import Boundary, ECDSA, body, registry, require

CREDENTIAL = Path('/identity')
SECRET = CREDENTIAL / 'message/message-private.pem'


def boundary(response, integration='platform', *, directory=CREDENTIAL):
    sender = PARTICIPANTS[integration if response else LINKS[integration][0]]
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
             issuedAt=stamp(now), expiresAt=stamp(now + timedelta(seconds=120)), policyVersion=policy.version,
             signatureProfile='ECDSA', canonicalization='JCS', signers=[signer])
    if op:
        p['operationId'] = op
    if correlation:
        p['requestMessageId'] = correlation
    return json.dumps(dict(protected={**p, **overrides}, payload=payload,
                           signatures=[dict(**signer, value='AA==')])).encode()
