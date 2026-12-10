"""CAFI's strict JWS General JSON profile. No algorithm negotiation from headers."""
import base64
import binascii
import re

import rfc8785

from . import metrics
from .runtime import ECDSA, ML_DSA, StandardMessage, body, require

TYP = 'cafi-v2+jws'
ALGORITHMS = {ECDSA: 'ES256', ML_DSA: 'ML-DSA-65'}
LENGTHS = {ECDSA: 64, ML_DSA: 3309}
PROFILES = {'ECDSA': (ECDSA,), 'ML_DSA': (ML_DSA,), 'DUAL': (ECDSA, ML_DSA)}


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64u(value):
    require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]+', value), 'base64url')
    try:
        data = base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)
    except binascii.Error as exc:
        raise ValueError('base64url') from exc
    require(b64u(data) == value, 'base64url')
    return data


def signing_input(header, payload):
    return (header + '.' + payload).encode('ascii')


def signer_list(signers):
    return [dict(algorithm=alg, keyId=kid) for alg, kid in signers]


def header_for(alg, kid):
    return dict(alg=ALGORITHMS[alg], kid=kid, typ=TYP)


def encode(content, profile, signers, sign):
    require(profile in PROFILES and tuple(alg for alg, _ in signers) == PROFILES[profile]
            and len({kid for _, kid in signers}) == len(signers), 'emission profile')
    protected = dict(content['protected'], signatureProfile=profile, signers=signer_list(signers))
    with metrics.segment('message.canonicalize'):
        payload = b64u(rfc8785.dumps(dict(protected=protected, payload=content['payload'])))
    signatures = []
    for alg, kid in signers:
        with metrics.segment('message.canonicalize'):
            hdr = b64u(rfc8785.dumps(header_for(alg, kid)))
        raw = sign(alg, kid, signing_input(hdr, payload))
        require(len(raw) == LENGTHS[alg], 'emission signature length')
        signatures.append(dict(protected=hdr, signature=b64u(raw)))
    with metrics.segment('message.serialize'):
        return rfc8785.dumps(dict(payload=payload, signatures=signatures))


def decode(wire, profile, signers, policy_version=1):
    env = body.json_document(wire)
    require(isinstance(env, dict) and set(env) == {'payload', 'signatures'}, 'JWS members')
    slots = env['signatures']
    require(isinstance(slots, list) and len(slots) == len(signers), 'signature count')
    data = env['payload']
    content = body.json_document(unb64u(data))
    require(isinstance(content, dict) and set(content) == {'protected', 'payload'}
            and isinstance(content['protected'], dict) and isinstance(content['payload'], dict), 'JWS payload')
    p = content['protected']
    require(p.get('canonicalization') == 'JCS' and p.get('schemaVersion') == '1.0'
            and type(p.get('policyVersion')) is int and p['policyVersion'] == policy_version
            and type(p.get('instructionVersion')) is int and p['instructionVersion'] == 1, 'JWS payload version')
    require(p.get('signatureProfile') == profile and p.get('signers') == signer_list(signers), 'unexpected profile')
    signatures, inputs = [], []
    for (alg, kid), slot in zip(signers, slots):
        require(isinstance(slot, dict) and set(slot) == {'protected', 'signature'}, 'JWS signature members')
        hdr = slot['protected']
        require(body.json_document(unb64u(hdr)) == header_for(alg, kid), 'JWS protected header')
        sig = unb64u(slot['signature'])
        require(len(sig) == LENGTHS[alg], 'JWS signature length')
        signatures.append((alg, kid, sig))
        inputs.append(signing_input(hdr, data))
    return StandardMessage(content, tuple(inputs), profile, tuple(signatures))
