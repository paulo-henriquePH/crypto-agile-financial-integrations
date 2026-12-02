"""Independent JOSE/XMLDSig witnesses on the real HTTP/mTLS listener paths."""
import base64
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import importlib.metadata
import json
from pathlib import Path
import re
import socket
import sys
from uuid import uuid4

import h11
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.backends.openssl.backend import backend
from jwcrypto import jwk, jws
from lxml import etree
from signxml import SignatureConfiguration, XMLSigner, XMLVerifier, methods
from signxml.algorithms import SignatureMethod
from signxml.exceptions import InvalidInput

from c1 import wsse
from c1.runtime import ROOT, ECDSA, ML_DSA, connect
from c1.security import Boundary, fields
from c1.soap import envelope as soap_template
from c1.transport import receive_response_wire, request_headers
from services.platform.messages import CREDENTIAL, SECRET, boundary, envelope

BOLETA = dict(json.loads((ROOT / 'fixtures/boletas/valid.json').read_bytes()), clientOrderId='WIRE-CONTROL',
              tradeDate='2026-11-20', settlementDate='2026-11-23')
SCOPE = ('GESTORA-ALFA', 'FUNDO-ALFA')
ALG = {ECDSA: 'ES256', ML_DSA: 'ML-DSA-65'}
DRAFT_URI = 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65'


def serialized(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode()


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def b64decode(data):
    return base64.urlsafe_b64decode(data + '=' * (-len(data) % 4))


def private(alg):
    return SECRET.with_name('message-ml65.pem' if alg == ML_DSA else SECRET.name).read_bytes()


def public(back, kid):
    return serialization.load_der_public_key(back.keys[kid].spki)


def make_jws(payload, signers, *, key_override=None):
    token = jws.JWS(payload)
    for alg, kid in signers:
        key = key_override[alg] if key_override and alg in key_override else jwk.JWK.from_pem(private(alg))
        if alg == ML_DSA:
            assert key['kty'] == 'AKP' and len(b64decode(key['priv'])) == 32
        token.add_signature(key, alg=ALG[alg], protected={'alg': ALG[alg], 'kid': kid, 'typ': 'cafi-v2+jws'})
    wire = json.loads(token.serialize())
    # Normalize JWCrypto's flattened single-signature output to General JSON.
    if 'signatures' not in wire:
        payload = wire.pop('payload')
        wire = dict(payload=payload, signatures=[wire])
    return serialized(wire)


def verify_jws(wire, back, profile):
    token = jws.JWS()
    token.deserialize(wire.decode())
    obj = json.loads(wire)
    assert len(obj['signatures']) == len(back.policy.signers)
    for (alg, kid), slot in zip(back.policy.signers, obj['signatures'], strict=True):
        protected = json.loads(b64decode(slot['protected']))
        assert protected == dict(alg=ALG[alg], kid=kid, typ='cafi-v2+jws')
        key = jwk.JWK.from_pyca(public(back, kid))
        if alg == ML_DSA:
            assert key['kty'] == 'AKP' and len(b64decode(key['pub'])) == 1952 and 'priv' not in key
        one = jws.JWS()
        one.deserialize('.'.join((slot['protected'], obj['payload'], slot['signature'])))
        one.verify(key, alg=ALG[alg])
        content = json.loads(one.payload)
        assert content['protected']['signatureProfile'] == profile
        assert content['protected']['signers'] == [dict(algorithm=a, keyId=k) for a, k in back.policy.signers]


def rest_message(template, policy, *, profile=None, signers=None, edit=lambda _: None, **kwargs):
    source = json.loads(template)
    source.pop('signatures')
    signers = policy.signers if signers is None else signers
    source['protected'].update(signatureProfile=profile or policy.profile,
                               signers=[dict(algorithm=a, keyId=k) for a, k in signers])
    wire = serialized(source)
    return make_jws(edit(wire) or wire, signers, **kwargs)


def call(role, out, route, perform):
    peer = out.policy.recipient_dns
    with socket.create_connection((peer, 8443), timeout=5) as sock, connect(
            CREDENTIAL, role, sock, server=False, peer_dns=peer) as session:
        obs = session.observation
        assert (obs['protocol'], obs['group'].upper(), obs['ciphersuite'], obs['peerDnsSan'], obs['verifyCode']) == (
            'TLSv1.3', out.policy.tls_group, 'TLS_AES_256_GCM_SHA384', peer, 0)
        assert (obs['peerKeyType'], obs['peerCertificateSignature'], obs['sessionReused'],
                obs['sessionHasTicket'], obs['sessionResumable'], obs['earlyDataStatus']) == (
                    'EC', 'ecdsa-with-SHA256', False, False, False, 'SSL_EARLY_DATA_NOT_SENT')
        return perform(session)


def rejected(role, out, route, wire):
    def perform(session):
        session.link.send(request_headers(route, session, wire), wire)
        head, response = session.link.receive(h11.Response)
        assert head.status_code in (400, 401) and response == b'', head.status_code
    call(role, out, route, perform)


def manager(mode, operation=None):
    out, back = boundary(False), boundary(True)
    policy = out.policy
    typ = 'QUERY_OPERATION' if operation else 'CREATE_OPERATION'
    route = out.route(typ, operation)
    template = envelope(policy, typ, {} if operation else BOLETA, operation)

    def good(session):
        wire, ctx = out.sign(template, route, SECRET, session, lookup=lambda _: SCOPE)
        if policy.wire == 'jws' and mode != 'create':
            wire = rest_message(template, policy)
        session.link.send(request_headers(route, session, wire), wire)
        status, signed, response = receive_response_wire(session, back, route, ctx)
        if policy.wire == 'jws':
            verify_jws(response, back, policy.profile)
        assert status == (201 if mode == 'create' else 200)
        return dict(operationId=signed['protected']['operationId'], state=signed['payload']['state'],
                    reconciliation=signed['payload'].get('reconciliationStatus'))

    if mode != 'negative':
        return call('manager', out, route, good)
    assert not operation and policy.wire == 'jws'
    valid = rest_message(template, policy)
    patterns = {}
    patterns['duplicate-json'] = rest_message(template, policy,
        edit=lambda raw: raw.replace(b'"quantity":"100"', b'"quantity":"100","quantity":"100"'))
    patterns['wrong-key'] = rest_message(template, policy, key_override={
        policy.signers[0][0]: jwk.JWK.generate(kty='EC', crv='P-256') if policy.signers[0][0] == ECDSA
        else jwk.JWK.generate(kty='AKP', alg='ML-DSA-65')})
    for idx, (_, kid) in enumerate(policy.signers):
        broken = json.loads(valid)
        sig = broken['signatures'][idx]['signature']
        broken['signatures'][idx]['signature'] = ('A' if sig[0] != 'A' else 'B') + sig[1:]
        patterns['invalid-' + kid] = serialized(broken)
    if policy.profile == 'DUAL':
        for idx in range(2):
            broken = json.loads(valid)
            del broken['signatures'][idx]
            patterns[f'missing-{idx}'] = serialized(broken)
        # Reclassification with a genuinely re-signed classical payload.
        patterns['reclassified-classic'] = rest_message(template, policy, profile='ECDSA',
                                                         signers=policy.signers[:1])
        broken = json.loads(valid)
        broken['signatures'][1] = broken['signatures'][0]
        patterns['repeated-signer'] = serialized(broken)
    if policy.profile == 'ECDSA':
        kid = policy.sender + '-ml65'
        patterns['classic-rejects-dual'] = rest_message(template, policy, profile='DUAL',
            signers=policy.signers + ((ML_DSA, kid),), key_override={ML_DSA: jwk.JWK.generate(kty='AKP', alg='ML-DSA-65')})
        legacy = Boundary(replace(policy, wire='legacy'), out.keys)
        legacy_route = legacy.route(typ, operation)
        def send_legacy(session):
            wire, _ = legacy.sign(template, legacy_route, SECRET, session)
            session.link.send(request_headers(legacy_route, session, wire), wire)
            head, response = session.link.receive(h11.Response)
            assert head.status_code == 400 and response == b''
        call('manager', out, legacy_route, send_legacy)
    for name, wire in patterns.items():
        assert wire != valid, name
        rejected('manager', out, route, wire)
    numeric = rest_message(template, policy, edit=lambda raw: raw.replace(b'"quantity":"100"', b'"quantity":100'))
    assert numeric != valid
    def signed_error(session):
        ctx = out.sign(template, route, SECRET, session)[1]
        session.link.send(request_headers(route, session, numeric), numeric)
        status, signed, response = receive_response_wire(session, back, route, ctx)
        assert status == 400 and signed['payload']['code'] == 'INVALID_SCHEMA'
        verify_jws(response, back, back.policy.profile)
    call('manager', out, route, signed_error)
    return dict(rejected=[*patterns, 'financial-number'] + (['legacy-on-v2'] if policy.profile == 'ECDSA' else []))


def custody(mode, operation=None):
    out, back = boundary(False, 'custodian'), boundary(True, 'custodian')
    policy = out.policy
    assert policy.wire == 'jws'
    operation = operation or str(uuid4())
    route = out.route('QUERY_INSTRUCTION', operation)
    template = envelope(policy, 'QUERY_INSTRUCTION', {}, operation)
    wire = rest_message(template, policy)

    def perform(session):
        _, ctx = out.sign(template, route, SECRET, session, lookup=lambda _: SCOPE)
        session.link.send(request_headers(route, session, wire), wire)
        status, message, response = receive_response_wire(session, back, route, ctx)
        verify_jws(response, back, back.policy.profile)
        assert status == (404 if mode == 'absent' else 200)
        return dict(status=status, result=message['payload'].get('code') or message['payload']['state'])

    return call('platform', out, route, perform)


def rest_negative(role, operation=None):
    """Exercise both REST listeners without creating or projecting financial work."""
    integration = 'platform' if role == 'manager' else 'custodian'
    out, back = boundary(False, integration), boundary(True, integration)
    action = 'QUERY_OPERATION' if role == 'manager' else 'QUERY_INSTRUCTION'
    operation_from_caller = operation is not None
    operation = operation or str(uuid4())
    route = out.route(action, operation)
    template = envelope(out.policy, action, {}, operation)
    source = json.loads(template)

    def edit(field, value):
        changed = deepcopy(source)
        changed['protected'].update(signatureProfile=out.policy.profile,
                                    signers=[dict(algorithm=alg, keyId=kid)
                                             for alg, kid in out.policy.signers])
        changed['protected'][field] = value
        return make_jws(serialized({k: changed[k] for k in ('protected', 'payload')}),
                        out.policy.signers)

    patterns = {
        'wrong-recipient': edit('recipientId', 'OTHER-PARTICIPANT'),
        'wrong-environment': edit('environment', 'OTHER'),
        'duplicate-json': serialized(json.loads(rest_message(template, out.policy))).replace(
            b'"signatures":', b'"payload":"AA","signatures":'),
    }
    expired = deepcopy(source)
    expired['protected'].update(issuedAt='2000-01-01T00:00:00Z',
                                expiresAt='2000-01-01T00:02:00Z',
                                signatureProfile=out.policy.profile,
                                signers=[dict(algorithm=alg, keyId=kid) for alg, kid in out.policy.signers])
    patterns['expired'] = make_jws(serialized({k: expired[k] for k in ('protected', 'payload')}),
                                   out.policy.signers)
    valid = rest_message(template, out.policy)
    first_alg = out.policy.signers[0][0]
    patterns['wrong-key'] = rest_message(template, out.policy, key_override={
        first_alg: jwk.JWK.generate(kty='EC', crv='P-256') if first_alg == ECDSA
        else jwk.JWK.generate(kty='AKP', alg='ML-DSA-65')})
    for idx, (alg, kid) in enumerate(out.policy.signers):
        broken = json.loads(valid)
        sig = broken['signatures'][idx]['signature']
        broken['signatures'][idx]['signature'] = ('A' if sig[0] != 'A' else 'B') + sig[1:]
        patterns[f'invalid-{alg}'] = serialized(broken)
        if out.policy.profile == 'DUAL':
            broken = json.loads(valid)
            del broken['signatures'][idx]
            patterns[f'missing-{alg}'] = serialized(broken)
    for name, wire in patterns.items():
        assert wire != valid, name
        rejected(role, out, route, wire)

    # Authenticate a real, signed result or NOT_FOUND, then verify that removing
    # either signature prevents consumption. No state-changing command is issued.
    def response_checks(session):
        _, ctx = out.sign(template, route, SECRET, session, lookup=lambda _: SCOPE)
        session.link.send(request_headers(route, session, valid), valid)
        head, response = session.link.receive(h11.Response)
        assert head.status_code == (200 if role == 'manager' or operation_from_caller else 404)
        verify_jws(response, back, back.policy.profile)
        rejected_responses = []
        for idx, (alg, _) in enumerate(back.policy.signers):
            for kind in ('invalid', 'missing') if back.policy.profile == 'DUAL' else ('invalid',):
                altered = json.loads(response)
                if kind == 'missing':
                    del altered['signatures'][idx]
                else:
                    sig = altered['signatures'][idx]['signature']
                    altered['signatures'][idx]['signature'] = ('A' if sig[0] != 'A' else 'B') + sig[1:]
                try:
                    back.receive(serialized(altered), route, session, request=ctx)
                except ValueError:
                    rejected_responses.append(f'{kind}-{alg}')
                else:
                    raise AssertionError(f'accepted {kind}-{alg} response')
        content, _ = back.receive(response, route, session, request=ctx)
        assert (content['payload']['code'] == 'NOT_FOUND' if role != 'manager' and not operation_from_caller
                else content['payload']['state'] in ('RECEIVED', 'VALIDATED', 'SETTLED'))
        return rejected_responses

    return dict(requests=list(patterns), responses=call(role, out, route, response_checks),
                status=200 if role == 'manager' or operation_from_caller else 404)


def custody_submit_negative():
    """Invalid signed submit attempts must not reserve an inbox entry."""
    out = boundary(False, 'custodian')
    operation = str(uuid4())
    route = out.route('SUBMIT_INSTRUCTION', operation)
    template = envelope(out.policy, 'SUBMIT_INSTRUCTION',
                        dict(managerId=SCOPE[0], boleta=BOLETA), operation)
    valid = rest_message(template, out.policy)
    patterns = {}
    for idx, (alg, _) in enumerate(out.policy.signers):
        broken = json.loads(valid)
        sig = broken['signatures'][idx]['signature']
        broken['signatures'][idx]['signature'] = ('A' if sig[0] != 'A' else 'B') + sig[1:]
        patterns[f'invalid-{alg}'] = serialized(broken)
        if out.policy.profile == 'DUAL':
            broken = json.loads(valid)
            del broken['signatures'][idx]
            patterns[f'missing-{alg}'] = serialized(broken)
    for wire in patterns.values():
        rejected('platform', out, route, wire)
    return dict(operationId=operation, rejected=list(patterns))


def independent_wsse(template, key=None):
    # Reuse only CAFI's payload layout, not its digest/signature implementation.
    root = etree.fromstring(template)
    target = root.find(wsse.S + 'Body')
    msg = target[0]
    target.replace(msg, msg[0])
    target.set(wsse.WSU + 'Id', wsse.BODY_ID)
    header = etree.Element(wsse.S + 'Header')
    root.insert(0, header)
    security = etree.SubElement(header, wsse.WSSE + 'Security', {wsse.S + 'mustUnderstand': 'true'})
    signer = XMLSigner(method=methods.detached, signature_algorithm='ecdsa-sha256',
                       digest_algorithm='sha256', c14n_algorithm=wsse.EXC)
    sig = signer.sign(target, key=key or private(ECDSA), id_attribute='Id', reference_uri='#' + wsse.BODY_ID)
    sig.remove(sig.find(wsse.DS + 'KeyInfo'))  # key is known out of band, not in the wire profile
    security.append(sig)
    return root


def carrier(public_key):
    # SignXML's explicit x509_cert input is only a carrier for the pinned SPKI.
    # This ephemeral certificate and its issuance key never leave this process.
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'CAFI pinned SPKI witness')])
    now = datetime.now(UTC)
    return (x509.CertificateBuilder().issuer_name(name).subject_name(name).public_key(public_key)
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=1)).sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()))


def verify_xml(wire, cert):
    config = SignatureConfiguration(location='./' + wsse.S + 'Header/' + wsse.WSSE + 'Security/',
                                    signature_methods=frozenset({SignatureMethod.ECDSA_SHA256}))
    return XMLVerifier().verify(wire, x509_cert=cert.public_bytes(serialization.Encoding.PEM),
                                id_attribute='Id', expect_config=config).signed_xml


def soap(mode, operation=None):
    out, back = boundary(False, 'administrator'), boundary(True, 'administrator')
    assert out.policy.wire == 'wsse'
    if mode == 'negative':
        typ, operation = 'REGISTER_OPERATION', str(uuid4())
        payload = dict(managerId=SCOPE[0], boleta=BOLETA, state='SETTLED', sequence='4')
    else:
        typ, payload = 'QUERY_ADMIN_RECORD', {}
        operation = operation or str(uuid4())
    route = out.route(typ, operation)
    template = soap_template(out.policy, typ, operation, payload)
    root = independent_wsse(template)
    wire = etree.tostring(root)
    if mode != 'negative':
        def perform(session):
            ctx = out.sign(template, route, SECRET, session, lookup=lambda _: SCOPE)[1]
            session.link.send(request_headers(route, session, wire), wire)
            status, node, received = receive_response_wire(session, back, route, ctx)
            verified = verify_xml(received, carrier(public(back, back.policy.signing_key_id)))
            assert verified.tag == wsse.S + 'Body'
            path = (wsse.S + 'Fault/' + wsse.S + 'Detail/' if mode == 'fault' else '') + wsse.C + 'SignedContent'
            assert fields(verified.find(path + '/' + wsse.C + 'Payload')) == fields(node[1])
            assert status == (400 if mode == 'fault' else 200)
            data = fields(node[1])
            return dict(status=status, result=data.get('code') or data['state'])
        return call('platform', out, route, perform)

    def mutated(change):
        doc = deepcopy(root)
        change(doc)
        return etree.tostring(doc)

    target_path = wsse.S + 'Body'
    sig_path = '/'.join((wsse.S + 'Header', wsse.WSSE + 'Security', wsse.DS + 'Signature'))
    info_path = sig_path + '/' + wsse.DS + 'SignedInfo'
    value_path = sig_path + '/' + wsse.DS + 'SignatureValue'
    cases = {
        'body-changed': mutated(lambda d: setattr(d.find(target_path + '/.//' + wsse.C + 'Quantity'), 'text', '101')),
        'body-duplicate': mutated(lambda d: d.append(deepcopy(d.find(target_path)))),
        'content-duplicate': mutated(lambda d: d.find(target_path).append(deepcopy(d.find(target_path)[0]))),
        'reference-external': mutated(lambda d: d.find(info_path + '/' + wsse.DS + 'Reference')
                                      .set('URI', 'https://example.invalid/unsupported')),
        'wrong-key': etree.tostring(independent_wsse(template, ec.generate_private_key(ec.SECP256R1()))),
        'invalid-signature': mutated(lambda d: setattr(d.find(value_path), 'text', base64.b64encode(bytes(64)).decode())),
        'doctype': b'<!DOCTYPE s:Envelope>' + wire,
    }
    for msg in cases.values():
        rejected('platform', out, route, msg)
    # Probe the actual -11 URI with a valid pure ML-DSA signature over SignedInfo.
    # The application never configures, advertises or tries this XML algorithm.
    draft = deepcopy(root)
    info = draft.find(info_path)
    info.find(wsse.DS + 'SignatureMethod').set('Algorithm', DRAFT_URI)
    data = etree.tostring(info, method='c14n', exclusive=True, with_comments=False)
    key = mldsa.MLDSA65PrivateKey.generate()
    sig = key.sign(data)
    key.public_key().verify(sig, data)
    info.getparent().find(wsse.DS + 'SignatureValue').text = base64.b64encode(sig).decode()
    draft_wire = etree.tostring(draft)
    # Self-check the classical document with the same verifier first, then
    # require the candidate to reject specifically at algorithm selection.
    cert = carrier(serialization.load_pem_private_key(private(ECDSA), None).public_key())
    assert verify_xml(wire, cert).tag == wsse.S + 'Body'
    try:
        verify_xml(draft_wire, cert)
    except InvalidInput as exc:
        assert DRAFT_URI in str(exc), str(exc)
    else:
        raise AssertionError('draft URI support changed; repeat the SOAP decision gate')
    rejected('platform', out, route, draft_wire)
    return dict(rejected=[*cases, 'draft-ml-dsa-uri'], draft={'revision': 11, 'uri': DRAFT_URI,
                  'signatureBytes': len(sig), 'primitiveVerified': True,
                  'signxml': 'URI not recognized', 'connector': 'unsupported'})


def official(path):
    """Check the public RFC 9964 Figure 4 JWS vector, not the CAFI application profile."""
    text = Path(path).read_text(encoding='utf-8')
    fig = text.split('Figure 3: ML_DSA_44', 1)[1].split('Figure 4: ML_DSA_65', 1)[0]
    def value(field):
        return re.sub(r'\s+', '', re.search(rf'"{field}": "([^"]+)"', fig)[1])
    key = jwk.JWK(kty='AKP', alg='ML-DSA-65', pub=value('pub'))
    token = jws.JWS()
    compact = value('jws')
    token.deserialize(compact)
    token.verify(key, alg='ML-DSA-65')
    from c1.runtime import OpenSSL
    prefix, raw = compact.rsplit('.', 1)
    assert prefix.encode() == bytes.fromhex(value('raw_to_be_signed')) and b64decode(raw) == bytes.fromhex(value('raw_signature'))
    spki = mldsa.MLDSA65PublicKey.from_public_bytes(b64decode(key['pub'])).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert OpenSSL().verify(ML_DSA, spki, prefix.encode(), b64decode(raw))
    return {'vector': 'RFC 9964 Figure 4', 'verifiedBy': ['JWCrypto', 'CAFI EVP']}


def contracts():
    from openapi_spec_validator import validate_spec
    import yaml
    from zeep import Client
    path = ROOT / 'contracts/v2'
    validate_spec(yaml.safe_load((path / 'rest.yaml').read_text(encoding='utf-8')))
    client = Client(str(path / 'administrator.wsdl'))
    service, = client.wsdl.services.values()
    port, = service.ports.values()
    assert port.binding_options['address'].endswith('/v2/soap')
    for name in ('RegisterOperation', 'GetOperation'):
        assert port.binding.get(name).soapaction == f'urn:cafi:administrator:v2:{name}'
    return {'openapiV2': 'valid', 'wsdlV2': 'loaded locally'}


if __name__ == '__main__':
    action, *args = sys.argv[1:]
    if action == 'versions':
        result = {name: importlib.metadata.version(name) for name in ('jwcrypto', 'signxml', 'cryptography', 'lxml')}
        result['peerOpenSSL'] = backend.openssl_version_text()
    else:
        result = {'manager': manager, 'custody': custody, 'rest-negative': rest_negative,
                  'custody-submit-negative': custody_submit_negative, 'soap': soap,
                  'official': official, 'contracts': contracts}[action](*args)
    print(json.dumps(result), flush=True)
