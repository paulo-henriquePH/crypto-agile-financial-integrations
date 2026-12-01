"""S3-03: isolated v2 wire signatures against an independent cryptography backend."""
import base64
from copy import deepcopy
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import rfc8785
from types import SimpleNamespace
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from lxml import etree

from c1 import ecdsa_wire, jws, wsse
from c1.policy import direction
from c1.runtime import ECDSA, ML_DSA, OpenSSL, ROOT, body
from c1.security import Key
from c1.standard import StandardBoundary

CORPUS = ROOT / 'contracts/vectors/signed/corpus'
PROFILES = {'ecdsa': (ECDSA,), 'ml_dsa': (ML_DSA,),
            'dual': (ECDSA, ML_DSA)}


class StandardSignatures(unittest.TestCase):
    records = []

    @classmethod
    def setUpClass(cls):
        cls.crypto = OpenSSL()
        cls.private = {ECDSA: ec.generate_private_key(ec.SECP256R1()),
                       ML_DSA: mldsa.MLDSA65PrivateKey.generate()}
        cls.public = {alg: key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            for alg, key in cls.private.items()}

    @classmethod
    def tearDownClass(cls):
        if path := os.environ.get('CAFI_S3_03_REPORT'):
            Path(path).write_text(json.dumps({
                'task': 'S3-03', 'scope': 'isolated signatures; no TLS or financial effects',
                'records': sorted(cls.records, key=lambda item: (item['case'], item['decision'], item.get('mutation', '')))
            }, indent=2) + '\n', encoding='utf-8')

    def sign(self, alg, kid, data):
        key = self.private[alg]
        if alg == ECDSA:
            der = key.sign(data, ec.ECDSA(hashes.SHA256()))
            return ecdsa_wire.to_raw(self.crypto, der)
        return key.sign(data)

    def verify(self, parsed):
        for (alg, _, raw), preimage in zip(parsed.signatures, parsed.inputs, strict=True):
            der = ecdsa_wire.to_der(self.crypto, raw) if alg == ECDSA else raw
            self.assertTrue(self.crypto.verify(alg, self.public[alg], preimage, der))
            key = self.private[alg].public_key()
            if alg == ECDSA:
                key.verify(der, preimage, ec.ECDSA(hashes.SHA256()))
            else:
                key.verify(raw, preimage)
        return [sha256(data).hexdigest() for data in parsed.inputs]

    def refused(self, decode, wire):
        with self.assertRaises((ValueError, TypeError)):
            decode(wire)

    def test_jws_every_interface_class_and_profile(self):
        cases = 0
        for interface in ('platform', 'custodian'):
            for kind in ('request', 'response', 'error'):
                for profile, algorithms in PROFILES.items():
                    with self.subTest(interface=interface, kind=kind, profile=profile):
                        source = json.loads((CORPUS / f'{interface}-{profile}-{kind}.json').read_bytes())
                        signers = tuple((alg, f'{alg}-{interface}') for alg in algorithms)
                        content = {k: source[k] for k in ('protected', 'payload')}
                        # Historical PQ vectors used policy 2; static v2 uses version 1.
                        content['protected']['policyVersion'] = 1
                        decode = lambda wire: jws.decode(wire, profile.upper(), signers)
                        wire = jws.encode(content, profile.upper(), signers, self.sign)
                        parsed = decode(wire)
                        digests = self.verify(parsed)
                        self.assertEqual(len(digests), len(algorithms))
                        self.assertEqual(parsed.content['payload'], content['payload'])
                        case = f'{interface}-{profile}-{kind}'
                        self.records.append(dict(case=case, format='jws', preimageSHA256=digests,
                                                 decision='accepted'))
                        if profile == 'dual':
                            self.assertNotEqual(*digests)  # different protected JWS headers
                        record = json.loads(wire)
                        for index, (alg, kid) in enumerate(signers):
                            for mutation in ('missing', 'invalid', 'algorithm', 'keyId'):
                                bad = deepcopy(record)
                                if mutation == 'missing':
                                    del bad['signatures'][index]
                                elif mutation == 'invalid':
                                    value = bad['signatures'][index]['signature']
                                    bad['signatures'][index]['signature'] = ('A' if value[0] != 'A' else 'B') + value[1:]
                                else:
                                    header = json.loads(jws.unb64u(bad['signatures'][index]['protected']))
                                    header['alg' if mutation == 'algorithm' else 'kid'] = 'UNAUTHORIZED'
                                    bad['signatures'][index]['protected'] = jws.b64u(
                                        json.dumps(header, separators=(',', ':')).encode())
                                serialized = json.dumps(bad).encode()
                                if mutation == 'invalid':
                                    altered = decode(serialized)
                                    with self.assertRaises(AssertionError):
                                        self.verify(altered)
                                else:
                                    self.refused(decode, serialized)
                                candidate_digests = [sha256(jws.signing_input(
                                    slot['protected'], bad['payload'])).hexdigest()
                                    for slot in bad['signatures']]
                                self.records.append(dict(case=case, format='jws',
                                                         preimageSHA256=candidate_digests, decision='rejected',
                                                         mutation=f'{mutation}-{index}'))
                        if profile == 'dual':
                            swapped = deepcopy(record)
                            swapped['signatures'].reverse()
                            self.refused(decode, json.dumps(swapped).encode())
                            # Even a correctly signed ES256 subset cannot satisfy DUAL.
                            classic = jws.encode(content, 'ECDSA', signers[:1], self.sign)
                            self.refused(decode, classic)
                            for mutation, candidate in (('swapped', swapped), ('classic-only', json.loads(classic))):
                                self.records.append(dict(case=case, format='jws',
                                                         preimageSHA256=[sha256(jws.signing_input(
                                                             slot['protected'], candidate['payload'])).hexdigest()
                                                             for slot in candidate['signatures']],
                                                         decision='rejected',
                                                         mutation=mutation))
                        cases += 1
        self.assertEqual(cases, 18)

    def test_wsse_request_response_and_fault(self):
        for kind in ('request', 'response', 'error'):
            with self.subTest(kind=kind):
                original = (CORPUS / f'administrator-ecdsa-{kind}.xml').read_bytes()
                root = etree.fromstring(original)
                signer = root.find('.//' + body.C + 'Signer')
                kid = signer.get('keyId')
                if kind == 'error':
                    root.find('.//' + body.S + 'Text').set(
                        '{http://www.w3.org/XML/1998/namespace}lang', 'en')
                content = root.find('.//' + body.C + 'SignedContent')
                wire = wsse.encode(content, lambda preimage: self.sign(ECDSA, 'soap', preimage))
                parsed, protected, payload = wsse.decode(wire, kid)
                self.verify(parsed)
                digest = sha256(parsed.inputs[0]).hexdigest()
                self.records.append(dict(case='administrator-ecdsa-' + kind, format='wsse',
                                         preimageSHA256=[digest], bodySHA256=sha256(body.c14n(
                                             etree.fromstring(wire).find(body.S + 'Body'))).hexdigest(),
                                         decision='accepted'))
                self.assertEqual(protected['messageType'] == 'ERROR', kind == 'error')
                if kind == 'error':
                    self.assertEqual(payload['code'], 'IDEMPOTENCY_CONFLICT')
                self.assertEqual(parsed.content.tag, body.C + 'SignedContent')
                tree = etree.fromstring(wire)
                target = tree.find(body.S + 'Body')
                self.assertEqual(base64.b64decode(tree.find('.//' + wsse.DS + 'DigestValue').text),
                                 sha256(body.c14n(target)).digest())
                for mutation in ('body', 'digest', 'signature', 'reference', 'key', 'duplicate'):
                    bad = etree.fromstring(wire)
                    if mutation == 'body':
                        bad.find('.//' + body.C + 'MessageType').text = 'OTHER'
                    elif mutation == 'digest':
                        bad.find('.//' + wsse.DS + 'DigestValue').text = base64.b64encode(bytes(32)).decode()
                    elif mutation == 'signature':
                        bad.find('.//' + wsse.DS + 'SignatureValue').text = base64.b64encode(bytes(64)).decode()
                    elif mutation == 'reference':
                        bad.find('.//' + wsse.DS + 'Reference').set('URI', '#other')
                    elif mutation == 'key':
                        bad.find('.//' + body.C + 'Signer').set('keyId', 'OTHER')
                    else:
                        bad.append(deepcopy(bad.find(body.S + 'Body')))
                    candidate = etree.tostring(bad)
                    try:
                        parsed, _, _ = wsse.decode(candidate, kid)
                    except (ValueError, TypeError):
                        pass
                    else:
                        with self.assertRaises(AssertionError):
                            self.verify(parsed)
                    self.records.append(dict(case='administrator-ecdsa-' + kind, format='wsse',
                                             preimageSHA256=[sha256(body.c14n(
                                                 bad.find('.//' + wsse.DS + 'SignedInfo'))).hexdigest()],
                                             bodySHA256=sha256(body.c14n(bad.find(body.S + 'Body'))).hexdigest(),
                                             decision='rejected', mutation=mutation))

    def test_dual_boundary_requires_both_valid_signatures(self):
        now = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)
        ids = ('GESTORA-ALFA-0', 'GESTORA-ALFA-ml65')
        keys = {kid: Key('GESTORA-ALFA', alg, 'MESSAGE', 'ACTIVE',
                         datetime(2026, 1, 1, tzinfo=UTC),
                         datetime(2027, 1, 1, tzinfo=UTC), self.public[alg])
                for kid, alg in zip(ids, (ECDSA, ML_DSA))}
        policy = direction('platform', response=False, signing_key_id=ids[0],
                           trusted_key_ids=ids, wire='jws', profile='DUAL', pq_key_id=ids[1])
        boundary = StandardBoundary(policy, keys, clock=lambda: now)
        source = json.loads((CORPUS / 'platform-dual-request.json').read_bytes())
        source['protected']['policyVersion'] = 1
        wire = jws.encode(source, 'DUAL', policy.signers, self.sign)
        session = SimpleNamespace(peer_spki=b'distinct TLS public key')
        valid = jws.decode(wire, 'DUAL', policy.signers)
        boundary._verify(valid, session, now)
        for index in (0, 1):
            with self.subTest(removed=index):
                altered = json.loads(wire)
                del altered['signatures'][index]
                self.refused(lambda value: jws.decode(value, 'DUAL', policy.signers),
                             json.dumps(altered).encode())
            with self.subTest(invalid=index):
                altered = json.loads(wire)
                raw = bytearray(jws.unb64u(altered['signatures'][index]['signature']))
                raw[0] ^= 1
                altered['signatures'][index]['signature'] = jws.b64u(raw)
                parsed = jws.decode(json.dumps(altered).encode(), 'DUAL', policy.signers)
                with self.assertRaises(ValueError):
                    boundary._verify(parsed, session, now)

    def test_emission_does_not_create_partial_or_mislabelled_profiles(self):
        content = json.loads((CORPUS / 'platform-dual-request.json').read_bytes())
        classical = ((ECDSA, 'classic'),)
        dual = classical + ((ML_DSA, 'pq'),)
        for profile, signers in (('DUAL', classical), ('ECDSA', dual),
                                 ('DUAL', dual[::-1]), ('DUAL', ((ECDSA, 'same'), (ML_DSA, 'same')))):
            with self.subTest(profile=profile, signers=signers):
                with self.assertRaises(ValueError):
                    jws.encode(content, profile, signers, self.sign)
        with self.assertRaises(ValueError):
            jws.encode(content, 'DUAL', dual,
                       lambda alg, kid, data: bytes(64) if alg == ML_DSA else self.sign(alg, kid, data))
        root = etree.fromstring((CORPUS / 'administrator-ecdsa-request.xml').read_bytes())
        with self.assertRaises(ValueError):
            wsse.encode(root.find('.//' + body.C + 'SignedContent'), lambda _: bytes(72))

    def test_legacy_corpus_preimages_remain_frozen(self):
        cases = 0
        for interface in ('platform', 'custodian', 'administrator'):
            for profile in PROFILES:
                for kind in ('request', 'response', 'error'):
                    stem = f'{interface}-{profile}-{kind}'
                    suffix = 'xml' if interface == 'administrator' else 'json'
                    wire = (CORPUS / f'{stem}.{suffix}').read_bytes()
                    if suffix == 'json':
                        source = body.json_document(wire)
                        preimage = rfc8785.dumps({k: source[k] for k in ('protected', 'payload')})
                    else:
                        root = etree.fromstring(wire)
                        preimage = body.c14n(root.find('.//' + body.C + 'SignedContent'))
                    expected = base64.b64decode((CORPUS / f'{stem}.canonical.b64').read_bytes())
                    with self.subTest(stem=stem):
                        self.assertEqual(preimage, expected)
                    self.records.append(dict(case=stem, format='v1', preimageSHA256=[sha256(preimage).hexdigest()],
                                             decision='unchanged'))
                    cases += 1
        self.assertEqual(cases, 27)


if __name__ == '__main__':
    unittest.main()
