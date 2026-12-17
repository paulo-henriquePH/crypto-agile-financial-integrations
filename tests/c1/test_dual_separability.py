"""Separabilidade do perfil DUAL no JWS General JSON (feedback da Sprint 3).

Remover a assinatura ML-DSA de uma mensagem DUAL deixa um JWS ES256 válido para
um verificador JWS genérico. O que denuncia a remoção é o `signatureProfile`
declarado dentro do payload assinado (não separabilidade fraca, RFC 9955).
"""
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

from c1 import jws
from c1.runtime import ECDSA, ML_DSA, ROOT

CORPUS = ROOT / 'contracts/vectors/signed/corpus'
DUAL = ((ECDSA, 'GESTORA-ALFA-0'), (ML_DSA, 'GESTORA-ALFA-ml65'))
CLASSIC = DUAL[:1]


class DualSeparability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = {ECDSA: ec.generate_private_key(ec.SECP256R1()),
                    ML_DSA: mldsa.MLDSA65PrivateKey.generate()}
        source = json.loads((CORPUS / 'platform-dual-request.json').read_bytes())
        cls.content = {k: source[k] for k in ('protected', 'payload')}
        cls.content['protected']['policyVersion'] = 1
        cls.wire = jws.encode(cls.content, 'DUAL', DUAL, cls.sign)

    @classmethod
    def sign(cls, alg, _kid, data):
        if alg == ML_DSA:
            return cls.keys[ML_DSA].sign(data)
        r, s = decode_dss_signature(cls.keys[ECDSA].sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')

    def es256_valid(self, document):
        """Verificação JWS genérica: só confere a assinatura ES256, sem a política CAFI."""
        slot = document['signatures'][0]
        raw = jws.unb64u(slot['signature'])
        der = encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
        try:
            self.keys[ECDSA].public_key().verify(
                der, jws.signing_input(slot['protected'], document['payload']), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True

    def stripped(self):
        document = json.loads(self.wire)
        del document['signatures'][1]
        return document

    def test_stripped_dual_is_still_a_valid_es256_jws(self):
        self.assertTrue(self.es256_valid(self.stripped()))

    def test_dual_receiver_refuses_missing_signature(self):
        with self.assertRaisesRegex(ValueError, 'signature count'):
            jws.decode(json.dumps(self.stripped()).encode(), 'DUAL', DUAL)

    def test_classic_receiver_refuses_stripped_dual_by_declared_profile(self):
        with self.assertRaisesRegex(ValueError, 'unexpected profile'):
            jws.decode(json.dumps(self.stripped()).encode(), 'ECDSA', CLASSIC)

    def test_relabelling_profile_breaks_es256_signature(self):
        document = self.stripped()
        content = json.loads(jws.unb64u(document['payload']))
        content['protected']['signatureProfile'] = 'ECDSA'
        content['protected']['signers'] = jws.signer_list(CLASSIC)
        document['payload'] = jws.b64u(json.dumps(content).encode())
        jws.decode(json.dumps(document).encode(), 'ECDSA', CLASSIC)  # estrutura aceita
        self.assertFalse(self.es256_valid(document))  # a assinatura não


if __name__ == '__main__':
    unittest.main()
