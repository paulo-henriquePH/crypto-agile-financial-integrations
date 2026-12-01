"""Offline policy resolution: no financial service or migration is implied."""
from copy import deepcopy
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from c1.policy import LINKS, PARTICIPANTS, direction, load_static
from c1.runtime import ECDSA, ROOT, private_sign
from c1.security import Boundary, registry, utc
from deploy.platform.identity import provision_link
from services.platform.messages import boundary as service_boundary


class StaticPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows = json.loads((ROOT / 'contracts/vectors/signed/corpus/trust.json').read_bytes())['keys']
        cls.rows = [{**r, 'usage': 'MESSAGE'} for r in rows]

    def config(self, integration='platform'):
        client = LINKS[integration][0]
        def entry(role, dest, kid):
            return dict(version=1, tlsGroup='X25519', wireProfile='jws-es256', senderId=PARTICIPANTS[role],
                        recipientId=PARTICIPANTS[dest], environment='LAB',
                        actions=list(LINKS[integration][1:]), scopes=[['GESTORA-ALFA', 'FUNDO-ALFA']],
                        signingKeyIds=[kid], trustedKeyIds=[kid])
        def kid(role):
            return next(r['keyId'] for r in self.rows if r['senderId'] == PARTICIPANTS[role]
                        and r['algorithm'] == ECDSA)
        return dict(integrationId=integration, keys=deepcopy(self.rows), directions={
            'request': entry(client, integration, kid(client)),
            'response': entry(integration, client, kid(integration))})

    def test_simultaneous_directions_and_immutable_registry(self):
        config = self.config()
        config['directions']['response']['wireProfile'] = 'legacy'
        req, keys = load_static('platform', False, config)
        res, _ = load_static('platform', True, config)
        self.assertEqual((req.wire, res.wire), ('jws', 'legacy'))
        self.assertNotEqual(req.signing_key_id, res.signing_key_id)
        with self.assertRaises(TypeError):
            keys['injected'] = keys[req.signing_key_id]

    def test_cross_link_version_scope_usage_and_state_refused(self):
        base = self.config()
        cases = []
        for field, value in [('version', 2), ('tlsGroup', 'X25519MLKEM768'), ('senderId', 'PLATFORM'),
                             ('scopes', [['GESTORA-ALFA', 'OTHER']]),
                             ('signingKeyIds', base['directions']['response']['signingKeyIds'])]:
            config = deepcopy(base)
            config['directions']['request'][field] = value
            cases.append(config)
        for field, value in [('usage', 'TLS'), ('state', 'REVOKED')]:
            config = deepcopy(base)
            kid = config['directions']['request']['signingKeyIds'][0]
            next(r for r in config['keys'] if r['keyId'] == kid)[field] = value
            cases.append(config)
        for config in cases:
            with self.subTest(config=config['directions']['request'], key=config['keys'][0]['state']):
                with self.assertRaises(ValueError):
                    load_static('platform', False, config)

    def test_offline_provisioning_keeps_private_credentials_local(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {
                'CAFI_REQUEST_PROFILE': 'jws-es256', 'CAFI_RESPONSE_PROFILE': 'jws-ml65'}):
            base = Path(tmp)
            for role in ('manager', 'platform'):
                (base / role).mkdir()
            provision_link('manager', 'platform', base)
            for role in ('manager', 'platform'):
                config = json.loads((base / role / 'public.json').read_bytes())
                self.assertEqual(set(config), {'integrationId', 'directions', 'keys'})
                self.assertNotIn('PRIVATE KEY', (base / role / 'public.json').read_text())
                request, _ = load_static('platform', False, config)
                response, _ = load_static('platform', True, config)
                self.assertEqual((request.profile, response.profile), ('ECDSA', 'ML_DSA'))
                self.assertEqual(service_boundary(False, directory=base / role).policy, request)
                self.assertEqual(service_boundary(True, directory=base / role).policy, response)
                own = request if role == 'manager' else response
                boundary = service_boundary(role == 'platform', directory=base / role)
                alg, kid = own.signers[0]
                key = boundary.key(kid, b'other TLS key', boundary.clock(), True, alg)
                private = base / role / 'message' / (
                    'message-private.pem' if role == 'manager' else 'message-ml65.pem')
                signature = private_sign(boundary.crypto, private, key.spki, b'synthetic policy case', alg)
                self.assertTrue(boundary.crypto.verify(alg, key.spki, b'synthetic policy case', signature))
                self.assertEqual((base / role / 'message/message-private.pem').exists(),
                                 role == 'manager')
                self.assertEqual((base / role / 'message/message-ml65.pem').exists(),
                                 role == 'platform')
            with self.assertRaises(ValueError):
                with patch.dict(os.environ, {'CAFI_RESPONSE_PROFILE': 'jws-es256'}):
                    provision_link('manager', 'platform', base)

    def test_key_state_and_time_are_checked_at_use(self):
        config = self.config()
        kid = config['directions']['request']['signingKeyIds'][0]
        next(r for r in config['keys'] if r['keyId'] == kid)['state'] = 'VERIFY_ONLY'
        # An old key may remain trusted for verification, but cannot emit.
        keys = registry(config['keys'])
        policy = direction('platform', response=False, signing_key_id=kid, trusted_key_ids=[kid])
        boundary = Boundary(policy, keys)
        valid = utc('2026-11-19T12:00:00Z')
        self.assertEqual(boundary.key(kid, b'other TLS key', valid, False).state, 'VERIFY_ONLY')
        for candidate, when, signing, tls in [
                (kid, valid, True, b'other TLS key'),
                (kid, utc('2026-11-21T00:00:00Z'), False, b'other TLS key'),
                (kid, valid, False, keys[kid].spki),
                (config['directions']['response']['signingKeyIds'][0], valid, False, b'other TLS key')]:
            with self.subTest(candidate=candidate, signing=signing):
                with self.assertRaises(ValueError):
                    boundary.key(candidate, tls, when, signing)


if __name__ == '__main__':
    unittest.main()
