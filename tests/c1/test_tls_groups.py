"""S3-04: real POSTs over the three direct mTLS links, without financial handlers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import h11

from c1.policy import load_static
from c1.runtime import connect, http, link_group
from deploy.platform.identity import provision_link
from spikes.tls.certificates import issue_ca, issue_leaf


class LinkGroups(unittest.TestCase):
    def test_post_each_group_and_link(self):
        for group in ('X25519', 'X25519MLKEM768'):
            for client, server in (('manager', 'platform'), ('platform', 'custodian'),
                                   ('platform', 'administrator')):
                with self.subTest(group=group, link=server), TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    for role in (client, server):
                        (base / role).mkdir()
                    with patch.dict(os.environ, {'CAFI_TLS_GROUP': group, 'CAFI_REQUEST_PROFILE':
                                                  'wsse-es256' if server == 'administrator' else 'jws-es256'}):
                        provision_link(client, server, base)
                    for role in (client, server):
                        policy, _ = load_static(server, role == server,
                                                json.loads((base / role / 'public.json').read_bytes()))
                        self.assertEqual(policy.tls_group, group)
                        self.assertEqual(link_group(base / role), group.encode())
                    with ExitStack() as stack:
                        left, right = socket.socketpair()
                        stack.enter_context(left)
                        stack.enter_context(right)
                        listener = connect(base / server, server, right, server=True,
                                           peer_dns=client + '.cafi.test')
                        with ThreadPoolExecutor(1) as pool:
                            pending = pool.submit(listener.__enter__)
                            sender = stack.enter_context(connect(base / client, client, left, server=False,
                                                                 peer_dns=server + '.cafi.test'))
                            receiver = pending.result()
                            stack.push(listener)
                            body = b'<synthetic/>' if server == 'administrator' else b'{"synthetic":true}'
                            sender.link.send(h11.Request(method='POST', target='/probe', headers=[
                                ('Host', server + '.cafi.test'), ('Content-Length', str(len(body)))]), body)
                            head, received = receiver.link.receive(h11.Request)
                            self.assertEqual((head.method, received), (b'POST', body))
                            receiver.link.send(h11.Response(status_code=200, headers=[
                                ('Content-Length', '2')]), b'OK')
                            _, response = sender.link.receive(h11.Response)
                            self.assertEqual(response, b'OK')
                            for side, peer in ((sender, server), (receiver, client)):
                                observed = side.observation
                                self.assertEqual(observed['group'].upper(), group.upper())
                                self.assertEqual(observed['protocol'], 'TLSv1.3')
                                self.assertEqual(observed['ciphersuite'], 'TLS_AES_256_GCM_SHA384')
                                self.assertEqual(observed['peerDnsSan'], peer + '.cafi.test')
                                self.assertEqual(observed['verifyCode'], 0)
                                self.assertEqual(observed['peerKeyType'], 'EC')
                                self.assertEqual(observed['peerCertificateSignature'], 'ecdsa-with-SHA256')
                                self.assertFalse(observed['sessionReused'])
                                self.assertFalse(observed['sessionHasTicket'])
                                self.assertFalse(observed['sessionResumable'])
                                self.assertEqual(observed['earlyDataStatus'], 'SSL_EARLY_DATA_NOT_SENT')

    def test_invalid_policy_and_unequal_directions(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            for role in ('manager', 'platform'):
                (base / role).mkdir()
            with patch.dict(os.environ, {'CAFI_TLS_GROUP': 'unsupported'}), self.assertRaises(ValueError):
                provision_link('manager', 'platform', base)
            with patch.dict(os.environ, {'CAFI_TLS_GROUP': 'X25519MLKEM768',
                                          'CAFI_REQUEST_PROFILE': 'jws-es256'}):
                provision_link('manager', 'platform', base)
            with patch.dict(os.environ, {'CAFI_TLS_GROUP': 'X25519',
                                          'CAFI_REQUEST_PROFILE': 'jws-es256'}), self.assertRaises(ValueError):
                provision_link('manager', 'platform', base)
            path = base / 'manager/public.json'
            config = json.loads(path.read_bytes())
            config['directions']['response']['tlsGroup'] = 'X25519'
            path.write_text(json.dumps(config))
            with self.assertRaises(ValueError):
                link_group(base / 'manager')

    def test_t08_no_post_on_disjoint_group_invalid_cert_or_identity(self):
        for client, server in (('manager', 'platform'), ('platform', 'custodian'),
                               ('platform', 'administrator')):
            for failure in ('disjoint', 'untrusted', 'wrong-san'):
                with self.subTest(link=server, failure=failure), TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    for role in (client, server):
                        (base / role).mkdir()
                    with patch.dict(os.environ, {'CAFI_TLS_GROUP': 'X25519MLKEM768',
                                                  'CAFI_REQUEST_PROFILE': 'wsse-es256' if server ==
                                                  'administrator' else 'jws-es256'}):
                        provision_link(client, server, base)
                    if failure == 'disjoint':
                        path = base / client / 'public.json'
                        config = json.loads(path.read_bytes())
                        for item in config['directions'].values():
                            item['tlsGroup'] = 'X25519'
                        path.write_text(json.dumps(config))
                    if failure == 'untrusted':
                        issue_ca(base / client, 'other-ca')
                        issue_leaf(base / client, client, 'other-ca', 'client',
                                   client + '.cafi.test', client)
                    with ExitStack() as stack:
                        left, right = socket.socketpair()
                        stack.enter_context(left)
                        stack.enter_context(right)
                        def attempt(role, sock, server_side, peer):
                            try:
                                with connect(base / role, role, sock, server=server_side,
                                             peer_dns=peer, timeout=2) as session:
                                    # A TLS 1.3 client may finish before the server rejects its cert.
                                    # Wait for its alert; never send HTTP on a negative case.
                                    if not server_side:
                                        session.link.receive(h11.Response)
                                    else:
                                        session.link.receive(h11.Request)
                                    return 'POST_ACCEPTED'
                            except http.TLSFailure as exc:
                                return exc.detail
                            except (ValueError, RuntimeError, OSError, TimeoutError):
                                return 'REJECTED'
                        with ThreadPoolExecutor(2) as pool:
                            server_task = pool.submit(attempt, server, right, True, client + '.cafi.test')
                            client_task = pool.submit(attempt, client, left, False,
                                                      ('wrong.cafi.test' if failure == 'wrong-san'
                                                       else server + '.cafi.test'))
                            server_result = server_task.result()
                            client_result = client_task.result()
                            self.assertIsInstance(server_result, dict)
                            self.assertEqual(server_result['stage'], 'handshake')
                            self.assertEqual(server_result['reason'], {
                                'disjoint': 'no suitable key share',
                                'untrusted': 'certificate verify failed',
                                'wrong-san': 'ssl/tls alert bad certificate',
                            }[failure])
                            self.assertNotEqual(client_result, 'POST_ACCEPTED')


if __name__ == '__main__':
    unittest.main()
