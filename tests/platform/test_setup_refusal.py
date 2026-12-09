"""Check pre-application policy changes on real authenticated sockets with no remote network."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
import json
import os
import socket
import sys
import threading
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from c1 import live_policy, runtime
from c1.transport import AdmissionRefused, PolicyConnections
from spikes.tls.certificates import issue_ca, issue_leaf
from tests.platform.matrix_peer import diagnose_socket
from tests.platform.setup_refusal import manager_session, setup_refusal

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts/verify-sprint4'))
from financial_trace import server_exchanges


class BeforeEmission(TestCase):
    def test_openssl_initialization_can_cross_activation_before_context_selection(self):
        state = SimpleNamespace(group='X25519')
        events = []

        class ContextReached(Exception):
            pass

        class Backend:
            def __init__(self):
                state.group = 'X25519MLKEM768'

            def context(self, directory, certificate, *, server, group):
                events.append(('context', group))
                raise ContextReached

        def policy(*args):
            events.append(('resolve', state.group))
            return SimpleNamespace(version=2, tls_group=state.group)

        with patch.dict(os.environ, CAFI_LIVE_POLICY='1'), patch.object(runtime.tls, 'OpenSSL', Backend), \
             patch.object(live_policy, 'transport_policy', policy):
            with self.assertRaises(ContextReached), runtime.connect(
                    None, 'manager', None, server=False, peer_dns='platform.cafi.test'):
                self.fail('test must stop at TLS context construction')
            self.assertEqual(events, [('resolve','X25519MLKEM768'), ('context',b'X25519MLKEM768')])
            events.clear()
            with self.assertRaisesRegex(AdmissionRefused, 'connection group differs'), runtime.connect(
                    None, 'manager', None, server=False, peer_dns='platform.cafi.test', admission=policy, group='X25519'):
                self.fail('an explicitly pinned obsolete group cannot start TLS')
            self.assertEqual(events, [('resolve','X25519MLKEM768')])

    def test_bilateral_handshake_and_registration_refusals(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            issue_ca(directory, 'lab-ca')
            for role, kind in [('manager', 'client'), ('platform', 'server')]:
                issue_leaf(directory, role, 'lab-ca', kind, role+'.cafi.test', role)
            for stage in ('ACTIVATION_DURING_HANDSHAKE', 'GROUP_CHANGED_AFTER_HANDSHAKE', 'POLICY_CHANGED_BEFORE_REGISTRATION'):
                with self.subTest(stage=stage), socket.create_server(('127.0.0.1', 0)) as listener:
                    activations = []
                    def decision(v):
                        if v == 2 and not activations:
                            activations.append(datetime.now(UTC))
                        group = 'X25519MLKEM768' if v == 2 and stage == 'GROUP_CHANGED_AFTER_HANDSHAKE' else 'X25519'
                        return SimpleNamespace(version=v, tls_group=group, activate_at=None)
                    peer_state = threading.local()
                    open_link = runtime.metrics.open_link
                    def authenticated(*args, **kwargs):
                        record = open_link(*args, **kwargs)
                        peer_state.authenticated = True
                        return record
                    def policy(*args):
                        after_handshake = getattr(peer_state, 'authenticated', False)
                        return decision(2 if stage != 'POLICY_CHANGED_BEFORE_REGISTRATION' and after_handshake else 1)
                    owner = PolicyConnections(lambda *args: decision(2))
                    self.addCleanup(owner.close)
                    @contextmanager
                    def connect(sock, server):
                        peer = ('manager' if server else 'platform') + '.cafi.test'
                        with runtime.connect(directory, 'platform' if server else 'manager', sock,
                                             server=server, peer_dns=peer, timeout=4) as session:
                            owner.register(session, 'platform', 'request', peer)
                            yield session
                    def server():
                        with listener.accept()[0] as right:
                            def serve(directory, role, sock, peer, callback, timeout):
                                with connect(sock, True) as session:
                                    callback(session)
                            diagnose_socket(serve, directory, 'platform', right, 'manager.cafi.test',
                                            lambda _: self.fail('unexpected server admission'), 4,
                                            emit=lambda line, **kw: remote.append(json.loads(line)))
                    @contextmanager
                    def manager(*args):
                        with socket.create_connection(listener.getsockname()) as left, connect(left, False) as session:
                            yield session
                    local, remote = [], []
                    with patch.dict(os.environ, CAFI_LIVE_POLICY='1'), patch.object(live_policy, 'enabled', return_value=True), \
                         patch.object(live_policy, 'transport_policy', policy), patch.object(runtime.metrics, 'open_link', authenticated), \
                         ThreadPoolExecutor(1) as pool:
                        future = pool.submit(server)
                        with self.assertRaises(AdmissionRefused), manager_session(manager, directory, local):
                            self.fail('unexpected manager emission')
                        future.result(timeout=6)
                    self.assertEqual([r['reason'] for r in local], [stage])
                    self.assertEqual([r['reason'] for r in remote], [stage])
                    self.assertEqual((local[0]['localPort'], local[0]['peerPort']),
                                     (remote[0]['peerPort'], remote[0]['localPort']))
                    self.assertNotEqual(local[0]['connectionId'], remote[0]['connectionId'])
                    activation = activations[0]
                    self.assertEqual(server_exchanges('platform', remote, dict(idleSessions={}), local, activation), [])
                    for change in (dict(peerPort=1), dict(transportCalls=1), dict(policyAfter=1),
                                   dict(tls=dict(local[0]['tls'], verifyCode=42))):
                        with self.assertRaises(ValueError):
                            server_exchanges('platform', remote, dict(idleSessions={}), [dict(local[0], **change)], activation)
                    print(json.dumps(dict(client=local[0], server=remote[0], activationObservedAt=activation.isoformat())))

    def test_error_message_alone_cannot_authorize_retry(self):
        for exc in (ValueError('invalid signature'), AdmissionRefused('activation during handshake'),
                    AdmissionRefused('session policy changed before registration')):
            try:
                raise exc
            except ValueError as error:
                self.assertIsNone(setup_refusal(error, {}, 'platform.cafi.test', entered=False, transport_calls=0))
                self.assertIsNone(setup_refusal(error, {}, 'platform.cafi.test', entered=True, transport_calls=1))
