"""S4-03: authenticated, reused h11 connection with bilateral admission."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import ctypes
import socket
from time import monotonic, sleep
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import h11

from c1.runtime import connect
from c1.transport import AdmissionLink, AdmissionRefused, PolicyConnections
from spikes.tls.certificates import issue_ca, issue_leaf


@dataclass(frozen=True)
class Decision:
    version: str
    tls_group: str
    activate_at: datetime | None


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 7, tzinfo=timezone.utc)
        self.target = False

    def __call__(self):
        return self.now

    def policy(self):
        return Decision('2' if self.target else '1',
                        'X25519MLKEM768' if self.target else 'X25519', self.now)


class PersistentTLS(unittest.TestCase):
    def test_reused_request_gets_its_admission_deadline_after_idle(self):
        from c1.runtime import http
        api, ssl = Mock(), object()
        channel = http.Channel(api, ssl, None, monotonic() + 10, h11.SERVER, 512)
        sender = h11.Connection(h11.CLIENT)
        head = h11.Request(method='GET', target='/', headers=[('host', 'fixture'), ('content-length', '0')])
        def queue_request():
            channel.http.receive_data(sender.send(head) + sender.send(h11.EndOfMessage()))
        queue_request()
        channel.receive(h11.Request)
        data = channel.http.send(h11.Response(status_code=200, headers=[('content-length', '0')]))
        sender.receive_data(data + channel.http.send(h11.EndOfMessage()))
        sender.next_event()
        sender.next_event()
        sender.start_next_cycle()
        queue_request()
        admitted = monotonic() + 10
        channel.timeout = .01
        channel.receive(h11.Request, on_headers=lambda _: admitted)
        self.assertEqual(channel.deadline, admitted)

    def test_checkout_replaces_expired_idle_session_before_writing(self):
        from c1 import financial_transport as ft
        owner, expired, fresh = Mock(), Mock(), Mock()
        expired.link.last_admission.deadline = monotonic() - 1
        owner.owner.checkout.return_value = expired
        with (patch.object(ft, 'persistent', return_value=True), patch.object(ft, 'pool', return_value=owner),
              patch.object(ft.socket, 'create_connection'), patch.object(ft, 'connect', return_value=nullcontext(fresh))):
            with ft.client_session(Path('/unused'), 'manager', 'platform.cafi.test', 4, 10) as session:
                self.assertIs(session, fresh)
        expired.link.send.assert_not_called()
        owner.owner.discard.assert_called_once_with(expired)
        owner.close_context.assert_called_once_with(expired)

    def test_failed_pooled_exchange_preserves_transport_error(self):
        from c1 import financial_transport as ft
        owner = ft.Pool(Path('/unused'))
        self.addCleanup(owner.owner.close)
        session = SimpleNamespace(link=SimpleNamespace(connection_id='test'))
        failure = ConnectionResetError('response lost')
        @contextmanager
        def transport(*args, **kwargs):
            yield session
            self.fail('a failed exchange was closed as successful')
        with (patch.object(ft, 'persistent', return_value=True),
              patch.object(ft, 'pool', return_value=owner),
              patch.object(owner.owner, 'register'), patch.object(owner.owner, 'checkout', return_value=None),
              patch.object(ft.socket, 'create_connection'), patch.object(ft, 'connect', transport)):
            with self.assertRaises(ConnectionResetError) as raised:
                with ft.client_session(Path('/unused'), 'manager', 'platform.cafi.test', 4, 4):
                    raise failure
        self.assertIs(raised.exception, failure)
        self.assertFalse(owner.contexts)

    def test_counters_are_read_before_policy_can_drain_a_completed_exchange(self):
        from c1 import metrics

        observed = {
            "group": "X25519",
            "protocol": "TLSv1.3",
            "ciphersuite": "TLS_AES_256_GCM_SHA384",
            "sessionReused": False,
            "sessionHasTicket": False,
            "sessionResumable": False,
            "earlyDataStatus": "SSL_EARLY_DATA_NOT_SENT",
        }
        for server in (False, True):
            with self.subTest(server=server):
                state = ["1"]
                channel = Mock()
                link = AdmissionLink(channel, observed, server=server,
                                     policy=lambda: Decision(state[0], "X25519", None),
                                     connection_id="synthetic", timeout=10, clock=Clock())
                link.admit(object())
                state[0] = "2"

                def snapshot():
                    self.assertFalse(link.drain())
                    channel.sock.close.assert_not_called()

                with patch.object(metrics, "finish_exchange", side_effect=snapshot) as final:
                    if server:
                        link.send(h11.Response(status_code=200, headers=[]), b"")
                    else:
                        link.receive(h11.Response)
                final.assert_called_once_with()
                self.assertTrue(link.drain())
                channel.sock.close.assert_called_once_with()

    def test_same_group_version_isolation_and_expired_drain(self):
        class FakeLink:
            def __init__(self):
                self.sock = self
                self.closed = False

            def close(self):
                self.closed = True

        observed = {'group': 'X25519', 'protocol': 'TLSv1.3',
                    'ciphersuite': 'TLS_AES_256_GCM_SHA384', 'sessionReused': False,
                    'sessionHasTicket': False, 'sessionResumable': False,
                    'earlyDataStatus': 'SSL_EARLY_DATA_NOT_SENT'}
        clock = Clock()
        state = ['1']
        link = FakeLink()
        guard = AdmissionLink(link, observed, server=True,
                              policy=lambda: Decision(state[0], 'X25519', None),
                              connection_id='synthetic', timeout=10, clock=clock)
        guard.admit(object())
        state[0] = '2'
        self.assertFalse(guard.drain())  # already admitted work retains its deadline
        guard.active = replace(guard.active, deadline=monotonic() - 1)
        self.assertTrue(guard.drain())
        self.assertTrue(link.closed)
        with self.assertRaises(AdmissionRefused):
            guard.admit(object())
        lagging = Clock()
        activation = lagging.now + timedelta(seconds=1)
        stale = AdmissionLink(FakeLink(), observed, server=True,
                              policy=lambda: Decision('1', 'X25519', activation),
                              connection_id='stale', timeout=10, clock=lagging)
        lagging.now = activation
        with self.assertRaises(AdmissionRefused):
            stale.admit(object())

    def pair(self, root, clock, group, timeout=10):
        stack = ExitStack()
        self.addCleanup(stack.close)
        left, right = socket.socketpair()
        stack.enter_context(left)
        stack.enter_context(right)
        # Both handshakes are real and run on independent SSL objects.
        pool = stack.enter_context(ThreadPoolExecutor(1))
        server = connect(root, 'platform', right, server=True, peer_dns='manager.cafi.test',
                         admission=clock.policy, group=group, security_clock=clock, timeout=timeout)
        pending = pool.submit(server.__enter__)
        client = stack.enter_context(connect(root, 'manager', left, server=False,
                                            peer_dns='platform.cafi.test',
                                            admission=clock.policy, group=group, security_clock=clock,
                                            timeout=timeout))
        recipient = pending.result(timeout=10)
        stack.push(server)
        return client, recipient

    def test_managed_real_activation_listener_and_timeout(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, 'lab-ca')
            for role in ('manager', 'platform'):
                issue_leaf(root, role, 'lab-ca', 'client' if role == 'manager' else 'server',
                           role + '.cafi.test', role)

            class LiveClock:
                activation = datetime.now(timezone.utc) + timedelta(seconds=1.5)

                def __call__(self):
                    return datetime.now(timezone.utc)

                def policy(self):
                    target = self() >= self.activation
                    return Decision('2' if target else '1',
                                    'X25519MLKEM768' if target else 'X25519', self.activation)

            clock = LiveClock()
            manager = PolicyConnections(lambda integration, direction: clock.policy(),
                                        interval=.02, clock=clock)
            self.addCleanup(manager.close)
            old_client, old_server = self.pair(root, clock, 'X25519', timeout=.4)
            client_id = manager.register(old_client, 'manager-platform', 'request',
                                         'platform.cafi.test', idle=True)
            server_id = manager.register(old_server, 'manager-platform', 'request',
                                         'manager.cafi.test')
            listener = socket.create_server(('127.0.0.1', 0))
            self.addCleanup(listener.close)
            manager.register_listener(listener, 'manager-platform', 'request',
                                      'manager.cafi.test', '1', 'X25519')
            request = h11.Request(method='POST', target='/probe', headers=[
                ('Host', 'platform.cafi.test'), ('Content-Length', '1')])
            self.assertIs(manager.checkout('manager-platform', 'request',
                                           'platform.cafi.test'), old_client)
            old_client.link.send(request, b'A')
            old_server.link.receive(h11.Request)
            old_server.link.send(h11.Response(status_code=200,
                                              headers=[('Content-Length', '0')]), b'')
            old_client.link.receive(h11.Response)
            manager.release(old_client)
            self.assertIs(manager.checkout('manager-platform', 'request',
                                           'platform.cafi.test'), old_client)
            # Wait for A - epsilon while preserving enough time for admission.
            sleep(max(0, (clock.activation - clock()).total_seconds() - .1))
            self.assertLess(clock(), clock.activation)
            old_client.link.send(request, b'B')
            old_server.link.receive(h11.Request)
            deadline = old_server.link.active.deadline  # actual monotonic deadline
            sleep(max(0, (clock.activation - clock()).total_seconds() + .05))
            self.assertEqual(listener.fileno(), -1)
            self.assertIsNone(manager.checkout('manager-platform', 'request',
                                               'platform.cafi.test'))
            self.assertTrue(manager.wait_closed(server_id, 1))
            self.assertTrue(manager.wait_closed(client_id, 1))
            self.assertLessEqual(monotonic(), deadline + .2)
            self.assertEqual(old_server.link.sock.fileno(), -1)
            self.assertEqual(old_client.link.sock.fileno(), -1)
            new_client, new_server = self.pair(root, clock, 'X25519MLKEM768', timeout=.4)
            manager.register(new_client, 'manager-platform', 'request',
                             'platform.cafi.test', idle=True)
            manager.register(new_server, 'manager-platform', 'request',
                             'manager.cafi.test')
            self.assertIs(manager.checkout('manager-platform', 'request',
                                           'platform.cafi.test'), new_client)
            self.assertEqual(new_client.observation['group'], 'X25519MLKEM768')
            new_client.link.send(request, b'C')
            _, body = new_server.link.receive(h11.Request)
            self.assertEqual(body, b'C')
            new_server.link.send(h11.Response(status_code=200,
                                              headers=[('Content-Length', '0')]), b'')
            new_client.link.receive(h11.Response)

    def test_reuse_drain_and_target_group(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, 'lab-ca')
            for role in ('manager', 'platform'):
                issue_leaf(root, role, 'lab-ca', 'client' if role == 'manager' else 'server',
                           role + '.cafi.test', role)
            clock = Clock()
            # A fixed future activation: the original socket is created before A.
            activation = clock.now + timedelta(seconds=30)
            clock.policy = lambda: Decision('2' if clock.target else '1',
                                            'X25519MLKEM768' if clock.target else 'X25519',
                                            activation)
            old_client, old_server = self.pair(root, clock, 'X25519')
            def exchange(number):
                data = str(number).encode()
                old_client.link.send(h11.Request(method='POST', target='/probe', headers=[
                    ('Host', 'platform.cafi.test'), ('Content-Length', str(len(data)))]), data)
                head, received = old_server.link.receive(h11.Request)
                self.assertEqual((head.target, received), (b'/probe', data))
                return old_server.link.active

            first = exchange(1)
            old_server.link.send(h11.Response(status_code=200, headers=[('Content-Length', '2')]), b'OK')
            old_client.link.receive(h11.Response)
            clock.now = activation - timedelta(microseconds=1)
            second = exchange(2)
            self.assertEqual(first.connection_id, second.connection_id)
            self.assertEqual(first.policy_version, '1')
            self.assertEqual(second.group.casefold(), 'x25519')
            self.assertLess(second.admitted_at, activation)
            clock.now = activation
            clock.target = True
            unused, unused_peer = socket.socketpair()
            with self.assertRaisesRegex(ValueError, 'connection group differs'):
                with unused, unused_peer:
                    with connect(root, 'manager', unused, server=False,
                                 peer_dns='platform.cafi.test', admission=clock.policy,
                                 group='X25519'):
                        self.fail('old group unexpectedly opened')
            # The already admitted exchange completes on the old TLS object.
            old_server.link.send(h11.Response(status_code=200, headers=[('Content-Length', '2')]), b'OK')
            old_client.link.receive(h11.Response)
            with self.assertRaises(AdmissionRefused):
                old_client.link.send(h11.Request(method='POST', target='/probe', headers=[
                    ('Host', 'platform.cafi.test'), ('Content-Length', '0')]), b'')
            # Deliberately bypass the client guard: server refuses at complete
            # headers, before reading the body or invoking a financial handler.
            channel = old_client.link.link._link
            channel.next_exchange()
            header = channel.http.send(h11.Request(method='POST', target='/probe', headers=[
                ('Host', 'platform.cafi.test'), ('Content-Length', '100')]))
            count = ctypes.c_size_t()
            channel.io('write', channel.api.SSL_write_ex, header, len(header), ctypes.byref(count))
            self.assertEqual(count.value, len(header))
            with self.assertRaises(AdmissionRefused):
                old_server.link.receive(h11.Request)
            self.assertTrue(old_server.link.drain())
            new_client, new_server = self.pair(root, clock, 'X25519MLKEM768')
            for session in (new_client, new_server):
                observed = session.observation
                self.assertEqual(observed['group'].casefold(), 'x25519mlkem768')
                self.assertEqual(observed['protocol'], 'TLSv1.3')
                self.assertEqual(observed['ciphersuite'], 'TLS_AES_256_GCM_SHA384')
                self.assertFalse(observed['sessionReused'] or observed['sessionHasTicket']
                                 or observed['sessionResumable'])
                self.assertEqual(observed['earlyDataStatus'], 'SSL_EARLY_DATA_NOT_SENT')
            new_client.link.send(h11.Request(method='POST', target='/probe', headers=[
                ('Host', 'platform.cafi.test'), ('Content-Length', '1')]), b'Y')
            _, received = new_server.link.receive(h11.Request)
            self.assertEqual(received, b'Y')
            new_server.link.send(h11.Response(status_code=200, headers=[('Content-Length', '0')]), b'')
            new_client.link.receive(h11.Response)
            # An in-flight request cannot stretch its admission deadline.
            new_client.link.send(h11.Request(method='POST', target='/probe', headers=[
                ('Host', 'platform.cafi.test'), ('Content-Length', '0')]), b'')
            new_server.link.receive(h11.Request)
            new_server.link.active = replace(new_server.link.active, deadline=monotonic() - 1)
            with self.assertRaisesRegex(ValueError, 'admission timeout'):
                new_server.link.send(h11.Response(status_code=200, headers=[
                    ('Content-Length', '0')]), b'')
            self.assertTrue(new_server.link.poisoned)


if __name__ == '__main__':
    unittest.main()
