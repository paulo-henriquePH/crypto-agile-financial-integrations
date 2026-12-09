"""A local policy drain can retire an authenticated descriptor while SSL_read_ex is waiting."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Event, Timer
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import h11
from c1.runtime import connect
from c1.transport import AdmissionLink
from spikes.tls import proof
from spikes.tls.certificates import issue_ca, issue_leaf
from tests.platform.matrix_peer import diagnose_socket, watch_drain


class InitialRead(unittest.TestCase):
    def test_expired_read_needs_actual_policy_drain(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, 'lab-ca')
            for role, kind in [('platform','client'), ('administrator','server')]:
                issue_leaf(root, role, 'lab-ca', kind, role+'.cafi.test', role)
            for drain in (False, True):
                with self.subTest(drain=drain), socket.create_server(('127.0.0.1',0)) as listener, \
                     socket.create_connection(listener.getsockname()) as left, listener.accept()[0] as right, ThreadPoolExecutor(1) as pool:
                    policy = SimpleNamespace(version=1, tls_group='X25519', activate_at=None)
                    ready, rows, timers = Event(), [], []
                    def service(directory, role, sock, peer, handle, timeout):
                        with connect(directory, role, sock, server=True, peer_dns=peer, timeout=timeout,
                                     admission=lambda:policy,group='X25519') as session:
                            system_select = proof.select
                            def activate():
                                policy.version = 2
                                policy.activate_at = datetime.now(UTC)
                                if drain:
                                    self.assertTrue(watch_drain(AdmissionLink.drain, session.link))
                            def wait(read,write,err,duration):
                                if read and read[0] is sock and not timers:
                                    timer = Timer(.04,activate)
                                    timers.append(timer)
                                    timer.start()
                                    ready.set()
                                return system_select(read,write,err,duration)
                            with patch.object(proof, 'select', wait):
                                handle(session)
                    worker = pool.submit(diagnose_socket, service, root, 'administrator', right, 'platform.cafi.test',
                                         lambda s:s.link.receive(h11.Request), .6, emit=lambda value,**_: rows.append(json.loads(value)))
                    with connect(root, 'platform', left, server=False, peer_dns='administrator.cafi.test', timeout=2,
                                 admission=lambda:policy,group='X25519'):
                        self.assertTrue(ready.wait(timeout=2))
                        if drain:
                            worker.result(timeout=3)
                            event, = rows
                            self.assertEqual(event['reason'],'read-deadline-after-pre-admission-drain')
                            self.assertEqual(event['beforeRead']['peerPort'], left.getsockname()[1])
                            self.assertEqual(event['afterRead']['descriptor'],-1)
                            self.assertEqual(event['beforeRead']['encryptedInput'],event['afterRead']['encryptedInput'])
                            self.assertEqual(event['connectionId'],event['policyDrain']['connectionId'])
                        else:
                            with self.assertRaises(TimeoutError) as raised:
                                worker.result(timeout=3)
                            info = raised.exception.matrix_read_diagnostic
                            self.assertEqual(rows,[])
                            self.assertEqual(info['observed']['peerDnsSan'],'platform.cafi.test')
                            self.assertEqual(info['expiredOperation'],'SSL_read_ex')
                            self.assertEqual(info['beforeRead']['peerPort'],left.getsockname()[1])
                            self.assertEqual(info['beforeRead']['encryptedInput'],info['afterRead']['encryptedInput'])
                            self.assertIsNone(info['policyDrain'])
                            self.assertGreaterEqual(info['afterRead']['descriptor'],0)
                    for timer in timers:
                        timer.join()

    def test_real_persistent_client_releases_descriptor_and_pool_on_prewrite_exception(self):
        from c1 import financial_transport
        from c1.runtime import http
        from c1.security import Boundary, EmissionPolicyChanged
        from tests.platform.setup_refusal import policy_session

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, 'lab-ca')
            for role, kind in [('platform','client'), ('administrator','server')]:
                issue_leaf(root, role, 'lab-ca', kind, role+'.cafi.test', role)
            decision = SimpleNamespace(version=1,tls_group='X25519',activate_at=None)
            boundary = Boundary.__new__(Boundary)
            boundary.policy = SimpleNamespace(version=1,recipient_dns='administrator.cafi.test')
            boundary.resolve = lambda: SimpleNamespace(emission=SimpleNamespace(version=2))
            template = (Path(__file__).resolve().parents[2] / 'contracts/soap/examples/get-operation.xml').read_bytes()
            with socket.create_server(('127.0.0.1',0)) as listener, ThreadPoolExecutor(1) as executor:
                def receiver():
                    with listener.accept()[0] as sock, self.assertRaises(http.TLSFailure) as failed:
                        with connect(root,'administrator',sock,server=True,peer_dns='platform.cafi.test',
                                     admission=lambda:decision,group='X25519',timeout=3) as remote:
                            remote.link.receive(h11.Request)
                    return remote.link.connection_id, failed.exception.detail, remote.link.last_admission
                future = executor.submit(receiver)
                real_connect = socket.create_connection
                def local_tcp(address, timeout):
                    return real_connect(listener.getsockname(), timeout)
                def authenticated(*args,**kwargs):
                    return connect(*args,**kwargs,admission=lambda:decision,group='X25519')
                stops = []
                with patch.object(financial_transport, 'persistent', return_value=True), \
                     patch.object(financial_transport.live_policy,'transport_policy',return_value=decision), \
                     patch.object(financial_transport,'connect',authenticated), patch.object(socket,'create_connection',local_tcp):
                    owner = financial_transport.Pool(root)
                    try:
                        with patch.object(financial_transport,'pool',return_value=owner), self.assertRaises(EmissionPolicyChanged), \
                             policy_session(financial_transport.client_session,stops,root,'platform','administrator.cafi.test',3,3) as active:
                            boundary.sign(template, SimpleNamespace(soap=True), None, active)
                        self.assertEqual(active.link.sock.fileno(),-1)
                        self.assertFalse(owner.contexts)
                        self.assertTrue(owner.owner.wait_closed(active.link.connection_id,1))
                        self.assertEqual(stops[0]['sessionExit']['descriptor'],-1)
                    finally:
                        owner.owner.close()
                _, failure, admission = future.result(timeout=3)
                self.assertEqual((failure['stage'], failure['return'], failure['verifyCode']),('read',0,0))
                self.assertIn(failure['sslError'],(1,5))
                self.assertIsNone(admission)
