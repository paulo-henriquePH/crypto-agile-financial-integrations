"""Server policy changes after the client wrote real TLS records and before it admits the headers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
import json
import socket

import h11
from c1.runtime import connect
from c1.transport import AdmissionRefused
from c1.security import Route
from spikes.tls.certificates import issue_ca, issue_leaf
from tests.platform.matrix_peer import observed_handle


class HeaderGate(TestCase):
    def test_reused_socket_refuses_headers_before_body(self):
        self.observe_policy_switch('platform', 'administrator', 'REGISTER_OPERATION', 'wsse', reuse=True)

    def test_first_manager_create_refuses_headers_before_body(self):
        self.observe_policy_switch('manager', 'platform', 'CREATE_OPERATION', 'jws', reuse=False)

    def observe_policy_switch(self, sender, receiver, action, wire_format, *, reuse):
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            issue_ca(root, 'lab-ca')
            for role, kind in [(sender, 'client'), (receiver, 'server')]:
                issue_leaf(root, role, 'lab-ca', kind, role+'.cafi.test', role)
            listener = stack.enter_context(socket.create_server(('127.0.0.1',0)))
            left = stack.enter_context(socket.create_connection(listener.getsockname()))
            right = stack.enter_context(listener.accept()[0])
            executor = stack.enter_context(ThreadPoolExecutor(1))
            decision = SimpleNamespace(version=1,tls_group='X25519',activate_at=None)
            def make(sock, server):
                local, peer = (receiver,sender) if server else (sender,receiver)
                return connect(root,local,sock,server=server,peer_dns=peer+'.cafi.test',
                               admission=lambda:decision,group='X25519',timeout=3)
            server_ctx=make(right,True)
            future=executor.submit(server_ctx.__enter__)
            client=stack.enter_context(make(left,False))
            remote=future.result(timeout=5)
            stack.push(server_ctx)
            route=Route.expected(action,None,wire_format)
            def head():
                return h11.Request(method=route.method,target=route.path,headers=[
                    ('Host',receiver+'.cafi.test'),('Content-Type',route.media),('Content-Length','1')])
            prior=None
            if reuse:
                client.link.send(head(),b'q')
                remote.link.receive(h11.Request)
                prior=remote.link.active
                remote.link.send(h11.Response(status_code=200,headers=[('Content-Length','1')]),b'r')
                client.link.receive(h11.Response)
            client.link.send(head(),b'q')
            wrote = datetime.now(UTC)
            decision.activate_at = datetime.now(UTC)
            decision.version=2
            records, ended = [], []
            with self.assertRaisesRegex(AdmissionRefused,'connection policy no longer current'):
                observed_handle(remote,lambda peer: peer.link.receive(h11.Request),receiver,
                                emit=lambda line,**kwargs:records.append(json.loads(line)),ended=ended)
            self.assertEqual(records,ended)
            row,=records
            self.assertEqual((row['event'],row['connectionId'],row['previousAdmittedAt'],row['peerPort']),
                             ('registration-headers-refused' if reuse else 'create-headers-refused', remote.link.connection_id,
                              prior.admitted_at.isoformat() if reuse else None,left.getsockname()[1]))
            self.assertEqual((row['connectionVersion'],row['decisionVersion'],row['bodyRead'],row['contentLength']),(1,2,0,1))
            self.assertLessEqual(wrote,decision.activate_at)
            self.assertIs(remote.link.last_admission,prior)
            self.assertIsNone(remote.link.active)
            self.assertEqual(row['tlsOutputBefore'],row['tlsOutputAfter'])
            print(json.dumps(row))
