"""A real downstream session, including a reused socket, stops before a financial write."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
import json
import socket
import sys

import h11
from c1 import runtime
from c1.security import Boundary, EmissionPolicyChanged
from c1.transport import AdmissionLink
from spikes.tls.certificates import issue_ca, issue_leaf
from tests.platform.matrix_peer import observed_handle, watch_drain
from tests.platform.setup_refusal import policy_session
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts/verify-sprint4'))
from financial_trace import server_exchanges, worker_policy_stop


class DownstreamStop(TestCase):
    def test_stop_on_initial_and_reused_mtls_socket(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, 'lab-ca')
            for name, kind in [('platform','client'), ('administrator','server')]:
                issue_leaf(root, name, 'lab-ca', kind, name+'.cafi.test', name)
            for reused, drain in [(False,False), (True,False), (False,True)]:
                rows, stops, finished = [], [], []
                with self.subTest(reused=reused,drain=drain), socket.create_server(('127.0.0.1',0)) as listener, \
                     socket.create_connection(listener.getsockname()) as left, listener.accept()[0] as right, ThreadPoolExecutor(1) as pool:
                    decision = SimpleNamespace(version=1, tls_group='X25519', activate_at=None)
                    def connect(sock, server):
                        return runtime.connect(root, 'administrator' if server else 'platform', sock,
                                               peer_dns='platform.cafi.test' if server else 'administrator.cafi.test',
                                               group='X25519', admission=lambda:decision, server=server, timeout=3)
                    cm = connect(right, True)
                    future = pool.submit(cm.__enter__)
                    with connect(left, False) as client:
                        remote = future.result(timeout=5)
                        try:
                            if reused:
                                client.link.send(h11.Request(method='POST',target='/echo',headers=[
                                     ('Host','administrator.cafi.test'),('Content-Length','1')]), b'q')
                                remote.link.receive(h11.Request)
                                srv = remote.link.active
                                remote.link.send(h11.Response(status_code=200, headers=[('Content-Length','1')]), b'r')
                                cli = client.link.last_admission
                                client.link.receive(h11.Response)
                                response, request = 'response','request'
                                cc=dict(connectionId=cli.connection_id, admittedAt=cli.admitted_at.isoformat())
                                sc=dict(connectionId=srv.connection_id, admittedAt=srv.admitted_at.isoformat())
                                now=datetime.now(UTC).isoformat()
                                rows.extend([dict(correlationId=request,messageId=response,at=now,metrics=dict(connection=sc)),
                                             dict(event='response-written',messageId=response)])
                                finished.append(dict(correlationId=request,messageId=response,metrics=dict(connection=cc)))
                            @contextmanager
                            def existing(*args):
                                yield client
                            activation = datetime.now(UTC)
                            boundary = Boundary.__new__(Boundary)
                            boundary.policy = SimpleNamespace(version=1, recipient_dns='administrator.cafi.test')
                            boundary.resolve = lambda: SimpleNamespace(emission=SimpleNamespace(version=2))
                            with self.assertRaises(EmissionPolicyChanged), policy_session(
                                 existing, stops, root,'platform','administrator.cafi.test',3,3) as active:
                                template = (Path(__file__).resolve().parents[2]/'contracts/soap/examples/get-operation.xml').read_bytes()
                                boundary.sign(template, SimpleNamespace(soap=True), None, active)
                            stop=stops[0]
                            self.assertEqual(bool(stop['lastAdmittedAt']), reused)
                            if drain:
                                # Record the endpoint before the actual policy drain shuts down the descriptor.
                                decision.version=2
                                self.assertTrue(watch_drain(AdmissionLink.drain, remote.link))
                            else:
                                left.close()
                            observed_handle(remote,lambda s:s.link.receive(h11.Request),'administrator',
                                            emit=lambda line,**kw: rows.append(json.loads(line)))
                            stop.update(operationId=stop['templateOperation'], action='QUERY_ADMIN_RECORD', preparedId=None, attemptId=None)
                            record=dict(result='FAILED',code='EMISSION_POLICY_CHANGED',action='QUERY_ADMIN_RECORD',
                                        service='platform-reconciliation',operationId=stop['templateOperation'],at=datetime.now(UTC).isoformat(),policyStop=stop,metrics=dict(
                                        observed=client.observation,connection=dict(localPort=stop['localPort'],peerPort=stop['peerPort'])))
                            self.assertIs(worker_policy_stop(record,activation),stop)
                            self.assertEqual(len(server_exchanges('administrator',rows,dict(idleSessions={}),
                                                                   stops,activation,finished)),int(reused))
                            for bad in [dict(stop,peerPort=1), dict(stop,lastAdmittedAt='2000-01-01T00:00:00Z')]:
                                with self.assertRaises(ValueError):
                                    server_exchanges('administrator',rows,dict(idleSessions={}),[bad],activation,finished)
                            with self.assertRaises(ValueError):
                                worker_policy_stop(dict(record,policyStop=dict(stop,transportCalls=1)),activation)
                            print(json.dumps(dict(local=stop,remote=rows[-1])))
                        finally:
                            if not drain and sys.exc_info()[0] is None:
                                with self.assertRaisesRegex(RuntimeError, '^TLS handshake not finished$'):
                                    cm.__exit__(None,None,None)
                            else:
                                cm.__exit__(*sys.exc_info())
