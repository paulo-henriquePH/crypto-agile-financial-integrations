"""Manager decision tests. The financial integration gate supplies real TLS and PostgreSQL."""
from contextlib import contextmanager, ExitStack
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from types import SimpleNamespace as NS
import unittest
import socket
from unittest.mock import patch
from uuid import UUID

import rfc8785

from services.platform import client


class ManagerRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.own = ExitStack()
        self.addCleanup(self.own.close)
        self.start = datetime(2026,1,1,tzinfo=UTC)
        self.cut = self.start + timedelta(seconds=2)
        self.clock = self.own.enter_context(patch.object(client,'datetime',wraps=datetime))
        self.clock.now.side_effect = [self.start,self.start+timedelta(seconds=1),self.start+timedelta(seconds=3),
                                     self.start+timedelta(seconds=4),self.start+timedelta(seconds=5)]
        self.own.enter_context(patch.object(client.metrics,'take',return_value={'source':'unit'}))
        self.boleta={'clientOrderId':'order', 'portfolioId':'portfolio'}
        self.dig=sha256(rfc8785.dumps(self.boleta)).digest()
        self.sends=[]; self.sessions=[]; self.attempts=[]
        self.socket_version=None
        self.refresh_version=None
        self.negotiated_group='x25519'
        self.peer_dns='platform.cafi.test'
        self.templates=[]
        self.initial_version=1
        self.target_version=2
        self.socket_state='peer-eof'
        self.pending=0
        self.buffered=0
        self.bio=2345
        self.own.enter_context(patch.object(client.metrics,'_tls',return_value={
            'SSL_pending':lambda _:self.pending,'SSL_has_pending':lambda _:self.buffered}))
        self.own.enter_context(patch.object(client,'tls_input',side_effect=lambda _:self.bio))
        self.own.enter_context(patch.object(client,'socket_state',side_effect=lambda _:self.socket_state))
        self.return_status=200
        self.first=client.http.TLSFailure('read',{'return':0,'verifyCode':0,'sslError':1,'reason':'unexpected eof while reading'})
        self.read=dict(operation='SSL_read_ex',receivedHttpBytes=0,responseHeadersReceived=False,pendingHttpBytes=0,
                       deadlineMonotonic=10.0,observedMonotonic=10.5)
        self.first.response_read=self.read
        self.repeat_failure=False
        self.during_send=None
        def boundary(_):
            version=self.target_version if self.attempts else self.initial_version
            if self.sessions and self.refresh_version is not None:
                version=self.refresh_version
            policy=NS(version=version,tls_group='X25519',recipient_dns='platform.cafi.test')
            return NS(policy=policy,resolve=lambda:NS(activate_at=self.cut,emission=policy),route=lambda a,o:(a,o))
        self.own.enter_context(patch.object(client,'boundary',side_effect=boundary))
        def envelope(policy,a,p,op,*,messageId):
            self.templates.append((policy.version,messageId))
            return a,p,op,messageId
        self.own.enter_context(patch.object(client,'envelope',side_effect=envelope))
        def prep(session,out,route,template,secret,lookup):
            a,p,op,msg=template
            self.attempts.append((a,dict(p),op))
            return NS(action=a,message=msg,create_digest=sha256(rfc8785.dumps(p)).digest()),'headers',b'wire:'+msg.encode()
        self.own.enter_context(patch.object(client,'prepare_request',side_effect=prep))
        def response(session,boundary,route,request):
            if route[0]=='CREATE_OPERATION' and (len(self.attempts)==1 or self.repeat_failure) and self.first:
                raise self.first
            return self.return_status, {'protected':{'operationId':str(UUID(int=102))},
                                        'payload':{'boleta':self.boleta,'state':'VALIDATED'}},b'response'
        self.own.enter_context(patch.object(client,'receive_response_wire',side_effect=response))

    @contextmanager
    def opened(self,out,mid,fresh):
        n=len(self.sessions)+1
        self.sessions.append((n,out.policy.version,fresh))
        link=NS(ssl=1,connection_id=str(UUID(int=n)),connection_version=self.socket_version or out.policy.version,group=self.negotiated_group,
                sock=NS(getsockname=lambda:('local',1),getpeername=lambda:('peer',2)),
                last_admission=NS(policy_version=self.socket_version or out.policy.version,admitted_at=self.start))
        def send(headers,wire,**kwargs):
            if self.during_send: raise self.during_send
            obs=kwargs.get('observe_write')
            if obs:
                with obs():
                    self.sends.append(wire)
            else:
                self.sends.append(wire)
        link.send=send
        yield NS(link=link,observation={"verifyCode":0,"group":self.negotiated_group,"peerDnsSan":self.peer_dns,"protocol":"TLSv1.3"})

    def test_selects_current_v2_before_signing_on_a_v2_socket(self):
        self.first=None
        self.socket_version=self.refresh_version=2
        reply=client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(self.templates,[(2,reply.request.message)])
        self.assertEqual(len(self.sends),1)
        self.assertEqual(len(self.sessions),1)
        self.assertEqual(reply.recovered_creates,[])

    def test_stale_local_refresh_cannot_send(self):
        self.socket_version=2
        self.refresh_version=1
        with self.assertRaisesRegex(ValueError,'does not match'):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual((self.templates,self.sends),([],[]))

    def test_group_mismatch_cannot_sign(self):
        self.socket_version=self.refresh_version=2
        self.negotiated_group='X25519MLKEM768'
        with self.assertRaisesRegex(ValueError,'does not match'):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual((self.templates,self.sends),([],[]))

    def test_unknown_peer_or_version_cannot_prepare_create(self):
        self.socket_version=self.refresh_version=2
        self.peer_dns='custodian.cafi.test'
        with self.assertRaisesRegex(ValueError,'does not match'):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual((self.templates,self.sends),([],[]))
        self.sessions.clear()
        self.peer_dns='platform.cafi.test'
        self.socket_version=self.refresh_version=3
        with self.assertRaisesRegex(ValueError,'activation during'):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual((self.templates,self.sends),([],[]))

    def test_existing_and_first_commit_after_cut(self):
        for status in (200,201):
            with self.subTest(status=status):
                if self.attempts:  # reset the deterministic test clock and histories
                    self.clock.now.side_effect=[self.start,self.start+timedelta(seconds=1),self.start+timedelta(seconds=3),
                                                self.start+timedelta(seconds=4),self.start+timedelta(seconds=5)]
                    self.attempts.clear();self.sends.clear();self.sessions.clear()
                self.return_status=status
                reply=client.create_operation(self.boleta,sessions=self.opened)
                self.assertEqual(reply.status,status)
                lost,=reply.recovered_creates
                self.assertEqual(self.sessions,[(1,1,False),(2,2,True)])
                self.assertEqual(self.attempts,[('CREATE_OPERATION',self.boleta,None)]*2)
                self.assertNotEqual(*self.sends)
                self.assertEqual(lost['requestHash'],sha256(self.sends[0]).hexdigest())
                self.assertEqual(lost['requestWireHex'],self.sends[0].hex())
                self.assertEqual(lost['businessDigest'],reply.request.create_digest.hex())
                self.assertEqual(lost['tlsFailure']['reason'],'unexpected eof while reading')

    def test_known_uuid_queries_only(self):
        uid=str(UUID(int=102))
        reply=client.create_operation(self.boleta,operation_id=uid,sessions=self.opened)
        self.assertEqual(self.attempts,[('QUERY_OPERATION',{},uid)])
        self.assertEqual(reply.recovered_creates,[])

    def test_second_loss_propagates(self):
        self.repeat_failure=True
        with self.assertRaises(client.http.TLSFailure):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(len(self.attempts),2)

    def test_partial_write_never_repeats(self):
        self.during_send=self.first
        with self.assertRaises(client.http.TLSFailure):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(len(self.attempts),1)

    def test_policy_did_not_change(self):
        self.target_version=1
        with self.assertRaises(client.http.TLSFailure):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(len(self.attempts),1)

    def test_unproven_crossover(self):
        self.cut=self.start+timedelta(seconds=9)
        with self.assertRaises(client.http.TLSFailure):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(len(self.attempts),1)

    def test_invalid_signature_propagates(self):
        self.first=ValueError('invalid signature')
        with self.assertRaisesRegex(ValueError,'invalid signature'):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(len(self.attempts),1)

    def test_explicit_conflict_is_returned(self):
        self.first=None
        self.return_status=409
        self.assertEqual(client.create_operation(self.boleta,sessions=self.opened).status,409)
        self.assertEqual(len(self.sends),1)

    def test_syscall_eof_requires_kernel_close_and_no_input(self):
        session=NS(link=NS(sock=None,ssl=1),observation={'verifyCode':0})
        error=client.http.TLSFailure('read',{'return':0,'verifyCode':0,'sslError':5,'reason':None})
        error.response_read=self.read
        self.assertIsNotNone(client.loss_evidence(error,session,self.bio))
        for state,pending,buffered,baseline,http_bytes in (
            ('empty',0,0,self.bio,0),('queued-input',0,0,self.bio,0),('closed-locally',0,0,self.bio,0),
            ('peer-eof',1,0,self.bio,0),('peer-eof',0,1,self.bio,0),('peer-eof',0,0,self.bio-1,0),
            ('peer-eof',0,0,self.bio,1)):
            self.socket_state,self.pending,self.buffered=state,pending,buffered
            self.read['receivedHttpBytes']=http_bytes
            self.assertIsNone(client.loss_evidence(error,session,baseline))
        self.socket_state,self.pending,self.buffered='peer-eof',0,0
        self.read['receivedHttpBytes']=0
        self.read['pendingHttpBytes']=1
        self.assertIsNone(client.loss_evidence(error,session,self.bio))
        self.read.update(pendingHttpBytes=0,responseHeadersReceived=True)
        self.assertIsNone(client.loss_evidence(error,session,self.bio))

    def test_write_completes_after_activation(self):
        self.cut=self.start+timedelta(milliseconds=500)
        self.first.detail.update(sslError=5,reason=None)
        reply=client.create_operation(self.boleta,sessions=self.opened)
        lost,=reply.recovered_creates
        self.assertEqual(lost['readWitness']['socketState'],'peer-eof')
        self.assertLess(lost['activateAt'],lost['afterWrite'])

    def test_other_policy_transition_fails(self):
        self.initial_version,self.target_version=2,3
        with self.assertRaises(client.http.TLSFailure):
            client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(len(self.attempts),1)

    def test_only_expired_actual_read_can_retry(self):
        self.socket_state='empty'
        session=NS(link=NS(sock=None,ssl=1),observation={'verifyCode':0})
        self.first=TimeoutError('SSL_read_ex exceeded the per-connection I/O deadline')
        self.assertIsNone(client.loss_evidence(self.first,session,self.bio))
        self.first.response_read=self.read
        self.read['observedMonotonic']=9
        self.assertIsNone(client.loss_evidence(self.first,session,self.bio))
        self.read['observedMonotonic']=11
        self.assertIsNone(client.loss_evidence(self.first,session,self.bio-1))
        self.socket_state='queued-input'
        self.assertIsNone(client.loss_evidence(self.first,session,self.bio))
        self.socket_state='empty'
        reply=client.create_operation(self.boleta,sessions=self.opened)
        self.assertEqual(reply.recovered_creates[0]['tlsFailure'],dict(stage='read',type='TimeoutError',reason='SSL_read_ex deadline'))

    def test_only_known_verified_read_eof(self):
        session=NS(link=NS(sock=None,ssl=1),observation={'verifyCode':0})
        for stage,ret,code,reason,verify,accepted in (
            ('read',0,1,'unexpected eof while reading',0,True),('read',0,6,None,0,True),
            ('write',0,1,'unexpected eof while reading',0,False),('read',0,5,'other',0,False),
            ('read',0,1,'bad record mac',0,False),('read',0,1,'unexpected eof while reading',20,False),
            ('read',-1,1,'unexpected eof while reading',0,False)):
            with self.subTest(reason=reason):
                e=client.http.TLSFailure(stage,dict(sslError=code,reason=reason,verifyCode=verify,**{'return':ret}))
                e.response_read=self.read
                self.assertEqual(client.loss_evidence(e,session,self.bio) is not None,accepted)


class KernelWitnessTest(unittest.TestCase):
    def test_nonconsuming_peer_eof_and_live_socket(self):
        left,right=socket.socketpair()
        with left,right:
            self.assertEqual(client.socket_state(left),'empty')
            right.sendall(b'x')
            self.assertEqual(client.socket_state(left),'queued-input')
            self.assertEqual(left.recv(1),b'x')
            right.shutdown(socket.SHUT_WR)
            self.assertEqual(client.socket_state(left),'peer-eof')

    def test_verified_tls_real_read_eof_and_deadline(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from time import monotonic
        import h11
        from c1.runtime import connect
        from spikes.tls.certificates import CLIENT_NAME, SERVER_NAME, lab_certificates
        with lab_certificates() as pki:
            for lose in ('eof','timeout'):
                with self.subTest(lose=lose), socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
                    listener.bind(('127.0.0.1',0))
                    listener.listen()
                    hold=Event()
                    def serve():
                        sock,_=listener.accept()
                        with sock:
                            sock.setblocking(False)
                            with connect(pki,'server',sock,server=True,peer_dns=CLIENT_NAME,group='X25519') as peer:
                                _,body=peer.link.receive(h11.Request)
                                self.assertEqual(body,b'hello')
                                if lose=='timeout':
                                    self.assertTrue(hold.wait(5))
                    remote=pool.submit(serve)
                    try:
                        with socket.create_connection(listener.getsockname(),timeout=5) as sock:
                            sock.setblocking(False)
                            with connect(pki,'client',sock,server=False,peer_dns=SERVER_NAME,group='X25519') as peer:
                                baseline=client.tls_input(peer.link)
                                peer.link.send(h11.Request(method='POST',target='/',
                                    headers=[('Host',SERVER_NAME),('Content-Length','5')]),b'hello')
                                with self.assertRaises((client.http.TLSFailure,TimeoutError)) as stopped:
                                    peer.link.receive(h11.Response,deadline=monotonic()+1)
                                result=client.loss_evidence(stopped.exception,peer,baseline)
                                self.assertIsNotNone(result)
                                failure,witness=result
                                self.assertEqual(witness['receivedHttpBytes'],0)
                                self.assertEqual(witness['tlsInputBefore'],witness['tlsInputAfter'])
                                self.assertEqual(witness['socketState'],'peer-eof' if lose=='eof' else 'empty')
                                if lose=='timeout':
                                    self.assertEqual(failure['type'],'TimeoutError')
                                # Leave the channel with its actual failure, as the normal caller does.
                                raise stopped.exception
                    except (client.http.TLSFailure,TimeoutError):
                        pass
                    finally:
                        hold.set()
                        remote.result(timeout=5)
