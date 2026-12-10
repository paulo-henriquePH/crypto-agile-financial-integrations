"""Synthetic fixtures for the offline, authenticated idle-read disposition."""
from copy import deepcopy
from datetime import datetime, timezone
from uuid import UUID
import unittest

from closed_idle_read import closed_idle_read


def fixture():
    def at(i):
        return datetime(2026,12,9,0,0,i,tzinfo=timezone.utc).isoformat()
    req, reply, op, cli, srv = [str(UUID(int=i)) for i in range(1,6)]
    common = dict(lastAdmittedAt=at(2), bufferedTls=False, pendingTlsBytes=0, pendingHttpBytes=0,
                  httpEOF=False, active=None, encryptedInput=800, deadlineMonotonic=12)
    before = dict(common, at=at(3), monotonic=4, descriptor=4, states=['DONE','DONE'], localHost='10.0.0.1',
                  localPort=8443, peerHost='10.0.0.2', peerPort=11001, encryptedOutput=700)
    after = dict(common, at=at(6), monotonic=7, descriptor=-1, states=['IDLE','IDLE'], encryptedOutput=724)
    observed = dict(peerDnsSan='platform.cafi.test', protocol='TLSv1.3', ciphersuite='TLS_AES_256_GCM_SHA384',
                    group='x25519')
    event = dict(service='custodian', event='exchange_failed', peerHost='10.0.0.2',peerPort=11001, at=at(6),
            frames=[[a,b,5] for a,b in [('matrix_peer.py','observed_handle'),('serve.py','handle'),('transport.py','receive'),
                                        ('runtime.py','receive'),('transport.py','receive'),('transport.py','io')]],
            errorType='TLSFailure', detail={'stage':'read','return':0,'sslError':1,'reason':'unexpected eof while reading',
                                          'verifyCode':0,'verifyReason':'ok'},
            readDiagnostic=dict(connectionId=srv,connectionPolicy=1,socketStatus='locally-closed',policyDrain=None,
                beforeRead=before,afterRead=after,framing=dict(headersParsed=False,bodyRead=0,contentLength=None),
                observed=dict(observed,verifyCode=0,verifiedChainLength=2,sessionReused=False,sessionHasTicket=False,
                              sessionResumable=False,earlyDataStatus='SSL_EARLY_DATA_NOT_SENT')))
    sc = dict(connectionId=srv,role='server',regime='persistent',localPort=8443,peerPort=11001,admittedAt=at(2),admittedPolicyVersion=1)
    cc = dict(sc,connectionId=cli,role='client',localPort=11001,peerPort=8443)
    sv = dict(correlationId=req,messageId=reply,operationId=op,action='SUBMIT_INSTRUCTION',at=at(3),
        requestBytes=25,responseBytes=50,write=dict(beforeWrite=at(2),afterWrite=at(3),wireHash='a'*64),
        metrics=dict(connection=sc,observed=observed,sizes={'http.bodySent':[50],'http.bodyReceived':[25]},
                     tls=dict(start=dict(bytesRead=100,bytesWritten=120),final=dict(bytesRead=800,bytesWritten=700,
                              tcpInfo='kernel',tcpBytesAcked=700,tcpBytesReceived=800))))
    cl = dict(correlationId=req,messageId=reply,operationId=op,action=sv['action'],at=at(7),
        requestWrite=dict(connectionId=cli,messageId=req,wireHash='b'*64),
        metrics=dict(connection=cc,sizes={'http.bodySent':[25],'http.bodyReceived':[50]},
                     tls=dict(start=dict(bytesWritten=100,bytesRead=120))))
    receipts = {req:dict(digest='b'*64,operation_id=op)}
    returns = {reply:dict(digest='a'*64,operation_id=op,kind='CUSTODY_RESPONSE',correlation=req,received_at=at(6))}
    return [event,'custodian',[event],[cl],[sv],{req:cl},receipts,returns,datetime.fromisoformat(at(5))]


class ClosedIdleRead(unittest.TestCase):
    def test_output_counter_retained_without_attributing_closure(self):
        proof = closed_idle_read(*fixture())
        self.assertEqual((proof['completedExchanges'],proof['encryptedInputDelta'],proof['encryptedOutputDelta']), (1,0,24))

    def test_closure_pending_bytes_or_unfinished_exchanges_are_not_ambiguous_successes(self):
        for n,mutate in enumerate([
                lambda e,d,b,a,args: e['detail'].update(verifyCode=5),
                lambda e,d,b,a,args: e['detail'].update(stage='handshake'),
                lambda e,d,b,a,args: e.update(peerPort=11002),
                lambda e,d,b,a,args: d['framing'].update(bodyRead=1),
                lambda e,d,b,a,args: d['framing'].update(headersParsed=True),
                lambda e,d,b,a,args: d.update(socketStatus='empty'),
                lambda e,d,b,a,args: a.update(descriptor=4),
                lambda e,d,b,a,args: a.update(encryptedInput=810),
                lambda e,d,b,a,args: a.update(encryptedOutput=750),
                lambda e,d,b,a,args: a.update(bufferedTls=True),
                lambda e,d,b,a,args: b.update(pendingHttpBytes=11),
                lambda e,d,b,a,args: b.update(active=b['at']),
                lambda e,d,b,a,args: b.update(states=['IDLE','IDLE']),
                lambda e,d,b,a,args: a.update(lastAdmittedAt=b['at']),
                lambda e,d,b,a,args: a.update(monotonic=b['deadlineMonotonic']+1),
                lambda e,d,b,a,args: a.update(at=b['at']),
                lambda e,d,b,a,args: args[2].append(deepcopy(e)),
                lambda e,d,b,a,args: args[3].append(dict(args[3][0],messageId=None)),
                lambda e,d,b,a,args: next(iter(args[6].values())).update(digest='0'*64),
                lambda e,d,b,a,args: next(iter(args[7].values())).update(digest='0'*64),
                lambda e,d,b,a,args: args[4][0]['metrics']['connection'].update(admittedAt=b['at']),
        ]):
            with self.subTest(n=n):
                args=fixture()
                e=args[0]
                d=e['readDiagnostic']
                mutate(e,d,d['beforeRead'],d['afterRead'],args)
                with self.assertRaises((ValueError,KeyError)):
                    closed_idle_read(*args)
