"""Synthetic interruption for the evidence classifier, never an observed run."""
from copy import deepcopy
import unittest

from interrupted_response import delivery_stop


def fixture(action):
    op, req, candidate, qry, reply, client, server = [f'00000000-0000-4000-8000-{i:012d}' for i in range(7)]
    def at(s): return f'2026-12-09T00:00:{s:02d}+00:00'
    policy=dict(wireFormat='jws',signatureProfile='ML_DSA',tlsGroup='X25519',version=1)
    config=dict(wireProfile='jws-ml65',tlsGroup='X25519',signingKeyIds=['key'],trustedKeyIds=['key'])
    docs={v:dict(activateAt=at(5 if v==2 else 0),directions={'request':config}) for v in (1,2)}
    sig=dict(algorithm='ML-DSA-65',keyId='key',signatureBytes=3309,publicKeyBytes=1974)
    def metric(side):
        is_client=side=='client'
        return dict(connection=dict(role=side,connectionId=client if is_client else server,admittedAt=at(1),
                        admittedGroup='X25519',admittedPolicyVersion=1,localPort=101 if is_client else 102,peerPort=102 if is_client else 101),
                    observed=dict(protocol='TLSv1.3',ciphersuite='TLS_AES_256_GCM_SHA384',group='X25519',
                                  peerDnsSan=('custodian' if is_client else 'platform')+'.cafi.test'),
                    policy={'outbound' if is_client else 'inbound':policy},
                    mechanisms={'signed' if is_client else 'verified':[sig]},
                    sizes={'http.bodySent' if is_client else 'http.bodyReceived':[123]},tls={'final':{'bytesWritten':100}})
    event=dict(service='custodian',event='response-stopped-by-activation',operationId=op,requestId=req,
        candidateResponseId=candidate,action=action,candidateType=action+'_RESULT',
        candidateStatus=202 if action=='SUBMIT_INSTRUCTION' else 200,candidateVersion=1,currentVersion=2,
        reason='emission policy changed',cause='Boundary.require_current_emission',transportCalls=0,
        tlsOutputBefore=100,tlsOutputAfter=100,connectionId=server,admittedAt=at(1),stoppedAt=at(7),
        committedBy=at(4),requestBytes=123,requestHash='a'*64,metrics=metric('server'))
    failed=dict(id=1,operation_id=op,request_id=req,correlation_id=req,action=action,request_hash='a'*64,code='CONNECTION_LOST',policy_version=1,
                outcome='RETRY',response_id=None,response_hash=None,response_binding=None,response_policy_version=None,
                started_at=at(0),finished_at=at(8),business_digest='b'*64,instruction_version=1,recipient='receiver')
    recovery=dict(failed,id=2,request_id=qry,action='QUERY_INSTRUCTION',outcome='PROJECTED',code=None,authority_id=None,policy_version=2,
                  response_policy_version=2,response_id=reply,request_hash='c'*64,response_hash='d'*64,started_at=at(9))
    write=dict(connectionId=client,attemptId=1,wireHash='a'*64,operationId=op,messageId=req,admittedAt=at(1),beforeWrite=at(2),afterWrite=at(2))
    stack=[('c1/transport.py','receive_response_wire'),('c1/transport.py','receive'),('c1/runtime.py','receive'),
           ('spikes/s2-03/transport.py','receive'),('spikes/s2-03/transport.py','io')]
    end=dict(attemptId=1,service='platform-custody',result='FAILED',action=action,code='CONNECTION_LOST',operationId=op,
             correlationId=req,requestWrite=write,metrics=metric('client'),localFailures=[[dict(type='TLSFailure',
             tls={'stage':'read','return':0,'sslError':1,'verifyCode':0},frames=[dict(source=f,function=n) for f,n in stack])]])
    completed=dict(correlationId=qry,messageId=reply,operationId=op,metrics=dict(connection={'admittedAt':at(9)},
                          policy={k:{'version':2} for k in ('outbound','inbound')}))
    return ['custodian',event,[failed,recovery],[end],{qry:completed},
            {req:dict(operation_id=op,digest='a'*64,received_at=at(3)),qry:dict(digest='c'*64)},
            {reply:dict(digest='d'*64,correlation=qry)},docs]


class InterruptedResponseTest(unittest.TestCase):
    def test_committed_command_and_inconclusive_query(self):
        for action in ('SUBMIT_INSTRUCTION','QUERY_INSTRUCTION'):
            args=fixture(action)
            self.assertEqual(delivery_stop(*args)['recoveryRequestId'], args[2][1]['request_id'])

    def test_refuses_missing_or_conflicting_evidence(self):
        base=fixture('SUBMIT_INSTRUCTION')
        for field,value in [('transportCalls',1),('tlsOutputAfter',110),('requestHash','f'*64),
                            ('candidateVersion',2),('committedBy','2030-01-01T00:00:00Z')]:
            with self.subTest(field=field):
                args=deepcopy(base)
                args[1][field]=value
                with self.assertRaises(ValueError):
                    delivery_stop(*args)
        args=deepcopy(base)
        args[3][0]['localFailures'][0][0]['tls']['sslError']=5
        with self.assertRaises(ValueError):
            delivery_stop(*args)
        args=deepcopy(base)
        args[2][1]['action']='SUBMIT_INSTRUCTION'
        with self.assertRaises(ValueError):
            delivery_stop(*args)
