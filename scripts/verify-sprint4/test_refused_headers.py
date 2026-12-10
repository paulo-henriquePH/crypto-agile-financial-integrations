"""Offline oracle controls with synthetic identities only."""
from copy import deepcopy
from unittest import TestCase
from uuid import UUID

from refused_headers import refused_registration
from test_financial_trace import exchange


class Refusal(TestCase):
    def fixture(self):
        clock = lambda s:f'2026-01-01T00:00:{s:02d}+00:00'
        req,op = str(UUID(int=22)),str(UUID(int=23))
        docs,previous,peer=exchange()
        docs[1]['directions']['request']['wireProfile']='wsse-es256'
        docs[2]={'activateAt':clock(6)}
        cm,sm=previous['metrics'],peer['metrics']
        cm['observed']['peerDnsSan']='administrator.cafi.test'
        cc,sc=cm['connection'],sm['connection']
        cc['admittedAt']=sc['admittedAt']=clock(1)
        peer['at']=clock(2)
        c=deepcopy(cm)
        c['connection']['admittedAt']=clock(3)
        c['policy']={'outbound':dict(c['policy']['outbound'],wireFormat='wsse')}
        c['sizes']={'http.bodySent':[20]}
        row=dict(id=1, operation_id=op, request_id=req,correlation_id=req,action='REGISTER_OPERATION',policy_version=1,
                 code='CONNECTION_LOST',outcome='RETRY',authority_id=None,response_id=None,response_hash=None,
                 request_hash='a'*64,started_at=clock(2),finished_at=clock(8))
        end=dict(service='platform-administrator',metrics=c,result='FAILED',attemptId=1,code='CONNECTION_LOST',deliveryStatus='UNKNOWN',
                 operationId=op,action=row['action'],correlationId=req,
                 requestWrite=dict(messageId=req,operationId=op,attemptId=1,wireHash=row['request_hash'],
                                   connectionId=cc['connectionId'],admittedAt=clock(3),beforeWrite=clock(4),afterWrite=clock(5)),
                 localFailures=[[dict(type='TLSFailure',tls={'stage':'read','return':0,'sslError':5,'verifyCode':0})]])
        absence=dict(id=2,operation_id=op,action='QUERY_ADMIN_RECORD',policy_version=2,response_policy_version=2,outcome='NOT_FOUND',
                     response_id=str(UUID(int=25)),authority_id=None,started_at=clock(9),finished_at=clock(10))
        replacement=dict(absence,id=3,action=row['action'],outcome='CONFIRMED',authority_id=absence['response_id'],
                         request_id=str(UUID(int=27)),started_at=clock(11))
        event=dict(service='administrator',event='registration-headers-refused',connectionId=sc['connectionId'],
                   previousAdmittedAt=clock(1),connectionVersion=1,decisionVersion=2,activateAt=clock(6),
                   checkedFrom=clock(6),refusedAt=clock(7),method='POST',target='/v2/soap',
                   media='application/soap+xml; action="urn:cafi:administrator:v2:RegisterOperation"',bodyRead=0,
                   contentLength=20,tlsOutputAfter=123,tlsOutputBefore=123,localPort=sc['localPort'],peerPort=sc['peerPort'],
                   tls=dict(sm['observed'],verifyCode=0))
        return event,[peer],[previous,end],[row,absence,replacement],docs

    def test_refusal_requires_paired_socket_body_size_single_write_and_recovery(self):
        args=self.fixture()
        self.assertEqual(refused_registration(*args)['requestId'],args[3][0]['request_id'])
        for field,value in [('peerPort',1),('decisionVersion',1),('contentLength',1),('bodyRead',1),('tlsOutputAfter',124)]:
            changed=deepcopy(args)
            changed[0][field]=value
            with self.subTest(field=field), self.assertRaises(ValueError):
                refused_registration(*changed)
        for mutate in [lambda a:a[2].append(deepcopy(a[2][-1])), lambda a:a[3][-1].update(authority_id=None),
                       lambda a:a[3][0].update(request_hash='0'*64), lambda a:a[2][-1]['metrics']['mechanisms'].update(signed=[])]:
            changed=deepcopy(args)
            mutate(changed)
            with self.assertRaises(ValueError):
                refused_registration(*changed)
