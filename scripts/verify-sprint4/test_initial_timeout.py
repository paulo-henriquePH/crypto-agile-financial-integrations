"""Synthetic counterexamples for an initial TLS read expiring after the server drained its socket."""
from copy import deepcopy
from datetime import UTC, datetime
import unittest
from uuid import UUID

from financial_trace import preadmission_drain_timeout


def fixture():
    def at(second):
        return datetime(2026,12,9,15,0,second,tzinfo=UTC).isoformat()
    def uid(i):
        return str(UUID(int=i))
    op, template, client, peer = map(uid, (1,2,3,4))
    addr = dict(localHost='10.0.0.1',localPort=8443,peerHost='10.0.0.2',peerPort=1234)
    measure = dict(states=['IDLE','IDLE'],active=None,lastAdmittedAt=None,pendingTlsBytes=0,pendingHttpBytes=0,
                   encryptedInput=1200,encryptedOutput=1400,bufferedTls=False,httpEOF=False,deadlineMonotonic=12)
    row = dict(reason='read-deadline-after-pre-admission-drain',socketStatus='locally-closed',expiredOperation='SSL_read_ex',
               connectionId=peer,connectionPolicy=1,at=at(12),socketDescriptor=-1,tlsRead={},tlsReadFailure=None,
               deadlineMonotonic=12,checkedMonotonic=12.01,**addr,
               beforeRead=dict(measure,**addr,at=at(1),monotonic=2,descriptor=15),
               afterRead=dict(measure,at=at(12),monotonic=12.02,descriptor=-1),
               policyDrain=dict(**addr,beforeAdmission=True,closedDescriptor=-1,connectionId=peer,at=at(6),monotonic=7.0))
    stop = dict(connectionId=client,acquiredAt=at(1),at=at(6),connectionPolicy=1,policyBefore=1,policyAfter=2,
                reason='EMISSION_POLICY_CHANGED',transportCalls=0,wireBytes=0,admitted=False,sessionYielded=True,
                lastAdmittedAt=None,templateOperation=op,operationId=op,templateAction='QUERY_ADMIN_RECORD',
                action='QUERY_ADMIN_RECORD',templateId=template,sessionExit=dict(at=at(7),descriptor=-1,connectionId=client))
    stats = dict(bytesWritten=1200,bytesRead=1400)
    failed = dict(service='platform-reconciliation',operationId=op,result='FAILED',code='EMISSION_POLICY_CHANGED',
                  blocked=False,retryDelaySeconds=1,at=at(8),policyStop=stop,
                  metrics=dict(sizes={},mechanisms={},timings={},tls={k:dict(stats) for k in ('handshake','start','final')}))
    done = dict(service='platform-reconciliation',operationId=op,result='MATCHED',action='QUERY_ADMIN_RECORD',
                messageId=uid(7),correlationId=uid(5),metrics=dict(connection=dict(connectionId=uid(6),
                admittedAt=at(10),admittedPolicyVersion=2),policy=dict(outbound={'version':2},inbound={'version':2})))
    return row, stop, [failed,done], datetime.fromisoformat(at(5))


class InitialTimeout(unittest.TestCase):
    def test_closed_sockets_and_later_reconciliation(self):
        preadmission_drain_timeout(*fixture())

    def test_counterexamples(self):
        for n, change in enumerate([
            lambda r,s,c: r['beforeRead'].update(peerPort=2345),
            lambda r,s,c: r['afterRead'].update(encryptedInput=1201),
            lambda r,s,c: r['beforeRead'].update(bufferedTls=True),
            lambda r,s,c: r['afterRead'].update(pendingHttpBytes=1),
            lambda r,s,c: r['beforeRead'].update(descriptor=-1),
            lambda r,s,c: r['afterRead'].update(descriptor=14),
            lambda r,s,c: r.update(checkedMonotonic=11.98),
            lambda r,s,c: r['policyDrain'].update(beforeAdmission=False),
            lambda r,s,c: r['policyDrain'].update(monotonic=r['deadlineMonotonic'] + .5),
            lambda r,s,c: r['policyDrain'].update(monotonic=r['beforeRead']['monotonic'] - .5),
            lambda r,s,c: s['sessionExit'].update(descriptor=11),
            lambda r,s,c: s['sessionExit'].update(connectionId=r['connectionId']),
            lambda r,s,c: c[0]['metrics']['tls']['final'].update(bytesWritten=1350),
            lambda r,s,c: c[0]['metrics']['timings'].update({'transport.write':{'count':1}}),
            lambda r,s,c: c[1].update(result='NOT_READY'),
            lambda r,s,c: c[1]['metrics']['connection'].update(admittedPolicyVersion=1),
        ]):
            with self.subTest(n=n):
                row,stop,clients,activation = deepcopy(fixture())
                change(row,stop,clients)
                with self.assertRaises(ValueError):
                    preadmission_drain_timeout(row,stop,clients,activation)
