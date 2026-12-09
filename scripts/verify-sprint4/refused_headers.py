"""Pair a rejected SOAP registration header to the next request on its authenticated socket."""
from uuid import UUID


def refused_registration(event, peers, clients, attempts, docs):
    from financial_trace import check_emission, index, local_request_evidence, require, timestamp
    a = timestamp(docs[2]['activateAt'])
    stopped = timestamp(event['refusedAt'])
    require(event['service'] == 'administrator' and event['event'] == 'registration-headers-refused'
            and (event['connectionVersion'], event['decisionVersion']) == (1, 2)
            and timestamp(event['activateAt']) == a <= stopped and timestamp(event['checkedFrom']) <= stopped
            and (event['method'], event['target'], event['media']) == (
                'POST', '/v2/soap', 'application/soap+xml; action="urn:cafi:administrator:v2:RegisterOperation"')
            and event['bodyRead'] == 0 and event['contentLength'] > 0
            and event['tlsOutputBefore'] == event['tlsOutputAfter'] > 0,
            'unsupported SOAP header refusal')
    previous = [r for r in peers if r.get('messageId') and not r.get('event')
                and r['metrics']['connection']['connectionId'] == event['connectionId']]
    require(previous, 'no previous authenticated exchange on refused socket')
    prior = max(previous, key=lambda r: timestamp(r['metrics']['connection']['admittedAt']))
    sc = prior['metrics']['connection']
    previous_client = index((c for c in clients if c.get('messageId')), 'correlationId', 'prior SOAP request')[prior['correlationId']]
    cc = previous_client['metrics']['connection']
    tls = event['tls']
    require(sc['admittedAt'] == event['previousAdmittedAt'] and timestamp(prior['at']) <= timestamp(event['checkedFrom'])
            and (sc['localPort'],sc['peerPort']) == (event['localPort'],event['peerPort']) == (cc['peerPort'],cc['localPort'])
            and tls['verifyCode'] == 0 and event['connectionId'] == str(UUID(event['connectionId']))
            and all(tls[k] == prior['metrics']['observed'][k] for k in ('protocol','group','ciphersuite','peerDnsSan')),
            'refused SOAP peer identity')
    later = [c for c in clients if (c.get('metrics') or {}).get('connection') and
             c['metrics']['connection'].get('connectionId') == cc['connectionId']
             and c['metrics']['connection'].get('admittedAt')
             and timestamp(c['metrics']['connection']['admittedAt']) > timestamp(cc['admittedAt'])]
    require(len(later) == 1, 'ambiguous request after prior SOAP exchange')
    end = later[0]
    req = end['correlationId']
    cm = end['metrics']
    row = index(attempts,'id','SOAP attempt')[end['attemptId']]
    require(end['service'] == 'platform-administrator' and end['result'] == 'FAILED'
            and row['code'] == end['code'] == 'CONNECTION_LOST' and end['deliveryStatus'] == 'UNKNOWN'
            and row['outcome'] == 'RETRY' and req == str(UUID(req)) == row['request_id'] == row['correlation_id']
            and row['operation_id'] == end['operationId'] and row['action'] == end['action'] == 'REGISTER_OPERATION'
            and row['policy_version'] == cm['connection']['admittedPolicyVersion'] == cm['policy']['outbound']['version'] == 1
            and row['authority_id'] is row['response_id'] is row['response_hash'] is None
            and not end.get('messageId') and not cm['sizes'].get('http.bodyReceived') and 'inbound' not in cm['policy']
            and cm['sizes']['http.bodySent'] == [event['contentLength']] and cm['observed'] == previous_client['metrics']['observed']
            and (cc['localPort'], cc['peerPort']) == (cm['connection']['localPort'], cm['connection']['peerPort']),
            'refused SOAP attempt correlation')
    local = end['localFailures']
    require(len(local) == len(local[0]) == 1 and local[0][0]['type'] == 'TLSFailure'
            and local[0][0]['tls'] == {'stage':'read', 'return':0, 'sslError':5, 'verifyCode':0},
            'unproven SOAP client read failure after refusal')
    check_emission('administrator', req, 'request', cm, docs)
    require(local_request_evidence(row,end) == 'written' and timestamp(end['requestWrite']['afterWrite']) < a
            and timestamp(end['requestWrite']['beforeWrite']) <= timestamp(event['checkedFrom'])
            and stopped <= timestamp(row['finished_at']), 'refused SOAP write interval')
    later_rows = sorted((r for r in attempts if r['operation_id']==row['operation_id'] and r['id']>row['id']), key=lambda r:r['id'])
    require(len(later_rows) >= 2, 'missing authenticated absence or replacement after admission refusal')
    absence, replacement = later_rows[:2]
    require(absence['action'] == 'QUERY_ADMIN_RECORD' and absence['outcome'] == 'NOT_FOUND'
            and replacement['action'] == 'REGISTER_OPERATION' and replacement['outcome'] == 'CONFIRMED'
            and replacement['authority_id'] == absence['response_id'] and absence['authority_id'] is None
            and all(r['policy_version']==r['response_policy_version']==2 for r in (absence,replacement))
            and timestamp(row['finished_at']) <= timestamp(absence['started_at'])
            and timestamp(absence['finished_at']) <= timestamp(replacement['started_at']), 'invalid recovery of refused SOAP registration')
    return dict(requestId=req, requestHash=row['request_hash'], localSocket=cc['connectionId'], remoteSocket=sc['connectionId'],
                refusedAt=event['refusedAt'], absenceId=absence['response_id'], replacementId=replacement['request_id'])
