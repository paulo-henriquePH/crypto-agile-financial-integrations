"""Verify a committed request whose pre-activation response was never written."""
from uuid import UUID


def check_emission_cutoff(event, activation):
    from financial_trace import require, timestamp

    snapshot = event.get('snapshotVersion', event['currentVersion'])
    cutoff = event.get('emissionCutoffAt')
    require((snapshot == event['currentVersion'] and cutoff is None)
            or (snapshot == event['candidateVersion'] and cutoff is not None
                and timestamp(cutoff) == activation <= timestamp(event['stoppedAt'])),
            'unproven emission cutoff from stale policy snapshot')


def delivery_stop(link, event, attempts, clients, endpoints, receipts, returns, docs):
    from financial_trace import check_authenticated_request, digest, index, local_request_evidence, require, timestamp
    command, query, confirmed = {
        'custodian': ('SUBMIT_INSTRUCTION','QUERY_INSTRUCTION','PROJECTED'),
        'administrator': ('REGISTER_OPERATION','QUERY_ADMIN_RECORD','CONFIRMED'),
    }[link]
    op, req, candidate = event['operationId'], event['requestId'], event['candidateResponseId']
    require(all(str(UUID(x)) == x for x in (op, req, candidate)) and req != candidate,
            f'{link}: stopped response UUIDs')
    history = sorted((r for r in attempts if r['operation_id']==op), key=lambda r:r['id'])
    failed = index([r for r in history if r['request_id']], 'request_id','stopped request attempt')[req]
    end, = [c for c in clients if c.get('attemptId') == failed['id'] and c.get('result')=='FAILED'
            and c['service'] != 'platform-reconciliation']
    receipt = receipts[req]
    action, sha = failed['action'], failed['request_hash']
    c, s = end['metrics'], event['metrics']
    a = timestamp(docs[2]['activateAt'])
    check_emission_cutoff(event, a)
    admitted, committed, stopped = map(timestamp,(event['admittedAt'],event['committedBy'],event['stoppedAt']))
    require(event['service']==link and event['event']=='response-stopped-by-activation'
            and action in (command,query) and (event['action'],end['action'])==(action,action)
            and event['candidateType']==action+'_RESULT'
            and event['candidateStatus']==(202 if action=='SUBMIT_INSTRUCTION' else 200)
            and (event['candidateVersion'],event['currentVersion'])==(1,2)
            and (event['reason'],event['cause'])==('emission policy changed','Boundary.require_current_emission')
            and type(event['transportCalls']) is int and event['transportCalls']==0
            and type(event['tlsOutputBefore']) is int and event['tlsOutputBefore']>0
            and event['tlsOutputAfter']==event['tlsOutputBefore']
            and event['connectionId']==s['connection']['connectionId'] and admitted==timestamp(s['connection']['admittedAt'])
            and admitted<a<=stopped and admitted<=timestamp(receipt['received_at'])<=committed<=stopped,
            f'{link}: unproven pre-write activation stop {req}')
    # SOAP stores (status, payload); the authenticated transaction and its exact bytes identify the operation.
    receipt_op = receipt['operation_id']
    require(digest(sha) and sha==receipt['digest']==event['requestHash']
            and (receipt_op==op or (link=='administrator' and receipt_op is None))
            and req==failed['correlation_id']==end['correlationId'] and end['operationId']==op
            and failed['code']==end['code']=='CONNECTION_LOST' and failed['outcome']=='RETRY'
            and failed['policy_version']==1 and failed['response_id'] is failed['response_hash'] is None
            and failed['response_policy_version'] is failed['response_binding'] is None
            and not end.get('messageId') and not s['sizes'].get('http.bodySent')
            and not c['sizes'].get('http.bodyReceived') and 'inbound' not in c['policy']
            and c['sizes']['http.bodySent']==[event['requestBytes']]==s['sizes']['http.bodyReceived']
            and s['tls']['final']['bytesWritten']==event['tlsOutputAfter']
            and local_request_evidence(failed,end,received=True)=='written'
            and timestamp(end['requestWrite']['beforeWrite'])<=timestamp(receipt['received_at'])
            and stopped<=timestamp(failed['finished_at']),
            f'{link}: stopped request journal/receipt/hash or chronology {req}')
    check_authenticated_request(link,req,c,s,docs)
    # Accept only the actual post-write read failure seen in rotate-C2. A syscall
    # code alone cannot distinguish a committed request from a failed write.
    chain = end['localFailures']
    require(len(chain)==len(chain[0])==1, f'{link}: unexpected failure chain {req}')
    error = chain[0][0]
    require(error['type']=='TLSFailure' and error['tls']=={'stage':'read','return':0,'sslError':1,'verifyCode':0}
            and [(f['source'],f['function']) for f in error['frames']][-5:]==[
                ('c1/transport.py','receive_response_wire'),('c1/transport.py','receive'),
                ('c1/runtime.py','receive'),('spikes/s2-03/transport.py','receive'),('spikes/s2-03/transport.py','io')],
            f'{link}: unrelated local failure {req}')
    require(req not in endpoints and candidate not in returns and all(r.get('messageId') != candidate for r in endpoints.values()),
            f'{link}: stopped response was observed {req}')
    following = [r for r in history if r['id']>failed['id']]
    require(following and all(r['action']==query for r in following), f'{link}: command repeated or missing recovery {req}')
    recovery=following[0]
    replied=endpoints.get(recovery['request_id'])
    require(replied and recovery['outcome']==confirmed and recovery['code'] is None and recovery['authority_id'] is None
            and recovery['policy_version']==recovery['response_policy_version']==2
            and recovery['response_id']==replied['messageId'] and recovery['request_id']==replied['correlationId']
            and recovery['operation_id']==replied['operationId']==op and recovered_query_identity(failed,recovery)
            and receipts[recovery['request_id']]['digest']==recovery['request_hash']
            and returns[recovery['response_id']]['digest']==recovery['response_hash']
            and returns[recovery['response_id']]['correlation']==recovery['request_id']
            and stopped<=timestamp(failed['finished_at'])<=timestamp(recovery['started_at'])
            and a<=timestamp(replied['metrics']['connection']['admittedAt'])
            and replied['metrics']['policy']['outbound']['version']==replied['metrics']['policy']['inbound']['version']==2,
            f'{link}: stopped response lacks a confirmed v2 recovery query {req}')
    return dict(link=link, operationId=op, action=action, requestId=req, requestHash=sha, candidateResponseId=candidate,
                connectionId=event['connectionId'], stoppedAt=event['stoppedAt'], recoveryRequestId=recovery['request_id'],
                recoveryResponseId=recovery['response_id'], recoveryResponseHash=recovery['response_hash'])


def recovered_query_identity(failed,recovery):
    return (failed['business_digest'],failed['instruction_version'],failed['recipient'])==(
            recovery['business_digest'],recovery['instruction_version'],recovery['recipient'])


def reconciliation_stop(event, clients, endpoints, servers, receipts, returns, reconciliations, docs, registration=None, *, delivery_stops=None):
    """Join the independent read (no delivery journal) by its unique admitted TLS stream."""
    from financial_trace import check_authenticated_request, check_emission, check_exchange, digest, require, timestamp
    op, req, candidate = event['operationId'], event['requestId'], event['candidateResponseId']
    require(len({op, req, candidate}) == 3 and all(str(UUID(x)) == x for x in (op, req, candidate)),
            'invalid reconciliation interruption IDs')
    receipt = receipts[req]
    existing = event['candidateType'] == 'QUERY_ADMIN_RECORD_RESULT'
    if existing:
        require(event['candidateStatus'] == receipt['status'] == 200 and registration is not None
                and all(k in receipt and receipt[k] is None for k in ('fault_code', 'fault_correlation', 'fault_retryable')),
                'missing successful original SOAP lookup')
    else:
        require(event['candidateType'] == 'ERROR' and event['candidateStatus'] == receipt['status'] == 400
                and receipt.get('fault_code') == 'NOT_FOUND' and receipt.get('fault_correlation') == req
                and receipt.get('fault_retryable') is False, 'missing confirmed NOT_FOUND in original SOAP receipt')
    admitted, committed, stopped, activation = map(timestamp, (event['admittedAt'], event['committedBy'],
                                                               event['stoppedAt'], docs[2]['activateAt']))
    check_emission_cutoff(event, activation)
    sm = event['metrics']
    sc = sm['connection']
    input_size = event['requestBytes']
    signed = sm['mechanisms'].get('signed', [])
    measured_signs = sm['timings'].get('crypto.sign', {}).get('count', 0)
    require(len(signed) == measured_signs, 'unaccounted signature on interrupted reconciliation')
    if signed:
        # The signer may complete either legacy DER or WS-Security before the final guard rejects emission.
        profile = docs[1]['directions']['response']['wireProfile']
        width = signed[0]['signatureBytes']
        require(len(signed) == 1 and sm['policy']['outbound']['version'] == event['candidateVersion'] == 1
                and ((profile == 'legacy' and 8 <= width <= 72) or (profile == 'wsse-es256' and width == 64))
                and signed[0]['publicKeyBytes'] == 91 and sm['timings']['message.serialize']['count'] >= 1,
                'incomplete local candidate signature')
        check_emission('administrator', candidate, 'response', sm, docs)
    require(event['event'] == 'response-stopped-by-activation' and event['service'] == 'administrator'
            and event['action'] == 'QUERY_ADMIN_RECORD' and receipt['message_id'] == req
            and receipt['kind'] is None and receipt['operation_id'] is None
            and event['requestHash'] == receipt['digest'] and digest(receipt['digest'])
            and (event['candidateVersion'], event['currentVersion']) == (1, 2)
            and event['cause'] == 'Boundary.require_current_emission' and event['reason'] == 'emission policy changed'
            and type(event['transportCalls']) is int and event['transportCalls'] == 0
            and not sm['timings'].get('transport.write') and not sm['sizes'].get('http.bodySent')
            and input_size > 0 and sm['sizes']['http.bodyReceived'] == [input_size]
            and event['connectionId'] == sc['connectionId'] and timestamp(sc['admittedAt']) == admitted
            and admitted <= timestamp(receipt['received_at']) <= committed < activation <= stopped
            and req not in endpoints and candidate not in returns
            and all(r['correlation'] != req for r in returns.values()),
            'invalid interrupted independent reconciliation evidence')
    reads = [r for r in clients if r['service'] == 'platform-reconciliation' and r['operationId'] == op]
    failed = [r for r in reads if r['result'] == 'FAILED' and r.get('metrics', {}).get('connection', {}).get('localPort') == sc['peerPort']
              and timestamp(r['at']) >= stopped]
    require(len(failed) == 1, 'unpaired interrupted reconciliation client')
    failed = failed[0]
    cm, cc = failed['metrics'], failed['metrics']['connection']
    require(failed['code'] == 'CONNECTION_LOST' and failed['blocked'] is False and failed['retryDelaySeconds'] > 0
            and failed['action'] == 'QUERY_ADMIN_RECORD' and failed['instructionVersion'] == 1
            and not any(failed.get(k) for k in ('messageId', 'policyStop', 'requestWriteFailure'))
            and failed.get('correlationId') in (None, req) and cm['sizes']['http.bodySent'] == [input_size]
            and not cm['sizes'].get('http.bodyReceived') and 'inbound' not in cm['policy']
            and not cm['mechanisms'].get('verified') and cm['timings']['transport.write']['count'] == 1
            and cm['timings']['transport.read']['count'] == 1
            and timestamp(cc['admittedAt']) <= admitted and cc['admittedPolicyVersion'] == sc['admittedPolicyVersion'] == 1,
            'unproven interrupted reconciliation client read')
    check_authenticated_request('administrator', req, cm, sm, docs)
    # Client teardown can write an additional record independently of whether the server signed.
    # No application response or TLS record travelled from server to client on this admission.
    c0, c1, s0, s1 = cm['tls']['start'], cm['tls']['final'], sm['tls']['start'], sm['tls']['final']
    ack_delta = c1['tcpBytesAcked'] - s1['bytesRead']
    require(ack_delta == 0 or (ack_delta == 24 and c1['bytesWritten'] == c1['tcpBytesAcked']
                               and c1['tcpBytesReceived'] == c1['bytesRead'] + 1),
            'unexpected client TCP acknowledgement beyond the committed read')
    require(0 < c0['bytesWritten'] == s0['bytesRead'] < s1['bytesRead'] <= c1['tcpBytesAcked'] <= c1['bytesWritten']
            and s1['bytesRead'] == s1['tcpBytesReceived'] and c1['tcpInfo'] == s1['tcpInfo'] == 'kernel'
            and s1['bytesRead'] - s0['bytesRead'] >= input_size
            and 0 < event['tlsOutputBefore'] == event['tlsOutputAfter'] == s0['bytesWritten'] == s1['bytesWritten']
            == c0['bytesRead'] == c1['bytesRead'], 'mismatched TCP/TLS stream of interrupted reconciliation')

    later = [r for r in reads if timestamp(r['at']) > timestamp(failed['at'])]
    require(len(later) == 1 and later[0]['result'] == 'MATCHED', 'missing or ambiguous terminal re-read')
    reread = later[0]
    query, reply = reread['correlationId'], reread['messageId']
    server, answer, received = servers[query], returns[reply], receipts[query]
    require(len({query, reply, req, candidate, op}) == 5 and reread['action'] == 'QUERY_ADMIN_RECORD'
            and reread['instructionVersion'] == 1 and reread['metrics']['connection']['connectionId'] != cc['connectionId']
            and endpoints[query] == reread and server['status'] == received['status'] == 200 and not server['code']
            and received['kind'] is None and received['message_id'] == query and digest(received['digest'])
            and answer['message_id'] == reply and answer['correlation'] == query and answer['operation_id'] == op
            and answer['kind'] == 'ADMINISTRATOR_RESPONSE' and answer['digest'] == server['write']['wireHash']
            and digest(answer['digest']) and server['write']['connectionId'] != sc['connectionId']
            and server['write']['correlationId'] == query and server['write']['messageId'] == reply
            and server['write']['version'] == 2 and server['write']['operationId'] == op
            and reread['metrics']['policy']['inbound']['version'] == 2
            and timestamp(failed['at']) < timestamp(reread['metrics']['connection']['admittedAt'])
            <= timestamp(received['received_at']) <= timestamp(server['write']['beforeWrite'])
            <= timestamp(answer['received_at']) <= timestamp(reread['at'])
            and check_exchange('administrator', reread, server, docs) == 2,
            'unverified reconciliation query after interrupted response')
    matches = [r for r in reconciliations if r['operation_id'] == op and r['status'] == 'MATCHED']
    require(len(matches) == 1 and matches[0]['administrator_response_id'] == reply and matches[0]['differences'] == []
            and timestamp(answer['received_at']) <= timestamp(matches[0]['checked_at']) <= timestamp(reread['at']),
            'unbound terminal reconciliation snapshot')
    register_id = None
    if existing:
        register_id = confirmed_snapshot(registration, op, receipts[req], endpoints, servers, receipts, returns, matches[0], docs, delivery_stops or {})
    return dict(link='administrator', source='platform-reconciliation', registrationRequestId=register_id, operationId=op, action=event['action'],
                requestId=req, requestHash=receipt['digest'], candidateResponseId=candidate, candidateStatus=receipt['status'],
                candidateCode=receipt['fault_code'], candidateSigned=bool(signed), encryptedResponseBytes=0,
                clientAckBeyondReceiverRead=ack_delta, clientConnectionId=cc['connectionId'],
                connectionId=sc['connectionId'], stoppedAt=event['stoppedAt'],
                recoveryRequestId=query, recoveryResponseId=reply, recoveryResponseHash=answer['digest'])


def confirmed_snapshot(registration, op, query_receipt, endpoints, servers, receipts, returns, matched, docs, delivery_stops):
    from hashlib import sha256
    import json
    from financial_trace import check_exchange, digest, require, timestamp
    attempts, inbox, snapshots = registration
    history = [r for r in attempts if r['operation_id'] == op and r['action'] == 'REGISTER_OPERATION']
    require(len(history) == 1, 'original SOAP lookup lacks unique registration')
    row = history[0]
    req, reply = row['request_id'], row['response_id']
    intent = [r for r in inbox if r['operation_id'] == op]
    snapshot = [r for r in snapshots if r['operation_id'] == op]
    # The receiver serializes registration and lookup under the same operation lock. Its durable
    # QUERY result 200 requires an existing snapshot; received_at is transaction start, not commit time.
    require(digest(row['request_hash']) and digest(row['business_digest'])
            and row['request_hash'] == receipts[req]['digest'] and receipts[req]['status'] == 200
            and timestamp(receipts[req]['received_at']) <= timestamp(query_receipt['received_at'])
            and len(intent) == len(snapshot) == 1 and intent[0]['digest'] == row['business_digest']
            and snapshot[0]['snapshot'] == matched['administrator_snapshot'] and snapshot[0]['snapshot']['state'] == 'SETTLED',
            'original SOAP result not bound to committed registration and terminal snapshot')
    if row['outcome'] == 'RETRY':
        stop = delivery_stops.get(req, {})
        require(stop.get('operationId') == op and stop.get('action') == 'REGISTER_OPERATION'
                and stop.get('requestHash') == row['request_hash'] and reply is None,
                'registration without response lacks independently verified v2 recovery')
    else:
        client, server = endpoints[req], servers[req]
        require(row['outcome'] == client['result'] == 'CONFIRMED' and row['code'] is None
                and client['service'] == 'platform-administrator' and client['action'] == 'REGISTER_OPERATION'
                and client['operationId'] == server['operationId'] == op and client['attemptId'] == row['id']
                and client['messageId'] == reply and row['correlation_id'] == client['correlationId'] == req
                and client['requestWrite']['wireHash'] == row['request_hash']
                and digest(row['response_hash']) and row['response_hash'] == returns[reply]['digest'] == server['write']['wireHash']
                and server['status'] == 200 and server['code'] is None and returns[reply]['kind'] == 'ADMINISTRATOR_RESPONSE'
                and returns[reply]['operation_id'] == op and returns[reply]['correlation'] == req
                and check_exchange('administrator', client, server, docs) == 1,
                'original SOAP registration response not verified')
    snap = snapshot[0]['snapshot']
    # This SOAP snapshot contains ASCII schema keys, a boleta and string values only.
    # Within this domain Python's compact sorted UTF-8 JSON equals the receiver's JCS digest input.
    require(all(isinstance(k, str) and k.isascii() and (isinstance(v, str) or k == 'boleta') for k,v in snap.items())
            and isinstance(snap.get('boleta'), dict) and all(k.isascii() and isinstance(v,str) for k,v in snap['boleta'].items())
            and sha256(json.dumps(snap, ensure_ascii=False, sort_keys=True, separators=(',',':')).encode()).hexdigest()
                == row['business_digest'], 'registered snapshot hash differs from immutable intent')
    return req
