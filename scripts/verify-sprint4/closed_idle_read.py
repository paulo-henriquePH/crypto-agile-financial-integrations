"""Offline classification of an EOF while reading a new request on a closed, previously used descriptor."""
from ipaddress import ip_address
from uuid import UUID

from financial_trace import require, timestamp


def closed_idle_read(event, link, peer_events, clients, servers, endpoints, receipts, returns, activation):
    d = event['readDiagnostic']
    conn = d['connectionId']
    b, a, obs = d['beforeRead'], d['afterRead'], d['observed']
    detail = event['detail']
    require(link == event['service'] == 'custodian' and event['event'] == 'exchange_failed'
            and event['errorType'] == 'TLSFailure'
            and detail == dict(stage='read', **{'return': 0}, sslError=1, reason='unexpected eof while reading',
                               verifyCode=0, verifyReason='ok')
            and [f[:2] for f in event['frames']][-6:] == [
                ['matrix_peer.py','observed_handle'], ['serve.py','handle'], ['transport.py','receive'],
                ['runtime.py','receive'], ['transport.py','receive'], ['transport.py','io']],
            'unrelated error on previously used socket')
    require(d['socketStatus'] == 'locally-closed' and d['policyDrain'] is None
            and conn == str(UUID(conn)) and d['connectionPolicy'] == 1
            and d['framing'] == dict(headersParsed=False, bodyRead=0, contentLength=None)
            and (b['states'], a['states']) == (['DONE','DONE'], ['IDLE','IDLE'])
            and type(b['descriptor']) is int and b['descriptor'] >= 0 and a['descriptor'] == -1
            and (event['peerHost'],event['peerPort']) == (b['peerHost'],b['peerPort'])
            and str(ip_address(b['localHost'])) == b['localHost'] and str(ip_address(b['peerHost'])) == b['peerHost']
            and all(s['active'] is None and s['httpEOF'] is False and s['bufferedTls'] is False
                    and s['pendingTlsBytes'] == s['pendingHttpBytes'] == 0 for s in (b,a))
            and 0 < b['monotonic'] <= a['monotonic'] < min(b['deadlineMonotonic'], a['deadlineMonotonic'])
            and timestamp(b['at']) < activation <= timestamp(a['at']) <= timestamp(event['at']),
            'inconclusive idle EOF state or activation interval')
    require(obs['verifyCode'] == 0 and obs['verifiedChainLength'] == 2 and obs['peerDnsSan'] == 'platform.cafi.test'
            and obs['protocol'] == 'TLSv1.3' and obs['ciphersuite'] == 'TLS_AES_256_GCM_SHA384'
            and obs['sessionReused'] is obs['sessionHasTicket'] is obs['sessionResumable'] is False
            and obs['earlyDataStatus'] == 'SSL_EARLY_DATA_NOT_SENT', 'idle EOF lacks verified peer')
    dispositions = [e for e in peer_events if e.get('event') not in (None, 'response-written')
                    and (e.get('connectionId') == conn or (e.get('readDiagnostic') or {}).get('connectionId') == conn)]
    require(len(dispositions) == 1 and dispositions[0] is event, 'idle EOF duplicates or conflicts with another disposition')
    session = [s for s in servers if s['metrics']['connection']['connectionId'] == conn]
    require(session, 'idle EOF lacks completed exchanges')
    session.sort(key=lambda s: timestamp(s['metrics']['connection']['admittedAt']))
    last = session[-1]
    req, reply, op = last['correlationId'], last['messageId'], last['operationId']
    client = endpoints[req]
    cm, sm = client['metrics'], last['metrics']
    cc, sc = cm['connection'], sm['connection']
    require((cc['role'], sc['role']) == ('client','server') and cc['regime'] == sc['regime'] == 'persistent'
            and cc['connectionId'] == str(UUID(cc['connectionId'])) and cc['connectionId'] != conn
            and (b['localPort'],b['peerPort']) == (sc['localPort'], sc['peerPort']) == (cc['peerPort'],cc['localPort'])
            and sc['admittedAt'] == b['lastAdmittedAt'] == a['lastAdmittedAt']
            and cc['admittedPolicyVersion'] == sc['admittedPolicyVersion'] == 1
            and all(obs[k] == sm['observed'][k] for k in ('protocol','ciphersuite','group','peerDnsSan'))
            and timestamp(sc['admittedAt']) <= timestamp(last['write']['beforeWrite'])
            <= timestamp(last['write']['afterWrite']) <= timestamp(last['at']) <= timestamp(b['at']),
            'idle EOF does not follow last authenticated completed admission')
    # All attempts on the client connection must be complete and belong to this receiver's history.
    # Receipts, response writes and bilateral message signatures are checked by the normal exchange gate.
    current = [r for r in clients if ((r.get('metrics') or {}).get('connection') or {}).get('connectionId') == cc['connectionId']]
    require(len(current) == len(session) and all(r.get('messageId') for r in current)
            and {(r['correlationId'],r['messageId']) for r in current}
            == {(s['correlationId'],s['messageId']) for s in session}
            and not any((r.get('policyStop') or {}).get('connectionId') == cc['connectionId'] for r in clients),
            'unresolved or mispaired client attempts on closed idle socket')
    require(client['action'] == last['action'] and client['messageId'] == reply and client['operationId'] == op
            and client['requestWrite']['connectionId'] == cc['connectionId'] and client['requestWrite']['messageId'] == req
            and client['requestWrite']['wireHash'] == receipts[req]['digest'] and receipts[req]['operation_id'] == op
            and returns[reply]['kind'] == 'CUSTODY_RESPONSE' and returns[reply]['operation_id'] == op
            and returns[reply]['correlation'] == req and returns[reply]['digest'] == last['write']['wireHash']
            and timestamp(last['write']['beforeWrite']) <= timestamp(returns[reply]['received_at']) <= timestamp(client['at'])
            and cm['sizes']['http.bodySent'] == sm['sizes']['http.bodyReceived'] == [last['requestBytes']]
            and cm['sizes']['http.bodyReceived'] == sm['sizes']['http.bodySent'] == [last['responseBytes']],
            'idle EOF lacks durable bilateral final exchange')
    start, final = sm['tls']['start'], sm['tls']['final']
    require(cm['tls']['start']['bytesWritten'] == start['bytesRead']
            and cm['tls']['start']['bytesRead'] == start['bytesWritten']
            and 0 < start['bytesRead'] < final['bytesRead'] == b['encryptedInput'] == a['encryptedInput']
            and 0 < start['bytesWritten'] < final['bytesWritten'] == b['encryptedOutput']
            and final['tcpInfo'] == 'kernel' and final['tcpBytesAcked'] == final['bytesWritten']
            and final['tcpBytesReceived'] == final['bytesRead']
            and a['encryptedOutput'] - b['encryptedOutput'] == 24,
            'unaccounted TLS bytes on closed idle read')
    # BIO counts encrypted bytes, including protocol output. The recorded call is still inside SSL_read_ex,
    # before parsing new headers. Neither the 24 bytes nor the descriptor state identifies the closing party.
    return dict(link=link, connectionId=conn, clientConnectionId=cc['connectionId'], lastRequestId=req,
                lastResponseId=reply, completedExchanges=len(session), observedAt=event['at'],
                encryptedInputDelta=a['encryptedInput']-b['encryptedInput'],
                encryptedOutputDelta=a['encryptedOutput']-b['encryptedOutput'])
