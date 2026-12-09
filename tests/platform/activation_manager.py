"""Record the manager's observed mTLS and message evidence for one synthetic operation."""

import json
import sys
from datetime import UTC, datetime
from contextlib import contextmanager

from c1 import metrics
from services.platform import client


def main():
    if sys.argv[1] == 'reuse':
        from time import sleep

        _, _, operation, at = sys.argv
        activate = datetime.fromisoformat(at)
        sleep(max(0, (activate - datetime.now(UTC)).total_seconds() - 6))
        sys.argv[1:] = ['query', operation]
        for index in range(3):
            if index == 2:
                sleep(max(0, (activate - datetime.now(UTC)).total_seconds() + 0.5))
            assert client.main() == 0
            print(json.dumps(metrics.take()))
        return
    if sys.argv[1] == 'create':
        from c1.financial_transport import client_session
        from c1.security import EmissionPolicyChanged
        from c1.transport import AdmissionRefused
        from tests.platform.setup_refusal import manager_session
        from unittest.mock import patch
        from services.platform.messages import CREDENTIAL

        payload = {
            **json.loads((client.ROOT / 'fixtures/boletas/valid.json').read_bytes()),
            'clientOrderId': 'S4-RECOVERY',
            'tradeDate': '2026-11-20',
            'settlementDate': '2026-11-23',
        }
        if len(sys.argv) > 2:
            if len(sys.argv) > 4 or (len(sys.argv) == 4 and sys.argv[3] != '2026-11-24'):
                raise ValueError('unexpected matrix settlement date')
            payload.update(clientOrderId=sys.argv[2], quantity='1', grossAmount='980.50')
            if len(sys.argv) == 4:
                payload['settlementDate'] = sys.argv[3]
        stops = []

        @contextmanager
        def open_attempt(out, mid, fresh):
            setup_stops = []
            allow_stop = len(sys.argv) > 2 and not stops and not fresh
            def factory(*args):
                return client_session(*args, fresh=fresh)
            try:
                with manager_session(factory, CREDENTIAL, setup_stops) as session:
                    with patch.object(session.link, 'send', wraps=session.link.send) as writer:
                        local, peer = session.link.sock.getsockname(), session.link.sock.getpeername()
                        try:
                            yield session
                        except EmissionPolicyChanged as exc:
                            if not allow_stop or writer.called or session.link.last_admission:
                                raise
                            stops.append(dict(clientOrderId=payload['clientOrderId'], reason='EMISSION_POLICY_CHANGED',
                                              at=datetime.now(UTC).isoformat(), connectionId=session.link.connection_id,
                                              localHost=local[0], localPort=local[1], peerHost=peer[0], peerPort=peer[1],
                                              wireBytes=0, admitted=False, tls=session.observation, messageId=mid))
                            raise client.UnsentDuringActivation() from exc
                        writer.assert_called_once()
            except AdmissionRefused as exc:
                if not allow_stop or len(setup_stops) != 1:
                    raise
                stops.append(dict(**setup_stops[0], clientOrderId=payload['clientOrderId'], messageId=mid))
                raise client.UnsentDuringActivation() from exc

        reply = client.create_operation(payload, sessions=open_attempt)
        p = reply.content['protected']
        assert reply.status in ((200, 201) if reply.recovered_creates else (201,))
        assert reply.content['payload']['state'] == 'VALIDATED' and reply.content['payload']['boleta'] == payload
        print(json.dumps(dict(operationId=p['operationId'], clientOrderId=payload['clientOrderId'], status=reply.status,
                              action=reply.request.action, correlationId=reply.request.message, messageId=p['messageId'],
                              requestHash=reply.request_hash, responseHash=reply.response_hash,
                              businessDigest=reply.request.create_digest.hex(), recoveredCreates=reply.recovered_creates,
                              preWriteStops=stops)))
    else:
        assert client.main() == 0
    print(json.dumps(metrics.take()))


if __name__ == '__main__':
    main()
