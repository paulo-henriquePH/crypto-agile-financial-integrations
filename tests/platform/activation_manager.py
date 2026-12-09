"""Record the manager's observed mTLS and message evidence for one synthetic operation."""

import json
import sys

from c1 import metrics
from services.platform import client


def main():
    if sys.argv[1] == 'reuse':
        from datetime import UTC, datetime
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
        from c1.transport import send_request, receive_response
        from services.platform.messages import CREDENTIAL, SECRET, boundary, envelope
        from tests.platform.exchanges import B, SCOPE

        out = boundary(False)
        payload = {
            **B,
            'clientOrderId': 'S4-RECOVERY',
            'tradeDate': '2026-11-20',
            'settlementDate': '2026-11-23',
        }
        route = out.route('CREATE_OPERATION', None)
        with client_session(CREDENTIAL, 'manager', 'platform.cafi.test', 4, 10) as session:
            request = send_request(
                session,
                out,
                route,
                envelope(out.policy, 'CREATE_OPERATION', payload),
                SECRET,
                lookup=lambda _: SCOPE,
            )
            status, message = receive_response(session, lambda admission, wire: boundary(True, admission=admission, received=wire), route, request)
        op, payload = message['protected']['operationId'], message['payload']
        assert status == 201 and payload['state'] == 'VALIDATED'
        print(json.dumps(dict(operationId=op, status=status)))
    else:
        assert client.main() == 0
    print(json.dumps(metrics.take()))


if __name__ == '__main__':
    main()
