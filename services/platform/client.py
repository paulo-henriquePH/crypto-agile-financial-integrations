"""Synthetic manager CLI, using the same verified exchange as the integration tests."""
import argparse
import json

from c1.runtime import ROOT
from c1.financial_transport import client_session
from c1.transport import receive_response, send_request
from .messages import CREDENTIAL, SECRET, boundary, envelope


def main():
    p = argparse.ArgumentParser()
    commands = p.add_subparsers(dest='command', required=True)
    commands.add_parser('create').add_argument('client_order_id')
    commands.add_parser('query').add_argument('operation_id')
    args = p.parse_args()
    out = boundary(False)
    if args.command == 'create':
        action, op = 'CREATE_OPERATION', None
        payload = json.loads((ROOT / 'fixtures/boletas/valid.json').read_bytes())
        payload['clientOrderId'] = args.client_order_id
    else:
        op = args.operation_id
        action, payload = 'QUERY_OPERATION', {}
    route = out.route(action, op)
    with client_session(CREDENTIAL, 'manager', 'platform.cafi.test', 5, 10) as session:
        # This CLI only accepts results belonging to its one configured laboratory portfolio.
        if getattr(session.link, 'connection_version', out.policy.version) != out.policy.version:
            raise ValueError('activation during request preparation')
        ctx = send_request(session, out, route, envelope(out.policy, action, payload, op), SECRET,
                           lookup=lambda _: ('GESTORA-ALFA', 'FUNDO-ALFA'))
        status, message = receive_response(session, lambda admission, wire: boundary(True, admission=admission, received=wire), route, ctx)
        print(json.dumps(dict(status=status, operationId=message['protected'].get('operationId'),
                              state=message['payload'].get('state'), code=message['payload'].get('code'))))
        return int(status >= 400)


if __name__ == '__main__':
    raise SystemExit(main())
