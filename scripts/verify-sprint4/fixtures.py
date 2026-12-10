"""Synthetic controlled traces only. Never use as evidence of service behavior."""
import argparse
import json
from pathlib import Path
import sys

from continuity import identifier, reconcile, schedule


def trace(plan, fault=None):
    rows = []
    for n, op in enumerate(plan['operations']):
        oid = op['operationId']
        base = op['dueMs']
        attempt = identifier(plan['runId'], 'attempt', n)
        message = identifier(plan['runId'], 'message', n)
        common = dict(runId=plan['runId'], operationId=oid)

        def add(kind, at, **fields):
            rows.append(dict(common, kind=kind, at=at, **fields))

        if fault == 'missing-operation' and n == 4:
            continue
        add('offered', base, dueMs=base, lagMs=0, generatorMiss=False)
        add('sent', base + 2, attemptId=attempt, messageId=message)
        add('attempt', base + 2, attemptId=attempt, messageId=message,
            policyVersion='previous' if base + 3 < plan['activateMs'] else 'target')
        add('admitted', base + 3, attemptId=attempt, messageId=message,
            connectionId=identifier(plan['runId'], 'connection', n),
            policyVersion='previous' if base + 3 < plan['activateMs'] else 'target',
            link=op['link'], direction='request', tlsClientGroup='X25519', tlsServerGroup='X25519')
        # Operation 3 remains in flight across activation; not proof of real drainage.
        completion = max(base + 5, plan['activateMs'] + 1) if n == 3 else base + 5
        if fault != 'response-lost' or n != 3:
            add('receipt', completion, attemptId=attempt, messageId=message,
                requestMessageId=message, result='SETTLED')
        if fault != 'restart-before-confirmation' or n != 3:
            add('debit', completion, effectId=oid)
            add('credit', completion, effectId=oid)
            add('history', completion, sequence=1, state='SETTLED')
            add('snapshot', completion, state='SETTLED')
            add('reconciliation', completion, status='MATCHED')
        if fault == 'duplicate-effect' and n == 4:
            add('debit', completion + 1, effectId=oid)
        if fault == 'missing-witness' and n == 4:
            for row in rows:
                if row['operationId'] == oid and row['kind'] == 'admitted':
                    del row['tlsServerGroup']
                    break
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=True)
    parser.add_argument('--fixture', type=Path, default=Path(__file__).parent / 'fixtures/scenarios.json')
    args = parser.parse_args()
    spec = json.loads(args.fixture.read_text(encoding='utf-8'))
    if spec.get('schema') != 'cafi-s4-05-fixtures/1' or args.case not in spec['cases']:
        parser.error('invalid fixture or case')
    plan = schedule(spec['runId'], spec['count'], spec['intervalMs'], spec['activateMs'], spec['drainMs'])
    result = reconcile(plan, trace(plan, spec['cases'][args.case]['fault']))
    print(json.dumps(dict(case=args.case, expectedExit=spec['cases'][args.case]['expectedExit'],
                          **result), sort_keys=True, indent=2))
    return int(result['result'] == 'FAILED')


if __name__ == '__main__':
    sys.exit(main())
