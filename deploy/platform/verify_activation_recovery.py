"""S4-07: withhold a committed response across A and recover through a v2 query."""

import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path
from secrets import token_hex
import subprocess
import tempfile
from time import sleep
from uuid import UUID

from verify_administrator import FINANCIAL, Flow, ROOT, db

VOLUMES = {
    'platform': ('manager_identity', 'platform_identity'),
    'custodian': ('custody_identity', 'custodian_identity'),
    'administrator': ('platform_soap_identity', 'administrator_identity'),
}
IMAGE = 'cafi-platform:s4-live'


class Gate(Flow):
    files = (
        *Flow.files,
        'deploy/platform/reconciliation.compose.yaml',
        'deploy/platform/live-policy.compose.yaml',
        'tests/platform/activation.compose.yaml',
    )
    tag = 's4-live'
    prefix = 's407'

    def lab(self, action, link, side, activation=None):
        project = db.project(self.project)
        volume = VOLUMES[link][side == 'server']
        args = [
            'docker',
            'run',
            '--rm',
            '--platform',
            'linux/amd64',
            '--network',
            project + '_default',
            '-v',
            f'{project}_{volume}:/identity' + ('' if action == 'bootstrap' else ':ro'),
            '-v',
            f'{self.token}:/token:ro',
            '-v',
            f'{ROOT}:/work:ro',
            '-w',
            '/work',
            '-e',
            'PYTHONPATH=/work',
            '-v',
            f'{project}_control_operator_key:/credentials/control_operator:ro',
        ]
        if action == 'bootstrap':
            args += ['-v', f'{project}_postgres_key:/credentials/postgres:ro']
        elif action == 'probe' and side == 'server':
            args += ['--network-alias', 'probe-' + link]
        args += [IMAGE, 'python', '-B', 'scripts/verify-sprint4/policy_lab.py', action, link, side]
        if activation:
            args.append(activation.isoformat())
        return args

    def activate(self, link):
        now = datetime.fromisoformat(self.sql('SELECT clock_timestamp()'))
        activation = now + timedelta(seconds=30)
        with subprocess.Popen(
            self.lab('probe', link, 'server', activation), stdout=subprocess.PIPE, text=True
        ) as server:
            assert server.stdout.readline().strip() == 'READY'
            subprocess.run(self.lab('probe', link, 'client', activation), check=True, timeout=38)
            print(server.communicate(timeout=12)[0].strip(), flush=True)
            assert server.returncode == 0
        sides = ('client',) if link == 'platform' else ('client', 'server')
        digests = set()
        for side in sides:
            database = link if side == 'server' else 'platform'
            observed = self.sql(
                f"""SELECT p.digest,count(*),p.state FROM control_policies p JOIN control_acks a
                    USING (integration_id,version,digest) WHERE integration_id='{link}' AND version=2
                    GROUP BY p.digest,p.state""",
                database,
            ).split('|')
            assert len(observed) == 3 and observed[1:] == ['4', 'PREPARED'], observed
            digests.add(observed[0])
        assert len(digests) == 1
        for side in sides:
            subprocess.run(self.lab('schedule', link, side), check=True, timeout=12)
        print(
            json.dumps(
                dict(
                    link=link,
                    activateAt=activation.isoformat(),
                    digest=digests.pop(),
                    preparedDatabases=len(sides),
                    acksPerDatabase=4,
                )
            ),
            flush=True,
        )
        return activation

    def in_flight(self, link, barrier=None):
        activation = self.activate(link)
        if barrier:
            self.compose('exec', '-T', link, 'touch', '/tmp/' + barrier)
        until = (activation - datetime.fromisoformat(self.sql('SELECT clock_timestamp()'))).total_seconds()
        assert until > 8, 'insufficient preparation lead time'
        sleep(until - 7)

    def loss(self, link):
        self.in_flight(link, 'drop-at-activation')
        service = 'worker' if link == 'custodian' else 'administrator-worker'
        lost = self.once('--exchange-timeout', '10', service=service, expected=(1,))
        assert lost[-1]['code'] == 'TIMEOUT', lost
        lines = self.compose('logs', '--no-log-prefix', link, capture=True).splitlines()
        (witness,) = [
            e
            for e in map(json.loads, lines)
            if e.get('event') == 'response-withheld' and e['operationId'] == self.operation
        ]
        print(json.dumps(witness), flush=True)
        self.compose('exec', '-T', link, 'rm', '/tmp/drop-at-activation')
        self.compose('restart', link)
        self.compose('up', '-d', '--wait', '--wait-timeout', '60', link)
        return witness

    def check_journal(self, link, action, query, witness):
        table = 'custody_attempts' if link == 'custodian' else 'administrator_attempts'
        rows = json.loads(
            self.sql(
                f"""SELECT jsonb_agg(to_jsonb(v) ORDER BY id) FROM (
            SELECT id,action,request_id,authority_id,outcome,binding,policy_version,
                   encode(sha256(request_wire),'hex') request_hash,response_id,response_binding,
                   response_policy_version,encode(sha256(response_wire),'hex') response_hash
            FROM {table} WHERE operation_id='{self.operation}') v"""
            )
        )
        write, read = rows
        assert [r['action'] for r in rows] == [action, query]
        assert write['request_id'] == witness['requestMessageId']
        assert (write['outcome'], write['binding'], write['policy_version'], write['response_id']) == (
            'RETRY',
            'v1',
            1,
            None,
        )
        assert (
            read['binding'],
            read['policy_version'],
            read['response_binding'],
            read['response_policy_version'],
        ) == ('v2', 2, 'v2', 2)
        assert read['outcome'] in ('PROJECTED', 'CONFIRMED') and read['response_id']
        assert all(r['authority_id'] is None for r in rows) and len({r['request_id'] for r in rows}) == 2
        for r in rows:
            assert (
                self.sql(
                    f"SELECT encode(digest,'hex') FROM message_receipts WHERE message_id='{UUID(r['request_id'])}'",
                    link,
                )
                == r['request_hash']
            )
        assert (
            self.sql(
                f"SELECT encode(digest,'hex') FROM message_receipts WHERE message_id='{UUID(read['response_id'])}'"
            )
            == read['response_hash']
        )
        print(json.dumps(dict(operationId=self.operation, link=link, attempts=rows)), flush=True)

    def delayed_exchange(self, link, *args):
        service = {'platform': 'manager', 'custodian': 'worker', 'administrator': 'administrator-worker'}[link]
        raw = self.compose('run', '--rm', '-T', '--no-deps', '--entrypoint', 'python', service,
                           '-m', 'tests.platform.activation_peer', 'delayed-client', link, *args, capture=True)
        *rows, witness = map(json.loads, raw.splitlines())
        assert witness['event'] == 'delayed-read'
        return rows, witness

    def check_delayed(self, link, client_metrics, server, witness):
        client_connection = client_metrics['connection']
        server_connection = server['metrics']['connection']
        assert client_connection['connectionId'] == witness['connectionId']
        assert (client_connection['localPort'], client_connection['peerPort']) == (
            server_connection['peerPort'], server_connection['localPort'])
        admitted, sent, activation, start, received, finished, until = map(datetime.fromisoformat, (
            server_connection['admittedAt'], server['at'], witness['activateAt'], witness['readStartedAt'],
            witness['receivedAt'], witness['verifiedBefore'], witness['previousUntil']))
        assert admitted <= sent < activation <= start <= received <= finished < until
        assert witness['remainingSeconds'] > 0 and client_metrics['mechanisms']['verified']
        print(json.dumps(dict(link=link, operationId=server['operationId'], requestMessageId=server['correlationId'],
                              responseMessageId=server['messageId'], sentBefore=server['at'], **witness)), flush=True)

    def verify_link(self, link, client, versions=(2, 2), delay=None):
        lines = self.compose('logs', '--no-log-prefix', link, capture=True).splitlines()
        (server,) = [row for row in map(json.loads, lines) if row.get('messageId') == client['messageId']]
        assert server['correlationId'] == client['correlationId']
        if delay:
            self.check_delayed(link, client['metrics'], server, delay)
        for end, pair in ((client, versions), (server, versions[::-1])):
            record = end['metrics']
            assert record['connection']['admittedPolicyVersion'] == versions[0]
            assert record['observed']['protocol'] == 'TLSv1.3'
            assert record['observed']['group'].upper() == 'X25519'
            assert set(record['policy']) == {'inbound', 'outbound'}
            assert tuple(record['policy'][d]['version'] for d in ('outbound', 'inbound')) == pair
            assert all(record['mechanisms'][k] for k in ('signed', 'verified'))
            print(
                json.dumps(
                    dict(
                        link=link,
                        operationId=self.operation,
                        requestMessageId=client['correlationId'],
                        connection=record['connection'],
                        observed=record['observed'],
                        policies=record['policy'],
                        mechanisms=record['mechanisms'],
                    )
                ),
                flush=True,
            )

    def manager_exchange(self, versions, *args, delayed=False):
        if delayed:
            (result, measured), delay = self.delayed_exchange('platform', *args)
        else:
            lines = self.compose('run', '--rm', '-T', 'manager', 'python', '-m',
                                 'tests.platform.activation_manager', *args, capture=True).splitlines()
            result, measured = map(json.loads, lines)
        assert (
            measured['observed']['protocol'] == 'TLSv1.3'
            and measured['observed']['group'].upper() == 'X25519'
        )
        assert measured['connection']['admittedPolicyVersion'] == versions[0]
        assert tuple(measured['policy'][d]['version'] for d in ('outbound', 'inbound')) == versions
        servers = [
            json.loads(line)
            for line in self.compose('logs', '--no-log-prefix', 'platform', capture=True).splitlines()
        ]
        (server,) = [
            event
            for event in servers
            if event.get('operationId') == result['operationId']
            and event.get('action') == ('CREATE_OPERATION' if args[0] == 'create' else 'QUERY_OPERATION')
            and event['metrics']['connection']['peerPort'] == measured['connection']['localPort']
        ]
        witness = server['metrics']
        assert (
            witness['observed']['protocol'] == 'TLSv1.3' and witness['observed']['group'].upper() == 'X25519'
        )
        assert witness['connection']['admittedPolicyVersion'] == versions[0]
        assert tuple(witness['policy'][d]['version'] for d in ('inbound', 'outbound')) == versions
        if delayed:
            self.check_delayed('platform', measured, server, delay)
        print(
            json.dumps(
                dict(
                    link='platform',
                    operationId=result['operationId'],
                    versions=versions,
                    client=measured['observed'],
                    server=witness['observed'],
                    requestMessageId=server['correlationId'],
                    responseMessageId=server['messageId'],
                )
            ),
            flush=True,
        )
        return result

    def persistent_queries(self, activation):
        raw = self.compose(
            'run',
            '--rm',
            '-T',
            'manager',
            'python',
            '-m',
            'tests.platform.activation_manager',
            'reuse',
            self.operation,
            activation.isoformat(),
            capture=True,
        )
        responses = list(map(json.loads, raw.splitlines()))
        assert len(responses) == 6 and all(r['operationId'] == self.operation for r in responses[::2])
        samples = responses[1::2]
        assert [m['connection']['admittedPolicyVersion'] for m in samples] == [1, 1, 2]
        assert [m['timings'].get('tls.handshake', {}).get('count', 0) for m in samples] == [1, 0, 1]
        first, second, third = [m['connection']['connectionId'] for m in samples]
        assert first == second and first != third
        assert all(m['connection']['regime'] == 'persistent' for m in samples)
        print(json.dumps(dict(link='platform', persistent=[m['connection'] for m in samples])), flush=True)

    def exercise(self, crossing, persistent, delayed=False):
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'db')
        db.migrate(self.project)
        self.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
        self.runner('init', 'acceptance')
        for init, link in zip(('manager-identity-init', 'identity', 'administrator-identity-init'), VOLUMES):
            self.compose('run', '--rm', '-T', init)
            for side in ('client', 'server'):
                subprocess.run(self.lab('bootstrap', link, side), check=True, timeout=30)
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'platform', 'custodian', 'administrator')
        if crossing or delayed:
            versions = (1, 1 if delayed else 2)
            barrier = None if delayed else 'return-after-activation'
            self.in_flight('platform', barrier)
            self.operation = str(UUID(self.manager_exchange(versions, 'create', delayed=delayed)['operationId']))
            for link, service in [('custodian', 'worker'), ('administrator', 'administrator-worker')]:
                self.in_flight(link, barrier)
                delay = None
                if delayed:
                    rows, delay = self.delayed_exchange(link, '--once')
                    result = rows[-1]
                else:
                    result = self.once(service=service, expected=(0,))[-1]
                assert result['result'] == ('RECEIVED' if link == 'custodian' else 'CONFIRMED')
                self.verify_link(link, result, versions, delay)
                table = 'custody_attempts' if link == 'custodian' else 'administrator_attempts'
                assert (
                    self.sql(
                        f"SELECT binding,policy_version,response_binding,response_policy_version "
                        f"FROM {table} WHERE operation_id='{self.operation}'"
                    )
                    == f'v1|1|v{versions[1]}|{versions[1]}'
                )
                if link == 'custodian':
                    self.remote_terminal()
                    assert self.worker()[-1]['result'] == 'PROJECTED'
            return self.effects()
        self.operation = str(UUID(self.manager_exchange((1, 1), 'create')['operationId']))
        activation = self.activate('platform')
        if persistent:
            self.persistent_queries(activation)
        witness = self.loss('custodian')
        self.remote_terminal()
        recovered = self.worker()[-1]
        assert recovered['result'] == 'PROJECTED'
        self.verify_link('custodian', recovered)
        self.check_journal('custodian', 'SUBMIT_INSTRUCTION', 'QUERY_INSTRUCTION', witness)
        manager = self.manager_exchange((2, 2), 'query', self.operation)
        assert (manager['state'], manager['operationId']) == ('SETTLED', self.operation)
        witness = self.loss('administrator')
        recovered = self.once(service='administrator-worker', expected=(0,))[-1]
        assert recovered['result'] == 'CONFIRMED'
        self.verify_link('administrator', recovered)
        self.check_journal('administrator', 'REGISTER_OPERATION', 'QUERY_ADMIN_RECORD', witness)
        self.effects()

    def effects(self):
        assert self.sql(FINANCIAL, 'custodian') == '51950.00|107|ASSET_CREDIT,CASH_DEBIT'
        for link in ('custodian', 'administrator'):
            assert self.sql('SELECT count(*) FROM inbox', link) == '1'
        assert self.sql('SELECT count(*) FROM operation_snapshots', 'administrator') == '1'
        assert self.once(service='reconciliation-worker', expected=(0,))[-1]['result'] == 'MATCHED'


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    parser = argparse.ArgumentParser(description=__doc__)
    timing = parser.add_mutually_exclusive_group()
    timing.add_argument('--crossing', action='store_true')
    timing.add_argument('--delayed', action='store_true', help='read a response emitted under v1 after activation')
    parser.add_argument('--persistent', action='store_true')
    args = parser.parse_args()
    gate = Gate('delayed' if args.delayed else 'crossing' if args.crossing else 'activation', False)
    gate.env['CAFI_CONNECTION_REGIME'] = 'persistent' if args.persistent else 'new'
    gate.env['CAFI_ADMINISTRATOR_IMAGE'] = 'cafi-administrator:s4-live'
    with tempfile.TemporaryDirectory(prefix='cafi-s407-', dir='/tmp') as tmp:
        gate.token = Path(tmp) / 'token'
        gate.token.write_text(token_hex(32))
        gate.token.chmod(0o600)
        print('scenario', gate.project, flush=True)
        try:
            gate.exercise(args.crossing, args.persistent, args.delayed)
        finally:
            gate.compose('--profile', 'tools', 'down', '--volumes')
    print('PASS S4-07', gate.name, '— one debit, one credit, one snapshot, reconciliation; 0 skips')


if __name__ == '__main__':
    main()
