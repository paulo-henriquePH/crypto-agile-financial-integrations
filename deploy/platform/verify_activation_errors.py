"""S4-08: pre-activation queries on three links receive authenticated v2 errors."""
import argparse
from datetime import datetime
import json
from pathlib import Path
from secrets import token_hex
import subprocess
import tempfile
from uuid import UUID, uuid4

from verify_activation_recovery import FINANCIAL, Gate, ROOT, VOLUMES, db


class Errors(Gate):
    prefix = 's408'

    def state(self):
        tables = {'platform': ('operations', 'operation_events', 'outbox', 'custody_attempts',
                               'administrator_attempts', 'delivery_absence_proofs', 'reconciliation_results'),
                  'custodian': ('inbox', 'instruction_events', 'settlement_entries'),
                  'administrator': ('inbox', 'operation_snapshots')}
        counts = {link: self.sql('SELECT ' + ','.join(f'(SELECT count(*) FROM {name})' for name in names), link)
                  for link, names in tables.items()}
        assert all(set(values.split('|')) == {'0'} for values in counts.values()), counts
        return dict(counts=counts, balances=self.sql(FINANCIAL, 'custodian'))

    def check(self, link, service):
        self.in_flight(link, 'error-after-activation')
        raw = self.compose('run', '--rm', '-T', '--no-deps', '--entrypoint', 'python', service, '-B', '-m',
                           'tests.platform.activation_error', link, self.operation, capture=True)
        client = json.loads(raw)
        self.verify_link(link, client, (1, 2))
        request = UUID(client['correlationId'])
        logs = [json.loads(line) for line in self.compose('logs', '--no-log-prefix', link, capture=True).splitlines()]
        witness, = [e for e in logs if e.get('event') == 'crossing-error' and e['requestMessageId'] == str(request)]
        sent, = [e for e in logs if e.get('event') == 'sent-error' and e['requestMessageId'] == str(request)]
        server, = [e for e in logs if e.get('messageId') == client['messageId']]
        assert server['operationId'] == client['operationId'] == witness['operationId'] == self.operation
        assert server['action'] == client['action'] and server['code'] == client['code'] == 'NOT_FOUND'
        assert server['status'] == client['status'] == (400 if link == 'administrator' else 404)
        assert sent['responseHash'] == client['responseHash']
        assert self.sql(f"SELECT encode(digest,'hex') FROM message_receipts WHERE message_id='{request}'", link) == client['requestHash']
        m, peer = client['metrics'], server['metrics']
        local, remote = m['connection'], peer['connection']
        assert (local['peerPort'], local['localPort']) == (remote['localPort'], remote['peerPort'])
        assert remote['admittedAt'] == witness['admittedAt']
        admitted, decided, activated, issued, verified = map(datetime.fromisoformat, (
            remote['admittedAt'], witness['decisionBefore'], witness['activateAt'], client['issuedAt'], client['verifiedAt']))
        assert admitted <= decided < activated <= issued <= verified
        assert datetime.fromisoformat(local['admittedAt']) < activated
        assert datetime.fromisoformat(server['at']) >= issued
        binding = 'wsse' if link == 'administrator' else 'jws'
        assert m['policy']['outbound']['wireFormat'] == peer['policy']['inbound']['wireFormat'] == 'legacy'
        assert m['policy']['inbound']['wireFormat'] == peer['policy']['outbound']['wireFormat'] == binding
        for direction, opposite in (('signed', 'verified'), ('verified', 'signed')):
            assert m['mechanisms'][direction] == peer['mechanisms'][opposite]
        return dict(link=link, witness=witness, client=client, server=server, sent=sent)

    def run(self, cases):
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'db')
        db.migrate(self.project)
        self.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
        self.runner('init', 'acceptance')
        for init, link in zip(('manager-identity-init', 'identity', 'administrator-identity-init'), VOLUMES):
            self.compose('run', '--rm', '-T', init)
            for side in ('client', 'server'):
                subprocess.run(self.lab('bootstrap', link, side), check=True, timeout=30)
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'platform', 'custodian', 'administrator')
        self.operation = str(uuid4())
        before = self.state()
        for link, service in (('platform', 'manager'), ('custodian', 'worker'), ('administrator', 'administrator-worker')):
            result = self.check(link, service)
            after = self.state()
            assert after == before
            cases.append(dict(**result, before=before, after=after))


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path, help='new JSON file for sanitized observations')
    args = parser.parse_args()
    gate = Errors('errors', False)
    gate.env.update(CAFI_CONNECTION_REGIME='new', CAFI_ADMINISTRATOR_IMAGE='cafi-administrator:s4-live')
    report = dict(project=gate.project, status='FAILED', cases=[])
    with args.report.open('x', encoding='utf-8') as artifact, tempfile.TemporaryDirectory(prefix='cafi-s408-', dir='/tmp') as tmp:
        gate.token = Path(tmp) / 'token'
        gate.token.write_text(token_hex(32))
        gate.token.chmod(0o600)
        # Make the two test helpers visible even when the financial images predate this gate.
        base = ROOT / 'tests/platform'
        peers = ('platform', 'custodian', 'administrator')
        jobs = ('manager', 'worker', 'administrator-worker')
        overlay = Path(tmp) / 'helpers.json'
        overlay.write_text(json.dumps(dict(services={
            service: dict(volumes=[f'{base / name}:/repo/tests/platform/{name}:ro'])
            for services, name in ((peers, 'activation_peer.py'), (jobs, 'activation_error.py')) for service in services
        })))
        gate.composed += ['-f', str(overlay)]
        print('scenario', gate.project, flush=True)
        try:
            try:
                gate.run(report['cases'])
            finally:
                gate.compose('--profile', 'tools', 'down', '--volumes')
            report['status'] = 'PASS'
        finally:
            json.dump(report, artifact, indent=2)
            artifact.write('\n')
    print('PASS S4-08 three authenticated crossing errors, zero business effects; 0 skips')
