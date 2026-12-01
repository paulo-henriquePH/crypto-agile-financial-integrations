"""Controlled v1/v2 exchange through the real listeners/workers and PostgreSQL."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'deploy/platform')]
from verify_reconciliation import EFFECTIVE, FINANCIAL, Flow

CASES = {
    'v1-classic': ('legacy', 'legacy', 'ECDSA'),
    'v2-classic': ('jws-es256', 'wsse-es256', 'ECDSA'),
    'v2-ml65': ('jws-ml65', 'wsse-es256', 'ML_DSA'),
    'v2-dual': ('jws-dual', 'wsse-es256', 'DUAL'),
}
TLS = ('TLSv1.3', 'X25519', 'TLS_AES_256_GCM_SHA384')


def run(*args, capture=False):
    return subprocess.run(args, check=True, cwd=ROOT, capture_output=capture, text=True,
                          encoding='utf-8', timeout=180).stdout


def inputs_digest():
    roots = ('c1/', 'services/', 'contracts/', 'deploy/', 'fixtures/', 'spikes/', 'tests/', 'scripts/verify-migration/')
    tracked = run('git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z', capture=True)
    paths = sorted(path for path in set(tracked.split('\0')) if path.startswith(roots))
    return sha256(''.join(f'{path} {sha256((ROOT / path).read_bytes()).hexdigest()}\n'
                          for path in paths).encode()).hexdigest()


class Migration(Flow):
    prefix, tag = 'sigref', 'migration'
    files = (*Flow.files, 'scripts/verify-migration/compose.yaml')

    def __init__(self, name):
        super().__init__(name)
        rest, soap, self.profile = CASES[name]
        self.env.update(CAFI_REST_PROFILE=rest, CAFI_SOAP_PROFILE=soap,
                        CAFI_ADMINISTRATOR_IMAGE='cafi-administrator:migration')
        self.standard = rest != 'legacy'

    def peer(self, service, *args):
        return json.loads(self.compose('run', '--rm', '-T', '--no-deps', service, 'python', '/repo/peer.py',
                                       *args, capture=True))

    def manager(self, mode, _):
        assert mode == 'create'
        self.rejected = {}
        if self.standard:
            assert self.sql('SELECT count(*) FROM operations') == '0'
            self.rejected['rest'] = self.peer('manager', 'manager', 'negative')
            # Includes no inbox/receipt/cache result, not merely a negative HTTP response.
            assert self.sql('SELECT (SELECT count(*) FROM operations), (SELECT count(*) FROM outbox), '
                            '(SELECT count(*) FROM message_receipts)') == '0|0|0'
        result = self.peer('manager', 'manager', 'create')
        assert result['state'] == 'VALIDATED'
        return result['operationId']

    def progress(self):
        if self.standard:
            replay = self.peer('manager', 'manager', 'replay')
            assert (replay['operationId'], replay['state']) == (self.operation, 'VALIDATED')
            assert self.sql('SELECT (SELECT count(*) FROM operations), (SELECT count(*) FROM outbox)') == '1|1'
            self.rejected['soap'] = self.peer('administrator-client', 'soap', 'negative')
            assert self.sql('SELECT (SELECT count(*) FROM operation_snapshots), '
                            '(SELECT count(*) FROM inbox), (SELECT count(*) FROM message_receipts)',
                            'administrator') == '0|0|0'
            assert self.peer('client', 'custody', 'absent') == dict(status=404, result='NOT_FOUND')
        accepted = self.worker()[-1]
        assert (accepted['result'], accepted['status']) == ('RECEIVED', 202)
        self.runner('step', transitions=1)
        self.runner('step', transitions=1)
        self.runner('advance', EFFECTIVE, day=EFFECTIVE)
        self.runner('step', day=EFFECTIVE, transitions=1)
        start, end = self.poll()
        assert (start['protocol'], start['group'].upper(), start['ciphersuite']) == TLS
        assert end['state'] == 'SETTLED'
        assert self.sql(FINANCIAL, 'custodian') == '51950.00|107|ASSET_CREDIT,CASH_DEBIT'
        if self.standard:
            fault = self.peer('administrator-client', 'soap', 'fault')
            assert fault == {'status': 400, 'result': 'NOT_FOUND'}
        self.publish()
        checked, = self.reconcile()
        assert checked['result'] == 'MATCHED'
        assert (checked['protocol'], checked['group'].upper(), checked['ciphersuite']) == TLS
        observed = self.peer('manager', 'manager', 'query', self.operation)
        assert observed == dict(operationId=self.operation, state='SETTLED', reconciliation='MATCHED')
        if self.standard:
            verify = self.peer('administrator-client', 'soap', 'get', self.operation)
            assert verify == {'status': 200, 'result': 'SETTLED'}
            assert self.peer('client', 'custody', 'get', self.operation) == dict(status=200, result='SETTLED')
        boleta = json.loads(self.sql('SELECT boleta FROM operations'))
        assert boleta == json.loads(self.sql("SELECT payload->'boleta' FROM inbox", 'custodian'))
        assert boleta == json.loads(self.sql("SELECT snapshot->'boleta' FROM operation_snapshots", 'administrator'))
        rows = {}
        for service, action, status in (('platform', 'CREATE_OPERATION', 201),
                                        ('custodian', 'SUBMIT_INSTRUCTION', 202),
                                        ('administrator', 'REGISTER_OPERATION', 200)):
            sample, = [r for r in map(json.loads, self.compose('logs', '--no-log-prefix', service, capture=True).splitlines())
                       if r.get('operationId') == self.operation and r['action'] == action and r['status'] == status]
            expected = ('wsse' if service == 'administrator' else 'jws') if self.standard else 'legacy'
            profile = 'ECDSA' if service == 'administrator' else self.profile
            assert (sample['protocol'], sample['group'].upper(), sample['ciphersuite']) == TLS
            assert (sample['wireFormat'], sample['signatureProfile'], sample['policyVersion']) == (expected, profile, 1)
            assert len(sample['keyIds']) == (2 if profile == 'DUAL' else 1)
            rows[service] = {key: sample[key] for key in ('wireFormat', 'signatureProfile', 'keyIds',
                                                         'requestBytes', 'responseBytes')}
        return dict(result='SETTLED/MATCHED', boletaSHA256=sha256(json.dumps(boleta, sort_keys=True).encode()).hexdigest(),
                    observedTLS=TLS, samples=rows, negatives=self.rejected,
                    independent=['JWCrypto (both REST links)', 'SignXML (SOAP read + signed Fault)']
                    if self.standard else [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', metavar='CASE', help=', '.join(CASES))
    parser.add_argument('--rfc9964', type=Path, required=True, help='official RFC Editor plain text')
    parser.add_argument('--report', type=Path, help='sanitized JSON outside the repository')
    args = parser.parse_args()
    if not __debug__ or set(args.cases) - CASES.keys() or (
            args.report and args.report.resolve().is_relative_to(ROOT)):
        parser.error('enable assertions, select known cases and place report outside repository')
    assert sha256(args.rfc9964.read_bytes()).hexdigest() == '8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf'
    inputs = inputs_digest()
    for image in ('platform', 'custodian', 'administrator', 'peer'):
        dockerfile = f'deploy/{image}/Dockerfile' if image != 'peer' else 'scripts/verify-migration/Dockerfile'
        tag = f'cafi-{image}:migration' if image != 'peer' else 'cafi-migration-peer:v2'
        extra = ['--build-arg', 'PLATFORM_IMAGE=cafi-platform:migration'] if image in ('custodian', 'administrator') else []
        run('docker', 'build', '--platform', 'linux/amd64', '-t', tag, '-f', dockerfile, *extra, '.')
    container = ['docker', 'run', '--rm', '--network', 'none', '--read-only', '-e', 'PYTHONDONTWRITEBYTECODE=1']
    image = 'cafi-migration-peer:v2'
    versions = json.loads(run(*container, image, 'python', 'peer.py', 'versions', capture=True))
    contracts = json.loads(run(*container, image, 'python', 'peer.py', 'contracts', capture=True))
    official = json.loads(run(*container, '--mount', f'type=bind,source={args.rfc9964.resolve()},target=/rfc,readonly',
                              image, 'python', 'peer.py', 'official', '/rfc', capture=True))
    report = dict(revision=run('git', 'rev-parse', 'HEAD', capture=True).strip(),
                  treeDirty=bool(run('git', 'status', '--porcelain', capture=True).strip()),
                  inputsSHA256=inputs, peerVersions=versions, contracts=contracts, officialVector=official, cases={})
    for name in args.cases or CASES:
        def exercise(s):
            report['cases'][name] = s.progress()
        Migration(name).run(exercise)
    assert len({case['boletaSHA256'] for case in report['cases'].values()}) == 1
    assert inputs == inputs_digest(), 'runtime inputs changed during execution'
    report.update(result='PASSED', skips=0)
    summary = json.dumps(report, indent=2) + '\n'
    if args.report:
        args.report.write_text(summary, encoding='utf-8')
    print(summary)


if __name__ == '__main__':
    main()
