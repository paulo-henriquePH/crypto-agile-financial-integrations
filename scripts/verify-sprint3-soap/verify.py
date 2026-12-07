"""S3-06: SOAP WS-Security C1/C4 on the real administrator and platform workers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from uuid import UUID

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/verify-migration'), str(ROOT), str(ROOT / 'deploy/platform')]
from verify import Migration, inputs_digest, run
from deploy.persistence import lab as db

CASES = {'C1': 'X25519', 'C4': 'X25519MLKEM768'}
TLS = 'TLSv1.3', 'TLS_AES_256_GCM_SHA384'
BLOCKED = ('C2', 'C3', 'C5', 'C6')


def inputs():
    own = sorted((ROOT / 'scripts/verify-sprint3-soap').glob('*'))
    manifest = ''.join(f'{path.name} {sha256(path.read_bytes()).hexdigest()}\n'
                       for path in own if path.is_file())
    return sha256((inputs_digest() + manifest).encode()).hexdigest()


class SoapCell(Migration):
    prefix, tag = 's306', 'migration'
    files = (*Migration.files, 'scripts/verify-sprint3-rest/compose.yaml',
             'scripts/verify-sprint3-soap/compose.yaml')

    def __init__(self, name):
        super().__init__('v2-classic')
        self.name = name
        self.group = CASES[name]
        self.env.update(CAFI_TLS_GROUP=self.group, CAFI_REST_PROFILE='jws-es256')

    def run(self, exercise):
        try:
            self.compose('up', '-d', '--wait', '--wait-timeout', '30', 'db')
            db.migrate(self.project)
            self.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
            self.runner('init', 'acceptance')
            for service in ('manager-identity-init', 'identity', 'administrator-identity-init'):
                self.compose('run', '--rm', '-T', service)
            self.compose('up', '-d', '--wait', '--wait-timeout', '30',
                         'platform', 'custodian', 'administrator')
            exercise(self)
        finally:
            self.compose('--profile', 'tools', 'down', '--volumes')

    def progress(self):
        assert self.sql('SELECT (SELECT count(*) FROM operation_snapshots),'
                        '(SELECT count(*) FROM inbox),(SELECT count(*) FROM message_receipts)',
                        'administrator') == '0|0|0'
        negatives = self.peer('administrator-client', 'soap-s3', 'negative')
        assert self.sql('SELECT (SELECT count(*) FROM operation_snapshots),'
                        '(SELECT count(*) FROM inbox),(SELECT count(*) FROM message_receipts)',
                        'administrator') == '0|0|0'
        fault = self.peer('administrator-client', 'soap-s3', 'fault')
        assert self.sql('SELECT count(*) FROM message_receipts', 'administrator') == '1'
        tls_negatives = self.peer('administrator-client', 'soap-s3', 'tls')
        assert len(tls_negatives['rejected']) == 3
        assert self.sql('SELECT count(*) FROM message_receipts', 'administrator') == '1'
        # The draft URI is tested against the actual independent verifier and
        # rejected by the service, not counted as a failed C1/C4 observation.
        blocked_witness = self.peer('administrator-client', 'soap', 'negative')['draft']
        assert blocked_witness['signxml'] == 'URI not recognized'
        assert self.sql('SELECT count(*) FROM operation_snapshots', 'administrator') == '0'
        budget = self.peer('administrator-client', 'soap-s3', 'budget')
        assert [(r['maxSuccessBytes'], r['accepted']) for r in budget['cases']] == [
            (262144, True), (262145, False)]
        assert self.sql('SELECT count(*) FROM operation_snapshots', 'administrator') == '1'
        assert self.sql('SELECT count(*) FROM inbox', 'administrator') == '1'

        self.operation = str(UUID(self.manager('create', self.name)))
        ack = self.worker()[-1]
        assert (ack['result'], ack['status']) == ('RECEIVED', 202)
        self.runner('step', transitions=1)
        self.runner('step', transitions=1)
        self.runner('advance', '2026-11-24', day='2026-11-24')
        self.runner('step', day='2026-11-24', transitions=1)
        start, end = self.poll()
        assert end['state'] == 'SETTLED'
        assert (start['protocol'], start['ciphersuite'], start['group'].upper()) == (*TLS, self.group)
        published = self.publish()
        checked, = self.reconcile()
        assert checked['result'] == 'MATCHED'
        assert (checked['protocol'], checked['ciphersuite'], checked['group'].upper()) == (*TLS, self.group)
        assert self.peer('administrator-client', 'soap', 'get', self.operation) == dict(
            status=200, result='SETTLED')
        assert self.sql('SELECT count(*) FROM operation_snapshots', 'administrator') == '2'
        assert self.sql('SELECT count(*) FROM inbox', 'administrator') == '2'
        assert self.sql("SELECT string_agg(kind,',' ORDER BY kind) FROM settlement_entries",
                        'custodian') == 'ASSET_CREDIT,CASH_DEBIT'
        rows = [json.loads(line) for line in self.compose(
            'logs', '--no-log-prefix', 'administrator', capture=True).splitlines()]
        rows = [row for row in rows if row.get('operationId') == self.operation]
        assert len(rows) >= 3
        for row in rows:
            assert (row['protocol'], row['ciphersuite'], row['group'].upper()) == (*TLS, self.group)
            assert (row['peerDnsSan'], row['verifyCode'], row['wireFormat'],
                    row['signatureProfile'], row['policyVersion']) == (
                'platform.cafi.test', 0, 'wsse', 'ECDSA', 1)
            assert row['keyIds'] == ['ADMINISTRADOR-DELTA-0']
        register, = (row for row in rows if row['action'] == 'REGISTER_OPERATION'
                     and row['status'] == 200)
        assert published['messageId'] == register['messageId']
        assert any(row['action'] == 'QUERY_ADMIN_RECORD' and row['status'] == 200 for row in rows)
        assert self.sql("SELECT count(*) FROM reconciliation_results WHERE status='MATCHED'") == '1'
        return dict(runId=self.project, operationId=self.operation, group=self.group,
                    profile='wsse-es256', policyVersion=1, financial='SETTLED/MATCHED',
                    negatives=negatives, tlsNegatives=tls_negatives, signedFault=fault, sizeBoundary=budget,
                    draft=blocked_witness, register={key: register[key] for key in
                        ('messageId', 'correlationId', 'requestBytes', 'responseBytes', 'group')},
                    administratorSnapshots=2, administratorInbox=2, financialEffects=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', choices=CASES)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or args.report.resolve().is_relative_to(ROOT):
        parser.error('enable assertions and place the report outside the checkout')
    digest = inputs()
    for image in ('platform', 'custodian', 'administrator', 'peer'):
        dockerfile = (f'deploy/{image}/Dockerfile' if image != 'peer'
                      else 'scripts/verify-migration/Dockerfile')
        tag = f'cafi-{image}:migration' if image != 'peer' else 'cafi-migration-peer:v2'
        extra = ['--build-arg', 'PLATFORM_IMAGE=cafi-platform:migration'] if image in (
            'custodian', 'administrator') else []
        run('docker', 'build', '--platform', 'linux/amd64', '-t', tag, '-f', dockerfile, *extra, '.')
    report = dict(task='S3-06', revision=run('git', 'rev-parse', 'HEAD', capture=True).strip(),
                  treeDirty=bool(run('git', 'status', '--porcelain', capture=True).strip()),
                  inputsSHA256=digest, cells={}, blocked={})
    for name in args.cases or CASES:
        SoapCell(name).run(lambda cell: report['cells'].update({name: cell.progress()}))
    for name in BLOCKED:
        report['blocked'][name] = dict(status='compatibility-blocked', profile=(
            'ML_DSA' if name in ('C2', 'C5') else 'DUAL'),
            reason='draft ML-DSA XMLDSig URI unsupported by SignXML 5.3.1 and SOAP connector')
    assert digest == inputs(), 'inputs changed during verification'
    report.update(result='PASSED', skips=0)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(result='PASSED', cells=list(report['cells']), blocked=list(BLOCKED), skips=0)))


if __name__ == '__main__':
    main()
