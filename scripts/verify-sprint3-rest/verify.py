"""S3-05: isolated REST cells on the real platform and custodian services."""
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

CASES = {
    f'C{number}': (profile, group)
    for number, (profile, group) in enumerate(
        ((profile, group) for group in ('X25519', 'X25519MLKEM768')
         for profile in ('jws-es256', 'jws-ml65', 'jws-dual')), 1)
}
TLS = 'TLSv1.3', 'TLS_AES_256_GCM_SHA384'


def inputs():
    own = sorted((ROOT / 'scripts/verify-sprint3-rest').glob('*'))
    manifest = ''.join(f'{path.name} {sha256(path.read_bytes()).hexdigest()}\n'
                       for path in own if path.is_file())
    return sha256((inputs_digest() + manifest).encode()).hexdigest()


class RestCell(Migration):
    prefix, tag = 's305', 'migration'
    files = (*Migration.files, 'scripts/verify-sprint3-rest/compose.yaml')

    def __init__(self, name):
        # Migration configures the v2 reference image and the independent peer.
        super().__init__('v2-classic')
        self.name = name
        self.profile, self.group = CASES[name]
        self.env.update(CAFI_REST_PROFILE=self.profile, CAFI_TLS_GROUP=self.group)
        # Scenario generated a unique project name before changing the label.

    def run(self, exercise):
        try:
            self.compose('up', '-d', '--wait', '--wait-timeout', '30', 'db')
            db.migrate(self.project)
            self.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
            self.runner('init', 'acceptance')
            for service in ('manager-identity-init', 'identity'):
                self.compose('run', '--rm', '-T', service)
            self.compose('up', '-d', '--wait', '--wait-timeout', '30', 'platform', 'custodian')
            initial = self.peer('manager', 'manager', 'negative')
            assert initial['rejected'] and self.sql('SELECT count(*) FROM operations') == '0'
            self.initial_negatives = initial
            self.operation = str(UUID(self.manager('create', self.name)))
            exercise(self)
        finally:
            self.compose('--profile', 'tools', 'down', '--volumes')

    def progress(self):
        before = (self.sql('SELECT count(*) FROM operations'), self.sql('SELECT count(*) FROM inbox', 'custodian'))
        manager = self.peer('manager', 'rest-negative', 'manager', self.operation)
        submit = self.peer('client', 'custody-submit-negative')
        # An absent, authenticated custody error must not grant retransmission
        # to the worker; the proof is not correlated with any worker attempt.
        absent = self.peer('client', 'rest-negative', 'platform')
        assert before == (self.sql('SELECT count(*) FROM operations'),
                          self.sql('SELECT count(*) FROM inbox', 'custodian')) == ('1', '0')
        ack = self.worker()[-1]
        assert (ack['result'], ack['status']) == ('RECEIVED', 202)
        receipt = self.peer('client', 'rest-negative', 'platform', self.operation)
        assert receipt['status'] == 200
        self.runner('step', transitions=1)
        self.runner('step', transitions=1)
        self.runner('advance', '2026-11-24', day='2026-11-24')
        self.runner('step', day='2026-11-24', transitions=1)
        start, end = self.poll()
        assert end['state'] == 'SETTLED'
        assert (start['protocol'], start['ciphersuite'], start['group'].upper()) == (*TLS, self.group)
        assert self.peer('manager', 'manager', 'query', self.operation)['state'] == 'SETTLED'
        assert self.peer('client', 'custody', 'get', self.operation) == dict(status=200, result='SETTLED')
        assert self.sql('SELECT count(*) FROM operations') == '1'
        assert self.sql('SELECT count(*) FROM inbox', 'custodian') == '1'
        assert int(self.sql("SELECT count(*) FROM message_receipts "
                            "WHERE result->>'kind'='CUSTODY_RESPONSE'")) >= 2
        assert self.sql("SELECT string_agg(kind,',' ORDER BY kind) FROM settlement_entries", 'custodian') == (
            'ASSET_CREDIT,CASH_DEBIT')
        rows = {}
        for service, action, status in (('platform', 'CREATE_OPERATION', 201),
                                         ('custodian', 'SUBMIT_INSTRUCTION', 202)):
            matches = [e for line in self.compose('logs', '--no-log-prefix', service, capture=True).splitlines()
                       if (e := json.loads(line)).get('operationId') == self.operation
                       and e.get('action') == action and e.get('status') == status]
            assert len(matches) == 1, (service, matches)
            event, = matches
            assert (event['protocol'], event['ciphersuite'], event['group'].upper()) == (*TLS, self.group)
            assert (event['wireFormat'], event['signatureProfile'], len(event['keyIds'])) == (
                'jws', {'jws-es256': 'ECDSA', 'jws-ml65': 'ML_DSA', 'jws-dual': 'DUAL'}[self.profile],
                2 if self.profile == 'jws-dual' else 1)
            rows[service] = {k: event[k] for k in ('messageId', 'correlationId', 'keyIds',
                                                   'requestBytes', 'responseBytes', 'group')}
        assert (rows['custodian']['messageId'], rows['custodian']['correlationId']) == (
            ack['messageId'], ack['correlationId'])
        return dict(runId=self.project, operationId=self.operation, group=self.group,
                    profile=self.profile, policyVersion=1, links=rows,
                    negatives={'creation': self.initial_negatives, 'manager': manager,
                               'custodianSubmit': submit, 'custodianAbsent': absent,
                               'custodianResult': receipt},
                    result='SETTLED', financialEffects=2, inbox=1, operations=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', choices=CASES)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or args.report.resolve().is_relative_to(ROOT):
        parser.error('enable assertions and place the report outside the checkout')
    input_hash = inputs()
    for image in ('platform', 'custodian', 'peer'):
        dockerfile = (f'deploy/{image}/Dockerfile' if image != 'peer'
                      else 'scripts/verify-migration/Dockerfile')
        tag = f'cafi-{image}:migration' if image != 'peer' else 'cafi-migration-peer:v2'
        extra = ['--build-arg', 'PLATFORM_IMAGE=cafi-platform:migration'] if image == 'custodian' else []
        run('docker', 'build', '--platform', 'linux/amd64', '-t', tag, '-f', dockerfile, *extra, '.')
    report = dict(task='S3-05', revision=run('git', 'rev-parse', 'HEAD', capture=True).strip(),
                  treeDirty=bool(run('git', 'status', '--porcelain', capture=True).strip()),
                  inputsSHA256=input_hash, cells={})
    for name in args.cases or CASES:
        RestCell(name).run(lambda cell: report['cells'].update({name: cell.progress()}))
    assert input_hash == inputs(), 'inputs changed during verification'
    report.update(result='PASSED', skips=0)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(result=report['result'], cells=list(report['cells']), skips=0)))


if __name__ == '__main__':
    main()
