"""One-shot offline provisioning; no party mounts the other's private volume."""
from pathlib import Path
import json
import os
import shutil
from tempfile import TemporaryDirectory

from c1.policy import PARTICIPANTS, wire_policy
from c1.provision import provision
from spikes.tls.certificates import issue_ca, issue_leaf


def provision_link(client, server, base=Path('/identities')):
    roles = (client, server)
    setting = os.environ.get('CAFI_WIRE_PROFILE', 'legacy')
    _, profile = wire_policy(server, setting)
    request_setting = os.environ.get('CAFI_REQUEST_PROFILE', setting)
    response_setting = os.environ.get('CAFI_RESPONSE_PROFILE', setting)
    _, request_profile = wire_policy(server, request_setting)
    _, response_profile = wire_policy(server, response_setting)
    static = 'CAFI_REQUEST_PROFILE' in os.environ or 'CAFI_RESPONSE_PROFILE' in os.environ
    group = os.environ.get('CAFI_TLS_GROUP', 'X25519')
    if group not in ('X25519', 'X25519MLKEM768'):
        raise ValueError('unsupported TLS group')
    if group != 'X25519':
        static = True
    if all((base / role / 'public.json').is_file() for role in roles):
        for role in roles:
            config = json.loads((base / role / 'public.json').read_bytes())
            if static:
                expected = (request_setting, response_setting)
                actual = tuple(config['directions'][name]['wireProfile'] for name in ('request', 'response')) \
                    if isinstance(config, dict) and 'directions' in config else None
            else:
                expected = setting
                actual = config.get('wireProfile', 'legacy') if isinstance(config, dict) else 'legacy'
            actual_groups = tuple(config['directions'][name]['tlsGroup']
                                  for name in ('request', 'response')) \
                if isinstance(config, dict) and 'directions' in config else ('X25519', 'X25519')
            if actual != expected or actual_groups != (group, group):
                raise ValueError('existing identity has a different profile or TLS group; provision a new volume')
        return  # Already provisioned. Never silently replace an existing identity.
    with TemporaryDirectory() as tmp:
        ca = Path(tmp)
        issue_ca(ca, 'lab-ca')
        rows = []
        for role in roles:
            target = base / role
            issue_leaf(ca, role, 'lab-ca', 'client' if role == client else 'server',
                       role + '.cafi.test', role)
            role_profile = (request_profile if role == client else response_profile) if static else profile
            provision(target / 'message', PARTICIPANTS[role], PARTICIPANTS[role] + '-0', profile=role_profile)
            rows += json.loads((target / 'message/registry.json').read_bytes())
            for name in ('lab-ca.pem', role + '.pem', role + '.key'):
                shutil.copy(ca / name, target / name)
        for role in roles:
            target = base / role
            if static:
                from c1.policy import LINKS
                def entry(role, dest, setting, selected_profile):
                    algs = {'ECDSA': ('ECDSA',), 'ML_DSA': ('ML-DSA-65',),
                            'DUAL': ('ECDSA', 'ML-DSA-65')}[selected_profile]
                    ids = [PARTICIPANTS[role] + ('-0' if alg == 'ECDSA' else '-ml65')
                           for alg in algs]
                    return dict(version=1, tlsGroup=group, wireProfile=setting, senderId=PARTICIPANTS[role],
                                recipientId=PARTICIPANTS[dest], environment='LAB',
                                actions=list(LINKS[server][1:]), scopes=[['GESTORA-ALFA', 'FUNDO-ALFA']],
                                signingKeyIds=ids, trustedKeyIds=ids)
                config = dict(integrationId=server, keys=rows, directions={
                    'request': entry(client, server, request_setting, request_profile),
                    'response': entry(server, client, response_setting, response_profile)})
            else:
                config = rows if setting == 'legacy' else dict(wireProfile=setting, keys=rows)
            (target / 'public.json').write_text(json.dumps(config))
            for path in [target, *target.rglob('*')]:
                os.chown(path, 999, 999)


if __name__ == '__main__':
    provision_link('manager', 'platform')
