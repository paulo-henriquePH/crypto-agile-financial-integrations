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
    if all((base / role / 'public.json').is_file() for role in roles):
        for role in roles:
            config = json.loads((base / role / 'public.json').read_bytes())
            if (config['wireProfile'] if isinstance(config, dict) else 'legacy') != setting:
                raise ValueError('existing identity has a different wire profile; provision a new volume')
        return  # Already provisioned. Never silently replace an existing identity.
    with TemporaryDirectory() as tmp:
        ca = Path(tmp)
        issue_ca(ca, 'lab-ca')
        rows = []
        for role in roles:
            target = base / role
            issue_leaf(ca, role, 'lab-ca', 'client' if role == client else 'server',
                       role + '.cafi.test', role)
            provision(target / 'message', PARTICIPANTS[role], PARTICIPANTS[role] + '-0', profile=profile)
            rows += json.loads((target / 'message/registry.json').read_bytes())
            for name in ('lab-ca.pem', role + '.pem', role + '.key'):
                shutil.copy(ca / name, target / name)
        for role in roles:
            target = base / role
            config = rows if setting == 'legacy' else dict(wireProfile=setting, keys=rows)
            (target / 'public.json').write_text(json.dumps(config))
            for path in [target, *target.rglob('*')]:
                os.chown(path, 999, 999)


if __name__ == '__main__':
    provision_link('manager', 'platform')
