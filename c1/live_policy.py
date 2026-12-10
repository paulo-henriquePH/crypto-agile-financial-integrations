"""Resolve local link policy from a dedicated, read-only laboratory credential."""

from datetime import datetime
import json
import os
from types import SimpleNamespace

from .control import decision_from_rows
from .policy import LINKS, PARTICIPANTS
from .security import registry, require


def enabled():
    flag = os.environ.get('CAFI_LIVE_POLICY', '0')
    require(flag in ('0', '1'), 'unknown policy mode')
    return flag == '1'


def resolve(directory, link, response=False):
    import psycopg

    config = json.loads((directory / 'policy-db.json').read_bytes())
    require(config['link'] == link, 'local policy link')
    with psycopg.connect(
        host='db',
        dbname=config['database'],
        user=config['reader'],
        password=(directory / 'policy-password').read_text().strip(),
        connect_timeout=2,
        options='-c statement_timeout=1800 -c lock_timeout=1500',
    ) as db:
        (snapshot,) = db.execute('SELECT public.resolve_link_policy(%s)', (link,)).fetchone()
    rows = snapshot['policies']
    current = rows[-1]
    return decision_from_rows(
        link,
        'response' if response else 'request',
        PARTICIPANTS[link if response else LINKS[link][0]],
        datetime.fromisoformat(snapshot['now']),
        rows,
        current,
        current[2],
        registry(snapshot['keys']),
        emission_until=(datetime.fromisoformat(snapshot['emissionUntil']) if snapshot.get('emissionUntil') else None),
    )


def transport_policy(directory, link):
    decision = resolve(directory, link)
    return SimpleNamespace(
        version=decision.emission.version,
        tls_group=decision.emission.tls_group,
        activate_at=decision.activate_at,
    )
