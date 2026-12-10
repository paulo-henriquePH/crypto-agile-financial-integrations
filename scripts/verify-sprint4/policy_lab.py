"""Private, disposable Compose scenario. Never log a credential or a message body."""

import argparse
from datetime import UTC, datetime, timedelta
from hashlib import scrypt
import json
import os
from pathlib import Path
from secrets import token_bytes, token_hex
import socket

import psycopg
from psycopg import sql

from c1.control import Control, stamp
from c1.control_probe import Endpoint
from c1.policy import LINKS, PARTICIPANTS
from c1.provision import provision
from c1.runtime import ECDSA, ML_DSA
from matrix_policy import CELLS, selection
from c1.runtime import connect
from c1.security import registry

IDENTITY = Path('/identity')
CATALOG = Path('/catalog')
ACTOR = 's4-verifier'


def database(link, side):
    return link if side == 'server' else 'platform'


def db_connection(role, db):
    return psycopg.connect(
        host='db', dbname=db, user=role, password=Path('/credentials', role, 'password').read_text().strip()
    )


def public_keys(link):
    rows = json.loads((IDENTITY / 'public.json').read_bytes())
    return [dict(row, keyId=row['keyId'] + '-' + link) for row in rows]


def candidate(link, keys, activation=None, *, initial_at=None):
    version = 2 if activation else 1
    a = datetime.fromisoformat(activation) if activation else (initial_at or datetime.now(UTC))
    directions = {}
    for direction, sender, recipient in [
        ('request', LINKS[link][0], link),
        ('response', link, LINKS[link][0]),
    ]:
        sender_id = PARTICIPANTS[sender]
        (kid,) = [k['keyId'] for k in keys if k['senderId'] == sender_id]
        directions[direction] = dict(
            senderId=sender_id,
            recipientId=PARTICIPANTS[recipient],
            signingKeyIds=[kid],
            trustedKeyIds=[kid],
            tlsGroup='X25519',
            wireProfile=(
                ('wsse-es256' if link == 'administrator' else 'jws-es256') if activation else 'legacy'
            ),
            scopes=[['GESTORA-ALFA', 'FUNDO-ALFA']],
        )
    return dict(
        integrationId=link,
        version=version,
        previousVersion=version - 1,
        directions=directions,
        activateAt=stamp(a),
        acceptPreviousUntil=stamp(a + timedelta(seconds=130)),
        clockSkewSeconds=5,
        maxMessageAgeSeconds=120,
    )


def bootstrap(link, side, token, *, keys=None, initial=None):
    db = database(link, side)
    role = 's4_' + link + '_' + side
    password = token_hex(32)
    with db_connection('postgres', db) as root:
        root.execute(
            sql.SQL('CREATE ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(role), sql.Literal(password))
        )
        root.execute(
            sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(db), sql.Identifier(role))
        )
        root.execute(
            sql.SQL('GRANT EXECUTE ON FUNCTION resolve_link_policy(text) TO {}').format(sql.Identifier(role))
        )
        salt = token_bytes(24)
        root.execute(
            'INSERT INTO control_operators(actor,salt,token_hash) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING',
            (ACTOR, salt.hex(), scrypt(token.encode(), salt=salt, n=16384, r=8, p=1).hex()),
        )
    if keys is None:
        keys = public_keys(link)
        keydir = IDENTITY / 'message/by-id'
        keydir.mkdir(mode=0o700)
        os.chown(keydir, 999, 999)
        sender = PARTICIPANTS[link if side == 'server' else LINKS[link][0]]
        for row in keys:
            if row['senderId'] == sender:
                os.link(IDENTITY / 'message/message-private.pem', keydir / (row['keyId'] + '.pem'))
    (IDENTITY / 'policy-db.json').write_text(json.dumps(dict(reader=role, database=db, link=link)))
    path = IDENTITY / 'policy-password'
    with open(path, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(password)
    os.chown(path, 999, 999)
    if side == 'server' and link == 'platform':
        return  # manager and platform have independent readers on the same scenario database
    with db_connection('control_operator', db) as connection:
        control = Control(connection, actor=ACTOR, token=token, placeholders='%s')
        for key in keys:
            control.register_key(key)
        control.install_initial(initial or candidate(link, keys))


def capability(link, side, activation, token, *, keys=None, doc=None):
    server = side == 'server'
    keys = keys if keys is not None else public_keys(link)
    doc = doc or candidate(link, keys, activation)
    role = link if server else LINKS[link][0]
    direction = doc['directions']['response' if server else 'request']
    secrets = {kid: IDENTITY / 'message/by-id' / (kid + '.pem') for kid in direction['signingKeyIds']}
    endpoint = Endpoint(doc, registry(keys), secrets, server=server)
    peer = (LINKS[link][0] if server else link) + '.cafi.test'
    if server:
        with socket.create_server((socket.gethostbyname(socket.gethostname()), 8943)) as listener:
            listener.settimeout(35)
            print('READY', flush=True)
            sock, _ = listener.accept()
    else:
        sock = socket.create_connection(('probe-' + link, 8943), timeout=4)
    with sock, connect(IDENTITY, role, sock, server=server, peer_dns=peer, timeout=8,
                       group=direction['tlsGroup']) as session:
        digest = endpoint.exchange(session)
        print(
            json.dumps(
                dict(
                    endpoint=role,
                    signingKeyIds=direction['signingKeyIds'],
                    profile=direction['wireProfile'],
                    group=session.observation['group'],
                    protocol=session.observation['protocol'],
                    version=doc['version'],
                    digest=digest,
                )
            ),
            flush=True,
        )
    if server and link == 'platform':
        return
    with db_connection('control_operator', database(link, side)) as conn:
        control = Control(
            conn, actor=ACTOR, token=token, placeholders='%s', bilateral_probe=lambda *_: digest
        )
        control.prepare(doc)


def key_id(sender, link, generation, algorithm):
    return f"{sender}-{link}-{generation}-{'ec' if algorithm == ECDSA else 'ml65'}"


def matrix_keys(link, side, cells, rotate):
    """One endpoint publishes its catalog; private files stay on its identity volume."""
    sender = PARTICIPANTS[link if side == 'server' else LINKS[link][0]]
    keydir = IDENTITY / 'message/by-id'
    keydir.mkdir(mode=0o700)
    os.chown(keydir, 999, 999)
    profiles = [selection(cell, link)[1] for cell in cells]
    if not rotate:
        profiles = ['DUAL' if profiles[0] != profiles[1] else profiles[0]]
    catalog = []
    for generation, profile in enumerate(profiles, 1):
        temp = IDENTITY / 'message' / f'generation-{generation}'
        provision(temp, sender, key_id(sender, link, generation, ECDSA), profile=profile)
        for row in json.loads((temp / 'registry.json').read_bytes()):
            algorithm = row['algorithm']
            kid = key_id(sender, link, generation, algorithm)
            private = temp / ('message-private.pem' if algorithm == ECDSA else 'message-ml65.pem')
            private.chmod(0o400)
            os.chown(private, 999, 999)
            private.rename(keydir / (kid + '.pem'))
            catalog.append(dict(row, keyId=kid))
        (temp / 'registry.json').unlink()
        temp.rmdir()
    with (CATALOG / f'{link}-{side}.json').open('x') as output:
        json.dump(catalog, output)


def matrix_document(link, cell, instant, version, generation):
    wire, profile, group = selection(cell, link)
    algorithms = {'ECDSA': (ECDSA,), 'ML_DSA': (ML_DSA,), 'DUAL': (ECDSA, ML_DSA)}[profile]
    directions = {}
    client = LINKS[link][0]
    for name, sender_role, recipient_role in [('request', client, link), ('response', link, client)]:
        sender = PARTICIPANTS[sender_role]
        kids = [key_id(sender, link, generation, alg) for alg in algorithms]
        directions[name] = dict(senderId=sender, recipientId=PARTICIPANTS[recipient_role], signingKeyIds=kids,
                                trustedKeyIds=kids, tlsGroup=group, wireProfile=wire,
                                scopes=[['GESTORA-ALFA', 'FUNDO-ALFA']])
    activation = datetime.fromisoformat(instant)
    return dict(integrationId=link, version=version, previousVersion=version - 1, directions=directions,
                activateAt=stamp(activation), acceptPreviousUntil=stamp(activation + timedelta(seconds=130)),
                clockSkewSeconds=5, maxMessageAgeSeconds=120)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['keygen', 'bootstrap', 'probe', 'schedule'])
    p.add_argument('link', choices=LINKS)
    p.add_argument('side', choices=['client', 'server'])
    p.add_argument('activation', nargs='?')
    p.add_argument('--matrix', choices=CELLS, nargs=2, metavar=('INITIAL', 'TARGET'))
    p.add_argument('--rotate', action='store_true')
    args = p.parse_args()
    if args.action == 'keygen':
        if not args.matrix:
            p.error('--matrix required for keygen')
        return matrix_keys(args.link, args.side, args.matrix, args.rotate)
    keys = doc = None
    if args.matrix and args.action in ('bootstrap', 'probe'):
        keys = [row for side in ('client', 'server')
                for row in json.loads((CATALOG / f'{args.link}-{side}.json').read_bytes())]
        initial = args.action == 'bootstrap'
        doc = matrix_document(args.link, args.matrix[0 if initial else 1], args.activation,
                              1 if initial else 2, 2 if args.rotate and not initial else 1)
    token = Path('/token').read_text().strip()
    if args.action == 'bootstrap':
        if doc is None and args.activation:
            doc = candidate(args.link, public_keys(args.link), initial_at=datetime.fromisoformat(args.activation))
        bootstrap(args.link, args.side, token, keys=keys, initial=doc)
    elif args.action == 'probe':
        capability(args.link, args.side, args.activation, token, keys=keys, doc=doc)
    else:
        with db_connection('control_operator', database(args.link, args.side)) as db:
            Control(db, actor=ACTOR, token=token, placeholders='%s').schedule(args.link, 2)


if __name__ == '__main__':
    main()
