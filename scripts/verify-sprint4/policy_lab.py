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
from c1.runtime import connect
from c1.security import registry

IDENTITY = Path('/identity')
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


def candidate(link, keys, activation=None):
    version = 2 if activation else 1
    a = datetime.fromisoformat(activation) if activation else datetime.now(UTC)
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


def bootstrap(link, side, token):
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
    keydir = IDENTITY / 'message/by-id'
    keydir.mkdir(mode=0o700)
    os.chown(keydir, 999, 999)
    sender = PARTICIPANTS[link if side == 'server' else LINKS[link][0]]
    for row in public_keys(link):
        if row['senderId'] == sender:
            os.link(IDENTITY / 'message/message-private.pem', keydir / (row['keyId'] + '.pem'))
    (IDENTITY / 'policy-db.json').write_text(json.dumps(dict(reader=role, database=db, link=link)))
    path = IDENTITY / 'policy-password'
    with open(path, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(password)
    os.chown(path, 999, 999)
    if side == 'server' and link == 'platform':
        return  # manager and platform have independent readers on the same scenario database
    keys = public_keys(link)
    with db_connection('control_operator', db) as connection:
        control = Control(connection, actor=ACTOR, token=token, placeholders='%s')
        for key in keys:
            control.register_key(key)
        control.install_initial(candidate(link, keys))


def capability(link, side, activation, token):
    server = side == 'server'
    keys = public_keys(link)
    doc = candidate(link, keys, activation)
    role = link if server else LINKS[link][0]
    kid = doc['directions']['response' if server else 'request']['signingKeyIds'][0]
    endpoint = Endpoint(doc, registry(keys), {kid: IDENTITY / 'message/message-private.pem'}, server=server)
    peer = (LINKS[link][0] if server else link) + '.cafi.test'
    if server:
        with socket.create_server((socket.gethostbyname(socket.gethostname()), 8943)) as listener:
            listener.settimeout(35)
            print('READY', flush=True)
            sock, _ = listener.accept()
    else:
        sock = socket.create_connection(('probe-' + link, 8943), timeout=4)
    with sock, connect(IDENTITY, role, sock, server=server, peer_dns=peer, timeout=8) as session:
        digest = endpoint.exchange(session)
        print(
            json.dumps(
                dict(
                    endpoint=role,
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


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['bootstrap', 'probe', 'schedule'])
    p.add_argument('link', choices=LINKS)
    p.add_argument('side', choices=['client', 'server'])
    p.add_argument('activation', nargs='?')
    args = p.parse_args()
    token = Path('/token').read_text().strip()
    if args.action == 'bootstrap':
        bootstrap(args.link, args.side, token)
    elif args.action == 'probe':
        capability(args.link, args.side, args.activation, token)
    else:
        with db_connection('control_operator', database(args.link, args.side)) as db:
            Control(db, actor=ACTOR, token=token, placeholders='%s').schedule(args.link, 2)


if __name__ == '__main__':
    main()
