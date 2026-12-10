"""Operator CLI; capability exchange is separate from financial API routes."""
import argparse
import json
import os
from pathlib import Path

from .control import Control
from .control_probe import dialer


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--actor', required=True)
    parser.add_argument('--token-file', type=Path, required=True)
    parser.add_argument('--dsn-env', default='CAFI_CONTROL_DSN')
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('install-initial', 'register-key', 'prepare'):
        sub.add_parser(name).add_argument('document', type=Path)
    sub.choices['prepare'].add_argument('--probe-config', type=Path, required=True)
    sub.add_parser('schedule').add_argument('integration')
    sub.choices['schedule'].add_argument('version', type=int)
    sub.add_parser('revoke').add_argument('key_id')
    sub.add_parser('resume').add_argument('integration')
    sub.choices['resume'].add_argument('attempt_id')
    args = parser.parse_args(argv)
    dsn = os.environ.get(args.dsn_env)
    if not dsn:
        parser.error('operator database DSN absent')
    # Never accept the credential on argv or through the financial API.
    if args.token_file.stat().st_mode & 0o077:
        parser.error('operator token file must not be readable by group/others')
    import psycopg
    with psycopg.connect(dsn) as db:
        control = Control(db, actor=args.actor, token=args.token_file.read_text().strip(),
                          placeholders='%s',
                          bilateral_probe=dialer(args.probe_config) if args.command == 'prepare' else None)
        if args.command in ('install-initial', 'register-key', 'prepare'):
            document = json.loads(args.document.read_text())
            {'install-initial': control.install_initial,
             'register-key': control.register_key, 'prepare': control.prepare}[args.command](document)
        elif args.command == 'schedule':
            control.schedule(args.integration, args.version)
        elif args.command == 'resume':
            control.resume(args.integration, args.attempt_id)
        else:
            control.revoke(args.key_id)
    print(json.dumps({'command': args.command, 'result': 'QUEUED' if args.command == 'resume' else 'OK'}))


if __name__ == '__main__':
    main()
