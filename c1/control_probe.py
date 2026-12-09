"""Bilateral capability exchange on a dedicated, authenticated probe session.

Both endpoints are configured with the candidate and public keys locally. The
wire never provisions keys or selects a policy. The server only attests after
verifying every request signer. This protocol is not a financial HTTP route.
"""
import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex
import socket

import h11

from .control import _digest, _valid
from .policy import LINKS
from .runtime import OpenSSL, body, connect, private_sign, require
from .security import registry


PATH = b'/control/capability'
MEDIA = b'application/vnd.cafi.capability+json'


def _document(raw):
    value = body.json_document(raw)
    require(type(value) is dict and set(value) == {'nonce', 'signatures'}
            and type(value['nonce']) is str and len(value['nonce']) == 64
            and all(c in '0123456789abcdef' for c in value['nonce'])
            and type(value['signatures']) is list, 'capability document')
    return value


class Endpoint:
    """One participant's proof, using only its own private key handles."""

    def __init__(self, candidate, trusted_keys, signers, *, server, clock=lambda: datetime.now(UTC)):
        _valid(candidate, trusted_keys)
        self.digest = _digest(candidate)
        self.directions = json.loads(json.dumps(candidate['directions']))
        self.keys, self.signers, self.server, self.clock = trusted_keys, signers, server, clock
        self.client_role = LINKS[candidate['integrationId']][0]
        self.server_role = candidate['integrationId']
        self.crypto = OpenSSL()

    def _input(self, direction, nonce):
        return f'cafi-capability-v1:{self.digest}:{direction}:{nonce}'.encode('ascii')

    def _active(self, kid, spki, now):
        key = self.keys[kid]
        require(key.state == 'ACTIVE' and key.start <= now <= key.end and key.spki != spki,
                'capability key validity or TLS reuse')
        return key

    def _sign(self, direction, nonce, session):
        signatures = []
        now = self.clock()
        for kid in self.directions[direction]['signingKeyIds']:
            key = self._active(kid, session.local_spki, now)
            require(kid in self.signers, 'capability signer unavailable')
            raw = private_sign(self.crypto, self.signers[kid], key.spki,
                               self._input(direction, nonce), key.algorithm)
            signatures.append(base64.b64encode(raw).decode('ascii'))
        return json.dumps(dict(nonce=nonce, signatures=signatures), separators=(',', ':')).encode('ascii')

    def _verify(self, direction, document, session):
        kids = self.directions[direction]['trustedKeyIds']
        signatures = document['signatures']
        require(len(signatures) == len(kids), 'incomplete capability signatures')
        now = self.clock()
        for kid, raw in zip(kids, signatures, strict=True):
            key = self._active(kid, session.peer_spki, now)
            require(type(raw) is str and self.crypto.verify(
                key.algorithm, key.spki, self._input(direction, document['nonce']),
                base64.b64decode(raw, validate=True)), 'capability signature')

    def exchange(self, session):
        """Return only after authenticating the opposite role's capabilities."""
        observation = session.observation
        peer = (self.client_role if self.server else self.server_role) + '.cafi.test'
        require(observation['peerDnsSan'] == peer and observation['verifyCode'] == 0
                and observation['protocol'] == 'TLSv1.3'
                and observation['group'].casefold() == self.directions['request']['tlsGroup'].casefold()
                and observation['ciphersuite'] == 'TLS_AES_256_GCM_SHA384'
                and observation['peerKeyType'] == 'EC'
                and not any(observation[field] for field in
                            ('sessionReused', 'sessionHasTicket', 'sessionResumable'))
                and observation['earlyDataStatus'] == 'SSL_EARLY_DATA_NOT_SENT', 'capability TLS')

        def headers(raw):
            return [('Content-Type', MEDIA), ('Content-Length', str(len(raw)))]

        def receive(kind):
            head, raw = session.link.receive(kind)
            require([v for k, v in head.headers if k == b'content-type'] == [MEDIA], 'capability media')
            return head, _document(raw)

        if self.server:
            head, request = receive(h11.Request)
            require(head.method == b'POST' and head.target == PATH, 'capability route')
            self._verify('request', request, session)
            raw = self._sign('response', request['nonce'], session)
            session.link.send(h11.Response(status_code=200, headers=headers(raw)), raw)
        else:
            nonce = token_hex(32)
            raw = self._sign('request', nonce, session)
            session.link.send(h11.Request(method='POST', target=PATH,
                                          headers=[('Host', peer), *headers(raw)]), raw)
            head, response = receive(h11.Response)
            require(head.status_code == 200 and response['nonce'] == nonce, 'capability correlation')
            self._verify('response', response, session)
        return self.digest


def _config(path, *, listener=False):
    config = json.loads(Path(path).read_bytes())
    require(type(config) is dict and set(config) == {'directory', 'host', 'port', 'signers'}
            and type(config['host']) is str and config['host']
            and type(config['port']) is int and (0 if listener else 1) <= config['port'] <= 65535
            and type(config['signers']) is dict, 'capability local config')
    return config


def dialer(config_path):
    """Operator-selected peer address, with the SAN derived from the local link."""
    def run(candidate, keys):
        config = _config(config_path)
        endpoint = Endpoint(candidate, keys, config['signers'], server=False)
        with socket.create_connection((config['host'], config['port']), timeout=3) as connection:
            with connect(Path(config['directory']), endpoint.client_role, connection, server=False,
                         peer_dns=endpoint.server_role + '.cafi.test', timeout=3) as session:
                return endpoint.exchange(session)
    return run


def serve_once(config_path, candidate, keys, *, ready=lambda _address: None):
    """Restricted one-shot test/operation listener. Never listens on financial ports."""
    config = _config(config_path, listener=True)
    require(config['host'] not in ('0.0.0.0', '::', '*'), 'explicit capability bind address')
    endpoint = Endpoint(candidate, keys, config['signers'], server=True)
    with socket.create_server((config['host'], config['port'])) as listener:
        listener.settimeout(10)
        ready(listener.getsockname())
        connection, _ = listener.accept()
        with connection, connect(Path(config['directory']), endpoint.server_role, connection,
                                 server=True, peer_dns=endpoint.client_role + '.cafi.test',
                                 timeout=3) as session:
            return endpoint.exchange(session)


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('public_registry', type=Path)
    args = parser.parse_args()
    candidate = json.loads(args.candidate.read_bytes())
    keys = registry(json.loads(args.public_registry.read_bytes()))
    serve_once(args.config, candidate, keys,
               ready=lambda address: print(f'capability listener ready: {address[1]}', flush=True))


if __name__ == '__main__':
    main()
