"""Compose the exact approved libraries; repository root on PYTHONPATH."""
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
import json
import os
import stat

from spikes.tls import proof as tls
from tests.contracts.signed_crypto import ECDSA, ML_DSA, OpenSSL, PTR, INT, TEXT

body = import_module('spikes.s2-02.envelopes')
http = import_module('spikes.s2-03.transport')
ROOT = Path(__file__).resolve().parents[1]
require = body.require


@dataclass(frozen=True)
class StandardMessage:
    """One primitive input per signature, distinct from the v1 shared preimage."""
    content: object
    inputs: tuple[bytes, ...]
    profile: str
    signatures: tuple[tuple[str, str, bytes], ...]


@dataclass(frozen=True)
class Session:
    link: object
    observation: dict
    peer_spki: bytes
    local_spki: bytes


def tls_group(group):
    require(group in ('X25519', 'X25519MLKEM768'), 'unsupported TLS group')
    return group.encode('ascii')


def link_group(directory):
    """Resolve the one group for a link before opening TLS; never use wire input."""
    path = Path(directory) / 'public.json'
    if not path.exists():
        return tls.X25519  # isolated C1 adapter tests with explicit in-memory policy
    config = json.loads(path.read_bytes())
    if isinstance(config, dict) and 'directions' in config:
        request = config['directions']['request']['tlsGroup']
        response = config['directions']['response']['tlsGroup']
        require(request == response, 'TLS group differs between directions')
        return tls_group(request)
    return tls.X25519


@contextmanager
def connect(directory, certificate, socket, *, server, peer_dns, timeout=10):
    """Wrap an accepted/connected socket; certificate and peer_dns are local config."""
    api = tls.OpenSSL()
    group = link_group(directory)
    with api.context(directory, certificate, server=server, group=group) as (ctx, _):
        with http.channel(api, ctx, socket, server=server, group=group,
                          peer=peer_dns, limit=body.MAX_BYTES, timeout=timeout) as (link, observation):
            cert = api.SSL_get0_peer_certificate(link.ssl)
            crypto = OpenSSL()
            local_cert = api.SSL_get_certificate(link.ssl)
            require(local_cert, 'local certificate')
            yield Session(link, observation, crypto.export_public(api.X509_get0_pubkey(cert)),
                           crypto.export_public(api.X509_get0_pubkey(local_cert)))


def configured_client_spki(directory, certificate):
    """Inspect the configured TLS leaf before opening a connection."""
    api = tls.OpenSSL()
    with api.context(directory, certificate, server=False, group=link_group(directory)) as (ctx, _):
        ssl = api.SSL_new(ctx)
        tls.require(ssl, 'local SSL context')
        try:
            cert = api.SSL_get_certificate(ssl)
            tls.require(cert, 'local certificate')
            return OpenSSL().export_public(api.X509_get0_pubkey(cert))
        finally:
            api.SSL_free(ssl)


def private_sign(crypto, secret, expected_spki, canonical, algorithm=ECDSA):
    """Unencrypted PEM in a private, read-only secret mount; validate before use."""
    limit = 4096
    with Path(secret).open('rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077, 'secret permissions')
        pem = stream.read(limit + 1)
    require(len(pem) <= limit and pem.startswith(b'-----BEGIN PRIVATE KEY-----'), 'PKCS8 PEM')
    with crypto.owned(crypto.bind('BIO_new_mem_buf', PTR, TEXT, INT)(pem, len(pem)),
                      'BIO_free', 'secret buffer') as bio:
        load = crypto.bind('PEM_read_bio_PrivateKey', PTR, PTR, PTR, PTR, PTR)
        with crypto.owned(load(bio, None, None, None), 'EVP_PKEY_free', 'message key') as key:
            require(crypto.export_public(key) == expected_spki, 'wrong signing secret')
            with crypto.public(algorithm, expected_spki):
                return crypto.sign(algorithm, key, canonical)
