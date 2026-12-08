"""Compose the exact approved libraries; repository root on PYTHONPATH."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from uuid import uuid4
import json
import os
import stat

from spikes.tls import proof as tls
from tests.contracts.signed_crypto import ECDSA, ML_DSA, OpenSSL, PTR, INT, TEXT
from . import metrics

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


class TimedLink:
    """Same HTTP channel; measures stay in the process record, never on the wire."""
    def __init__(self, link):
        self._link = link

    def __getattr__(self, name):
        return getattr(self._link, name)

    def send(self, headers, data, **kwargs):
        with metrics.segment('transport.write'):
            result = self._link.send(headers, data, **kwargs)
        metrics.size('http.bodySent', len(data))
        return result

    def receive(self, header_type, **kwargs):
        with metrics.segment('transport.read'):
            head, data = self._link.receive(header_type, **kwargs)
        metrics.size('http.bodyReceived', len(data))
        return head, data


@contextmanager
def connect(directory, certificate, socket, *, server, peer_dns, timeout=10,
            admission=None, group=None, security_clock=None):
    """Wrap an accepted/connected socket; certificate and peer_dns are local config."""
    if admission is not None:
        from .transport import AdmissionLink
        require(group is not None, 'persistent connection requires an explicit local TLS group')
    api = tls.OpenSSL()
    group = link_group(directory) if group is None else tls_group(group)
    # The caller selects a dedicated listener/pool by policy. No retry with a different group.
    if admission is not None:
        require(admission().tls_group.casefold() == group.decode('ascii').casefold(),
                'connection group differs from current policy')
    with ExitStack() as stack:
        with metrics.segment('tls.context'):
            ctx, _ = stack.enter_context(api.context(directory, certificate, server=server, group=group))
        with metrics.segment('tls.handshake'):
            link, observation = stack.enter_context(http.channel(
                api, ctx, socket, server=server, group=group, peer=peer_dns, limit=body.MAX_BYTES,
                timeout=timeout))
        # Registered after the channel: runs before SSL_free on exit.
        stack.callback(metrics.close_link, metrics.open_link(link.ssl, socket, observation, server=server))
        cert = api.SSL_get0_peer_certificate(link.ssl)
        crypto = OpenSSL()
        local_cert = api.SSL_get_certificate(link.ssl)
        require(local_cert, 'local certificate')
        timed = TimedLink(link)
        managed = (AdmissionLink(timed, observation, server=server, policy=admission,
                                 connection_id=str(uuid4()), timeout=timeout,
                                 **({'clock': security_clock} if security_clock is not None else {}))
                   if admission is not None else timed)
        yield Session(managed, observation, crypto.export_public(api.X509_get0_pubkey(cert)),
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
    with metrics.segment('key.load'):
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
                    with metrics.segment('crypto.sign'):
                        return crypto.sign(algorithm, key, canonical)
