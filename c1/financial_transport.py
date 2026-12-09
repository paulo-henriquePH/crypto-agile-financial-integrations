"""Policy-owned financial connections. One-shot exchanges remain the default."""

import atexit
from contextlib import contextmanager, ExitStack
import os
import socket
import sys
from threading import Lock
from time import monotonic

from . import live_policy, metrics
from .runtime import connect, require
from .transport import PolicyConnections


def persistent():
    mode = os.environ.get('CAFI_CONNECTION_REGIME', 'new')
    require(mode in ('new', 'persistent'), 'unknown connection regime')
    require(mode == 'new' or live_policy.enabled(), 'persistent sessions require live policy')
    return mode == 'persistent'


class Pool:
    def __init__(self, directory):
        self.contexts = {}
        self.lock = Lock()
        self.owner = PolicyConnections(
            lambda link, _: live_policy.transport_policy(directory, link),
            interval=0.25,
            close_idle=self.close_context,
        )
        atexit.register(self.owner.close)

    def close_context(self, session, error=(None, None, None)):
        with self.lock:
            context = self.contexts.pop(session.link.connection_id, None)
        if context:
            context.__exit__(*error)

    def keep(self, session, stack):
        with self.lock:
            self.contexts[session.link.connection_id] = stack.pop_all()


_pools = {}
_lock = Lock()


def pool(directory, link, server, timeout):
    key = (directory, link, server, timeout)
    with _lock:
        if key not in _pools:
            _pools[key] = Pool(directory)
        return _pools[key]


def next_measurement(session, *, server):
    return metrics.open_link(
        session.link.ssl, session.link.sock, session.observation, server=server, ack_baseline=session.tcp_ack_baseline, persistent=True, reused=True
    )


@contextmanager
def client_session(directory, role, peer, connect_timeout, timeout, *, fresh=False):
    reusable = persistent()
    link = peer.removesuffix('.cafi.test')
    sessions = pool(directory, link, False, timeout) if reusable else None
    session = sessions.owner.checkout(link, 'request', peer) if reusable and not fresh else None
    if session is not None and (session.link.last_admission is None
                                or session.link.last_admission.deadline <= monotonic()):
        # A peer can already be timing out an idle read while this caller prepares its request.
        sessions.owner.discard(session)
        sessions.close_context(session)
        session = None
    with ExitStack() as stack:
        if session is None:
            deadline = monotonic() + timeout
            with metrics.segment('tcp.connect'):
                sock = stack.enter_context(
                    socket.create_connection((peer, 8443), timeout=min(timeout, connect_timeout))
                )
            session = stack.enter_context(
                connect(
                    directory,
                    role,
                    sock,
                    server=False,
                    peer_dns=peer,
                    timeout=deadline - monotonic(),
                    persistent=reusable,
                )
            )
            if reusable:
                sessions.owner.register(session, link, 'request', peer)
                sessions.keep(session, stack)
        else:
            next_measurement(session, server=False)
        try:
            yield session
        except BaseException:
            if reusable:
                metrics.finish_exchange()
                sessions.owner.discard(session)
                sessions.close_context(session, sys.exc_info())
            raise
        else:
            if reusable:
                metrics.finish_exchange()
                if not sessions.owner.release(session):
                    sessions.close_context(session)


def serve_socket(directory, role, sock, peer, handle, timeout=10):
    reusable = persistent()
    with connect(
        directory, role, sock, server=True, peer_dns=peer, timeout=timeout, persistent=reusable
    ) as session:
        if not reusable:
            return handle(session)
        sessions = pool(directory, role, True, timeout)
        sessions.owner.register(session, role, 'request', peer)
        try:
            handle(session)
            while not session.link.poisoned and session.link.active is None:
                record = next_measurement(session, server=True)
                try:
                    handle(session)
                finally:
                    metrics.close_link(record)
        finally:
            sessions.owner.discard(session)
