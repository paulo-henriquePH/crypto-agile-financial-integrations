"""Real S4-03 mTLS socket pair, independent of PostgreSQL or external networks."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import h11
from c1.runtime import http
from spikes.tls.certificates import issue_ca, issue_leaf
from tests.c1 import test_persistent_tls as baseline
from tests.platform.matrix_peer import observed_handle


class IdleWitness(unittest.TestCase):
    def test_peer_eof_idle_deadline_and_local_close_after_completed_exchange(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, "lab-ca")
            for role, kind in [("manager", "client"), ("platform", "server")]:
                issue_leaf(root, role, "lab-ca", kind, role + ".cafi.test", role)
            for reason in ("peer-eof", "idle-read-deadline", "local-socket-closed"):
                helper = baseline.PersistentTLS()
                with self.subTest(reason=reason):
                    try:
                        client, server = helper.pair(root, baseline.Clock(), "X25519", timeout=1.5)
                        request = h11.Request(
                            method="POST",
                            target="/echo",
                            headers=[("Host", "platform.cafi.test"), ("Content-Length", "1")],
                        )
                        client.link.send(request, b"q")
                        self.assertEqual(server.link.receive(h11.Request)[1], b"q")
                        server.link.send(
                            h11.Response(status_code=200, headers=[("Content-Length", "1")]), b"r"
                        )
                        self.assertEqual(client.link.receive(h11.Response)[1], b"r")
                        if reason == "peer-eof":
                            client.link.sock.close()
                        elif reason == "local-socket-closed":
                            server.link.retire()
                        rows = []
                        observed_handle(
                            server,
                            lambda s: s.link.receive(h11.Request),
                            "platform",
                            emit=lambda line, **_: rows.append(json.loads(line)),
                        )
                        (row,) = rows
                        self.assertEqual(
                            (row["reason"], row["connectionId"], row["tlsInputDelta"]),
                            (reason, server.link.connection_id, 0),
                        )
                        print(json.dumps(row))
                    finally:
                        helper.doCleanups()

    def test_idle_tls_read_deadline_after_descriptor_retired_during_select(self):
        from threading import Timer
        from unittest.mock import patch
        from spikes.tls import proof

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, "lab-ca")
            for role, kind in [("manager", "client"), ("platform", "server")]:
                issue_leaf(root, role, "lab-ca", kind, role + ".cafi.test", role)
            helper = baseline.PersistentTLS()
            try:
                client, server = helper.pair(root, baseline.Clock(), "X25519", timeout=.6)
                client.link.send(h11.Request(method="POST", target="/echo",
                                 headers=[("Host", "platform.cafi.test"), ("Content-Length", "1")]), b"q")
                server.link.receive(h11.Request)
                server.link.send(h11.Response(status_code=200, headers=[("Content-Length", "1")]), b"r")
                client.link.receive(h11.Response)
                system_select, timers, rows = proof.select, [], []

                def retire_while_waiting(read, write, error, timeout):
                    if read and read[0] is server.link.sock and not timers:
                        timer = Timer(.05, server.link.retire)
                        timers.append(timer)
                        timer.start()
                    return system_select(read, write, error, timeout)
                with patch.object(proof, 'select', retire_while_waiting):
                    observed_handle(server, lambda s: s.link.receive(h11.Request), 'platform',
                                    emit=lambda line, **kwargs: rows.append(json.loads(line)))
                timers[0].join()
                (row,) = rows
                self.assertEqual((row["reason"], row["socketDescriptor"], row["newAdmission"], row["tlsInputDelta"]),
                                 ("idle-deadline-after-local-close", -1, False, 0))
                self.assertLessEqual(row["deadlineMonotonic"], row["checkedMonotonic"])
                print(json.dumps(row))
            finally:
                helper.doCleanups()

    def test_completed_idle_tls_deadline_can_observe_peer_eof(self):
        from unittest.mock import patch
        from spikes.tls import proof

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, "lab-ca")
            for role, kind in [("manager", "client"), ("platform", "server")]:
                issue_leaf(root, role, "lab-ca", kind, role + ".cafi.test", role)
            helper = baseline.PersistentTLS()
            try:
                client, server = helper.pair(root, baseline.Clock(), "X25519", timeout=.6)
                client.link.send(h11.Request(method="POST", target="/echo",
                                 headers=[("Host", "platform.cafi.test"), ("Content-Length", "1")]), b"q")
                server.link.receive(h11.Request)
                server.link.send(h11.Response(status_code=200, headers=[("Content-Length", "1")]), b"r")
                client.link.receive(h11.Response)
                system_select, rows = proof.select, []

                def close_on_idle_timeout(read, write, error, timeout):
                    result = system_select(read, write, error, timeout)
                    if read and read[0] is server.link.sock and not any(result):
                        client.link.sock.close()
                    return result

                with patch.object(proof, 'select', close_on_idle_timeout):
                    observed_handle(server, lambda s: s.link.receive(h11.Request), 'platform',
                                    emit=lambda line, **kwargs: rows.append(json.loads(line)))
                (row,) = rows
                self.assertEqual((row["reason"], row["newAdmission"], row["tlsInputDelta"], row["tlsOutputDelta"]),
                                 ("peer-eof-at-idle-deadline", False, 0, 0))
                self.assertGreaterEqual(row["socketDescriptor"], 0)
                self.assertLessEqual(row["deadlineMonotonic"], row["checkedMonotonic"])
                print(json.dumps(row))
            finally:
                helper.doCleanups()

    def test_actual_tcp_channel_teardown_is_logged_after_proven_peer_eof_only(self):
        from concurrent.futures import ThreadPoolExecutor
        import socket
        from c1.runtime import connect
        from tests.platform.matrix_peer import diagnose_socket

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            issue_ca(root, "lab-ca")
            for role, kind in [("manager", "client"), ("platform", "server")]:
                issue_leaf(root, role, "lab-ca", kind, role + ".cafi.test", role)
            for first in (False, True):
                with (
                    self.subTest(first=first),
                    socket.create_server(("127.0.0.1", 0)) as listener,
                    socket.create_connection(listener.getsockname()) as left,
                    listener.accept()[0] as right,
                    ThreadPoolExecutor(1) as pool,
                ):
                    clock = baseline.Clock()
                    rows = []

                    def service(directory, role, sock, peer, callback, timeout):
                        with connect(
                            directory,
                            role,
                            sock,
                            server=True,
                            peer_dns=peer,
                            admission=clock.policy,
                            group="X25519",
                            timeout=timeout,
                        ) as session:
                            callback(session)
                            if not first:
                                callback(session)

                    def read(session):
                        session.link.receive(h11.Request)
                        session.link.send(
                            h11.Response(status_code=200, headers=[("Content-Length", "1")]), b"r"
                        )

                    future = pool.submit(
                        diagnose_socket,
                        service,
                        root,
                        "platform",
                        right,
                        "manager.cafi.test",
                        read,
                        3,
                        emit=lambda line, **_: rows.append(json.loads(line)),
                    )
                    with connect(
                        root,
                        "manager",
                        left,
                        server=False,
                        peer_dns="platform.cafi.test",
                        admission=clock.policy,
                        group="X25519",
                        timeout=3,
                    ) as client:
                        if not first:
                            client.link.send(
                                h11.Request(
                                    method="POST",
                                    target="/echo",
                                    headers=[("Host", "platform.cafi.test"), ("Content-Length", "1")],
                                ),
                                b"q",
                            )
                            self.assertEqual(client.link.receive(h11.Response)[1], b"r")
                        left.close()
                        future.result(timeout=5)
                    self.assertEqual(
                        [r["event"] for r in rows],
                        [
                            "session-ended-before-admission" if first else "idle-session-ended",
                            "post-eof-tls-observation",
                        ],
                    )
                    self.assertEqual(rows[0]["connectionId"], rows[1]["connectionId"])
                    self.assertEqual(rows[0]["tlsInputDelta"], 0)
                    self.assertEqual(rows[0]["peerHost"], "127.0.0.1")
                    self.assertFalse(rows[0]["newAdmission"])
                    print(json.dumps(rows))

    def test_first_request_failure_is_preserved(self):
        from types import SimpleNamespace

        link = SimpleNamespace(
            last_admission=None,
            active=None,
            http=SimpleNamespace(our_state=h11.SEND_RESPONSE, their_state=h11.DONE),
        )
        failure = http.TLSFailure("read", {"return": 0, "sslError": 1, "verifyCode": 0})

        def failed(_):
            raise failure

        with self.assertRaises(http.TLSFailure) as raised:
            observed_handle(SimpleNamespace(link=link), failed, "custodian")
        self.assertIs(raised.exception, failure)
