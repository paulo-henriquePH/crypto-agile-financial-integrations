"""One isolated loopback TCP listener. Server and generator have distinct PIDs."""

import json
import select
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from multiprocessing import get_context
from pathlib import Path
from queue import Queue
from threading import Lock
from uuid import uuid4

from c1 import metrics
from c1.runtime import connect, http, require
from spikes.tls.certificates import CLIENT_NAME, SERVER_NAME

from . import adapters
from .echo import Echo


def endpoint(protocol):
    media = b"application/jose+json" if protocol == "REST" else b"application/soap+xml"
    return http.Endpoint(b"/bench/echo", media, media, 200)


def snapshot(session, sock, server):
    metrics.open_link(
        session.link.ssl,
        sock,
        session.observation,
        server=server,
        ack_baseline=session.tcp_ack_baseline,
        persistent=True,
        reused=True,
    )


def serve_connection(sock, pki, manifest, output, lock):
    metrics.discard()
    security = manifest["security"]
    persistent = manifest["scenario"]["connection"] == "persistent"
    timeout = manifest["load"]["timeoutSeconds"]
    tls_only = manifest["scenario"]["kind"] == "tls"
    peer = None if tls_only else Echo(pki, security, "server", manifest["runId"])
    conn_id = str(uuid4())
    seq = 0
    with sock:
        sock.setblocking(False)
        with connect(
            pki,
            "server",
            sock,
            server=True,
            peer_dns=CLIENT_NAME,
            timeout=timeout,
            group=security["tlsGroup"],
            persistent=persistent,
        ) as session:
            if tls_only:
                row = {"sessionId": conn_id, "seq": 0, "metrics": metrics.take()}
                with lock:
                    output.write(json.dumps(row) + "\n")
                return
            while True:
                if seq:
                    # Wait for a request or an orderly TCP close before advancing
                    # the exchange. Peeking never consumes TLS bytes.
                    select.select([sock], [], [])
                    if not sock.recv(1, socket.MSG_PEEK):
                        break
                    snapshot(session, sock, True)
                exchange = {}

                def handle(wire, exchange=exchange):
                    mid, item = peer.decode(wire)
                    rid, answer = peer.encode(adapters.result(item), mid)
                    exchange.update(id=item["id"], messageId=mid, responseId=rid)
                    return answer

                endpoint(peer.protocol).serve(session.link, handle)
                row = dict(**exchange, sessionId=conn_id, seq=seq, metrics=metrics.take())
                with lock:
                    output.write(json.dumps(row) + "\n")
                    output.flush()
                if not persistent:
                    break
                seq += 1


def service(pki, manifest, output_path, pipe, stop):
    futures = []
    lock = Lock()
    with Path(output_path).open("x", encoding="utf8") as output, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(64)
        listener.settimeout(0.1)
        pipe.send(listener.getsockname()[1])
        pipe.close()
        with ThreadPoolExecutor(max_workers=manifest["load"]["clients"] + 1) as pool:
            while not stop.is_set():
                try:
                    sock, _ = listener.accept()
                except TimeoutError:
                    continue
                futures.append(pool.submit(serve_connection, sock, pki, manifest, output, lock))
            for future in futures:
                future.result()


class Lane:
    def __init__(self, manifest, pki, port):
        self.manifest = manifest
        self.pki, self.port = pki, port
        self.stack = ExitStack()
        self.tls_only = manifest["scenario"]["kind"] == "tls"
        self.peer = None if self.tls_only else Echo(pki, manifest["security"], "client", manifest["runId"])
        self.session = None
        self.seq = 0

    def close(self):
        self.stack.close()
        self.session = None

    def submit(self, item, timeout):
        persistent = self.manifest["scenario"]["connection"] == "persistent"
        if self.session is None:
            self.sid, self.seq = str(uuid4()), 0
            with metrics.segment("tcp.connect"):
                self.sock = self.stack.enter_context(
                    socket.create_connection(("127.0.0.1", self.port), timeout)
                )
            self.sock.setblocking(False)
            self.session = self.stack.enter_context(
                connect(
                    self.pki,
                    "client",
                    self.sock,
                    server=False,
                    peer_dns=SERVER_NAME,
                    group=self.manifest["security"]["tlsGroup"],
                    persistent=persistent,
                    timeout=timeout,
                )
            )
        else:
            snapshot(self.session, self.sock, False)
        if self.tls_only:
            row = {"id": item["id"], "sessionId": self.sid, "seq": 0, "metrics": metrics.take()}
            self.close()
            return row
        try:
            mid, body = self.peer.encode(item)
            response = endpoint(self.peer.protocol).post(self.session.link, SERVER_NAME, body)
            rid, value = self.peer.decode(response, mid)
            require(value == adapters.result(item), "different echo result")
            row = {
                "id": item["id"],
                "messageId": mid,
                "responseId": rid,
                "sessionId": self.sid,
                "seq": self.seq,
                "metrics": metrics.take(),
            }
            self.seq += 1
        except BaseException:
            self.close()
            metrics.discard()
            raise
        if not persistent:
            self.close()
        return row


@contextmanager
def transport(pki, manifest, server_path):
    ctx = get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    stop = ctx.Event()
    process = ctx.Process(target=service, args=(pki, manifest, server_path, child, stop))
    process.start()
    child.close()
    lanes = []
    available = Queue()
    try:
        require(parent.poll(10), "echo listener readiness timeout")
        port = parent.recv()
        for _ in range(manifest["load"]["clients"]):
            lane = Lane(manifest, pki, port)
            lanes.append(lane)
            available.put(lane)

        def submit(item, timeout):
            lane = available.get(timeout=timeout)
            try:
                return lane.submit(item, timeout)
            finally:
                available.put(lane)

        yield submit
    finally:
        parent.close()
        for lane in lanes:
            lane.close()
        stop.set()
        process.join(manifest["load"]["timeoutSeconds"] + 5)
        if process.is_alive():
            process.terminate()
            process.join(5)
        require(process.exitcode == 0, "echo listener failed")
