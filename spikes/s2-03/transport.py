"""One HTTP/1.1 exchange per directly authenticated TLS connection."""
from contextlib import contextmanager
import ctypes as c
from dataclasses import dataclass
from time import monotonic

import h11

if __package__:
    from spikes.tls.proof import require
else:
    from proof import require  # standalone gate


class TLSFailure(Exception):
    def __init__(self, stage, result):
        super().__init__(stage, result)
        self.detail = {'stage': stage, **result}


class WriteDeadlineExpired(TimeoutError):
    """A caller-supplied deadline stopped TLS writes, not response reads."""


class Channel:
    def __init__(self, api, ssl, sock, deadline, role, limit):
        self.api, self.ssl, self.sock, self.deadline = api, ssl, sock, deadline
        self.http = h11.Connection(role, max_incomplete_event_size=16384)
        self.limit = limit
        self.timeout = deadline - monotonic()

    def next_exchange(self):
        """Advance only after both sides completed the preceding HTTP exchange."""
        if self.http.our_state is h11.DONE and self.http.their_state is h11.DONE:
            self.http.start_next_cycle()
            self.deadline = monotonic() + self.timeout
        else:
            require(self.http.our_state is h11.IDLE and self.http.their_state is h11.IDLE,
                    'HTTP exchange still in progress')

    def io(self, stage, op, *args, deadline=None):
        result = self.api.io(op, self.ssl, self.sock, self.deadline if deadline is None else deadline, *args)
        if result['return'] != 1:
            raise TLSFailure(stage, result)

    def send(self, headers, body, *, write_deadline=None):
        if isinstance(headers, h11.Request):
            self.next_exchange()
        require(len(body) <= self.limit, 'outbound body limit')
        bounded = write_deadline is not None and write_deadline <= self.deadline
        deadline = write_deadline if bounded else self.deadline
        for event in (headers, h11.Data(data=body), h11.EndOfMessage()):
            data = self.http.send(event)
            while data:
                count = c.c_size_t()
                try:
                    self.io('write', self.api.SSL_write_ex, data, len(data), c.byref(count), deadline=deadline)
                except TimeoutError as exc:
                    if bounded:
                        raise WriteDeadlineExpired('caller write deadline') from exc
                    raise
                require(0 < count.value <= len(data), 'short TLS write without progress')
                data = data[count.value:]

    def receive(self, header_type, *, on_headers=None, deadline=None):
        # A reused server connection waits for the next request before its admission timeout begins.
        idle_cycle = (header_type is h11.Request and self.http.our_state is h11.DONE
                      and self.http.their_state is h11.DONE)
        if header_type is h11.Request:
            self.next_exchange()
        if deadline is not None:
            self.deadline = min(self.deadline, deadline)
        head, body, length = None, bytearray(), None
        http_bytes = len(self.http.trailing_data[0])
        while True:
            event = self.http.next_event()
            if event is h11.NEED_DATA:
                buf, count = c.create_string_buffer(8192), c.c_size_t()
                try:
                    self.io('read', self.api.SSL_read_ex, buf, len(buf), c.byref(count))
                except (TLSFailure, TimeoutError) as error:
                    if header_type is h11.Response:
                        error.response_read = dict(operation='SSL_read_ex', receivedHttpBytes=http_bytes,
                            responseHeadersReceived=head is not None, pendingHttpBytes=len(self.http.trailing_data[0]),
                            deadlineMonotonic=self.deadline, observedMonotonic=monotonic())
                    raise
                http_bytes += count.value
                require(count.value > 0, 'empty TLS read')
                self.http.receive_data(buf.raw[:count.value])
            elif isinstance(event, header_type) and head is None:
                head = event
                lengths = [v for k, v in head.headers if k == b'content-length']
                require(len(lengths) == 1 and len(lengths[0]) <= 10 and lengths[0].isdigit()
                        and not any(k == b'transfer-encoding' for k, _ in head.headers),
                        'expected Content-Length framing')
                length = int(lengths[0])
                require(length <= self.limit, 'inbound body limit')
                if on_headers is not None:
                    admission_deadline = on_headers(head)
                    if admission_deadline is not None:
                        if idle_cycle and deadline is None:
                            self.deadline = admission_deadline
                        else:
                            self.deadline = min(self.deadline, admission_deadline)
            elif isinstance(event, h11.Data) and head is not None:
                require(len(body) + len(event.data) <= length, 'inbound body length')
                body.extend(event.data)
            elif isinstance(event, h11.EndOfMessage) and head is not None:
                require(len(body) == length and not event.headers, 'incomplete body or trailers')
                return head, bytes(body)
            else:
                raise ValueError('unexpected HTTP event')


@contextmanager
def channel(api, ctx, sock, *, server, group, peer, limit, timeout=10):
    with api.connection(ctx, sock, peer) as ssl:
        link = Channel(api, ssl, sock, monotonic() + timeout, h11.SERVER if server else h11.CLIENT, limit)
        link.io('handshake', api.SSL_accept if server else api.SSL_connect)
        def observe():
            return api.observed(ssl, group, peer)
        identity = observe()
        yield link, identity
        require(observe() == identity, 'TLS observations changed during HTTP exchange')


@dataclass(frozen=True)
class Endpoint:
    path: bytes
    request_type: bytes
    response_type: bytes
    status: int

    def headers(self, media, body):
        return [(b'Content-Type', media), (b'Content-Length', str(len(body)).encode())]

    def check_media(self, head, media):
        require([v for k, v in head.headers if k == b'content-type'] == [media], 'content type/action')

    def post(self, link, host, body):
        head = h11.Request(method=b'POST', target=self.path, headers=[
            (b'Host', host.encode()), *self.headers(self.request_type, body)])
        link.send(head, body)
        head, result = link.receive(h11.Response)
        require(head.status_code == self.status, 'unexpected HTTP response')
        self.check_media(head, self.response_type)
        return result

    def serve(self, link, handler):
        head, body = link.receive(h11.Request)
        require(head.method == b'POST' and head.target == self.path, 'method/path')
        self.check_media(head, self.request_type)
        result = handler(body)
        link.send(h11.Response(status_code=self.status, headers=self.headers(self.response_type, result)), result)
