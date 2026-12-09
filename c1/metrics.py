"""S3-07 measures kept outside the wire: monotonic layer timings, sizes and resources.

Each thread holds at most one open record. The first segment, size or TLS
observation of an attempt opens it; ``take()`` closes it and returns a JSON-safe
summary for the process log. Segment durations are *exclusive*: a nested segment
is subtracted from its parent, so the segments of one record never overlap and
their sum never exceeds ``totalNs``. Nothing here is written to HTTP, JWS or SOAP.

This module imports no OpenSSL binding at import time, so host-side verifiers can
read the dictionary below without the pinned runtime.
"""
from contextlib import contextmanager
import os
import struct
import threading
import time

SCHEMA = 'cafi-s3-07-measures/1'
CLOCK = 'time.perf_counter_ns'
REGIME = 'new-connection-per-exchange'

# name: (layer, reporting unit, definition). Recorded values are always integer ns.
SEGMENTS = {
    'tcp.connect': ('transport', 'ms', 'socket.create_connection no cliente, antes de qualquer byte TLS'),
    'tls.context': ('handshake', 'ms', 'SSL_CTX com grupo único, suíte, cadeia, chave TLS e controles de sessão'),
    'tls.handshake': ('handshake', 'ms', 'SSL_new/SSL_set_fd até SSL_connect/SSL_accept concluído e leitura '
                                         'OpenSSL da sessão viva (grupo, suíte, cadeia/SAN)'),
    'transport.write': ('transport', 'ms', 'SSL_write_ex do cabeçalho e corpo HTTP/1.1 (h11)'),
    'transport.read': ('transport', 'ms', 'SSL_read_ex e framing h11 até o corpo completo; inclui a espera '
                                          'pelo par (no servidor, também o preparo do cliente na conexão aberta)'),
    'message.template': ('serialization', 'us', 'análise do modelo local (envelope v1 lógico) antes da emissão'),
    'message.parse': ('serialization', 'us', 'desserialização, estrutura, esquemas e Base64 do corpo recebido; '
                                             'no envelope v1 inclui o JCS, inseparável no parser S2-02'),
    'message.canonicalize': ('canonicalization', 'us', 'JCS do documento e dos cabeçalhos JWS emitidos; '
                                                       'Exclusive C14N do Body e de SignedInfo, inclusive no cálculo de admissão SOAP'),
    'message.serialize': ('serialization', 'us', 'codificação final: JWS General JSON (JCS), árvore SOAP '
                                                 'WS-Security e etree.tostring, ou json.dumps do v1'),
    'key.load': ('signature', 'us', 'leitura do PEM privado montado e conferência com a SPKI cadastrada'),
    'crypto.sign': ('signature', 'us', 'uma chamada EVP de assinatura (contexto incluído), sem serialização'),
    'crypto.verify': ('signature', 'us', 'uma verificação EVP, incluindo importação e public_check da SPKI '
                                         'cadastrada (sem cache)'),
    'persistence': ('persistence', 'ms', 'conexão/consulta de titularidade e transação PostgreSQL do efeito, '
                                         'recibo ou resposta verificada'),
}
SIZES = {
    'http.bodySent': 'bytes do corpo HTTP escrito por esta ponta (sem cabeçalhos)',
    'http.bodyReceived': 'bytes do corpo HTTP lido por esta ponta (sem cabeçalhos)',
}
TLS_FIELDS = {
    'bytesRead': 'BIO_number_read do BIO de socket: bytes TLS lidos (registros, sem TCP/IP)',
    'bytesWritten': 'BIO_number_written do BIO de socket: bytes TLS escritos',
    'segmentsIn': 'TCP_INFO tcpi_segs_in: segmentos TCP recebidos, inclusive SYN/ACK',
    'segmentsOut': 'TCP_INFO tcpi_segs_out: segmentos TCP enviados, inclusive SYN/ACK',
    'tcpBytesReceived': 'TCP_INFO tcpi_bytes_received: bytes de carga TCP recebidos pelo kernel',
    'tcpBytesAcked': 'Variação de TCP_INFO tcpi_bytes_acked desde a conexão TCP estabelecida, antes do TLS',
    'tcpInfo': 'kernel quando TCP_INFO veio completo; unavailable (campos TCP null) em socketpair ou emulação '
               'que trunca a estrutura',
}
TCP_FIELDS = ('segmentsIn', 'segmentsOut', 'tcpBytesReceived', 'tcpBytesAcked')
PROCESS_FIELDS = {
    'pid': 'processo que emitiu o registro',
    'exchanges': 'registros fechados neste processo até este (contagem de operações)',
    'uptimeNs': 'intervalo monotônico desde a importação do módulo no processo',
    'cpuUserNs': 'getrusage(RUSAGE_SELF).ru_utime do processo inteiro',
    'cpuSystemNs': 'getrusage(RUSAGE_SELF).ru_stime do processo inteiro',
    'maxRssKiB': 'getrusage(RUSAGE_SELF).ru_maxrss (KiB no Linux)',
    'rssKiB': '/proc/self/statm residente no fechamento do registro',
}
# Exchange classes for analysis; financial waiting is never part of a record.
MEASURES = {'CREATE_OPERATION': 'acceptance', 'SUBMIT_INSTRUCTION': 'acceptance',
            'REGISTER_OPERATION': 'publication', 'QUERY_OPERATION': 'query',
            'QUERY_INSTRUCTION': 'query', 'QUERY_ADMIN_RECORD': 'query'}

_local = threading.local()
_lock = threading.Lock()
_started = time.perf_counter_ns()
_closed = 0
_bindings = None


class _Record:
    def __init__(self):
        self.start = time.perf_counter_ns()
        self.cpu = time.thread_time_ns()
        self.stack = []
        self.timings = {}
        self.sizes = {}
        self.tls = {}
        self.mechanisms = {}
        self.policy = {}
        self.link = None
        self.connection = None
        self.observed = None


def _current():
    record = getattr(_local, 'record', None)
    if record is None:
        record = _local.record = _Record()
    return record


@contextmanager
def segment(name):
    record = _current()
    record.stack.append(0)
    start = time.perf_counter_ns()
    try:
        yield
    finally:
        elapsed = time.perf_counter_ns() - start
        nested = record.stack.pop()
        count, total = record.timings.get(name, (0, 0))
        record.timings[name] = (count + 1, total + elapsed - nested)
        if record.stack:
            record.stack[-1] += elapsed


def size(name, value):
    _current().sizes.setdefault(name, []).append(int(value))


def mechanism(kind, algorithm, key_id, signature_bytes, public_key_bytes):
    _current().mechanisms.setdefault(kind, []).append(dict(
        algorithm=algorithm, keyId=key_id, signatureBytes=int(signature_bytes),
        publicKeyBytes=int(public_key_bytes)))


def policy(kind, direction):
    _current().policy[kind] = dict(wireFormat=direction.wire, signatureProfile=direction.profile,
                                   version=direction.version, tlsGroup=direction.tls_group)


def _tls():
    global _bindings
    if _bindings is None:
        import ctypes as c
        from spikes.tls import proof
        ssl, crypto = c.CDLL(str(proof.LIBSSL)), c.CDLL(str(proof.LIBCRYPTO))
        found = {}
        for library, name, result in ((ssl, 'SSL_get_rbio', c.c_void_p), (ssl, 'SSL_get_wbio', c.c_void_p),
                                      (ssl, 'SSL_pending', c.c_int), (ssl, 'SSL_has_pending', c.c_int),
                                      (crypto, 'BIO_number_read', c.c_uint64),
                                      (crypto, 'BIO_number_written', c.c_uint64)):
            function = getattr(library, name)
            function.restype, function.argtypes = result, [c.c_void_p]
            found[name] = function
        _bindings = found
    return _bindings


def tcp_ack_baseline(sock):
    import socket
    if sock.family in (socket.AF_INET, socket.AF_INET6):
        try:
            raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
            if len(raw) >= 144:
                return struct.unpack_from('=Q', raw, 120)[0]
        except (OSError, AttributeError):
            pass
    return None


def _snapshot(ssl, sock, ack_baseline):
    """Counters read from the TLS terminator and the kernel socket, never from the peer."""
    import socket
    api = _tls()
    rbio, wbio = api['SSL_get_rbio'](ssl), api['SSL_get_wbio'](ssl)
    if not rbio or not wbio:
        raise RuntimeError('TLS BIO unavailable for measures')
    counters = dict(bytesRead=api['BIO_number_read'](rbio), bytesWritten=api['BIO_number_written'](wbio),
                    **dict.fromkeys(TCP_FIELDS), tcpInfo='unavailable')
    if sock.family in (socket.AF_INET, socket.AF_INET6):  # socketpair() in unit tests has no TCP state
        raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
        # amd64 user-mode emulation (Rosetta/QEMU) returns a truncated structure: report it, never guess.
        if len(raw) >= 144:
            acked, received = struct.unpack_from('=QQ', raw, 120)
            segments_out, segments_in = struct.unpack_from('=II', raw, 136)
            if ack_baseline is None or acked < ack_baseline:
                raise ValueError('TCP acknowledgement baseline unavailable')
            counters.update(segmentsIn=segments_in, segmentsOut=segments_out,
                            tcpBytesReceived=received, tcpBytesAcked=acked-ack_baseline, tcpInfo='kernel')
    return counters


def _guarded(ssl, sock, ack_baseline):
    """Measures never change the financial path: a failed read is kept visible and invalidates the run."""
    try:
        return _snapshot(ssl, sock, ack_baseline)
    except (OSError, RuntimeError, ValueError) as exc:
        return dict(dict.fromkeys(('bytesRead', 'bytesWritten', *TCP_FIELDS)), tcpInfo=f'error:{type(exc).__name__}')


def open_link(ssl, sock, observation, *, server, ack_baseline, persistent=False, reused=False):
    """Called once per connection right after the handshake; returns the owning record."""
    record = _current()
    import socket
    record.link = (ssl, sock, ack_baseline)
    inet = sock.family in (socket.AF_INET, socket.AF_INET6)
    record.connection = dict(regime='persistent' if persistent else REGIME, role='server' if server else 'client',
                             localPort=sock.getsockname()[1] if inet else None,
                             peerPort=sock.getpeername()[1] if inet else None)
    record.observed = {k: observation[k] for k in ('protocol', 'group', 'ciphersuite', 'peerDnsSan')}
    start = _guarded(ssl, sock, ack_baseline)
    if not reused:
        record.tls['handshake'] = start
    if persistent:
        record.tls['start'] = start
    return record


def admission(value):
    record = _current()
    if record.connection is not None:
        record.connection.update(connectionId=value.connection_id, admittedAt=value.admitted_at.isoformat(),
                                 admittedPolicyVersion=value.policy_version, admittedGroup=value.group)


def finish_exchange():
    close_link(_current())


def close_link(record):
    """Final counters before SSL_free, unless the record was already taken."""
    if record.link is not None:
        record.tls['final'] = _guarded(*record.link)
        record.link = None


def _rss_kib():
    with open('/proc/self/statm', 'rb') as stream:
        resident = int(stream.read().split()[1])
    return resident * os.sysconf('SC_PAGE_SIZE') // 1024


def discard():
    _local.record = None


def take():
    """Close this thread's record; ``None`` when nothing was measured."""
    global _closed
    import resource
    record = getattr(_local, 'record', None)
    _local.record = None
    if record is None:
        return None
    close_link(record)
    now = time.perf_counter_ns()
    with _lock:
        _closed += 1
        closed = _closed
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return dict(
        schema=SCHEMA, clock=CLOCK, connection=record.connection, observed=record.observed,
        totalNs=now - record.start, threadCpuNs=time.thread_time_ns() - record.cpu,
        timings={name: dict(count=count, ns=ns) for name, (count, ns) in sorted(record.timings.items())},
        sizes=record.sizes, tls=record.tls, mechanisms=record.mechanisms, policy=record.policy,
        process=dict(pid=os.getpid(), exchanges=closed, uptimeNs=now - _started,
                     cpuUserNs=round(usage.ru_utime * 1e9), cpuSystemNs=round(usage.ru_stime * 1e9),
                     maxRssKiB=usage.ru_maxrss, rssKiB=_rss_kib()))


def _raw_public_bytes(spki):
    """Length of the subjectPublicKey BIT STRING payload in a DER SPKI."""
    def header(data, at):
        tag, first = data[at], data[at + 1]
        if first < 0x80:
            return tag, at + 2, first
        count = first & 0x7F
        return tag, at + 2 + count, int.from_bytes(data[at + 2:at + 2 + count], 'big')
    tag, at, _ = header(spki, 0)
    if tag != 0x30:
        raise ValueError('SPKI sequence')
    tag, start, length = header(spki, at)
    tag, start, length = header(spki, start + length)
    if tag != 0x03 or spki[start] != 0 or start + length != len(spki):
        raise ValueError('SPKI bit string')
    return length - 1


def primitives(iterations):
    """Key generation, signing and verification outside the flow (functional sample, not a benchmark)."""
    from hashlib import shake_256
    from c1 import ecdsa_wire
    from tests.contracts.signed_crypto import BYTE, ECDSA, INT, ML_DSA, PTR, SIZE, OpenSSL, ml
    crypto = OpenSSL()
    message = shake_256(b'cafi-s3-07-primitives').digest(1024)
    result = dict(schema=SCHEMA, clock=CLOCK, runtime=crypto.version, iterations=iterations,
                  messageBytes=len(message), algorithms={})
    for algorithm in (ECDSA, ML_DSA):
        keygen, signing, verifying, wire_lengths, der_lengths = [], [], [], set(), set()
        for _ in range(iterations):
            start = time.perf_counter_ns()
            with crypto.generate(algorithm):
                keygen.append(time.perf_counter_ns() - start)
        with crypto.generate(algorithm) as key:
            spki = crypto.export_public(key)
            with crypto.public(algorithm, spki) as public:
                for _ in range(iterations):
                    start = time.perf_counter_ns()
                    signature = crypto.sign(algorithm, key, message)
                    signing.append(time.perf_counter_ns() - start)
                    der_lengths.add(len(signature))
                    wire = ecdsa_wire.to_raw(crypto, signature) if algorithm == ECDSA else signature
                    wire_lengths.add(len(wire))
                    with crypto.operation(algorithm, public, False) as (ctx, op):
                        verify = crypto.bind(op, INT, PTR, BYTE, SIZE, BYTE, SIZE)
                        start = time.perf_counter_ns()
                        ok = verify(ctx, ml.buffer(signature), len(signature), ml.buffer(message), len(message))
                        verifying.append(time.perf_counter_ns() - start)
                    if ok != 1:
                        raise RuntimeError('primitive verification failed')
        result['algorithms'][algorithm] = dict(
            publicKeySpkiBytes=len(spki), publicKeyRawBytes=_raw_public_bytes(spki),
            signatureWireBytes=sorted(wire_lengths), signatureEvpBytes=sorted(der_lengths),
            keygenNs=keygen, signNs=signing, verifyNs=verifying)
    return result


if __name__ == '__main__':
    import argparse
    import json
    parser = argparse.ArgumentParser(description=primitives.__doc__)
    parser.add_argument('command', choices=('primitives', 'dictionary'))
    parser.add_argument('--iterations', type=int, default=20)
    args = parser.parse_args()
    if args.command == 'dictionary':
        print(json.dumps(dict(schema=SCHEMA, clock=CLOCK, regime=REGIME, segments=SEGMENTS, sizes=SIZES,
                              tls=TLS_FIELDS, process=PROCESS_FIELDS, measures=MEASURES), ensure_ascii=False))
    else:
        if not 1 <= args.iterations <= 1000:
            parser.error('iterations must be in [1, 1000]')
        print(json.dumps(primitives(args.iterations)))
