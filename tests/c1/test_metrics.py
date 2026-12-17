"""S3-07: measures stay off the wire, use one monotonic clock and match emitted bytes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import re
import socket
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import h11

from c1 import metrics
from c1.runtime import ROOT, connect
from deploy.platform.identity import provision_link


class Accounting(unittest.TestCase):
    def setUp(self):
        metrics.discard()

    def test_nested_segments_are_exclusive_and_bounded_by_total(self):
        with metrics.segment('message.serialize'):
            time.sleep(.02)
            with metrics.segment('crypto.sign'):
                time.sleep(.03)
            with metrics.segment('crypto.sign'):
                time.sleep(.01)
        metrics.size('http.bodySent', 10)
        record = metrics.take()
        timings = record['timings']
        self.assertEqual(timings['crypto.sign']['count'], 2)
        self.assertGreaterEqual(timings['crypto.sign']['ns'], 40_000_000)
        self.assertGreaterEqual(timings['message.serialize']['ns'], 20_000_000)
        self.assertLess(timings['message.serialize']['ns'], 40_000_000)  # child time removed
        self.assertLessEqual(sum(t['ns'] for t in timings.values()), record['totalNs'])
        self.assertEqual((record['schema'], record['clock']), (metrics.SCHEMA, metrics.CLOCK))
        self.assertEqual(record['sizes'], {'http.bodySent': [10]})
        process = record['process']
        self.assertEqual(process['pid'], os.getpid())
        self.assertTrue(process['maxRssKiB'] > 0 and process['rssKiB'] > 0 and process['exchanges'] >= 1)
        self.assertGreaterEqual(process['uptimeNs'], record['totalNs'])
        self.assertIsNone(metrics.take())
        self.assertTrue(time.get_clock_info('perf_counter').monotonic)

    def test_discard_and_thread_isolation(self):
        with metrics.segment('persistence'):
            pass
        metrics.discard()
        self.assertIsNone(metrics.take())
        with metrics.segment('persistence'):
            pass
        with ThreadPoolExecutor(1) as pool:
            self.assertIsNone(pool.submit(metrics.take).result())
        self.assertEqual(metrics.take()['timings']['persistence']['count'], 1)

    def test_dictionary_covers_instrumented_names(self):
        used = set()
        for path in [*ROOT.glob('c1/*.py'), *ROOT.glob('services/*/*.py')]:
            used |= set(re.findall(r"metrics\.segment\('([^']+)'\)", path.read_text(encoding='utf-8')))
            used |= {f'size:{n}' for n in re.findall(r"metrics\.size\('([^']+)'", path.read_text(encoding='utf-8'))}
        segments = {name for name in used if not name.startswith('size:')}
        self.assertEqual(segments, set(metrics.SEGMENTS))
        self.assertEqual({name[5:] for name in used if name.startswith('size:')}, set(metrics.SIZES))
        table = (ROOT / 'README.md').read_text(encoding='utf-8').split('## Dicionário de medidas', 1)[1]
        for name in [*metrics.SEGMENTS, *metrics.SIZES, *metrics.TLS_FIELDS, *metrics.PROCESS_FIELDS]:
            self.assertIn(f'`{name}`', table)
        for layer, unit, _ in metrics.SEGMENTS.values():
            self.assertIn(unit, ('us', 'ms'))
            self.assertIn(layer, ('transport', 'handshake', 'serialization', 'canonicalization',
                                  'signature', 'persistence'))


class Primitives(unittest.TestCase):
    def test_sizes_match_specifications(self):
        result = metrics.primitives(2)
        ecdsa, mldsa = result['algorithms']['ECDSA-P256-SHA256'], result['algorithms']['ML-DSA-65']
        self.assertEqual((ecdsa['publicKeySpkiBytes'], ecdsa['publicKeyRawBytes'], ecdsa['signatureWireBytes']),
                         (91, 65, [64]))
        self.assertEqual((mldsa['publicKeySpkiBytes'], mldsa['publicKeyRawBytes'], mldsa['signatureWireBytes']),
                         (1974, 1952, [3309]))
        for item in (ecdsa, mldsa):
            for key in ('keygenNs', 'signNs', 'verifyNs'):
                self.assertEqual(len(item[key]), 2)
                self.assertTrue(all(isinstance(v, int) and v > 0 for v in item[key]))


class Link(unittest.TestCase):
    def exchange(self, base, group, left, right):
        listener = connect(base / 'custodian', 'custodian', right, server=True, peer_dns='platform.cafi.test')
        with ExitStack() as stack, ThreadPoolExecutor(1) as pool:
            def serve():
                with listener as session:
                    _, received = session.link.receive(h11.Request)
                    session.link.send(h11.Response(status_code=200, headers=[('Content-Length', '2')]), b'OK')
                    return received, metrics.take()
            pending = pool.submit(serve)
            sender = stack.enter_context(connect(base / 'platform', 'platform', left, server=False,
                                                 peer_dns='custodian.cafi.test'))
            body = b'{"synthetic":true}'
            sender.link.send(h11.Request(method='POST', target='/probe', headers=[
                ('Host', 'custodian.cafi.test'), ('Content-Length', str(len(body)))]), body)
            _, response = sender.link.receive(h11.Response)
            stack.close()
            client = metrics.take()
            received, server = pending.result()
        self.assertEqual((received, response), (body, b'OK'))
        return client, server, body

    def test_tls_counters_and_bodies_pair_across_both_ends(self):
        for family in ('unix', 'tcp'):
            with self.subTest(family=family), TemporaryDirectory() as tmp, ExitStack() as owner:
                base = Path(tmp)
                for role in ('platform', 'custodian'):
                    (base / role).mkdir()
                with patch.dict(os.environ, {'CAFI_TLS_GROUP': 'X25519MLKEM768', 'CAFI_REQUEST_PROFILE': 'jws-es256'}):
                    provision_link('platform', 'custodian', base)
                if family == 'unix':
                    left, right = socket.socketpair()
                else:
                    server_socket = owner.enter_context(socket.create_server(('127.0.0.1', 0)))
                    left = socket.create_connection(server_socket.getsockname())
                    right, _ = server_socket.accept()
                owner.enter_context(left)
                owner.enter_context(right)
                metrics.discard()
                client, server, body = self.exchange(base, 'X25519MLKEM768', left, right)
                self.assertEqual((client['connection']['role'], server['connection']['role']), ('client', 'server'))
                for record in (client, server):
                    self.assertEqual(record['observed']['group'].upper(), 'X25519MLKEM768')
                    self.assertEqual(record['timings']['tls.handshake']['count'], 1)
                    self.assertEqual(set(record['tls']), {'handshake', 'final'})
                self.assertEqual(client['sizes'], {'http.bodySent': [len(body)], 'http.bodyReceived': [2]})
                self.assertEqual(server['sizes'], {'http.bodyReceived': [len(body)], 'http.bodySent': [2]})
                for stage in ('handshake', 'final'):
                    c, s = client['tls'][stage], server['tls'][stage]
                    self.assertEqual(c['bytesWritten'], s['bytesRead'], stage)
                    self.assertEqual(s['bytesWritten'], c['bytesRead'], stage)
                self.assertGreater(client['tls']['handshake']['bytesRead'], 1088)  # ML-KEM-768 share + cert
                if family == 'tcp':
                    self.assertEqual(client['connection']['localPort'], server['connection']['peerPort'])
                    for record in (client, server):
                        final = record['tls']['final']
                        if final['tcpInfo'] == 'kernel':
                            self.assertGreater(final['segmentsOut'], 0)
                            self.assertGreaterEqual(final['tcpBytesReceived'], final['bytesRead'])
                            self.assertLessEqual(final['tcpBytesAcked'], final['bytesWritten'])
                        else:  # truncated by amd64 user-mode emulation: explicit, never guessed
                            self.assertEqual(final['tcpInfo'], 'unavailable')
                            self.assertTrue(all(final[k] is None for k in metrics.TCP_FIELDS))
                        self.assertEqual(final['tcpInfo'], record['tls']['handshake']['tcpInfo'])
                else:
                    self.assertEqual(client['tls']['final']['tcpInfo'], 'unavailable')
                    self.assertIsNone(client['tls']['final']['segmentsIn'])


if __name__ == '__main__':
    unittest.main()
