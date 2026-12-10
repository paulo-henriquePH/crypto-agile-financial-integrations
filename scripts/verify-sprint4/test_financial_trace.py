"""Focused checks on collection validation, including an independent missing TLS witness."""

from copy import deepcopy
from hashlib import sha256
import json
import unittest

from financial_trace import (
    check_exchange,
    failed_write_identity,
    reconciliation_failures,
    reconcile,
    server_exchanges,
    response_emission,
    verify_resends,
    ledger_matches_accounts,
)


REQUEST = "00000000-0000-4000-b000-000000000001"
RESPONSE = "00000000-0000-4000-b000-000000000002"
OP = "00000000-0000-4000-b000-000000000003"


def exchange():
    def direction(key):
        return dict(wireProfile="jws-es256", tlsGroup="X25519", signingKeyIds=[key])

    docs = {1: dict(directions=dict(request=direction("platform-1"), response=direction("custodian-1")))}

    def mechanism(key):
        return [dict(algorithm="ECDSA-P256-SHA256", keyId=key, signatureBytes=64, publicKeyBytes=91)]

    policy = dict(wireFormat="jws", signatureProfile="ECDSA", version=1, tlsGroup="X25519")

    def end(server):
        connection = dict(
            role="server" if server else "client",
            localPort=8443 if server else 12004,
            peerPort=12004 if server else 8443,
            connectionId=RESPONSE if server else REQUEST,
            admittedGroup="X25519",
            admittedPolicyVersion=1,
            admittedAt="2026-12-09T15:00:10+00:00",
        )
        metrics = dict(
            connection=connection,
            policy=dict(inbound=policy, outbound=policy),
            observed=dict(
                protocol="TLSv1.3",
                ciphersuite="TLS_AES_256_GCM_SHA384",
                group="x25519",
                peerDnsSan=("platform" if server else "custodian") + ".cafi.test",
            ),
            mechanisms=dict(
                signed=mechanism("custodian-1" if server else "platform-1"),
                verified=mechanism("platform-1" if server else "custodian-1"),
            ),
        )
        return dict(
            operationId=OP,
            action="SUBMIT_INSTRUCTION",
            correlationId=REQUEST,
            messageId=RESPONSE,
            metrics=metrics,
        )

    return docs, end(False), end(True)


class Trace(unittest.TestCase):
    def test_uncertain_write_needs_its_own_digest_id_socket_and_interval(self):
        at = "2026-12-09T15:00:10+00:00"
        row = dict(id=2, operation_id=OP, request_id=REQUEST, request_hash="a"*64, started_at=at, finished_at=at)
        conn = dict(connectionId=RESPONSE, admittedAt=at)
        end = dict(metrics=dict(connection=conn))
        with self.assertRaisesRegex(ValueError, "missing requestWriteFailure"):
            failed_write_identity("administrator", row, end)
        witness = dict(**conn, messageId=REQUEST, operationId=OP, attemptId=2, wireHash="a"*64, beforeWrite=at, raisedAt=at)
        end["requestWriteFailure"] = witness
        self.assertEqual(failed_write_identity("administrator", row, end), witness)
        with self.assertRaisesRegex(ValueError, "failed write identity"):
            failed_write_identity("administrator", dict(row, request_hash="0"*64), end)
        for key, value in (("messageId", OP), ("operationId", REQUEST), ("attemptId", 3), ("connectionId", OP),
                           ("raisedAt", "2026-12-09T15:00:09+00:00")):
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "failed write identity"):
                failed_write_identity("administrator", row, dict(end, requestWriteFailure=dict(witness, **{key:value})))

    def test_duplicate_failed_reconciliation_cannot_reuse_one_admission(self):
        conn = dict(connectionId=RESPONSE, admittedAt="2026-12-09T15:00:10+00:00")
        failed = dict(service="platform-reconciliation", result="FAILED", metrics=dict(connection=conn))
        self.assertEqual(reconciliation_failures([failed]), [failed])
        with self.assertRaisesRegex(ValueError, "duplicate reconciliation admission"):
            reconciliation_failures([failed, deepcopy(failed)])
        later = dict(conn, admittedAt="2026-12-09T15:00:11+00:00")
        with self.assertRaisesRegex(ValueError, "failure on closed connection"):
            reconciliation_failures([failed, dict(failed, metrics=dict(connection=later))])

    def test_observed_pair_and_signature_failure(self):
        docs, client, server = exchange()
        self.assertEqual(check_exchange("custodian", client, server, docs), 1)
        del server["metrics"]["observed"]["group"]
        with self.assertRaisesRegex(ValueError, "missing observed TLS group"):
            check_exchange("custodian", client, server, docs)
        server["metrics"]["observed"]["group"] = "x25519"
        server["metrics"]["mechanisms"]["verified"] = []
        with self.assertRaisesRegex(ValueError, "signatures"):
            check_exchange("custodian", client, server, docs)

    def test_unchanged_algorithm_does_not_authorize_stale_key_or_admission(self):
        docs, client, server = exchange()
        docs[2] = dict(directions=deepcopy(docs[1]["directions"]), activateAt="2026-12-09T15:00:10+00:00")
        docs[2]["directions"]["request"]["signingKeyIds"] = ["platform-2"]
        with self.assertRaisesRegex(ValueError, "admission"):
            check_exchange("custodian", client, server, docs)
        for end in (client, server):
            end["metrics"]["connection"]["admittedPolicyVersion"] = 2
            for p in end["metrics"]["policy"].values():
                p["version"] = 2
        with self.assertRaisesRegex(ValueError, "signatures"):
            check_exchange("custodian", client, server, docs)

    def test_idle_exit_requires_last_complete_exchange(self):
        _, _, server = exchange()
        at = "2026-12-09T15:00:11+00:00"
        server["at"] = at
        c = server["metrics"]["connection"]
        event = dict(
            event="idle-session-ended",
            service="custodian",
            reason="peer-eof",
            socketStatus="peer-eof",
            tlsReadFailure=1,
            at=at,
            connectionId=c["connectionId"],
            lastAdmittedAt=c["admittedAt"],
            statesBefore=["DONE", "DONE"],
            statesAfter=["IDLE", "IDLE"],
            newAdmission=False,
            tlsInputDelta=0,
            pendingTlsBytes=0,
            pendingHttpBytes=0,
        )
        report = dict(idleSessions={})
        write = dict(event="response-written", messageId=server["messageId"])
        self.assertEqual(
            server_exchanges("custodian", [server, write, event], report), [dict(server, write=write)]
        )
        for bad in [
            dict(event="exchange_failed"),
            dict(event, connectionId=OP),
            dict(event, pendingHttpBytes=1),
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                server_exchanges("custodian", [server, write, bad], report)

    def test_peer_eof_at_idle_deadline_requires_actual_timeout_and_no_output(self):
        _, _, server = exchange()
        at = "2026-12-09T15:00:11+00:00"
        server["at"] = at
        conn = server["metrics"]["connection"]
        event = dict(event="idle-session-ended", service="custodian", reason="peer-eof-at-idle-deadline",
                     socketStatus="peer-eof", tlsReadFailure=None, tlsRead={}, tlsOutputDelta=0,
                     expiredOperation="SSL_read_ex", socketDescriptor=4, deadlineMonotonic=3, checkedMonotonic=4,
                     at=at, connectionId=conn["connectionId"], lastAdmittedAt=conn["admittedAt"],
                     statesBefore=["DONE", "DONE"], statesAfter=["IDLE", "IDLE"], newAdmission=False,
                     tlsInputDelta=0, pendingTlsBytes=0, pendingHttpBytes=0)
        write = dict(event="response-written", messageId=server["messageId"])
        self.assertEqual(server_exchanges("custodian", [server, write, event], dict(idleSessions={})),
                         [dict(server, write=write)])
        for mutation in (dict(checkedMonotonic=2), dict(socketDescriptor=-1), dict(tlsOutputDelta=24),
                         dict(socketStatus="queued-input"), dict(expiredOperation="SSL_write_ex")):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, "unproven peer EOF"):
                server_exchanges("custodian", [server, write, dict(event, **mutation)], dict(idleSessions={}))

    def test_first_eof_requires_the_unwritten_order_on_the_same_socket(self):
        at = "2026-12-09T15:00:11+00:00"
        row = dict(
            service="platform",
            event="session-ended-before-admission",
            at=at,
            connectionId=OP,
            statesBefore=["IDLE", "IDLE"],
            statesAfter=["IDLE", "IDLE"],
            lastAdmittedAt=None,
            newAdmission=False,
            tlsInputDelta=0,
            pendingTlsBytes=0,
            pendingHttpBytes=0,
            reason="peer-eof",
            socketStatus="peer-eof",
            tlsReadFailure=1,
            localHost="10.0.0.2",
            peerHost="10.0.0.3",
            localPort=8443,
            peerPort=12042,
            observed=dict(
                protocol="TLSv1.3",
                verifyCode=0,
                group="x25519",
                ciphersuite="TLS_AES_256_GCM_SHA384",
                peerDnsSan="manager.cafi.test",
            ),
        )
        teardown = dict(
            service="platform",
            event="post-eof-tls-observation",
            at=at,
            connectionId=OP,
            lastAdmittedAt=None,
            origin="channel.exit.observed",
            reason="TLS handshake not finished",
            verifiedPeer="manager.cafi.test",
        )
        stop = dict(
            connectionId=REQUEST,
            clientOrderId="demo",
            tls=dict(row["observed"], peerDnsSan="platform.cafi.test"),
            at=at,
            reason="EMISSION_POLICY_CHANGED",
            wireBytes=0,
            admitted=False,
            localHost="10.0.0.3",
            peerHost="10.0.0.2",
            localPort=12042,
            peerPort=8443,
        )
        self.assertEqual(server_exchanges("platform", [row, teardown], dict(idleSessions={}), [stop]), [])
        for bad in [dict(stop, localPort=12345), dict(stop, wireBytes=1), dict(stop, admitted=True)]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                server_exchanges("platform", [row, teardown], dict(idleSessions={}), [bad])
        with self.assertRaisesRegex(ValueError, "uncorrelated post-EOF"):
            server_exchanges("platform", [teardown], dict(idleSessions={}))

    def test_responding_on_an_older_admission_uses_policy_at_write(self):
        docs, _, server = exchange()
        stamp = lambda second: f"2026-12-09T15:00:{second}+00:00"
        docs[2] = dict(activateAt=stamp("15"))
        server.update(at=stamp("20"), service="custodian")
        c = server["metrics"]["connection"]
        w = dict(
            service="custodian",
            operationId=OP,
            messageId=RESPONSE,
            correlationId=REQUEST,
            version=1,
            connectionId=c["connectionId"],
            admittedAt=c["admittedAt"],
            beforeWrite=stamp("12"),
            afterWrite=stamp("14"),
            wireHash="a" * 64,
        )
        server["write"] = w
        self.assertEqual(response_emission(server, docs).second, 14)  # The client can receive it after A.
        w.update(beforeWrite=stamp("15"), afterWrite=stamp("16"))
        with self.assertRaisesRegex(ValueError, "stale"):
            response_emission(server, docs)
        w["beforeWrite"] = stamp("14")
        with self.assertRaisesRegex(ValueError, "inconclusive"):
            response_emission(server, docs)
        w.update(beforeWrite=stamp("15"), version=2)
        server["metrics"]["policy"]["outbound"]["version"] = 2
        self.assertEqual(response_emission(server, docs).second, 16)

    def test_one_remote_effect_does_not_authorize_a_second_prepared_command(self):
        stamp = lambda n: f"2026-12-09T15:00:{n:02d}+00:00"
        addr = "CUSTODIANTE-GAMA"
        first = dict(
            id=1,
            recipient=addr,
            operation_id=OP,
            instruction_version=1,
            request_id=REQUEST,
            request_hash="a" * 64,
            business_digest="b" * 64,
            authority_id=None,
            action="SUBMIT_INSTRUCTION",
        )
        second = dict(first, id=3, request_id=RESPONSE, started_at=stamp(8), finished_at=stamp(15))
        receipts = {RESPONSE: dict(received_at=stamp(9))}  # A recipient recorded this one logical order.
        with self.assertRaisesRegex(ValueError, "reissue without latest unused"):
            verify_resends("custodian", [first, second], [], receipts)
        # A reservation that never prepared bytes cannot be counted as a preceding command.
        verify_resends("custodian", [dict(first, request_id=None, request_hash=None), second], [], receipts)
        grant = "a6fb2681-d292-41f2-b7ac-222ae2c97fc1"
        protected = dict(messageId=grant, requestMessageId=OP, operationId=OP, messageType="ERROR", expiresAt=stamp(12))
        wire = json.dumps(dict(protected=protected)).encode()
        hashed = sha256(wire).hexdigest()
        query = dict(
            first,
            id=2,
            action="QUERY_INSTRUCTION",
            outcome="NOT_FOUND",
            request_id=OP,
            correlation_id=OP,
            response_id=grant,
            response_hash=hashed, absence_wire=wire.hex(), response_binding="v1",
            finished_at=stamp(6),
        )
        proof = dict(
            response_id=grant,
            link="custody",
            query_attempt=2,
            request_id=OP,
            operation_id=OP,
            recipient=addr,
            response_hash=hashed,
            receipt_hash=hashed,
            signed_expires_at=stamp(12),
            received_at=stamp(5),
            receipt=dict(
                kind="CUSTODY_RESPONSE",
                messageType="ERROR",
                status=404,
                code="NOT_FOUND",
                operationId=OP,
                requestMessageId=OP,
            ),
        )
        second["authority_id"] = grant
        verify_resends("custodian", [first, query, second], [proof], receipts)
        reserved = dict(first, request_id=None, request_hash=None)
        verify_resends("custodian", [reserved, query, second], [proof], receipts)
        with self.assertRaisesRegex(ValueError, "reissue without latest unused"):
            verify_resends("custodian", [query, second], [proof], receipts)
        unlinked = dict(second, authority_id=None)
        with self.assertRaisesRegex(ValueError, "reissue without latest unused"):
            verify_resends("custodian", [reserved, query, unlinked], [proof], receipts)
        with self.assertRaisesRegex(ValueError, "reissue without latest unused"):
            verify_resends("custodian", [dict(reserved, outcome="RETRY"), unlinked], [], receipts)
        # Reservation at 8, grant expires at 12. A receipt at 12 cannot date the local write.
        late = {RESPONSE: dict(received_at=stamp(12))}
        with self.assertRaisesRegex(ValueError, "insufficient local write witness"):
            verify_resends("custodian", [first, query, second], [proof], late)
        witness = dict(
            attemptId=3, admittedAt=stamp(8), messageId=RESPONSE,
            operationId=OP,
            connectionId=REQUEST,
            wireHash="a" * 64,
            beforeWrite=stamp(9),
            afterWrite=stamp(11),
        )
        completed = {
            RESPONSE: dict(
                attemptId=3, correlationId=RESPONSE,
                operationId=OP,
                metrics=dict(connection=dict(connectionId=REQUEST, admittedAt=stamp(8))),
                requestWrite=witness,
            )
        }
        verify_resends("custodian", [first, query, second], [proof], late, completed)
        verify_resends("custodian", [first, query, second], [proof], {}, completed)
        with self.assertRaisesRegex(ValueError, "insufficient local write witness"):
            verify_resends("custodian", [first, query, second], [proof], {})
        interrupted = dict(second, code="ADMISSION_REFUSED")
        stop = dict(operationId=OP, attemptId=3, messageId=RESPONSE, wireHash=second["request_hash"],
                    connectionId=REQUEST, reason="ADMISSION_REFUSED", transportCalls=0, stoppedAt=stamp(16))
        failed = {RESPONSE: dict(operationId=OP, attemptId=3, correlationId=RESPONSE, result="FAILED",
                                 code=interrupted["code"], requestPreWrite=stop)}
        verify_resends("custodian", [first, query, interrupted], [proof], {}, failed)
        with self.assertRaisesRegex(ValueError, "invalid pre-write stop"):
            verify_resends("custodian", [first, query, interrupted], [proof], late, failed)
        stop["transportCalls"] = 1
        with self.assertRaisesRegex(ValueError, "invalid pre-write stop"):
            verify_resends("custodian", [first, query, interrupted], [proof], {}, failed)
        witness["afterWrite"] = stamp(12)
        with self.assertRaisesRegex(ValueError, "insufficient local write witness at expiry"):
            verify_resends("custodian", [first, query, second], [proof], late, completed)
        witness["beforeWrite"] = stamp(12)
        with self.assertRaisesRegex(ValueError, "written outside grant"):
            verify_resends("custodian", [first, query, second], [proof], late, completed)
        for rows, proofs, pattern in [
            ([first, dict(query, authority_id=grant), second], [proof], "query with"),
            (
                [
                    first,
                    query,
                    dict(second, id=4),
                    dict(query, id=3, request_id=None, request_hash=None, outcome="RETRY"),
                ],
                [proof],
                "latest unused",
            ),
            ([first, query, second], [dict(proof, signed_expires_at=stamp(8))], "differs from signed"),
            ([first, query, second], [dict(proof, signed_expires_at="2099-01-01T00:00:00Z")], "differs from signed"),
            ([first, dict(query, absence_wire=None), second], [proof], "missing or invalid signed absence"),
            ([first, dict(query, absence_wire=wire.hex()+"00"), second], [proof], "signed absence digest"),
            ([first, query, second, dict(second, id=4, request_id="new")], [proof], "latest unused"),
        ]:
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, pattern):
                verify_resends("custodian", rows, proofs, receipts)

    def test_offline_replay_requires_materialized_cash_and_position(self):
        cash = dict(portfolio_id="p", currency="BRL", balance="100.00")
        position = dict(portfolio_id="p", asset_id="a", quantity="3")
        before = dict(cash=[cash], positions=[position])
        entries = [
            dict(kind="CASH_DEBIT", portfolio_id="p", currency="BRL", amount="1.10"),
            dict(kind="ASSET_CREDIT", portfolio_id="p", asset_id="a", quantity="1"),
        ]
        after = dict(cash=[dict(cash, balance="98.90")], positions=[dict(position, quantity="4")])
        self.assertTrue(ledger_matches_accounts(before, after, entries))
        trace = dict(
            schema="cafi-s4-08-financial/1",
            runId="test",
            offers={},
            databases=dict(custodian=dict(entries=entries)),
        )
        self.assertIn("accountBalances", str(reconcile(trace)["problems"]))
        for account, field, bad in [("cash", "balance", "98.89"), ("positions", "quantity", "5")]:
            changed = deepcopy(after)
            changed[account][0][field] = bad
            report = reconcile(dict(trace, accountBalances=dict(before=before, after=changed)))
            self.assertIn("ledger does not match materialized settlement balances", report["problems"])
            self.assertEqual(report["result"], "FAILED")

    def test_missing_observation_is_failure(self):
        result = reconcile(dict(schema="cafi-s4-08-financial/1", runId="test"))
        self.assertEqual((result["result"], result["skips"]), ("FAILED", 0))
        self.assertTrue(result["problems"])
