"""Offline replay evidence tests. Fixture signatures and TLS observations are synthetic."""

import base64
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
from uuid import UUID

from manager_replay import read_loss, verify_replays
from test_financial_trace import exchange


def stamp(second):
    return f"2026-12-09T15:00:{second:02}+00:00"


def uid(number):
    return str(UUID(int=number))


def url(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def fixture(committed, jws=True):
    docs, client, server = exchange()
    docs[2] = dict(directions=deepcopy(docs[1]["directions"]), activateAt=stamp(15))
    cm, sm = client["metrics"], server["metrics"]
    op, first_id, retried, response = map(uid, (10, 11, 12, 13))
    body = json.loads((Path(__file__).resolve().parents[2] / "fixtures/boletas/valid.json").read_text())
    order, manager = body["clientOrderId"], "GESTORA-ALFA"
    business = sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    cm["observed"]["peerDnsSan"] = "platform.cafi.test"
    sm["observed"]["peerDnsSan"] = "manager.cafi.test"
    config = docs[1]["directions"]["request"]
    config["wireProfile"] = "jws-es256" if jws else "legacy"
    cm["policy"]["outbound"]["wireFormat"] = sm["policy"]["inbound"]["wireFormat"] = "jws" if jws else "legacy"
    del cm["policy"]["inbound"], cm["mechanisms"]["verified"]
    fm = deepcopy(cm)
    fm["connection"].update(admittedAt=stamp(20), admittedPolicyVersion=2, connectionId=uid(14))
    fm["policy"]["outbound"]["version"] = 2
    fm["policy"]["inbound"] = deepcopy(fm["policy"]["outbound"])
    signer = dict(keyId=config["signingKeyIds"][0], algorithm="ECDSA-P256-SHA256")
    protected = dict(
        messageId=first_id,
        messageType="CREATE_OPERATION",
        policyVersion=1,
        senderId=manager,
        recipientId="PLATFORM",
        canonicalization="JCS",
        signatureProfile="ECDSA",
        signers=[signer],
    )
    signature = b"x" * 64
    if jws:
        slot = dict(
            protected=url(json.dumps(dict(kid=signer["keyId"], typ="cafi-v2+jws", alg="ES256")).encode()),
            signature=url(signature),
        )
        wire = json.dumps(
            dict(payload=url(json.dumps(dict(payload=body, protected=protected)).encode()), signatures=[slot])
        ).encode()
    else:
        wire = json.dumps(
            dict(
                payload=body,
                protected=protected,
                signatures=[dict(**signer, value=base64.b64encode(signature).decode())],
            )
        ).encode()
    size, digest = len(wire), sha256(wire).hexdigest()
    cm["sizes"] = {"http.bodySent": [size]}
    sm["sizes"] = {"http.bodyReceived": [size]}
    sm["tls"] = {"final": {"bytesWritten": 100}}
    cm["timings"] = {"transport.write": {"count": 1}, "transport.read": {"count": 1}}
    first = dict(
        clientOrderId=order,
        operationId=None,
        connectionId=cm["connection"]["connectionId"],
        messageId=first_id,
        admittedAt=stamp(10),
        beforeWrite=stamp(11),
        afterWrite=stamp(12),
        failedAt=stamp(18),
        requestBytes=size,
        requestHash=digest,
        requestWireHex=wire.hex(),
        localHost="10.0.0.2",
        localPort=12004,
        peerHost="10.0.0.1",
        peerPort=8443,
        metrics=cm,
        businessDigest=business,
        previousVersion=1,
        targetVersion=2,
        tlsFailure={
            "stage": "read",
            "return": 0,
            "verifyCode": 0,
            "sslError": 1,
            "reason": "unexpected eof while reading",
        },
        readWitness=dict(
            operation="SSL_read_ex",
            receivedHttpBytes=0,
            responseHeadersReceived=False,
            pendingHttpBytes=0,
            pendingTlsBytes=0,
            bufferedTls=False,
            socketState="peer-eof",
            tlsInputBefore=300,
            tlsInputAfter=300,
        ),
    )
    status = 200 if committed else 201
    final = dict(
        clientOrderId=order,
        operationId=op,
        action="CREATE_OPERATION",
        status=status,
        messageId=response,
        correlationId=retried,
        requestHash="a" * 64,
        businessDigest=business,
        metrics=fm,
        recoveredCreates=[first],
    )
    p = dict(
        service="platform",
        localHost="10.0.0.1",
        localPort=8443,
        peerHost="10.0.0.2",
        peerPort=12004,
        connectionId=sm["connection"]["connectionId"],
        tlsOutputBefore=100,
        tlsOutputAfter=100,
    )
    r = dict(manager_id=manager, operation_id=op, client_order_id=order)
    receipts = {retried: dict(r, status=status, digest="a" * 64, received_at=stamp(20))}
    if committed:
        p.update(
            event="create-response-stopped",
            requestId=first_id,
            operationId=op,
            managerId=manager,
            clientOrderId=order,
            businessDigest=business,
            requestHash=digest,
            requestBytes=size,
            candidateStatus=201,
            candidateResponseId=uid(15),
            candidateType="CREATE_OPERATION_RESULT",
            action="CREATE_OPERATION",
            candidateVersion=1,
            currentVersion=2,
            cause="Boundary.require_current_emission",
            reason="emission policy changed",
            admittedAt=stamp(10),
            committedBy=stamp(14),
            stoppedAt=stamp(16),
            transportCalls=0,
            metrics=sm,
        )
        receipts[first_id] = dict(r, status=201, digest=digest, received_at=stamp(13))
    else:
        p.update(
            event="create-headers-refused",
            connectionVersion=1,
            decisionVersion=2,
            previousAdmittedAt=None,
            activateAt=stamp(15),
            refusedAt=stamp(16),
            checkedFrom=stamp(16),
            bodyRead=0,
            contentLength=size,
            method="POST",
            target="/v2/operations" if jws else "/v1/operations",
            media="application/jose+json" if jws else "application/json",
            tls=dict(sm["observed"], verifyCode=0),
        )
    ops = {op: dict(manager_id=manager, client_order_id=order, id=op, boleta=body, business_digest=business)}
    return [final], [p], receipts, ops, docs


class Replay(unittest.TestCase):
    def test_receipts_and_new_status_for_both_outcomes(self):
        for committed in (False, True):
            for jws in (False, True):
                with self.subTest(committed=committed, jws=jws):
                    args = fixture(committed, jws)
                    (record,) = verify_replays(*args)
                    self.assertIs(record["firstCommitted"], committed)
                    self.assertEqual(record["operationId"], args[0][0]["operationId"])

    def test_extra_missing_or_mismatched_receipt(self):
        for committed in (False, True):
            for change in ("missing", "status", "digest", "operation", "wrong_scope"):
                with self.subTest(committed=committed, change=change):
                    finals, events, receipts, ops, docs = fixture(committed)
                    first = finals[0]["recoveredCreates"][0]["messageId"]
                    key = first if committed else finals[0]["correlationId"]
                    if change == "missing":
                        del receipts[key]
                    elif change == "status":
                        receipts[key]["status"] = 401
                    elif change == "digest":
                        receipts[key]["digest"] = "0" * 64
                    elif change == "operation":
                        receipts[key]["operation_id"] = uid(99)
                    else:
                        receipts[key]["manager_id"] = "other"
                    with self.assertRaises((KeyError, ValueError)):
                        verify_replays(finals, events, receipts, ops, docs)
            args = fixture(committed)
            finals, events, receipts, ops, docs = args
            if not committed:
                receipts[finals[0]["recoveredCreates"][0]["messageId"]] = dict(
                    receipts[finals[0]["correlationId"]]
                )
            else:
                events[0]["transportCalls"] = 1
            with self.assertRaises(ValueError):
                verify_replays(*args)

    def test_ambiguous_transport_authentication_times_and_unpaired_events(self):
        variants = [
            lambda f, e: f.update(beforeWrite=stamp(15)),
            lambda f, e: f.update(afterWrite=stamp(20)),
            lambda f, e: f.update(requestHash="0" * 64),
            lambda f, e: f.update(requestWireHex="01"),
            lambda f, e: f.update(businessDigest="0" * 64),
            lambda f, e: f.update(operationId=uid(99)),
            lambda f, e: f["tlsFailure"].update(verifyCode=23),
            lambda f, e: f["tlsFailure"].update(stage="handshake"),
            lambda f, e: f["readWitness"].update(responseHeadersReceived=True),
            lambda f, e: f["readWitness"].update(pendingTlsBytes=1),
            lambda f, e: e.update(peerPort=1),
            lambda f, e: e.update(event="exchange_refused"),
            lambda f, e: e.update(tlsOutputAfter=101),
        ]
        for committed in (False, True):
            for n, change in enumerate(variants):
                with self.subTest(committed=committed, variant=n):
                    args = fixture(committed)
                    change(args[0][0]["recoveredCreates"][0], args[1][0])
                    with self.assertRaises((ValueError, KeyError)):
                        verify_replays(*args)
        args = fixture(False)
        args[1].append(deepcopy(args[1][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify_replays(*args)
        args = fixture(True)
        args[0][0]["recoveredCreates"] = []
        with self.assertRaisesRegex(ValueError, "200 without"):
            verify_replays(*args)

    def test_transport_read_witness_discriminates_alert_syscall_and_timeout(self):
        args = fixture(False)
        first = args[0][0]["recoveredCreates"][0]
        first["afterWrite"] = stamp(15)
        for code, state in ((6, "empty"), (5, "peer-eof")):
            first["tlsFailure"].update(sslError=code, reason=None)
            read = first["readWitness"]
            read.update(socketState=state, tlsInputAfter=300)
            verify_replays(*args)
            read["tlsInputAfter"] = 305
            if code == 5:
                with self.assertRaises(ValueError):
                    read_loss(first)
            else:
                read_loss(first)
        first["tlsFailure"] = dict(stage="read", type="TimeoutError", reason="SSL_read_ex deadline")
        read.update(socketState="empty", tlsInputAfter=300, deadlineMonotonic=90, observedMonotonic=91)
        verify_replays(*args)
        read["observedMonotonic"] = 89
        with self.assertRaises(ValueError):
            read_loss(first)
