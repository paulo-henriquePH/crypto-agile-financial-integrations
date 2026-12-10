"""Reconcile one authorized CREATE replay across activation using the original wire and receiver evidence."""

import base64
from hashlib import sha256
import json
from uuid import UUID


def decode_url(value):
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def read_loss(first):
    from financial_trace import require

    error, read = first["tlsFailure"], first["readWitness"]
    require(
        read["operation"] == "SSL_read_ex"
        and read["receivedHttpBytes"] == 0
        and read["responseHeadersReceived"] is False
        and read["pendingHttpBytes"] == 0
        and read["pendingTlsBytes"] == 0
        and read["bufferedTls"] is False,
        "manager read had a partial or buffered response",
    )
    before, after, state = read["tlsInputBefore"], read["tlsInputAfter"], read["socketState"]
    require(type(before) is int and type(after) is int and 0 < before <= after, "manager TLS read counters")
    if error == {"stage": "read", "type": "TimeoutError", "reason": "SSL_read_ex deadline"}:
        require(
            state == "empty" and before == after and 0 < read["deadlineMonotonic"] <= read["observedMonotonic"],
            "unproven manager response read deadline",
        )
        return
    require(
        (error["stage"], error["return"], error["verifyCode"]) == ("read", 0, 0)
        and (
            (error["sslError"], error["reason"]) in ((1, "unexpected eof while reading"), (5, None))
            and before == after
            and state == "peer-eof"
            or (error["sslError"], error["reason"]) == (6, None)
            and state in ("empty", "peer-eof")
        ),
        "unexpected manager TLS read failure",
    )


def quoted_request(first, operation, profile):
    from financial_trace import require

    wire_hex = first["requestWireHex"]
    require(isinstance(wire_hex, str) and 0 < len(wire_hex) <= 2 * 262144, "missing original manager wire")
    wire = bytes.fromhex(wire_hex)
    require(
        len(wire) == first["requestBytes"] and sha256(wire).hexdigest() == first["requestHash"],
        "original manager wire size/digest",
    )
    envelope = json.loads(wire)
    require(
        isinstance(envelope["signatures"], list) and len(envelope["signatures"]) > 0,
        "unsigned manager request wire",
    )
    slots = envelope["signatures"]
    measures = first["metrics"]["mechanisms"]["signed"]
    expected = [dict(algorithm=m["algorithm"], keyId=m["keyId"]) for m in measures]
    require(len(slots) == len(expected), "original signature count differs from local sign operation")
    if profile != "legacy":
        require(
            profile.startswith("jws-") and set(envelope) == {"payload", "signatures"}, "wrong manager JWS binding"
        )
        payload = envelope["payload"]
        envelope = json.loads(decode_url(payload))
        names = {"ECDSA-P256-SHA256": "ES256", "ML-DSA-65": "ML-DSA-65"}
        for slot, m in zip(slots, measures):
            require(
                set(slot) == {"protected", "signature"}
                and json.loads(decode_url(slot["protected"]))
                == dict(typ="cafi-v2+jws", alg=names[m["algorithm"]], kid=m["keyId"])
                and len(decode_url(slot["signature"])) == m["signatureBytes"],
                "original manager JWS signature",
            )
    else:
        for slot, m in zip(slots, measures):
            require(
                set(slot) == {"algorithm", "keyId", "value"}
                and slot["keyId"] == m["keyId"]
                and slot["algorithm"] == m["algorithm"]
                and len(base64.b64decode(slot["value"], validate=True)) == m["signatureBytes"],
                "original manager legacy signature",
            )
    p, boleta = envelope["protected"], envelope["payload"]
    require(
        p["signers"] == expected
        and p["signatureProfile"] == first["metrics"]["policy"]["outbound"]["signatureProfile"]
        and p["canonicalization"] == "JCS",
        "original manager signer scope",
    )
    require(
        p["messageId"] == first["messageId"]
        and p["messageType"] == "CREATE_OPERATION"
        and p.get("operationId") is None
        and p.get("requestMessageId") is None
        and p["policyVersion"] == 1
        and p["senderId"] == operation["manager_id"]
        and p["recipientId"] == "PLATFORM"
        and boleta == operation["boleta"]
        and boleta["clientOrderId"] == first["clientOrderId"],
        "original manager wire scope",
    )
    # The boleta schema has ASCII property names and string values. On this domain sorted compact
    # UTF-8 JSON equals JCS, the encoding used by Boundary to compute the persisted create digest.
    require(all(k.isascii() and isinstance(v, str) for k, v in boleta.items()), "unexpected boleta JCS domain")
    canonical = json.dumps(boleta, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    require(
        sha256(canonical).hexdigest() == first["businessDigest"] == operation["business_digest"],
        "original and persisted CREATE differ",
    )


def verify_replays(results, events, receipts, ops, docs):
    from financial_trace import check_authenticated_request, check_emission, digest, index, require, timestamp

    evidence, unused = [], index(events, "connectionId", "first manager peer socket")
    activation = timestamp(docs[2]["activateAt"])
    for final in results:
        history = final.get("recoveredCreates", [])
        require(isinstance(history, list) and len(history) <= 1, "manager replay count")
        if not history:
            require(final["status"] == 201, "200 without manager replay")
            continue
        first = history[0]
        op = ops[final["operationId"]]
        req, retry, response = first["messageId"], final["correlationId"], final["messageId"]
        ids = {req, retry, response}
        require(
            len(ids) == 3
            and all(str(UUID(x)) == x for x in ids)
            and final["action"] == "CREATE_OPERATION"
            and first["operationId"] is None
            and (first["previousVersion"], first["targetVersion"]) == (1, 2)
            and first["clientOrderId"] == final["clientOrderId"] == op["client_order_id"]
            and first["businessDigest"] == final["businessDigest"]
            and digest(final["requestHash"])
            and final["requestHash"] != first["requestHash"],
            "manager replay scope and identities",
        )
        quoted_request(first, op, docs[1]["directions"]["request"]["wireProfile"])
        cm, fm = first["metrics"], final["metrics"]
        cc, fc = cm["connection"], fm["connection"]
        start, end, failed = [timestamp(first[k]) for k in ("beforeWrite", "afterWrite", "failedAt")]
        read_loss(first)
        require(
            cm["observed"]["peerDnsSan"] == "platform.cafi.test"
            and cm["observed"]["protocol"] == "TLSv1.3"
            and cm["observed"]["ciphersuite"] == "TLS_AES_256_GCM_SHA384"
            and cm["observed"]["group"].casefold()
            == cc["admittedGroup"].casefold()
            == docs[1]["directions"]["request"]["tlsGroup"].casefold()
            and first["connectionId"] == cc["connectionId"] == str(UUID(cc["connectionId"]))
            and cc["role"] == "client"
            and cc["connectionId"] != fc["connectionId"]
            and timestamp(first["admittedAt"]) == timestamp(cc["admittedAt"]) <= start < activation <= failed
            and start <= end <= failed
            and failed <= timestamp(fc["admittedAt"])
            and (cc["admittedPolicyVersion"], fc["admittedPolicyVersion"]) == (1, 2)
            and cm["policy"]["outbound"]["version"] == 1
            and "inbound" not in cm["policy"]
            and fm["policy"]["outbound"]["version"] == fm["policy"]["inbound"]["version"] == 2
            and cm["sizes"]["http.bodySent"] == [first["requestBytes"]]
            and not cm["sizes"].get("http.bodyReceived")
            and cm["timings"]["transport.write"]["count"] == cm["timings"]["transport.read"]["count"] == 1
            and not cm["mechanisms"].get("verified")
            and (cc["localPort"], cc["peerPort"]) == (first["localPort"], first["peerPort"]),
            "unproven manager transport loss or stale replay",
        )
        check_emission("platform", req, "request", cm, docs)
        key = (first["peerHost"], first["peerPort"], first["localHost"], first["localPort"])
        matches = [
            sid
            for sid, e in unused.items()
            if (e["localHost"], e["localPort"], e["peerHost"], e["peerPort"]) == key
        ]
        require(len(matches) == 1, "unpaired manager replay socket")
        event = unused.pop(matches[0])
        require(
            event["service"] == "platform" and event["connectionId"] == str(UUID(event["connectionId"])),
            "manager peer identity",
        )

        def receipt(mid, status, wire_hash):
            r = receipts[mid]
            require(
                r["status"] == status
                and (r["digest"], r["operation_id"], r["manager_id"], r["client_order_id"])
                == (wire_hash, final["operationId"], op["manager_id"], op["client_order_id"]),
                "manager replay receipt scope",
            )

        receipt(retry, final["status"], final["requestHash"])
        committed = event["event"] == "create-response-stopped"
        candidate = None
        if committed:
            from interrupted_response import check_emission_cutoff
            check_emission_cutoff(event, activation)
            receipt(req, 201, first["requestHash"])
            candidate = event["candidateResponseId"]
            sm = event["metrics"]
            check_authenticated_request("platform", req, cm, sm, docs)
            require(
                final["status"] == 200
                and event["candidateStatus"] == 201
                and event["action"] == "CREATE_OPERATION"
                and event["candidateType"] == "CREATE_OPERATION_RESULT"
                and candidate == str(UUID(candidate))
                and candidate not in ids
                and event["requestId"] == req
                and event["operationId"] == op["id"]
                and event["managerId"] == op["manager_id"]
                and event["clientOrderId"] == op["client_order_id"]
                and event["businessDigest"] == op["business_digest"]
                and event["requestHash"] == first["requestHash"]
                and event["requestBytes"] == first["requestBytes"]
                and event["connectionId"] == sm["connection"]["connectionId"]
                and (event["candidateVersion"], event["currentVersion"]) == (1, 2)
                and event["transportCalls"] == 0
                and event["tlsOutputBefore"] == event["tlsOutputAfter"] == sm["tls"]["final"]["bytesWritten"] > 0
                and not sm["sizes"].get("http.bodySent")
                and sm["sizes"]["http.bodyReceived"] == [event["requestBytes"]]
                and (event["cause"], event["reason"])
                == ("Boundary.require_current_emission", "emission policy changed")
                and timestamp(event["admittedAt"]) == timestamp(sm["connection"]["admittedAt"]) < activation
                and timestamp(event["admittedAt"])
                <= timestamp(receipts[req]["received_at"])
                <= timestamp(event["committedBy"])
                <= timestamp(event["stoppedAt"])
                <= failed
                and activation <= timestamp(event["stoppedAt"]),
                "unproven committed first manager CREATE",
            )
        else:
            wire = cm["policy"]["outbound"]["wireFormat"]
            target, media = (
                ("/v1/operations", "application/json")
                if wire == "legacy"
                else ("/v2/operations", "application/jose+json")
            )
            obs = event["tls"]
            require(
                event["event"] == "create-headers-refused"
                and final["status"] == 201
                and req not in receipts
                and event["previousAdmittedAt"] is None
                and (event["connectionVersion"], event["decisionVersion"]) == (1, 2)
                and timestamp(event["activateAt"]) == activation <= timestamp(event["refusedAt"]) <= failed
                and start <= timestamp(event["checkedFrom"]) <= timestamp(event["refusedAt"])
                and (event["method"], event["target"], event["media"]) == ("POST", target, media)
                and event["contentLength"] == first["requestBytes"]
                and event["bodyRead"] == 0
                and event["tlsOutputBefore"] == event["tlsOutputAfter"] > 0
                and obs["verifyCode"] == 0
                and obs["peerDnsSan"] == "manager.cafi.test"
                and all(obs[k] == cm["observed"][k] for k in ("protocol", "ciphersuite", "group")),
                "unproven uncommitted first manager CREATE",
            )
        evidence.append(
            dict(
                firstRequestId=req,
                finalRequestId=retry,
                firstCommitted=committed,
                operationId=op["id"],
                candidateResponseId=candidate,
                firstPeerSocket=event["connectionId"],
            )
        )
    require(not unused, "unmatched manager replay evidence")
    return evidence
