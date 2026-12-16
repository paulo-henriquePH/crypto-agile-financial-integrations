"""S4-08: collect and reconcile a dedicated financial scenario from its three databases and peers."""

from base64 import b64decode
from collections import defaultdict
from copy import deepcopy
from datetime import datetime
from decimal import Decimal
from hashlib import sha256
import json
import re
from uuid import UUID
from xml.etree import ElementTree

from matrix_policy import selection


LINKS = ("platform", "custodian", "administrator")
CLIENTS = {
    "manager": "platform",
    "platform-custody": "custodian",
    "platform-administrator": "administrator",
    "platform-reconciliation": "administrator",
}
PROFILES = {
    "legacy": ("legacy", "ECDSA"),
    "jws-es256": ("jws", "ECDSA"),
    "wsse-es256": ("wsse", "ECDSA"),
    "jws-ml65": ("jws", "ML_DSA"),
    "jws-dual": ("jws", "DUAL"),
}
ALGORITHMS = {
    "ECDSA": ["ECDSA-P256-SHA256"],
    "ML_DSA": ["ML-DSA-65"],
    "DUAL": ["ECDSA-P256-SHA256", "ML-DSA-65"],
}
TERMINAL = ["REGISTERED", "VALIDATED", "SENT", "RECEIVED", "ACCEPTED", "PENDING_SETTLEMENT", "SETTLED"]
COMMON = {
    "receipts": """SELECT message_id,encode(digest,'hex') digest,received_at,
        CASE jsonb_typeof(result) WHEN 'object' THEN result->>'operationId'
          WHEN 'array' THEN CASE WHEN jsonb_typeof(result->1)='string' THEN result->>1 END END operation_id,
        CASE WHEN jsonb_typeof(result)='array' THEN result->0 END status,
        result->2->'boleta'->>'clientOrderId' client_order_id,result->2->>'managerId' manager_id,
        result->1->>'code' fault_code,result->1->>'correlationId' fault_correlation,result->1->'retryable' fault_retryable,
        result->>'requestMessageId' correlation,result->>'kind' kind FROM message_receipts ORDER BY message_id""",
    "policies": "SELECT integration_id, version, digest, state, document::jsonb doc FROM control_policies ORDER BY integration_id,version",
    "acks": "SELECT integration_id,version,peer,direction,digest,at_utc FROM control_acks ORDER BY integration_id,version,peer,direction",
    "audit": "SELECT at_utc,actor,command,integration_id,version,result,detail FROM control_audit ORDER BY id",
}
JOURNAL = """SELECT id,operation_id,action,recipient,instruction_version,integration_id,direction,started_at,finished_at,request_id,response_id,
    correlation_id,authority_id,outcome,code,binding,policy_version,response_binding,response_policy_version,
    encode(sha256(request_wire),'hex') request_hash,encode(sha256(response_wire),'hex') response_hash,
    encode(business_digest,'hex') business_digest,
    CASE WHEN outcome='NOT_FOUND' THEN encode(response_wire,'hex') END absence_wire FROM {} ORDER BY id"""
HISTORY = "SELECT operation_id,jsonb_agg(event ORDER BY sequence) events FROM {} GROUP BY operation_id ORDER BY operation_id"
SOURCES = {
    "platform": {
        "absence_proofs": """SELECT p.response_id,p.link,p.query_attempt,p.request_id,p.operation_id,p.recipient,
              encode(p.response_digest,'hex') response_hash,p.signed_expires_at,m.result AS receipt, m.received_at,
              encode(m.digest,'hex') receipt_hash FROM delivery_absence_proofs p
              JOIN message_receipts m ON m.message_id=p.response_id ORDER BY p.link,p.query_attempt""",
        "operations": "SELECT id,manager_id,client_order_id,boleta,encode(digest,'hex') business_digest,delivery_status,reconciliation_status FROM operations ORDER BY id",
        "history": HISTORY.format("operation_events"),
        "facts": HISTORY.format("custody_facts"),
        "custodian_attempts": JOURNAL.format("custody_attempts"),
        "administrator_attempts": JOURNAL.format("administrator_attempts"),
        "outbox": "SELECT operation_id,message_type,administrator_status,absence_id FROM outbox ORDER BY operation_id,message_type",
        "reconciliations": "SELECT operation_id,checked_at,status,differences,administrator_response_id,custody_revision,administrator_snapshot FROM reconciliation_results ORDER BY operation_id,checked_at",
        "custody_snapshots": "SELECT operation_id,snapshot,revision,response_id FROM custody_snapshots ORDER BY operation_id,revision",
        "jobs": "SELECT operation_id,work_status FROM reconciliation_jobs ORDER BY operation_id",
    },
    "custodian": {
        "inbox": "SELECT operation_id,payload,encode(digest,'hex') digest FROM inbox ORDER BY operation_id",
        "history": HISTORY.format("instruction_events"),
        "entries": "SELECT operation_id,kind,portfolio_id,currency,asset_id,amount::text,quantity::text,effective_date FROM settlement_entries ORDER BY operation_id,kind",
    },
    "administrator": {
        "snapshots": "SELECT operation_id,snapshot FROM operation_snapshots ORDER BY operation_id",
        "inbox": "SELECT operation_id,encode(digest,'hex') digest FROM inbox ORDER BY operation_id",
    },
}


class FinancialTrace:
    def __init__(self, gate, run_id):
        self.gate, self.run_id = gate, run_id

    def database(self, link):
        sources = {**COMMON, **SOURCES[link]}
        sql = ",".join(
            f"'{name}',(SELECT coalesce(jsonb_agg(to_jsonb(r)),'[]'::jsonb) FROM ({q}) r)"
            for name, q in sources.items()
        )
        return json.loads(self.gate.sql("SELECT jsonb_build_object(" + sql + ")", link))

    def listener(self, link):
        lines = self.gate.compose("logs", "--no-log-prefix", link, capture=True).splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def collect(self, offers, client_records, *, archive=None, listener_reader=None):
        databases, peers = {}, {}
        for link in LINKS:
            databases[link] = self.database(link)
            if archive is not None:
                archive(f"database-{link}", databases[link])
            peers[link] = (listener_reader or self.listener)(link)
            if archive is not None and listener_reader is None:
                archive(f"listener-{link}", peers[link])
        return dict(
            schema="cafi-s4-08-financial/1",
            runId=self.run_id,
            offers=offers,
            clients=client_records,
            peers=peers,
            databases=databases,
        )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def index(rows, field, label):
    indexed = {}
    for row in rows:
        value = row[field]
        require(value is not None and value not in indexed, f"{label}: missing/duplicate {field} {value}")
        indexed[value] = row
    return indexed


def same(actual, expected, label):
    left, right = set(actual), set(expected)
    require(left == right, f"{label}: missing {sorted(right - left)}; extra {sorted(left - right)}")


def grouped(rows, field):
    result = defaultdict(list)
    for row in rows:
        result[row[field]].append(row)
    return result


def timestamp(s):
    value = datetime.fromisoformat(s)
    require(value.utcoffset() is not None, "timezone missing")
    return value


def digest(s):
    return isinstance(s, str) and re.fullmatch(r"[a-f0-9]{64}", s) is not None


def policies(dbs, offers):
    result = {}
    for link in LINKS:
        copies = []
        for database in dict.fromkeys(("platform", link)):
            source = dbs[database]
            rows = [r for r in source["policies"] if r["integration_id"] == link]
            require(rows, f"{link}: empty installed policies")
            versions = index(rows, "version", "policy")
            same(versions, (1, 2), f"{link}: initial and target versions")
            for version, r in versions.items():
                doc = r["doc"]
                require(
                    doc["integrationId"] == link and doc["version"] == version and digest(r["digest"]),
                    f"{link}: policy identity",
                )
                require(r["state"] in ("ACTIVE", "PREVIOUS_CLOSED"), f"{link}: unactivated policy {version}")
                cell = offers["initial"] if version == 1 else offers["target"]
                wire, _, group = selection(cell, link)
                peers = {doc["directions"][d]["senderId"] for d in ("request", "response")}
                for d, config in doc["directions"].items():
                    require(
                        (config["wireProfile"], config["tlsGroup"]) == (wire, group),
                        f"{link}: installed {d} differs from {cell}",
                    )
                    if version == 2 and offers["rotate"]:
                        old = versions[1]["doc"]["directions"][d]
                        require(
                            not set(config["signingKeyIds"]) & set(old["signingKeyIds"])
                            and (old["tlsGroup"], old["wireProfile"]) == (group, wire),
                            f"{link}: rotation left an old signer or changed algorithm/group",
                        )
                if version > 1:
                    require(
                        timestamp(doc["activateAt"]) == timestamp(offers["activateAt"]),
                        f"{link}: activation schedule",
                    )
                    acks = [
                        a for a in source["acks"] if (a["integration_id"], a["version"]) == (link, version)
                    ]
                    require(
                        len(acks) == 4
                        and {(a["peer"], a["direction"]) for a in acks}
                        == {(peer, d) for peer in peers for d in ("request", "response")}
                        and all(a["digest"] == r["digest"] for a in acks),
                        f"{link}: policy ACK set",
                    )
                    require(
                        any(
                            a["integration_id"] == link
                            and a["version"] == version
                            and a["result"] == "OK"
                            and a["command"] == "schedule"
                            for a in source["audit"]
                        ),
                        f"{link}: missing schedule audit",
                    )
            copies.append(versions)
        for other in copies[1:]:
            require(
                {v: r["doc"] for v, r in copies[0].items()} == {v: r["doc"] for v, r in other.items()},
                f"{link}: endpoint policy mismatch",
            )
        result[link] = {v: r["doc"] for v, r in copies[0].items()}
    return result


def check_exchange(link, client, server, docs):
    req, res = client["correlationId"], client["messageId"]
    require(str(UUID(req)) == req and str(UUID(res)) == res and req != res, f"{link}: invalid message IDs")
    require(
        (server["operationId"], server["action"], server["correlationId"], server["messageId"])
        == (client["operationId"], client["action"], req, res),
        f"{link}: peer correlation {req}",
    )
    check_authenticated_request(link, req, client["metrics"], server["metrics"], docs)
    check_direction(link, req, "response", server["metrics"], client["metrics"], docs)
    return client["metrics"]["connection"]["admittedPolicyVersion"]


def check_authenticated_request(link, req, cm, sm, docs):
    cc, sc = cm["connection"], sm["connection"]
    require(
        (cc["role"], sc["role"]) == ("client", "server")
        and (cc["localPort"], cc["peerPort"]) == (sc["peerPort"], sc["localPort"])
        and cc["localPort"]
        and cc["peerPort"],
        f"{link}: socket pairing {req}",
    )
    expected_dns = (link, "manager" if link == "platform" else "platform")
    for metrics, endpoint in zip((cm, sm), expected_dns):
        obs, conn = metrics["observed"], metrics["connection"]
        require(
            obs["protocol"] == "TLSv1.3"
            and obs["ciphersuite"] == "TLS_AES_256_GCM_SHA384"
            and obs["peerDnsSan"] == endpoint + ".cafi.test",
            f"{link}: TLS endpoint {req}",
        )
        require("group" in obs and bool(obs["group"]), f"{link}: missing observed TLS group {req}")
        require(
            str(UUID(conn["connectionId"])) == conn["connectionId"]
            and obs["group"].casefold() == conn["admittedGroup"].casefold(),
            f"{link}: admission socket {req}",
        )
        admitted = timestamp(conn["admittedAt"])
        current = max(v for v, doc in docs.items() if v == 1 or timestamp(doc["activateAt"]) <= admitted)
        require(conn["admittedPolicyVersion"] == current, f"{link}: stale/new admission {req}")
        require(
            obs["group"].casefold() == docs[current]["directions"]["request"]["tlsGroup"].casefold(),
            f"{link}: group inconsistent with local admission {req}",
        )
    require(cc["admittedPolicyVersion"] == sc["admittedPolicyVersion"], f"{link}: admission versions {req}")
    check_direction(link, req, "request", cm, sm, docs)
    require(cm["policy"]["outbound"]["version"] == cc["admittedPolicyVersion"], f"{link}: request version {req}")


def check_direction(link, req, direction, sender, receiver, docs):
    decision = sender["policy"]["outbound"]
    require(decision == receiver["policy"]["inbound"], f"{link}: bilateral {direction} policy {req}")
    check_emission(link, req, direction, sender, docs)
    require(sender["mechanisms"]["signed"] == receiver["mechanisms"]["verified"], f"{link}: {direction} signatures {req}")


def check_emission(link, req, direction, sender, docs):
    decision = sender["policy"]["outbound"]
    configured = docs[decision["version"]]["directions"][direction]
    wire, profile = PROFILES[configured["wireProfile"]]
    require(
        (decision["wireFormat"], decision["signatureProfile"], decision["tlsGroup"])
        == (wire, profile, configured["tlsGroup"]),
        f"{link}: {direction} differs from policy {req}",
    )
    signatures = sender["mechanisms"]["signed"]
    require(
        [s["algorithm"] for s in signatures] == ALGORITHMS[profile]
        and [s["keyId"] for s in signatures] == configured["signingKeyIds"]
        and all(s["signatureBytes"] > 0 and s["publicKeyBytes"] > 0 for s in signatures),
        f"{link}: {direction} signatures {req}",
    )


def check_financial(op, rows, custodian, platform, administrator):
    b = op["boleta"]
    require(
        op["delivery_status"] == "CONFIRMED" and op["reconciliation_status"] == "MATCHED", "operation pending"
    )
    events = rows["history"]["events"]
    remote = custodian["history"]["events"]
    for history, expected in [(events, TERMINAL), (remote, TERMINAL[3:])]:
        require(
            [e["state"] for e in history] == expected
            and [e["sequence"] for e in history] == list(range(1, len(expected) + 1))
            and len({e["eventId"] for e in history}) == len(expected)
            and all(e["operationId"] == op["id"] and e["instructionVersion"] == 1 for e in history)
            and all(e["previousState"] == before["state"] for before, e in zip(history, history[1:])),
            "financial history",
        )
    require(
        rows["facts"]["events"] == remote
        and [e["eventId"] for e in events[4:]] == [e["eventId"] for e in remote[1:]],
        "custody projection",
    )
    require(custodian["inbox"]["payload"] == dict(managerId=op["manager_id"], boleta=b), "custodian intent")
    settlement_day = timestamp(remote[-1]["occurredAt"]).date()
    require(
        settlement_day.weekday() < 5 and settlement_day.isoformat() >= b["settlementDate"],
        "settlement outside the financial calendar",
    )
    debit, credit = (custodian[k] for k in ("CASH_DEBIT", "ASSET_CREDIT"))
    require(
        Decimal(debit["amount"]) == Decimal(b["grossAmount"])
        and debit["currency"] == b["currency"]
        and Decimal(credit["quantity"]) == Decimal(b["quantity"])
        and credit["asset_id"] == b["assetId"]
        and all(
            e["portfolio_id"] == b["portfolioId"] and e["effective_date"] == settlement_day.isoformat()
            for e in (debit, credit)
        ),
        "financial postings differ from order",
    )
    snap = administrator["snapshots"]["snapshot"]
    require(
        snap["state"] == "SETTLED"
        and int(snap["sequence"]) == remote[-1]["sequence"]
        and snap["managerId"] == op["manager_id"]
        and snap["boleta"] == b,
        "administrator snapshot",
    )
    require(rows["jobs"]["work_status"] == "DONE", "reconciliation job pending")
    matches = [r for r in platform["reconciliations"] if r["status"] != "NOT_READY"]
    require(
        len(matches) == 1
        and matches[0]["status"] == "MATCHED"
        and matches[0]["differences"] == []
        and matches[0]["administrator_snapshot"] == snap,
        "reconciliation result",
    )
    require(
        all(
            timestamp(r["checked_at"]) <= timestamp(matches[0]["checked_at"])
            and r["administrator_snapshot"] is None
            and not r["differences"]
            for r in platform["reconciliations"]
            if r["status"] == "NOT_READY"
        ),
        "invalid provisional reconciliation",
    )
    revision = matches[0]["custody_revision"]
    snapshots = index(platform["custody_snapshots"], "revision", "custody snapshot")
    require(
        snapshots[revision]["snapshot"]["events"] == remote
        and snapshots[revision]["snapshot"]["boleta"] == b,
        "custody snapshot",
    )
    outbox = index(platform["outbox"], "message_type", "outbox")
    same(outbox, ("SUBMIT_INSTRUCTION", "REGISTER_OPERATION"), "outbox intents")
    require(
        outbox["REGISTER_OPERATION"]["administrator_status"] == "CONFIRMED"
        and all(r["absence_id"] is None for r in outbox.values()),
        "outbox pending or unspent grant",
    )


def local_request_evidence(row, client, *, received=False, expires=None):
    """Return written or stopped using a direct observation of this signed body and transport."""
    aid, req, op = row["id"], row["request_id"], row["operation_id"]
    client = client or {}
    write, stop = client.get("requestWrite"), client.get("requestPreWrite")
    require(client.get("requestWriteFailure") is None and (write is not None) != (stop is not None), f"insufficient local write witness for attempt {aid}")
    evidence = write if write is not None else stop
    require(
        client["attemptId"] == evidence["attemptId"] == aid
        and client["correlationId"] == evidence["messageId"] == req
        and client["operationId"] == evidence["operationId"] == op
        and evidence["wireHash"] == row["request_hash"] and digest(evidence["wireHash"]),
        f"local write identity {aid}",
    )
    start = timestamp(row["started_at"])
    if write is None:
        # Failure is logged after the failure transaction has committed.
        require(not received and client["result"] == "FAILED"
                and stop["reason"] == client["code"] == row["code"] and bool(stop["reason"])
                and type(stop["transportCalls"]) is int and stop["transportCalls"] == 0
                and start <= timestamp(row["finished_at"]) <= timestamp(stop["stoppedAt"]),
                f"invalid pre-write stop {aid}")
        connection = stop["connectionId"]
        if connection is not None:
            require(str(UUID(connection)) == connection, f"invalid pre-write socket {aid}")
        return "stopped"
    conn = client["metrics"]["connection"]
    require(write["connectionId"] == conn["connectionId"] == str(UUID(conn["connectionId"]))
            and timestamp(write["admittedAt"]) == timestamp(conn["admittedAt"]), f"local write connection {aid}")
    before, after = timestamp(write["beforeWrite"]), timestamp(write["afterWrite"])
    require(start <= timestamp(write["admittedAt"]) <= before <= after <= timestamp(row["finished_at"]),
            f"invalid local write interval {aid}")
    if expires is not None:
        require(before < expires, f"resend written outside grant {aid}")
        require(after < expires, f"insufficient local write witness at expiry {aid}")
    return "written"


def failed_idle_write(link, end, events, completed, docs):
    """Match the failed local write to the same previously authenticated, now idle-closed socket."""
    metrics = end["metrics"]
    conn = metrics["connection"]
    timings, counters = metrics["timings"], metrics["tls"]
    require(end["result"] == "FAILED" and end["code"] == "CONNECTION_LOST"
            and conn["regime"] == "persistent" and conn["role"] == "client"
            and timings["transport.write"]["count"] == 1 and "transport.read" not in timings
            and not metrics["sizes"].get("http.bodySent")
            and counters["final"]["bytesWritten"] > counters["start"]["bytesWritten"]
            and counters["final"]["bytesRead"] == counters["start"]["bytesRead"],
            f"{link}: inconclusive failed write")
    admitted = timestamp(conn["admittedAt"])
    current = max(v for v, doc in docs.items() if v == 1 or timestamp(doc["activateAt"]) <= admitted)
    require(conn["admittedPolicyVersion"] == metrics["policy"]["outbound"]["version"] == current
            and conn["admittedGroup"].casefold() == metrics["observed"]["group"].casefold()
            == docs[current]["directions"]["request"]["tlsGroup"].casefold(), f"{link}: failed write admission")
    check_emission(link, end.get("correlationId"), "request", metrics, docs)
    closed = [p for p in events if p.get("event") == "idle-session-ended"
              and p["reason"] == "idle-read-deadline" and p["newAdmission"] is False
              and p["tlsInputDelta"] == p["pendingTlsBytes"] == p["pendingHttpBytes"] == 0
              and (p["localPort"], p["peerPort"]) == (conn["peerPort"], conn["localPort"])
              and timestamp(p["at"]) <= timestamp(conn["admittedAt"]) <= timestamp(end["at"])]
    # IDs at either end are local. A completed request pairs both IDs on the same TCP connection.
    matches = []
    for event in closed:
        for server in events:
            if not server.get("messageId") or server.get("event"):
                continue
            prior = completed[server["correlationId"]]["metrics"]
            remote = server["metrics"]["connection"]
            if (prior["connection"]["connectionId"] == conn["connectionId"]
                    and remote["connectionId"] == event["connectionId"]
                    and remote["admittedAt"] == event["lastAdmittedAt"]
                    and metrics["observed"] == prior["observed"]):
                matches.append(event)
    require(len(matches) == 1, f"{link}: failed write lacks matching idle peer socket")
    return matches[0]


def failed_write_identity(link, row, end):
    """Require the independently logged hash/socket from the TLS call that raised."""
    aid, req = row["id"], row["request_id"]
    failure = end.get("requestWriteFailure")
    require(isinstance(failure, dict), f"{link}: missing requestWriteFailure for uncertain write {aid}")
    conn = end["metrics"]["connection"]
    require((failure["messageId"], failure["operationId"], failure["attemptId"], failure["wireHash"])
            == (req, row["operation_id"], aid, row["request_hash"])
            and digest(failure["wireHash"])
            and (failure["admittedAt"], failure["connectionId"]) == (conn["admittedAt"], conn["connectionId"])
            and str(UUID(conn["connectionId"])) == conn["connectionId"]
            and timestamp(row["started_at"]) <= timestamp(failure["admittedAt"]) <= timestamp(failure["beforeWrite"])
            <= timestamp(failure["raisedAt"]) <= timestamp(row["finished_at"]), f"{link}: failed write identity {aid}")
    return failure


def reconciliation_failures(records):
    """An admission belongs to one reconciliation outcome. A failed write retires that socket."""
    admitted, failed_sockets, failures = set(), set(), []
    for record in records:
        if record["service"] != "platform-reconciliation":
            continue
        stop = record.get("policyStop")
        conn = stop if stop is not None else record["metrics"]["connection"]
        key = (conn["connectionId"], timestamp(conn["at"] if stop else conn["admittedAt"]))
        require(key not in admitted, "duplicate reconciliation admission")
        admitted.add(key)
        if not record.get("messageId"):
            require(conn["connectionId"] not in failed_sockets, "duplicate reconciliation failure on closed connection")
            failed_sockets.add(conn["connectionId"])
            failures.append(record)
    return failures


def unknown_command_write(link, row, end, prepared, history, events, completed, docs):
    """A failed first write is uncertain until a verified query authorizes a subsequent command."""
    aid, req = row["id"], row["request_id"]
    expected = "REGISTER_OPERATION" if link == "administrator" else "SUBMIT_INSTRUCTION"
    query = "QUERY_ADMIN_RECORD" if link == "administrator" else "QUERY_INSTRUCTION"
    require(row["action"] == expected and row["authority_id"] is None
            and row["response_id"] is row["response_hash"] is None and end["deliveryStatus"] == "UNKNOWN"
            and all(r["attemptId"] == aid and r["operationId"] == row["operation_id"]
                    and r["correlationId"] == req and r["action"] == expected for r in (prepared, end))
            and req == row["correlation_id"] == str(UUID(req)) and digest(row["request_hash"])
            and not end.get("requestPreWrite") and not end.get("requestWrite"),
            f"{link}: failed command identity/authority {aid}")
    chains = end["localFailures"]
    stack = chains[0][0]
    tail = [(f["source"], f["function"]) for f in stack["frames"]][-4:]
    require(len(chains) == len(chains[0]) == 1 and stack["type"] == "TLSFailure"
            and stack["tls"] == dict(stage="write", **{"return": 0}, sslError=5, verifyCode=0)
            and tail == [("tests/platform/write_witness.py", "observe_write"), ("c1/runtime.py", "send"),
                         ("spikes/s2-03/transport.py", "send"), ("spikes/s2-03/transport.py", "io")],
            f"{link}: insufficient TLS write failure witness {aid}")
    failure = failed_write_identity(link, row, end)
    conn = end["metrics"]["connection"]
    peer = failed_idle_write(link, end, events, completed, docs)
    following = sorted((r for r in history if r["operation_id"] == row["operation_id"] and r["id"] > aid),
                       key=lambda r: r["id"])
    require(len(following) >= 2, f"{link}: unknown command lacks recovery {aid}")
    absence, replacement = following[:2]
    require(absence["action"] == query and absence["outcome"] == "NOT_FOUND"
            and replacement["action"] == expected and replacement["authority_id"] == absence["response_id"]
            and replacement["outcome"] in ("RECEIVED", "CONFIRMED")
            and timestamp(row["finished_at"]) <= timestamp(absence["started_at"])
            and timestamp(absence["finished_at"]) <= timestamp(replacement["started_at"]),
            f"{link}: unknown command missing verified absence and reissue {aid}")
    return dict(link=link, requestId=req, wireHash=failure["wireHash"], connectionId=conn["connectionId"],
                remoteClosedAt=peer["at"], absenceId=absence["response_id"], reissueId=replacement["request_id"])


def signed_absence_expiry(link, row, receipt_hash):
    """Inspect the protected expiry in the exact bytes previously verified by the platform."""
    encoded = row.get("absence_wire")
    require(isinstance(encoded, str) and 0 < len(encoded) <= 2 * 262144,
            f"{link}: missing or invalid signed absence bytes")
    wire = bytes.fromhex(encoded)
    require(sha256(wire).hexdigest() == row["response_hash"] == receipt_hash, f"{link}: signed absence digest mismatch")
    binding = row["response_binding"]
    require(binding in ("v1", "v2"), f"{link}: invalid absence binding")
    if link == "custodian":
        packet = json.loads(wire)
        if binding == "v2":
            payload = packet["payload"]
            packet = json.loads(b64decode(payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True))
        protected = packet["protected"]
    else:
        ns = {"s": "http://www.w3.org/2003/05/soap-envelope", "c": "urn:cafi:v1"}
        path = "./s:Body/s:Fault/s:Detail/" + ("c:Message/" if binding == "v1" else "") + "c:SignedContent/c:Protected"
        require(b"<!DOCTYPE" not in wire and b"<!ENTITY" not in wire, "invalid SOAP absence envelope")
        try:
            root = ElementTree.fromstring(wire)
        except ElementTree.ParseError as exc:
            raise ValueError("invalid SOAP absence envelope") from exc
        nodes = root.findall(path, ns)
        require(root.tag == "{" + ns["s"] + "}Envelope" and len(nodes) == 1, "ambiguous signed SOAP absence")
        protected = {}
        for name in ("MessageId", "RequestMessageId", "OperationId", "MessageType", "ExpiresAt"):
            values = nodes[0].findall("c:" + name, ns)
            require(len(values) == 1, "missing/duplicate signed SOAP absence field " + name)
            protected[name[0].lower() + name[1:]] = values[0].text
    require((protected["messageId"], protected["requestMessageId"], protected["operationId"], protected["messageType"])
            == (row["response_id"], row["request_id"], row["operation_id"], "ERROR"), f"{link}: signed absence IDs")
    return timestamp(protected["expiresAt"])


def verify_resends(link, attempts, proof_rows, remote_receipts, clients=None):
    command, query, proof_link, kind, status = {
        "custodian": ("SUBMIT_INSTRUCTION", "QUERY_INSTRUCTION", "custody", "CUSTODY_RESPONSE", 404),
        "administrator": (
            "REGISTER_OPERATION",
            "QUERY_ADMIN_RECORD",
            "administrator",
            "ADMINISTRATOR_RESPONSE",
            400,
        ),
    }[link]
    proofs = index([p for p in proof_rows if p["link"] == proof_link], "response_id", link + " absence proof")
    checked, consumed, prepared_ids = set(), set(), set()
    for op, history in grouped(attempts, "operation_id").items():
        pending = None
        prior_reservation = False
        needs_grant = False
        for row in sorted(history, key=lambda r: r["id"]):
            aid, req, grant = row["id"], row["request_id"], row["authority_id"]
            require(
                (req is None) == (row["request_hash"] is None), f"{link}: missing prepared bytes/ID {aid}"
            )
            if req is not None:
                require(
                    req not in prepared_ids and digest(row["request_hash"]),
                    f"{link}: reused prepared ID {aid}",
                )
                prepared_ids.add(req)
            if row["action"] == query:
                require(grant is None, f"{link}: query with resend authority {aid}")
                pending = None  # A new query supersedes any earlier grant, even when this query fails.
                if row["outcome"] != "NOT_FOUND":
                    continue
                p = proofs.get(row["response_id"])
                require(
                    p is not None
                    and (p["query_attempt"], p["request_id"], p["operation_id"], p["recipient"])
                    == (aid, req, op, row["recipient"])
                    and row["instruction_version"] == 1
                    and req
                    and digest(row["response_hash"])
                    and p["response_hash"] == p["receipt_hash"] == row["response_hash"],
                    f"{link}: absence proof identity/digest {aid}",
                )
                require(signed_absence_expiry(link, row, p["receipt_hash"]) == timestamp(p["signed_expires_at"]),
                        f"{link}: grant expiry differs from signed response {aid}")
                r = p["receipt"]
                require(
                    (
                        r["kind"],
                        r["messageType"],
                        r["status"],
                        r["code"],
                        r["operationId"],
                        r["requestMessageId"],
                    )
                    == (kind, "ERROR", status, "NOT_FOUND", op, req)
                    and req == row["correlation_id"]
                    and timestamp(p["received_at"])
                    <= timestamp(row["finished_at"])
                    < timestamp(p["signed_expires_at"]),
                    f"{link}: unverified/expired absence {aid}",
                )
                pending = row
                checked.add(row["response_id"])
                continue
            require(row["action"] == command, f"{link}: unexpected command {aid}")
            if grant is not None or (req is not None and (needs_grant or pending is not None)):
                require(
                    prior_reservation
                    and grant is not None
                    and pending
                    and pending["response_id"] == grant
                    and pending["id"] < aid
                    and grant not in consumed
                    and (row["recipient"], row["business_digest"], row["instruction_version"])
                    == (pending["recipient"], pending["business_digest"], pending["instruction_version"]),
                    f"{link}: reissue without latest unused authenticated absence {aid}",
                )
                start = timestamp(row["started_at"])
                expires = timestamp(proofs[grant]["signed_expires_at"])
                require(
                    timestamp(pending["finished_at"]) <= start < expires,
                    f"{link}: reissue outside grant {aid}",
                )
                if req is not None:
                    receipt = remote_receipts.get(req)
                    client = (clients or {}).get(req, {})
                    early = False
                    if receipt is not None:
                        received = timestamp(receipt["received_at"])
                        require(start <= received, f"{link}: receipt before grant use {aid}")
                        early = received < expires
                    # An early receipt already bounds the write. If the receipt is missing or late,
                    # only a direct local observation distinguishes a timely write from a zero-write stop.
                    if not early or client.get("requestWrite") or client.get("requestPreWrite"):
                        local_request_evidence(row, client, received=receipt is not None,
                                               expires=None if early else expires)
                        if receipt is not None:
                            require(timestamp(client["requestWrite"]["beforeWrite"]) <= received,
                                    f"{link}: local write starts after remote receipt {aid}")
                consumed.add(grant)
            pending = None
            prior_reservation = True
            needs_grant |= req is not None or row.get("outcome") == "RETRY"
    same(checked, proofs, link + " observed absence proofs")


def response_emission(server, docs):
    write = server["write"]
    conn = server["metrics"]["connection"]
    require(
        write["service"] == server["service"]
        and write["version"] == server["metrics"]["policy"]["outbound"]["version"]
        and (
            write["operationId"],
            write["messageId"],
            write["correlationId"],
            write["connectionId"],
            write["admittedAt"],
        )
        == (
            server["operationId"],
            server["messageId"],
            server["correlationId"],
            conn["connectionId"],
            conn["admittedAt"],
        )
        and digest(write["wireHash"]),
        "response write identity",
    )
    before, after = timestamp(write["beforeWrite"]), timestamp(write["afterWrite"])
    require(
        timestamp(conn["admittedAt"]) <= before <= after <= timestamp(server["at"]),
        "write before admission or after reply log",
    )
    first, last = [
        max(v for v, doc in docs.items() if v == 1 or timestamp(doc["activateAt"]) <= t)
        for t in (before, after)
    ]
    require(first == last, "response write straddles activation: emission instant inconclusive")
    require(write["version"] == first, "response emitted under stale or premature policy")
    return after


SETUP_REFUSALS = ("ACTIVATION_DURING_HANDSHAKE", "GROUP_CHANGED_AFTER_HANDSHAKE", "POLICY_CHANGED_BEFORE_REGISTRATION")


def check_setup_refusal(row, peer, activation):
    tls = row["tls"]
    require(row["reason"] in SETUP_REFUSALS and row["admitted"] is False and row["sessionYielded"] is False
            and type(row["transportCalls"]) is int and row["transportCalls"] == row["wireBytes"] == 0
            and (row["policyBefore"], row["policyAfter"]) == (1, 2)
            and activation is not None and timestamp(row["openedAt"]) <= activation <= timestamp(row["at"])
            and str(UUID(row["connectionId"])) == row["connectionId"]
            and tls["verifyCode"] == 0 and tls["verifiedChainLength"] == 2 and tls["peerDnsSan"] == peer
            and tls["protocol"] == "TLSv1.3" and tls["ciphersuite"] == "TLS_AES_256_GCM_SHA384" and tls["group"]
            and tls["earlyDataStatus"] == "SSL_EARLY_DATA_NOT_SENT",
            "unproven authenticated setup refusal")


def worker_policy_stop(record, activation):
    stop = record["policyStop"]
    expected = "EMISSION_POLICY_CHANGED" if stop["reason"] == "EMISSION_POLICY_CHANGED" else "ADMISSION_REFUSED"
    require(record["result"] == "FAILED" and record["code"] == expected
            and (record["operationId"], record["action"], record.get("correlationId"), record.get("attemptId"))
            == (stop["operationId"], stop["action"], stop["preparedId"], stop["attemptId"])
            and type(stop["transportCalls"]) is int and stop["transportCalls"] == stop["wireBytes"] == 0
            and stop["admitted"] is False and str(UUID(stop["connectionId"])) == stop["connectionId"]
            and timestamp(stop["at"]) <= timestamp(record["at"]), "worker pre-write identity or timing")
    if stop["reason"] not in SETUP_REFUSALS:
        require(stop["reason"] in ("EMISSION_POLICY_CHANGED", "ADMISSION_REFUSED_AT_SEND")
                and stop["sessionYielded"] is True and stop["connectionPolicy"] in (1, 2)
                and (stop["policyBefore"], stop["policyAfter"]) == (1, 2)
                and activation <= timestamp(stop["at"]), "unproven worker policy transition")
        for key in ("protocol", "group", "ciphersuite", "peerDnsSan"):
            require(stop["tls"][key] == record["metrics"]["observed"][key], "worker pre-write TLS observation")
        conn = record["metrics"]["connection"]
        require((conn["localPort"], conn["peerPort"]) == (stop["localPort"], stop["peerPort"]),
                "worker pre-write socket ports")
    prepared = stop["preparedId"]
    if prepared is not None:
        measured = record["requestPreWrite"]["connectionId"]
        require((stop["connectionId"] == measured or measured is None and stop["reason"] in SETUP_REFUSALS)
                and str(UUID(prepared)) == prepared == record["requestPreWrite"]["messageId"], "worker prepared stop")
    if stop.get("templateId") is not None:
        require(str(UUID(stop["templateId"])) == stop["templateId"]
                and (stop["templateOperation"], stop["templateAction"]) == (record["operationId"], record["action"])
                and prepared in (None, stop["templateId"]), "worker template identity")
    if record["service"] == "platform-reconciliation" and stop["reason"] not in SETUP_REFUSALS:
        require(stop.get("templateId") is not None, "missing stopped reconciliation request template")
    return stop


def preadmission_drain_timeout(row, stop, clients, activation):
    """Require the two closed endpoints and an independently completed v2 reconciliation."""
    before, after, drain = row["beforeRead"], row["afterRead"], row["policyDrain"]
    require(row["reason"] == "read-deadline-after-pre-admission-drain" and row["socketStatus"] == "locally-closed"
            and row["expiredOperation"] == "SSL_read_ex" and row["tlsReadFailure"] is None and row["tlsRead"] == {}
            and row["socketDescriptor"] == after["descriptor"] == -1 and before["descriptor"] >= 0
            and row["connectionPolicy"] == stop["connectionPolicy"] == stop["policyBefore"] == 1
            and stop["policyAfter"] == 2 and stop["reason"] == "EMISSION_POLICY_CHANGED"
            and stop["transportCalls"] == 0 and stop["wireBytes"] == 0 and stop["admitted"] is False
            and stop["sessionYielded"] is True and stop["lastAdmittedAt"] is None
            and stop["templateOperation"] == stop["operationId"]
            and stop["action"] == stop["templateAction"] == "QUERY_ADMIN_RECORD"
            and drain["beforeAdmission"] is True and drain["closedDescriptor"] == -1
            and drain["connectionId"] == row["connectionId"] == str(UUID(row["connectionId"]))
            and all(drain[k] == before[k] == row[k] for k in ("localHost","localPort","peerHost","peerPort"))
            and before["deadlineMonotonic"] == after["deadlineMonotonic"] == row["deadlineMonotonic"]
            and 0 < before["monotonic"] <= drain["monotonic"] <= row["deadlineMonotonic"]
                <= row["checkedMonotonic"] <= after["monotonic"]
            and timestamp(before["at"]) <= timestamp(drain["at"]) <= timestamp(after["at"]) <= timestamp(row["at"])
            and activation is not None and activation <= timestamp(drain["at"])
            and all(s["states"] == ["IDLE","IDLE"] and s["active"] is None and s["lastAdmittedAt"] is None
                    and s["pendingHttpBytes"] == s["pendingTlsBytes"] == 0 and s["bufferedTls"] is False
                    and s["httpEOF"] is False for s in (before,after))
            and 0 < before["encryptedInput"] == after["encryptedInput"]
            and 0 < before["encryptedOutput"] == after["encryptedOutput"],
            "unproven initial read deadline after local policy drain")
    closed = stop["sessionExit"]
    require(closed["descriptor"] == -1 and closed["connectionId"] == stop["connectionId"]
            and timestamp(stop["acquiredAt"]) <= timestamp(stop["at"]) <= timestamp(closed["at"]) <= timestamp(row["at"])
            and timestamp(before["at"]) <= timestamp(closed["at"]),
            "pre-write client session not shown closed")
    failed = [c for c in clients if c.get("policyStop") == stop and c.get("service") == "platform-reconciliation"
              and c["operationId"] == stop["operationId"] and c["result"] == "FAILED"]
    require(len(failed) == 1, "initial deadline lacks unique failed reconciliation")
    record = failed[0]
    m = record["metrics"]
    require(record["code"] == stop["reason"] and record["blocked"] is False and record["retryDelaySeconds"] > 0
            and timestamp(closed["at"]) <= timestamp(record["at"]) and not m["sizes"] and not m["mechanisms"]
            and "transport.write" not in m["timings"] and "transport.read" not in m["timings"]
            and all(m["tls"][t]["bytesWritten"] == before["encryptedInput"]
                    and m["tls"][t]["bytesRead"] == before["encryptedOutput"] for t in ("handshake","start","final")),
            "initial timeout lacks bilateral zero post-handshake TLS bytes")
    matched = [c for c in clients if c.get("service") == "platform-reconciliation" and c["operationId"] == stop["operationId"]
               and c.get("action") == "QUERY_ADMIN_RECORD" and c["result"] == "MATCHED" and c.get("messageId")]
    require(len(matched) == 1, "closed pre-admission read lacks terminal reconciliation")
    recovery = matched[0]["metrics"]
    require(matched[0]["correlationId"] != stop["templateId"]
            and recovery["connection"]["connectionId"] != stop["connectionId"]
            and recovery["connection"]["admittedPolicyVersion"] == recovery["policy"]["outbound"]["version"]
                == recovery["policy"]["inbound"]["version"] == 2
            and timestamp(record["at"]) <= timestamp(recovery["connection"]["admittedAt"]),
            "pre-admission read did not recover on a new target session")


def server_exchanges(link, events, report, pre_write_stops=(), activation=None, completed_clients=()):
    exchanges = [s for s in events if s.get("messageId") and not s.get("event")]
    writes = [s for s in events if s.get("event") == "response-written"]
    written = index(writes, "messageId", "response write")
    same(written, [s["messageId"] for s in exchanges], link + " response writes")
    ended = [s for s in events if s.get("event") == "idle-session-ended"]
    initial = [s for s in events if s.get("event") == "session-ended-before-admission"]
    refused = [s for s in events if s.get("event") == "policy-refused-before-admission"]
    teardowns = [s for s in events if s.get("event") == "post-eof-tls-observation"]
    unknown = [s for s in events if s not in exchanges + writes + ended + initial + refused + teardowns]
    require(not unknown, f"{link}: uncorrelated server event {unknown[:1]}")
    sessions = defaultdict(list)
    for row in exchanges:
        sessions[row["metrics"]["connection"]["connectionId"]].append(row)
    dispositions = {"idle-read-deadline": ("empty", None), "peer-eof": ("peer-eof", 1)}
    reasons = defaultdict(int)
    for conn, event in index(ended, "connectionId", "idle session exit").items():
        require(
            event["service"] == link
            and event["statesBefore"] == ["DONE", "DONE"]
            and event["statesAfter"] == ["IDLE", "IDLE"]
            and event["newAdmission"] is False
            and event["tlsInputDelta"] == event["pendingTlsBytes"] == event["pendingHttpBytes"] == 0,
            f"{link}: inconclusive idle session state",
        )
        if event["reason"] == "peer-eof" and event["tlsReadFailure"] == 5:
            require(event["socketStatus"] == "peer-eof" and event["tlsRead"] == {
                    "stage":"read","return":0,"sslError":5,"verifyCode":0}, f"{link}: unproven peer EOF")
        elif event["reason"] == "local-socket-closed":
            require(
                event["socketStatus"] == "locally-closed" and event["tlsReadFailure"] in (None, 5),
                f"{link}: unexplained local close",
            )
        elif event["reason"] == "peer-eof-at-idle-deadline":
            require(event["socketStatus"] == "peer-eof" and event["tlsReadFailure"] is None
                    and event["tlsRead"] == {} and event["tlsOutputDelta"] == 0
                    and event["expiredOperation"] == "SSL_read_ex"
                    and type(event["socketDescriptor"]) is int and event["socketDescriptor"] >= 0
                    and 0 < event["deadlineMonotonic"] <= event["checkedMonotonic"],
                    f"{link}: unproven peer EOF at idle timeout")
        elif event["reason"] == "idle-deadline-after-local-close":
            require(event["socketStatus"] == "locally-closed" and event["tlsReadFailure"] is None
                    and event["expiredOperation"] == "SSL_read_ex" and event["socketDescriptor"] == -1
                    and 0 < event["deadlineMonotonic"] <= event["checkedMonotonic"],
                    f"{link}: unproven idle timeout on closed descriptor")
        else:
            require(
                (event["socketStatus"], event["tlsReadFailure"]) == dispositions[event["reason"]],
                f"{link}: unexplained idle termination",
            )
        require(sessions.get(conn), f"{link}: idle termination without a completed financial exchange")
        last = max(sessions[conn], key=lambda s: timestamp(s["metrics"]["connection"]["admittedAt"]))
        require(
            last["metrics"]["connection"]["admittedAt"] == event["lastAdmittedAt"]
            and timestamp(last["at"]) <= timestamp(event["at"]),
            f"{link}: idle session origin",
        )
        reasons[event["reason"]] += 1
    exits = index([*ended, *initial, *refused], "connectionId", link + " connection ends")
    peer = "manager.cafi.test" if link == "platform" else "platform.cafi.test"
    for conn, row in index(teardowns, "connectionId", link + " TLS teardown").items():
        event = exits.get(conn)
        require(
            event
            and row["service"] == link
            and event["reason"] == "peer-eof"
            and row["reason"] == "TLS handshake not finished"
            and row["origin"] == "channel.exit.observed"
            and row["verifiedPeer"] == event["observed"]["peerDnsSan"] == peer
            and row["lastAdmittedAt"] == event["lastAdmittedAt"]
            and timestamp(row["at"]) >= timestamp(event["at"]),
            f"{link}: uncorrelated post-EOF TLS observation",
        )
    unused = index(pre_write_stops, "connectionId", "client pre-write stop")
    returned = {c["correlationId"]: c for c in completed_clients if c.get("messageId")}
    reused_ends = set()
    for identifier, stop in unused.items():
        if stop.get("lastAdmittedAt") is None:
            continue
        previous = [s for s in exchanges if (
            returned[s["correlationId"]]["metrics"]["connection"]["connectionId"],
            returned[s["correlationId"]]["metrics"]["connection"]["admittedAt"]) == (identifier, stop["lastAdmittedAt"])]
        require(len(previous) == 1, f"{link}: stopped reused socket lacks prior bilateral admission")
        remote = previous[0]["metrics"]["connection"]
        event = exits.get(remote["connectionId"])
        require(event is not None and event["event"] == "idle-session-ended"
                and event["lastAdmittedAt"] == remote["admittedAt"], f"{link}: stopped reused socket lacks remote close")
        reused_ends.add(event["connectionId"])
    for row in [*initial, *refused, *(r for r in ended if r["connectionId"] in reused_ends)]:
        if row["event"] == "policy-refused-before-admission":
            require(link == row["service"] and row["connectionId"] not in sessions,
                    f"{link}: setup refusal with exchanges or unexpected service")
            check_setup_refusal(row, peer, activation)
            obs = row["tls"]
        elif row["event"] == "idle-session-ended":
            obs = row["observed"]
        else:
            obs = row["observed"]
            require(
                row["service"] == link
                and row["connectionId"] not in sessions
                and row["lastAdmittedAt"] is None
                and row["newAdmission"] is False
                and row["statesBefore"] == row["statesAfter"] == ["IDLE", "IDLE"]
                and row["pendingTlsBytes"] == row["pendingHttpBytes"] == row["tlsInputDelta"] == 0
                and obs["verifyCode"] == 0
                and obs["peerDnsSan"] == peer
                and obs["protocol"] == "TLSv1.3"
                and obs["ciphersuite"] == "TLS_AES_256_GCM_SHA384"
                and bool(obs["group"]),
                f"{link}: initial EOF lacks authenticated empty socket",
            )
            if row["reason"] == "policy-drain-before-admission":
                drain = row["policyDrain"]
                require(row["socketStatus"] == "locally-closed" and drain["beforeAdmission"] is True
                        and drain["closedDescriptor"] == -1 and drain["connectionId"] == row["connectionId"]
                        and all(drain[k] == row[k] for k in ("peerHost", "peerPort", "localHost", "localPort"))
                        and activation is not None and activation <= timestamp(drain["at"]) <= timestamp(row["at"])
                        and row["tlsRead"] == {"stage": "read", "return": 0, "sslError": 5, "verifyCode": 0},
                        f"{link}: unproven drain before admission")
            elif row["reason"] != "read-deadline-after-pre-admission-drain":
                require(row["reason"] == row["socketStatus"] == "peer-eof" and (
                        row["tlsReadFailure"] == 1 or row["tlsRead"] == {
                            "stage":"read","return":0,"sslError":5,"verifyCode":0}), f"{link}: unproven peer EOF")
        remote = (row["peerHost"], row["peerPort"], row["localHost"], row["localPort"])
        matches = [
            k
            for k, stop in unused.items()
            if (stop["localHost"], stop["localPort"], stop["peerHost"], stop["peerPort"]) == remote
            and (stop.get("lastAdmittedAt") is not None) == (row["event"] == "idle-session-ended")
            and (row["reason"] == "read-deadline-after-pre-admission-drain"
                 or abs((timestamp(row["at"]) - timestamp(stop["at"])).total_seconds()) <= 10)
        ]
        require(len(matches) == 1, f"{link}: initial EOF without one correlated pre-write stop")
        stop = unused.pop(matches[0])
        if row["reason"] == "read-deadline-after-pre-admission-drain":
            require(row["event"] == "session-ended-before-admission" and link == "administrator",
                    "unrecognized initial deadline path")
            preadmission_drain_timeout(row, stop, completed_clients, activation)
        tls = stop["tls"]
        require(
            tls["verifyCode"] == 0
            and tls["peerDnsSan"] == link + ".cafi.test" and obs["peerDnsSan"] == peer and obs["verifyCode"] == 0
            and all(tls[k] == obs[k] for k in ("protocol", "group", "ciphersuite")),
            f"{link}: stopped client/server TLS observations disagree",
        )
        if stop["reason"] in SETUP_REFUSALS:
            check_setup_refusal(stop, link + ".cafi.test", activation)
        require(
            stop["reason"] in ("EMISSION_POLICY_CHANGED", "ADMISSION_REFUSED_AT_SEND", *SETUP_REFUSALS)
            and stop["admitted"] is False
            and type(stop["wireBytes"]) is int
            and stop["wireBytes"] == 0,
            f"{link}: pre-write stop unproven",
        )
    require(not unused, f"{link}: unmatched client pre-write stops")
    if teardowns:
        reasons["post-eof-tls-observation"] = len(teardowns)
    if initial:
        timeouts = sum(r["reason"] == "read-deadline-after-pre-admission-drain" for r in initial)
        if len(initial) > timeouts:
            reasons["correlated-pre-admission-eof"] = len(initial) - timeouts
        if timeouts:
            reasons["read-deadline-after-pre-admission-drain"] = timeouts
    if refused:
        reasons["correlated-policy-setup-refusals"] = len(refused)
    report["idleSessions"][link] = dict(reasons)
    return [dict(r, write=written[r["messageId"]]) for r in exchanges]


def ledger_matches_accounts(before, after, entries):
    cash = {(row["portfolio_id"], row["currency"]): Decimal(row["balance"]) for row in before["cash"]}
    positions = {(row["portfolio_id"], row["asset_id"]): int(row["quantity"]) for row in before["positions"]}
    for row in entries:
        if row["kind"] == "CASH_DEBIT":
            cash[row["portfolio_id"], row["currency"]] -= Decimal(row["amount"])
        elif row["kind"] == "ASSET_CREDIT":
            positions[row["portfolio_id"], row["asset_id"]] += int(row["quantity"])
        else:
            return False
    return cash == {
        (r["portfolio_id"], r["currency"]): Decimal(r["balance"]) for r in after["cash"]
    } and positions == {(r["portfolio_id"], r["asset_id"]): int(r["quantity"]) for r in after["positions"]}


def run_checks(trace, report):
    require(trace["schema"] == "cafi-s4-08-financial/1" and trace["runId"], "unknown/empty trace")
    offers, dbs = trace["offers"], trace["databases"]
    balances = trace["accountBalances"]
    require(
        ledger_matches_accounts(balances["before"], balances["after"], dbs["custodian"]["entries"]),
        "ledger does not match materialized settlement balances",
    )
    report["accountBalances"] = balances
    events, counts = offers["events"], offers["counts"]
    report.update(offered=len(events), observedOperations=len(dbs["platform"]["operations"]))
    require(
        events
        and offers["valid"] is True
        and counts["completed"] == counts["sent"] == counts["offered"] == len(events)
        and counts["firstFailureId"] is None,
        "generator loss/failure",
    )
    require(offers["drainedNs"] <= offers["drainDeadlineNs"], "financial drain deadline exceeded")
    clients = list(trace["clients"])
    creations = {}
    stops = []
    require(
        offers["rate"] > 0 and len(events) == int(offers["rate"] * offers["durationSeconds"]),
        "unexpected number of offered slots",
    )
    start = events[0]["scheduledNs"]
    for n, (logical, event) in enumerate(index(events, "id", "offered order").items()):
        require(
            logical == f"synthetic-{offers['seed']}-{n}"
            and event["scheduledNs"] == start + int(n * (1_000_000_000 / offers["rate"])),
            "non-deterministic order or shifted slot",
        )
        require(
            event["runId"] == trace["runId"]
            and event["state"] == "completed"
            and event["scheduledNs"] <= event["sentNs"] <= event["finishedNs"] <= offers["drainedNs"]
            and event["queueDelayNs"] == event["sentNs"] - event["scheduledNs"]
            and 0 <= event["arrivalDelayNs"] <= offers["maxArrivalLagNs"],
            "invalid generator timing " + logical,
        )
        result = event["result"]
        require(
            result["clientOrderId"] == logical and result["status"] in (200,201),
            "manager order identity " + logical,
        )
        for stop in result.get("preWriteStops", []):
            require(
                stop["clientOrderId"] == logical and str(UUID(stop["connectionId"])) == stop["connectionId"],
                "pre-write stop order or connection identity",
            )
            require(str(UUID(stop["messageId"])) == stop["messageId"] and stop["messageId"] != result["correlationId"]
                    and timestamp(stop["at"]) <= timestamp(result["metrics"]["connection"]["admittedAt"])
                    and stop["connectionId"] != result["metrics"]["connection"]["connectionId"],
                    "manager retry lacks a new request and connection after the local stop")
            if stop["reason"] in SETUP_REFUSALS:
                require(result["metrics"]["connection"]["admittedPolicyVersion"] == stop["policyAfter"],
                        "manager retry did not resolve target policy")
            stops.append(stop)
        creations[logical] = result["operationId"]
        clients.append(dict(result, service="manager"))
    ops = index(dbs["platform"]["operations"], "id", "operation")
    require(
        len(set(creations.values())) == len(creations)
        and creations == {o["client_order_id"]: o["id"] for o in ops.values()},
        "offered IDs differ from persisted IDs",
    )
    pp, cp, ap = (dbs[k] for k in LINKS)
    docs = policies(dbs, offers)
    singles = [(pp, ("history", "facts", "jobs")), (cp, ("history", "inbox")), (ap, ("snapshots", "inbox"))]
    sources = []
    for db, tables in singles:
        single = {name: index(db[name], "operation_id", name) for name in tables}
        for name, table in single.items():
            same(table, ops, name)
        sources.append(single)
    platform_groups = {
        k: grouped(pp[k], "operation_id") for k in ("outbox", "reconciliations", "custody_snapshots")
    }
    for name, table in platform_groups.items():
        same(table, ops, name)
    effects = grouped(cp["entries"], "operation_id")
    same(effects, ops, "financial effect origins")
    for op, record in ops.items():
        local, cust, admin = [{name: table[op] for name, table in source.items()} for source in sources]
        entries = index(effects[op], "kind", f"{op} posting")
        same(entries, ("CASH_DEBIT", "ASSET_CREDIT"), f"{op} postings")
        check_financial(
            record, local, {**cust, **entries}, {k: v[op] for k, v in platform_groups.items()}, admin
        )

    all_requests, all_responses, stopped_worker_ids = set(), set(), set()
    refused_ids = set()
    for link in LINKS:
        remote = dbs[link]
        by_service = [r for r in clients if CLIENTS[r["service"]] == link]
        activation = timestamp(offers["activateAt"])
        peer_stops = stops if link == "platform" else [
            worker_policy_stop(r, activation) for r in by_service if r.get("policyStop") is not None]
        for stop in peer_stops:
            if link != "platform":
                request_id = stop.get("templateId") or stop["preparedId"]
                if request_id is not None:
                    require(request_id not in stopped_worker_ids, "duplicate stopped worker request")
                    stopped_worker_ids.add(request_id)
            if "connectionPolicy" in stop:
                require(stop["tls"]["group"].casefold() ==
                        docs[link][stop["connectionPolicy"]]["directions"]["request"]["tlsGroup"].casefold(),
                        f"{link}: stopped socket group differs from policy")
        # A stopped response has a durable request but no emitted response.
        # Keep it outside completed exchanges and require its independent recovery proof below.
        interruptions = [r for r in trace["peers"][link] if r.get("event")=="response-stopped-by-activation"]
        require(not interruptions or link in ("custodian","administrator"), "unsupported interrupted receiver")
        header_refusals = [r for r in trace["peers"][link] if r.get("event") == "registration-headers-refused"]
        require(not header_refusals or link == "administrator", "unexpected header refusal")
        manager_events = [r for r in trace["peers"][link] if r.get("event") in ("create-headers-refused","create-response-stopped")]
        require(not manager_events or link=="platform", "manager replay at wrong peer")
        peer_events = [r for r in trace["peers"][link] if r.get("event") not in (
            "response-stopped-by-activation", "registration-headers-refused","create-headers-refused","create-response-stopped")]
        idle_errors = [e for e in peer_events if e.get("event") == "exchange_failed"
                       and isinstance(e.get("readDiagnostic"), dict) and e["readDiagnostic"].get("socketStatus") == "locally-closed"]
        custody_refusals = [e for e in idle_errors if link == "custodian" and e.get("errorType") == "AdmissionRefused"]
        idle_errors = [e for e in idle_errors if e not in custody_refusals]
        servers = server_exchanges(link, [e for e in peer_events if e not in idle_errors + custody_refusals],
                                   report, peer_stops, activation, by_service)
        server_by_request = index(servers, "correlationId", link + " server request")
        finished = [r for r in by_service if r.get("messageId")]
        endpoint = index(finished, "correlationId", link + " completed request")
        same(endpoint, server_by_request, link + " request set at endpoints")
        receipts = index(
            [r for r in remote["receipts"] if r["kind"] is None], "message_id", link + " receiver"
        )
        interrupted_by_request = index(interruptions, "requestId", link + " interrupted request")
        require(not set(endpoint).intersection(interrupted_by_request), f"{link}: interrupted request also completed")
        first_commits = set()
        if link == "platform":
            from manager_replay import verify_replays
            recoveries = verify_replays(finished, manager_events, receipts, ops, docs[link])
            by_first = index(recoveries, "firstRequestId", "original manager request")
            require(len({r["firstPeerSocket"] for r in recoveries}) == len(recoveries)
                    and not {r["firstPeerSocket"] for r in recoveries}.intersection(
                        s["metrics"]["connection"]["connectionId"] for s in servers),
                    "first manager socket already observed in another exchange")
            first_commits = {key for key,r in by_first.items() if r["firstCommitted"]}
            refused_ids.update(by_first.keys() - first_commits)
            all_requests.update(first_commits)
            candidate_ids = [r["candidateResponseId"] for r in recoveries if r["firstCommitted"]]
            require(len(candidate_ids)==len(set(candidate_ids)) and not set(candidate_ids).intersection(by_first),
                    "unsent manager response UUID reused")
            all_responses.update(candidate_ids)
            report["recoveredCreates"] = recoveries
        same(receipts, set(endpoint) | set(interrupted_by_request) | first_commits, link + " request receipts")
        local_receipts = {}
        if link != "platform":
            kind = "CUSTODY_RESPONSE" if link == "custodian" else "ADMINISTRATOR_RESPONSE"
            local_receipts = index(
                [r for r in pp["receipts"] if r["kind"] == kind], "message_id", link + " return"
            )
            same(local_receipts, [r["messageId"] for r in finished], link + " verified response receipts")
        stopped_reads = {}
        if interruptions:
            from interrupted_response import delivery_stop, reconciliation_stop
            journal_ids = {row["request_id"] for row in pp[link+"_attempts"]}
            delivery_stops = {
                event["requestId"]: delivery_stop(link, event, pp[link+"_attempts"], by_service, endpoint, receipts,
                                                  local_receipts, docs[link])
                for event in interruptions if event["requestId"] in journal_ids
            }
            for event in interruptions:
                if link == "administrator" and event["action"] == "QUERY_ADMIN_RECORD" and event["requestId"] not in journal_ids:
                    evidence = reconciliation_stop(event, by_service, endpoint, server_by_request, receipts,
                                                   local_receipts, pp["reconciliations"], docs[link],
                                                   (pp["administrator_attempts"], remote["inbox"], remote["snapshots"]),
                                                   delivery_stops=delivery_stops)
                    client_socket = evidence["clientConnectionId"]
                    require(client_socket not in stopped_reads, "two interrupted reads mapped to one closed socket")
                    stopped_reads[client_socket] = evidence
                else:
                    evidence = delivery_stops[event["requestId"]]
                ids = {event["requestId"],event["candidateResponseId"]}
                require(not ids.intersection(all_requests | all_responses), "interrupted message ID reused")
                all_requests.add(event["requestId"])
                all_responses.add(event["candidateResponseId"])  # Reserve the unsent candidate ID against reuse.
                report["interruptedResponses"].append(evidence)
        from refused_headers import refused_custody_query, refused_registration
        rejected = index([
            *(refused_registration(event, servers, by_service, pp["administrator_attempts"], docs[link])
              for event in header_refusals),
            *(refused_custody_query(event, servers, by_service, pp["custodian_attempts"], docs[link])
              for event in custody_refusals),
        ], "requestId", "refused request")
        require(not set(rejected).intersection(set(receipts) | refused_ids), "refused request was received or reused")
        refused_ids.update(rejected)
        report["refusedRegistrations"].extend(rejected.values())
        actions = grouped(finished, "operationId")
        same(actions, ops, link + " operations")
        timeline = []
        doc_versions = docs[link]
        target_version = max(doc_versions)
        a = timestamp(doc_versions[target_version]["activateAt"])
        for req, client in endpoint.items():
            server = server_by_request[req]
            version = check_exchange(link, client, server, doc_versions)
            cid = client["messageId"]
            require(
                req not in all_requests | all_responses and cid not in all_requests | all_responses,
                f"{link}: message ID reused {req}",
            )
            all_requests.add(req)
            all_responses.add(cid)
            require(digest(receipts[req]["digest"]), f"{link}: request digest {req}")
            if client["action"] == "CREATE_OPERATION":
                require(
                    server["status"] == client["status"] and receipts[req]["operation_id"] == client["operationId"]
                    and receipts[req]["digest"] == client["requestHash"]
                    and digest(client["responseHash"]),
                    "manager request receipt " + req,
                )
            if local_receipts:
                r = local_receipts[cid]
                require(
                    digest(r["digest"])
                    and (r["operation_id"], r["correlation"]) == (client["operationId"], req),
                    link + ": response receipt correlation " + req,
                )
            at = timestamp(server["metrics"]["connection"]["admittedAt"])
            reply = response_emission(server, doc_versions)
            expected_hash = local_receipts[cid]["digest"] if local_receipts else client.get("responseHash")
            if expected_hash is not None:
                require(
                    server["write"]["wireHash"] == expected_hash,
                    f"{link}: emitted/verified wire digest {req}",
                )
            timeline.append((at, reply, version, server["metrics"]["policy"]["outbound"]["version"]))
        if idle_errors:
            from closed_idle_read import closed_idle_read
            for event in idle_errors:
                evidence = closed_idle_read(event, link, trace["peers"][link], by_service, servers, endpoint, receipts,
                                            local_receipts, activation)
                report.setdefault("closedIdleReads", []).append(evidence)
        if target_version > 1:
            timeline.sort()
            prior = [t for t in timeline if t[0] < a]
            after = [t for t in timeline if t[0] >= a]
            require(prior and after, f"{link}: no pre/post-activation traffic")
            require(
                any(end < a and v < target_version for _, end, _, v in prior),
                f"{link}: no old response before activation",
            )
            require(all(t[2:] == (target_version, target_version) for t in after), f"{link}: no convergence")
            crossing = sum(start < a <= end for start, end, _, _ in timeline)
            create_times = {}
            for record in trace["peers"]["platform"]:
                if record.get("action") == "CREATE_OPERATION" and record.get("event") in (None, "create-response-stopped"):
                    op, admitted = record["operationId"], timestamp(record["metrics"]["connection"]["admittedAt"])
                    create_times[op] = min(create_times.get(op, admitted), admitted)
            in_flight = sorted(
                r["operation_id"]
                for r in pp["reconciliations"]
                if r["status"] == "MATCHED"
                and create_times[r["operation_id"]] < a <= timestamp(r["checked_at"])
            )
            if offers.get("requireInflight"):
                require(in_flight, f"{link}: no financial operation in flight at activation")
            # Account separately for old in-flight exchanges. Convergence uses the observed suffix,
            # including both the admission and the response events in wall-clock order.
            old_emissions = [end for _, end, _, v in timeline if v != target_version]
            cutoff = max([a, *old_emissions])
            converged = [start for start, _, _, _ in after if start >= cutoff]
            require(converged, f"{link}: no sample after final previous response")
            report["convergence"][link] = dict(
                activateAt=a.isoformat(),
                postActivation=len(after),
                beforeActivation=len(prior),
                exchangesInFlight=crossing,
                operationsInFlight=in_flight,
                observedFrom=min(converged).isoformat(),
                lastObservedAt=max(t[1] for t in timeline).isoformat(),
                elapsedMs=round((min(converged) - a).total_seconds() * 1000, 3),
            )
        if link == "platform":
            continue
        attempts = pp[link + "_attempts"]
        by_id = index(attempts, "id", link + " journal")
        same((r["operation_id"] for r in attempts), ops, link + " journal operations")
        pre_send = [r for r in by_service if r.get("result") in ("SENT", "QUERY", "SENDING")]
        sends = index(pre_send, "attemptId", link + " attempt send log")
        # A custody policy change while signing a PENDING intent rolls back the reservation.
        rolled_back = index((r for r in by_service if r.get("action") == "WORK"),
                            "operationId", link + " preflight rollback")
        for op, event in rolled_back.items():
            first = min((r for r in attempts if r["operation_id"] == op), key=lambda r: r["id"])
            require(link == "custodian" and event["service"] == "platform-custody"
                    and (event["result"], event["code"]) == ("FAILED", "EMISSION_POLICY_CHANGED")
                    and event.get("attemptId") is event.get("messageId") is event.get("correlationId") is None
                    and event["instructionVersion"] == first["instruction_version"] == 1
                    and (first["action"], first["outcome"], first["authority_id"]) == ("SUBMIT_INSTRUCTION", "RECEIVED", None)
                    and first["policy_version"] == target_version
                    and a <= timestamp(event["at"]) <= timestamp(first["started_at"]),
                    f"{link}: unattributed preparation failure for {op}")
        report.setdefault("preparationRollbacks", {})[link] = list(rolled_back)
        ends = index(
            [
                r
                for r in by_service
                if r["service"] != "platform-reconciliation" and r.get("action") != "WORK"
                and r.get("result") not in ("SENT", "QUERY", "SENDING")
            ],
            "attemptId",
            link + " attempt outcome",
        )
        read_failures = reconciliation_failures(by_service) if link == "administrator" else []
        same(by_id, ends, link + " attempt outcomes")
        same([n for n, r in by_id.items() if r["request_id"]], sends, link + " prepared sends")
        inbox = index(remote["inbox"], "operation_id", link + " inbox")
        client_outcomes = {r["correlationId"]: r for r in ends.values() if r.get("correlationId")}
        verify_resends(link, attempts, pp["absence_proofs"], receipts, client_outcomes)
        for aid, row in by_id.items():
            req, res = row["request_id"], row["response_id"]
            end = ends[aid]
            require(
                row["integration_id"] == link
                and row["direction"] == "request"
                and row["operation_id"] == end["operationId"]
                and row["action"] == end["action"]
                and digest(row["business_digest"])
                and inbox[row["operation_id"]]["digest"] == row["business_digest"]
                and timestamp(row["started_at"]) <= timestamp(row["finished_at"]),
                f"{link}: unfinished/misattributed attempt {aid}",
            )
            if req in interrupted_by_request or req in rejected:
                report["recoverableAttempts"] += 1  # Already paired to its committed request and recovered query.
                continue
            if row["outcome"] == "RETRY" and res is None:
                require(
                    end["result"] == "FAILED"
                    and end["code"] == row["code"]
                    and req not in receipts,
                    f"{link}: unproven failed attempt {aid}",
                )
                if row["code"] == "CONNECTION_LOST":
                    witness = unknown_command_write(link, row, end, sends[aid], attempts, trace["peers"][link], endpoint, doc_versions)
                    report["uncertainWrites"].append(witness)
                else:
                    require(row["code"] in ("EMISSION_POLICY_CHANGED", "ADMISSION_REFUSED"),
                            f"{link}: unexplained attempt failure {aid}")
                    require(end.get("policyStop") is not None, f"{link}: missing worker pre-write policy evidence {aid}")
                    if req is not None:
                        require(local_request_evidence(row, end) == "stopped", f"{link}: unproven pre-write stop {aid}")
                report["recoverableAttempts"] += 1
                continue
            require(
                req
                and res
                and row["outcome"] == end["result"]
                and (req, res) == (end["correlationId"], end["messageId"])
                and req == row["correlation_id"]
                and sends[aid]["correlationId"] == req
                and sends[aid]["operationId"] == row["operation_id"],
                f"{link}: attempt metadata {aid}",
            )
            require(
                row["request_hash"] == receipts[req]["digest"]
                and row["response_hash"] == local_receipts[res]["digest"],
                f"{link}: attempt wire digest {aid}",
            )
            measured = end["metrics"]["policy"]
            for d, field, version in [
                ("outbound", "binding", "policy_version"),
                ("inbound", "response_binding", "response_policy_version"),
            ]:
                require(
                    row[field] == ("v1" if measured[d]["wireFormat"] == "legacy" else "v2")
                    and row[version] == measured[d]["version"],
                    f"{link}: journal policy {aid}",
                )
        if link == "administrator":
            observed = [r for r in finished if r["service"] == "platform-reconciliation"]
            by_response = index(observed, "messageId", "reconciliation exchange")
            persisted = index(pp["reconciliations"], "administrator_response_id", "reconciliation row")
            for failed in read_failures:
                require(failed["action"] == "QUERY_ADMIN_RECORD" and failed["blocked"] is False
                        and failed["retryDelaySeconds"] > 0, "unexplained failed reconciliation")
                stop = failed.get("policyStop")
                socket = (failed.get("metrics") or {}).get("connection") or {}
                evidence = stopped_reads.pop(socket.get("connectionId"), None)
                if evidence:
                    require(stop is None and evidence["operationId"] == failed["operationId"],
                            "conflicting interrupted reconciliation failure")
                    failure_info = dict(requestId=evidence["requestId"], remoteStoppedAt=evidence["stoppedAt"])
                elif stop is None:
                    peer = failed_idle_write(link, failed, trace["peers"][link], endpoint, doc_versions)
                    failure_info = dict(remoteClosedAt=peer["at"])
                else:
                    failure_info = dict(connectionId=stop["connectionId"], localPolicyStopAt=stop["at"],
                                        reason=stop["reason"])
                matched = [r for r in observed if r["operationId"] == failed["operationId"] and r["result"] == "MATCHED"
                           and timestamp(r["metrics"]["connection"]["admittedAt"]) > timestamp(failed["at"])]
                require(len(matched) == 1, "failed reconciliation lacks later terminal observation")
                report["recoveredReadFailures"].append(dict(operationId=failed["operationId"], **failure_info,
                                                            matchedId=matched[0]["messageId"]))
            require(not stopped_reads, "interrupted reconciliation has no client outcome")
            same(by_response, persisted, "reconciliation response IDs")
            for rid, c in by_response.items():
                require(
                    c["result"] == persisted[rid]["status"]
                    and c["operationId"] == persisted[rid]["operation_id"],
                    "reconciliation receipt " + rid,
                )
        report["attempts"][link] = len(attempts)
    stopped_ids = index(stops, "messageId", "manager stopped request")
    require(not set(stopped_ids).intersection(stopped_worker_ids)
            and not (set(stopped_ids) | stopped_worker_ids).intersection(all_requests | all_responses),
            "stopped request identity reused or observed on wire")
    require(not refused_ids.intersection(all_requests | all_responses | stopped_worker_ids | set(stopped_ids)),
            "refused request identity reused in another exchange")
    report["exchanges"] = len(all_requests)


def reconcile(trace):
    report = dict(
        schema="cafi-s4-08-result/1",
        runId=trace.get("runId") if isinstance(trace, dict) else None,
        result="FAILED",
        problems=[],
        skips=0,
        convergence={},
        idleSessions={},
        attempts={},
        recoverableAttempts=0, uncertainWrites=[], recoveredReadFailures=[], interruptedResponses=[], refusedRegistrations=[],
    )
    try:
        run_checks(trace, report)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, ArithmeticError) as exc:
        report["problems"].append(str(exc))
    else:
        report["result"] = "PASSED"
    return report


def counterproof(trace):
    require(
        reconcile(trace)["result"] == "PASSED", "counterproof needs a passing, unmodified financial trace"
    )
    copy = deepcopy(trace)
    peer = next(p for p in copy["peers"]["custodian"] if p.get("metrics") and p.get("messageId"))
    del peer["metrics"]["observed"]["group"]
    report = reconcile(copy)
    require(
        report["result"] == "FAILED" and "missing observed TLS group" in str(report["problems"]),
        "counterproof did not detect the removed server group",
    )
    return {
        **report,
        "removed": {"link": "custodian", "messageId": peer["messageId"], "field": "metrics.observed.group"},
    }
