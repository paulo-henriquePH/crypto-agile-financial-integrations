"""Derived views of validated raw records; TLS, HTTP bodies and TCP stay separate."""

from c1.metrics import TCP_FIELDS

from .final_plan import require
from .sources import validate_pair

COUNTERS = ("bytesRead", "bytesWritten", *TCP_FIELDS)
LINKS = ("platform", "custodian", "administrator")
BYTE_ACTIONS = {"platform": "CREATE_OPERATION", "custodian": "SUBMIT_INSTRUCTION",
                "administrator": "REGISTER_OPERATION"}


def interval(metric):
    snaps = metric["tls"]
    start = snaps.get("start", snaps.get("handshake"))
    final = snaps["final"]
    require(start is not None and start["tcpInfo"] == final["tcpInfo"] == "kernel",
            "required TLS/TCP snapshots are absent")
    require(all(type(s.get(k)) is int and s[k] >= 0 for s in (start, final) for k in COUNTERS),
            "invalid TLS/TCP snapshot")
    delta = {k: final[k] - start[k] for k in COUNTERS}
    require(min(delta.values()) >= 0 and min(delta["bytesRead"], delta["bytesWritten"]) > 0,
            "TLS/TCP counter interval invalid")
    process = metric["process"]
    require(all(type(process.get(k)) is int and process[k] > 0
                for k in ("pid", "rssKiB", "maxRssKiB", "exchanges")), "invalid process resources")
    return dict(bodySent=metric["sizes"]["http.bodySent"][0],
                bodyReceived=metric["sizes"]["http.bodyReceived"][0],
                tlsBytes=dict(read=delta["bytesRead"], written=delta["bytesWritten"]),
                tcp={k: delta[k] for k in TCP_FIELDS}, process=process)


def financial_intervals(trace, observations):
    require(not observations["problems"], "financial source verifier rejected the capture")
    from financial_trace import CLIENTS

    clients = [*trace["clients"], *(dict(e["result"], service="manager") for e in trace["offers"]["events"])]
    result = []
    for row in observations["intervals"]:
        link, correlation = row["link"], row["requestId"]
        client, = (r for r in clients if r.get("correlationId") == correlation and r.get("messageId")
                   and CLIENTS[r["service"]] == link)
        server, = (r for r in trace["peers"][link] if r.get("correlationId") == correlation
                   and r.get("messageId") and not r.get("event"))
        result.append(dict(**row, client=interval(client["metrics"]), server=interval(server["metrics"])))
    require({r["link"] for r in result} == set(LINKS) and any(not r["handshake"] for r in result),
            "no witnessed persistent reuse or missing bilateral link")
    return result


def static_pair(client, server, *, expected):
    sent, got = client["metrics"], server["metrics"]
    security = {k: expected[k] for k in ("binding", "profile", "tlsGroup", "tlsSuite", "policyVersion")}
    specs = {direction: dict(security, keyIds=expected[keys])
             for direction, keys in (("outbound", "requestKeyIds"), ("inbound", "responseKeyIds"))}
    problems = validate_pair(
        client, server, specs["outbound"], directions={
            "client": specs, "server": {"inbound": specs["outbound"], "outbound": specs["inbound"]},
        },
    )
    require(not problems, "static bilateral byte sources: " + "; ".join(problems))
    request, response = expected["requestKeyIds"], expected["responseKeyIds"]
    for metric, signed, verified in ((sent, request, response), (got, response, request)):
        require([s["keyId"] for s in metric["mechanisms"]["signed"]] == signed and
                [s["keyId"] for s in metric["mechanisms"]["verified"]] == verified,
                "static bilateral byte sources: signatures/keys do not match planned algorithm order")
    left, right = interval(sent), interval(got)
    require((server["requestBytes"], server["responseBytes"]) == (left["bodySent"], left["bodyReceived"]),
            "listener HTTP sizes differ from paired metrics")
    return dict(action=server["action"], messageId=server["messageId"], correlationId=server["correlationId"],
                binding=security["binding"], tlsGroup=security["tlsGroup"], signature=security["profile"],
                client=left, server=right)


def differences(legacy, current):
    require(legacy["boletaSHA256"] == current["boletaSHA256"] and
            set(legacy["samples"]) == set(current["samples"]) == set(LINKS),
            "v1/v2 baseline needs the same boleta and all three links")
    result = {}
    for link in LINKS:
        first, second = legacy["samples"][link], current["samples"][link]
        require(first["action"] == second["action"] == BYTE_ACTIONS[link] and
                first["binding"] == "legacy" and second["binding"] == ("wsse" if link == "administrator" else "jws")
                and all((row["signature"], row["tlsGroup"]) == ("ECDSA", "X25519") for row in (first, second)),
                "v1/v2 baseline differs in action, signature, group or binding")
        delta = {k: second["client"][k] - first["client"][k] for k in ("bodySent", "bodyReceived")}
        result[link] = dict(action=second["action"], v1=first["client"], v2=second["client"],
                            httpBodyDeltaBytes=delta,
                            tlsIntervalDeltaBytes={k: second["client"]["tlsBytes"][k] - first["client"]["tlsBytes"][k]
                                                   for k in ("written", "read")})
    return result
