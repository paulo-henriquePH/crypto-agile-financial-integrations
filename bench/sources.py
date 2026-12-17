"""Gate for S3-07 evidence; does not replace authentication of underlying logs."""
from c1.metrics import SCHEMA, CLOCK, SEGMENTS, SIZES, TCP_FIELDS, TLS_FIELDS

SIGNATURES = {
    "ECDSA": [("ECDSA-P256-SHA256", 64, 91)],
    "ML_DSA": [("ML-DSA-65", 3309, 1974)],
    "DUAL": [("ECDSA-P256-SHA256", 64, 91), ("ML-DSA-65", 3309, 1974)],
}


def _natural(value):
    return type(value) is int and value >= 0


def _signatures_match(actual, spec):
    profile = spec["profile"]
    expected = SIGNATURES[profile]
    if not isinstance(actual, list) or len(actual) != len(expected):
        return False
    legacy = spec["binding"] == "legacy"
    if legacy and profile != "ECDSA":
        return False
    for item, (algorithm, width, public_width) in zip(actual, expected, strict=True):
        if not isinstance(item, dict):
            return False
        size = item.get("signatureBytes")
        # v1 transports the ASN.1 DER sequence of two P-256 integers. JWS
        # and WS-Security use the fixed-width r||s representation instead.
        if not _natural(size) or not (8 <= size <= 72 if legacy else size == width):
            return False
        if (item.get("algorithm") != algorithm or item.get("publicKeyBytes") != public_width
                or not item.get("keyId") or item["keyId"] not in spec["keyIds"]):
            return False
    return True


def validate_pair(client, server, security, *, persistent=False, tcp_required=True, first=True, directions=None):
    """Return explicit invalidation reasons; never discard invalid samples.

    For persistent sessions the caller supplies the position in the observed
    sequence, including warmup. The first sample contains the handshake.
    """
    stages = (("handshake",) if first or not persistent else ()) + (("start",) if persistent else ()) + ("final",)
    problems = []
    for side, line in (("client", client), ("server", server)):
        m = line.get("metrics")
        if not isinstance(m, dict):
            problems.append(f"{side}: missing metrics")
            continue
        if (m.get("schema"), m.get("clock")) != (SCHEMA, CLOCK):
            problems.append(f"{side}: metrics schema/clock")
        if m.get("connection", {}).get("regime") != ("persistent" if persistent else "new-connection-per-exchange") or m.get("connection", {}).get("role") != side:
            problems.append(f"{side}: connection regime/role")
        observed = m.get("observed") or {}
        if (observed.get("protocol"), str(observed.get("group")).casefold(), observed.get("ciphersuite")) != (
                "TLSv1.3", security["tlsGroup"].casefold(), security["tlsSuite"]):
            problems.append(f"{side}: TLS mismatch")
        policies = m.get("policy") or {}
        configured = (directions[side] if directions is not None else
                      {d: security for d in ("outbound","inbound")})
        for name, decision in policies.items():
            spec = configured.get(name, security)
            if (decision.get("wireFormat"), decision.get("signatureProfile"), decision.get("version"), decision.get("tlsGroup")) != (
                    spec["binding"], spec["profile"], spec["policyVersion"], spec["tlsGroup"]):
                problems.append(f"{side}: policy mismatch")
        if not policies or directions is not None and set(policies) != set(configured):
            problems.append(f"{side}: missing directional policy")
        if not _natural(m.get("totalNs")):
            problems.append(f"{side}: total/clock")
        timings = m.get("timings") or {}
        if (set(timings) - set(SEGMENTS) or
                any(not isinstance(t, dict) or not _natural(t.get("ns")) or not _natural(t.get("count"))
                    or not t["count"] for t in timings.values()) or
                (_natural(m.get("totalNs")) and sum(t.get("ns", 0) for t in timings.values()
                                                      if isinstance(t, dict)) > m["totalNs"])):
            problems.append(f"{side}: exclusive segments")
        if timings.get("tls.handshake", {}).get("count", 0) != (1 if first or not persistent else 0):
            problems.append(f"{side}: handshake count")
        sizes = m.get("sizes")
        if (not isinstance(sizes, dict) or set(sizes) != set(SIZES) or
                any(not isinstance(sizes[name], list) or len(sizes[name]) != 1 or
                    not _natural(sizes[name][0]) for name in SIZES)):
            problems.append(f"{side}: HTTP body sizes missing or invalid (bytes)")
        mechanisms = m.get("mechanisms") or {}
        for direction in ("signed", "verified"):
            spec = configured["outbound" if direction=="signed" else "inbound"]
            if not _signatures_match(mechanisms.get(direction), spec):
                problems.append(f"{side}: {direction} signatures/keys")
        tls = m.get("tls") or {}
        if set(tls) != set(stages):
            problems.append(f"{side}: TLS counter stages")
        else:
            for stage in stages:
                snapshot = tls[stage]
                if (not isinstance(snapshot, dict) or set(snapshot) != set(TLS_FIELDS) or
                        not all(_natural(snapshot.get(k)) for k in ("bytesRead", "bytesWritten")) or
                        snapshot.get("tcpInfo") not in ("kernel", "unavailable") or
                        (snapshot.get("tcpInfo") == "kernel" and
                         not all(_natural(snapshot.get(k)) for k in TCP_FIELDS)) or
                        (snapshot.get("tcpInfo") == "unavailable" and
                         not all(snapshot.get(k, False) is None for k in TCP_FIELDS))):
                    problems.append(f"{side}: {stage} TLS/TCP source")
                elif tcp_required and snapshot["tcpInfo"] != "kernel":
                    problems.append(f"{side}: TCP_INFO unavailable")
            if persistent and first and tls.get("handshake") != tls.get("start"):
                problems.append(f"{side}: handshake differs from exchange start")
            if not any(f"{side}: {s} TLS/TCP source" in problems for s in stages):
                if any(tls["final"][k] < tls[stages[-2]][k] for k in ("bytesRead", "bytesWritten")):
                    problems.append(f"{side}: TLS counters decreased")
                if tls[stages[-2]]["tcpInfo"] != tls["final"]["tcpInfo"]:
                    problems.append(f"{side}: TCP source changed")
        process = m.get("process") or {}
        if not all(_natural(process.get(k)) for k in (
                "pid", "exchanges", "uptimeNs", "cpuUserNs", "cpuSystemNs", "maxRssKiB", "rssKiB")):
            problems.append(f"{side}: process counters")
    if not problems:
        c, s = client["metrics"], server["metrics"]
        if any(c["mechanisms"][a] != s["mechanisms"][b]
               for a, b in (("signed", "verified"), ("verified", "signed"))):
            problems.append("bilateral signatures/keys do not pair")
        if (c["connection"].get("localPort"), c["connection"].get("peerPort")) != (
                s["connection"].get("peerPort"), s["connection"].get("localPort")):
            problems.append("connection ports do not pair")
        for stage in stages:
            if c["tls"][stage]["bytesWritten"] != s["tls"][stage]["bytesRead"] or s["tls"][stage]["bytesWritten"] != c["tls"][stage]["bytesRead"]:
                problems.append(f"{stage}: TLS bytes do not pair")
        if ((c.get("sizes") or {}).get("http.bodySent") != (s.get("sizes") or {}).get("http.bodyReceived") or
                (s.get("sizes") or {}).get("http.bodySent") != (c.get("sizes") or {}).get("http.bodyReceived")):
            problems.append("HTTP bodies do not pair")
    return problems
