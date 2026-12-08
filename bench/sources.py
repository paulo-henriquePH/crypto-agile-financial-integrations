"""Gate for S3-07 evidence; does not replace authentication of underlying logs."""
from c1.metrics import SCHEMA, CLOCK, SEGMENTS, SIZES, TCP_FIELDS, TLS_FIELDS

SIGNATURES = {
    "ECDSA": [("ECDSA-P256-SHA256", 64, 91)],
    "ML_DSA": [("ML-DSA-65", 3309, 1974)],
    "DUAL": [("ECDSA-P256-SHA256", 64, 91), ("ML-DSA-65", 3309, 1974)],
}


def _natural(value):
    return type(value) is int and value >= 0


def validate_pair(client, server, security, *, persistent=False, tcp_required=True):
    """Return explicit invalidation reasons; never discard invalid samples.

    Persistent connections need per-exchange counter snapshots *and* one
    handshake per session. S3-07 only supports new-connection-per-exchange:
    reject persistent records until a dedicated witness is integrated.
    """
    if persistent:
        return ["persistent per-exchange TLS witness not implemented by S3-07"]
    problems = []
    expected = SIGNATURES[security["profile"]]
    for side, line in (("client", client), ("server", server)):
        m = line.get("metrics")
        if not isinstance(m, dict):
            problems.append(f"{side}: missing metrics")
            continue
        if (m.get("schema"), m.get("clock")) != (SCHEMA, CLOCK):
            problems.append(f"{side}: metrics schema/clock")
        if m.get("connection", {}).get("regime") != "new-connection-per-exchange" or m.get("connection", {}).get("role") != side:
            problems.append(f"{side}: connection regime/role")
        observed = m.get("observed") or {}
        if (observed.get("protocol"), observed.get("group"), observed.get("ciphersuite")) != (
                "TLSv1.3", security["tlsGroup"], security["tlsSuite"]):
            problems.append(f"{side}: TLS mismatch")
        policies = m.get("policy") or {}
        if not policies or any(
                (p.get("wireFormat"), p.get("signatureProfile"), p.get("version"), p.get("tlsGroup")) !=
                (security["binding"], security["profile"], security["policyVersion"], security["tlsGroup"])
                for p in policies.values()):
            problems.append(f"{side}: policy mismatch")
        if not _natural(m.get("totalNs")):
            problems.append(f"{side}: total/clock")
        timings = m.get("timings") or {}
        if (set(timings) - set(SEGMENTS) or
                any(not isinstance(t, dict) or not _natural(t.get("ns")) or not _natural(t.get("count"))
                    or not t["count"] for t in timings.values()) or
                (_natural(m.get("totalNs")) and sum(t.get("ns", 0) for t in timings.values()
                                                      if isinstance(t, dict)) > m["totalNs"])):
            problems.append(f"{side}: exclusive segments")
        if timings.get("tls.handshake", {}).get("count") != 1:
            problems.append(f"{side}: handshake count")
        sizes = m.get("sizes")
        if (not isinstance(sizes, dict) or set(sizes) != set(SIZES) or
                any(not isinstance(sizes[name], list) or len(sizes[name]) != 1 or
                    not _natural(sizes[name][0]) for name in SIZES)):
            problems.append(f"{side}: HTTP body sizes missing or invalid (bytes)")
        mechanisms = m.get("mechanisms") or {}
        for direction in ("signed", "verified"):
            actual = mechanisms.get(direction)
            if not isinstance(actual, list) or [(s.get("algorithm"), s.get("signatureBytes"),
                                                   s.get("publicKeyBytes")) for s in actual] != expected or any(
                    not s.get("keyId") or s["keyId"] not in security["keyIds"] for s in actual):
                problems.append(f"{side}: {direction} signatures/keys")
        tls = m.get("tls") or {}
        if set(tls) != {"handshake", "final"}:
            problems.append(f"{side}: TLS counter stages")
        else:
            for stage in ("handshake", "final"):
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
            if not any(f"{side}: {s} TLS/TCP source" in problems for s in ("handshake", "final")):
                if any(tls["final"][k] < tls["handshake"][k] for k in ("bytesRead", "bytesWritten")):
                    problems.append(f"{side}: TLS counters decreased")
                if tls["handshake"]["tcpInfo"] != tls["final"]["tcpInfo"]:
                    problems.append(f"{side}: TCP source changed")
        process = m.get("process") or {}
        if not all(_natural(process.get(k)) for k in (
                "pid", "exchanges", "uptimeNs", "cpuUserNs", "cpuSystemNs", "maxRssKiB", "rssKiB")):
            problems.append(f"{side}: process counters")
    if not problems:
        c, s = client["metrics"], server["metrics"]
        if (c["connection"].get("localPort"), c["connection"].get("peerPort")) != (
                s["connection"].get("peerPort"), s["connection"].get("localPort")):
            problems.append("connection ports do not pair")
        for stage in ("handshake", "final"):
            if c["tls"][stage]["bytesWritten"] != s["tls"][stage]["bytesRead"] or s["tls"][stage]["bytesWritten"] != c["tls"][stage]["bytesRead"]:
                problems.append(f"{stage}: TLS bytes do not pair")
        if ((c.get("sizes") or {}).get("http.bodySent") != (s.get("sizes") or {}).get("http.bodyReceived") or
                (s.get("sizes") or {}).get("http.bodySent") != (c.get("sizes") or {}).get("http.bodyReceived")):
            problems.append("HTTP bodies do not pair")
    return problems
