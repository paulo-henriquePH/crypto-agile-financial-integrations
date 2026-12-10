"""Pair all server receipts to the offered workload, including warmup."""

from .sources import validate_pair


def check_tls(client, server, security, tcp_required):
    problems = []
    for side, row, expected_peer in (
        ("client", client, "server.cafi.test"),
        ("server", server, "client.cafi.test"),
    ):
        m = row["metrics"]
        obs, tls = m["observed"], m["tls"]
        if (
            m["schema"],
            m["clock"],
            obs["protocol"],
            obs["group"].casefold(),
            obs["ciphersuite"],
            obs["peerDnsSan"],
        ) != (
            "cafi-s3-07-measures/1",
            "time.perf_counter_ns",
            "TLSv1.3",
            security["tlsGroup"].casefold(),
            security["tlsSuite"],
            expected_peer,
        ):
            problems.append(f"{side}: TLS handshake identity/group/version/source")
        if m["connection"]["role"] != side or m["connection"]["regime"] != "new-connection-per-exchange":
            problems.append(f"{side}: handshake role/regime")
        if (
            m["timings"].get("tls.handshake", {}).get("count") != 1
            or set(tls) != {"handshake", "final"}
            or any(tls["handshake"][k] != tls["final"][k] for k in ("bytesRead", "bytesWritten"))
            or m["sizes"]
            or m["mechanisms"]
        ):
            problems.append(f"{side}: unexpected application bytes or handshake count")
        snap = tls["handshake"]
        if min(snap["bytesRead"], snap["bytesWritten"]) <= 0 or tcp_required and snap["tcpInfo"] != "kernel":
            problems.append(f"{side}: TLS/TCP source missing")
    left, right = (row["metrics"]["tls"]["handshake"] for row in (client, server))
    if left["bytesRead"] != right["bytesWritten"] or right["bytesRead"] != left["bytesWritten"]:
        problems.append("handshake bytes differ between peers")
    return problems


def pair(client_rows, server_rows, manifest):
    problems, used, sessions = [], set(), {}
    tls_only = manifest["scenario"]["kind"] == "tls"
    persistent = manifest["scenario"]["connection"] == "persistent"

    def key(row, server=False):
        if tls_only:
            ports = row["metrics"]["connection"]
            return (
                (ports["peerPort"], ports["localPort"]) if server else (ports["localPort"], ports["peerPort"])
            )
        return row["messageId"]

    indexed = {key(row, server=True): row for row in server_rows}
    if len(indexed) != len(server_rows):
        problems.append("duplicate server receipt")
    intervals = []
    # Pooled lanes can hop between generator threads. Session sequence is
    # assigned by the lane before it is returned to the pool.
    for client in sorted(client_rows, key=lambda row: (row["sessionId"], row["seq"])):
        token = key(client)
        server = indexed.get(token)
        if server is None or token in used:
            problems.append(f"{token}: missing or reused server receipt")
            continue
        used.add(token)
        c, s = client["metrics"], server["metrics"]
        if c["process"]["pid"] == s["process"]["pid"]:
            problems.append(f"{token}: peer processes overlap")
        if tls_only:
            problems.extend(
                check_tls(client, server, manifest["security"], manifest["sources"]["tcpInfoRequired"])
            )
            continue
        if (client["id"], client["responseId"], client["seq"]) != (
            server["id"],
            server["responseId"],
            server["seq"],
        ):
            problems.append(f"{token}: request/response pair")
        for side, m, peer in (("client", c, "server.cafi.test"), ("server", s, "client.cafi.test")):
            if m["observed"]["peerDnsSan"] != peer or set(m["policy"]) != {"inbound", "outbound"}:
                problems.append(f"{token} {side}: peer identity or missing policy decision")
        prev = sessions.get(client["sessionId"])
        if bool(prev) != bool(client["seq"]):
            problems.append(f"{token}: invalid session start or duplicate handshake")
        if prev and (
            server["sessionId"] != prev[0]
            or client["seq"] != prev[1] + 1
            or any(
                c["tls"]["start"][k] != prev[2][k] or s["tls"]["start"][k] != prev[3][k]
                for k in ("bytesRead", "bytesWritten")
            )
        ):
            problems.append(f"{token}: missing exchange or changed session")
        sessions[client["sessionId"]] = (
            server["sessionId"],
            client["seq"],
            c["tls"]["final"],
            s["tls"]["final"],
        )
        problems.extend(
            validate_pair(
                client,
                server,
                manifest["security"],
                persistent=persistent,
                first=client["seq"] == 0,
                tcp_required=manifest["sources"]["tcpInfoRequired"],
            )
        )
        stage = "start" if persistent else "handshake"
        intervals.append(
            dict(
                id=client["id"],
                sessionId=client["sessionId"],
                handshake=client["seq"] == 0,
                **{k: c["tls"]["final"][k] - c["tls"][stage][k] for k in ("bytesRead", "bytesWritten")},
            )
        )
    if used != set(indexed):
        problems.append("server observed unpaired exchanges")
    return {"problems": problems, "intervals": intervals}
