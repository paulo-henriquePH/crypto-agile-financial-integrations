"""Test-only hold at an actual CREATE header or after its transaction commits."""

from datetime import UTC, datetime
import json
from pathlib import Path
import socket
from time import monotonic, sleep
from unittest.mock import patch

import h11
from c1.live_policy import resolve
from c1.security import Route
from services.platform import serve
from services.platform.messages import CREDENTIAL
from tests.platform import matrix_peer


def main():
    gate = Path("/gate")

    def hold(case, **witness):
        at = datetime.fromisoformat((gate / "activate-at").read_text())
        entered = datetime.now(UTC)
        assert entered < at, "first request missed old policy"
        (gate / (case + ".tmp")).write_text(json.dumps(dict(heldAt=entered.isoformat(), **witness)))
        (gate / (case + ".tmp")).rename(gate / case)
        limit = monotonic() + 8
        while monotonic() < limit:
            if (
                (gate / "release").exists()
                and datetime.now(UTC) >= at
                and resolve(CREDENTIAL, "platform").emission.version == 2
            ):
                return
            sleep(0.025)
        raise RuntimeError("CREATE observation did not cross activation within the exchange deadline")

    next_event = h11.Connection.next_event

    def headers(self, *args, **kwargs):
        event = next_event(self, *args, **kwargs)
        if (
            not (gate / "before").exists()
            and isinstance(event, h11.Request)
            and Route.from_request(event) == Route.expected("CREATE_OPERATION", None, "jws")
        ):
            hold("before", phase="headers-before-admission")
        return event

    send = serve.send_response

    def response(session, signer, route, request, template, secret, status):
        if request.action == "CREATE_OPERATION" and signer.policy.version == 1:
            assert status == 201 and session.link.active.policy_version == 1
            hold(
                "after",
                phase="after-commit-before-signature",
                requestId=request.message,
                operationId=json.loads(template)["protected"]["operationId"],
            )
        return send(session, signer, route, request, template, secret, status)

    finish = serve.Server.shutdown_request

    def close(server, sock):
        # Deliver an orderly TCP EOF even if the peer's body remained queued after header refusal.
        if (gate / "release").exists():
            try:
                sock.shutdown(socket.SHUT_WR)
                sock.settimeout(0.4)
                while sock.recv(8192):
                    pass
            except OSError:
                pass
        finish(server, sock)

    with (
        patch.object(h11.Connection, "next_event", headers),
        patch.object(serve, "send_response", response),
        patch.object(serve.Server, "shutdown_request", close),
    ):
        matrix_peer.main("platform")


if __name__ == "__main__":
    main()
