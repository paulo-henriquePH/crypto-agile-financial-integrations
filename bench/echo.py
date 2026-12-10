"""Authenticated synthetic BENCH_ECHO for isolated pilot peers."""

import base64
import json
import time
from types import SimpleNamespace
from uuid import uuid4

from lxml import etree

from c1 import ecdsa_wire, jws, metrics, wsse
from c1.runtime import ECDSA, OpenSSL, private_sign, require

from . import adapters

NS = "{" + adapters.NS + "}"


class Echo:
    def __init__(self, directory, security, local, run_id):
        self.security = security
        self.protocol = "SOAP" if security["binding"] == "wsse" else "REST"
        self.adapter = adapters.SOAP if self.protocol == "SOAP" else adapters.REST
        self.local = local
        self.peer = "server" if local == "client" else "client"
        self.run_id = run_id
        self.directory = directory
        self.keys = {}
        profile = security["profile"]
        for party in (local, self.peer):
            entries = json.loads((directory / party / "registry.json").read_bytes())
            require(tuple(row["algorithm"] for row in entries) == jws.PROFILES[profile], "registry profile")
            self.keys[party] = {
                (row["algorithm"], row["keyId"]): base64.b64decode(row["public"], validate=True)
                for row in entries
                if row["senderId"] == party
            }
        require(
            {kid for keys in self.keys.values() for _, kid in keys} == set(security["keyIds"]),
            "manifest key IDs",
        )
        self.crypto = OpenSSL()

    def policy(self, direction):
        metrics.policy(
            direction,
            SimpleNamespace(
                wire=self.security["binding"],
                profile=self.security["profile"],
                version=self.security["policyVersion"],
                tls_group=self.security["tlsGroup"],
            ),
        )

    def sign(self, alg, kid, data):
        spki = self.keys[self.local][alg, kid]
        key_name = "message-private.pem" if alg == ECDSA else "message-ml65.pem"
        sig = private_sign(self.crypto, self.directory / self.local / key_name, spki, data, alg)
        sig = ecdsa_wire.to_raw(self.crypto, sig) if alg == ECDSA else sig
        metrics.mechanism("signed", alg, kid, len(sig), len(spki))
        return sig

    def verify(self, alg, kid, sig, data):
        spki = self.keys[self.peer][alg, kid]
        signature = ecdsa_wire.to_der(self.crypto, sig) if alg == ECDSA else sig
        with metrics.segment("crypto.verify"):
            require(self.crypto.verify(alg, spki, data, signature), "invalid signature")
        metrics.mechanism("verified", alg, kid, len(sig), len(spki))

    def encode(self, value, correlation="", *, now=None, run_id=None):
        request = self.local == "client"
        mid = str(uuid4())
        protected = {
            "runId": self.run_id if run_id is None else run_id,
            "operation": "BENCH_ECHO",
            "sender": self.local,
            "receiver": self.peer,
            "direction": "request" if request else "response",
            "messageId": mid,
            "requestMessageId": correlation,
            "issuedAt": int(time.time() if now is None else now),
            "policyVersion": self.security["policyVersion"],
            "instructionVersion": 1,
            "schemaVersion": "1.0",
            "canonicalization": "JCS" if self.protocol == "REST" else "EXC-C14N",
        }
        signers = tuple(self.keys[self.local])
        self.policy("outbound")
        if self.protocol == "REST":
            wire = jws.encode(
                {"protected": protected, "payload": value}, self.security["profile"], signers, self.sign
            )
        else:
            ((alg, kid),) = signers
            root = wsse.read_envelope(
                self.adapter.request(value) if request else self.adapter.response(value)
            )
            target = root.find(wsse.S + "Body")
            context = etree.Element(NS + "Context")
            for key, val in dict(protected, keyId=kid).items():
                etree.SubElement(context, NS + key).text = str(val)
            target.insert(0, context)
            with metrics.segment("message.serialize"):
                wire = wsse.sign_body(target, lambda data: self.sign(alg, kid, data))
        return mid, wire

    def decode(self, wire, correlation="", *, now=None):
        incoming_request = self.local == "server"
        signers = tuple(self.keys[self.peer])
        with metrics.segment("message.parse"):
            if self.protocol == "REST":
                msg = jws.decode(wire, self.security["profile"], signers, self.security["policyVersion"])
                for signature, data in zip(msg.signatures, msg.inputs, strict=True):
                    self.verify(*signature, data)
                p, value = msg.content["protected"], msg.content["payload"]
            else:
                target, data, sig = wsse.read_signed_body(wire)
                ((alg, kid),) = signers
                self.verify(alg, kid, sig, data)
                context, operation = wsse.shape(
                    target,
                    wsse.S + "Body",
                    (NS + "Context", NS + ("Echo" if incoming_request else "EchoResult")),
                    attrs={wsse.WSU + "Id": wsse.BODY_ID},
                )
                p = {node.tag.removeprefix(NS): node.text or "" for node in context}
                require(
                    len(p) == len(context)
                    and all(node.tag.startswith(NS) and not len(node) and not node.attrib for node in context)
                    and p["keyId"] == kid,
                    "SOAP context",
                )
                p["policyVersion"], p["issuedAt"] = int(p["policyVersion"]), int(p["issuedAt"])
                root = etree.Element(wsse.S + "Envelope")
                etree.SubElement(root, wsse.S + "Body").append(operation)
                wire = etree.tostring(root)
                value = (
                    self.adapter.parse_request(wire)
                    if incoming_request
                    else self.adapter.parse_response(wire)
                )
        require(
            p["runId"] == self.run_id
            and p["operation"] == "BENCH_ECHO"
            and p["sender"] == self.peer
            and p["receiver"] == self.local
            and p["direction"] == ("request" if incoming_request else "response")
            and isinstance(p["messageId"], str)
            and p["messageId"]
            and p["requestMessageId"] == correlation
            and p["policyVersion"] == self.security["policyVersion"]
            and type(p["issuedAt"]) is int
            and 0 <= (time.time() if now is None else now) - p["issuedAt"] <= 60,
            "expired or inconsistent benchmark context",
        )
        self.policy("inbound")
        return p["messageId"], value


def verify_controls(pki, manifest):
    """Receiver-side controls using isolated messages, outside the offered series."""
    peers = [Echo(pki, manifest["security"], side, manifest["runId"]) for side in ("client", "server")]
    client, server = peers
    item = adapters.operation(manifest["seed"], "controls", 32)
    mid, wire = client.encode(item)
    if server.decode(wire) != (mid, item):
        raise ValueError("positive control failed")
    rid, reply = server.encode(adapters.result(item), mid)
    if client.decode(reply, mid) != (rid, adapters.result(item)):
        raise ValueError("positive response control failed")
    cases = []
    for sender, receiver, value, reference in (
        (client, server, item, ""),
        (server, client, adapters.result(item), mid),
    ):
        _, original = sender.encode(value, reference)
        if sender.protocol == "REST":
            body = json.loads(original)
            logical = json.loads(jws.unb64u(body["payload"]))
            logical["payload"]["id"] += "-modified"
            body["payload"] = jws.b64u(json.dumps(logical).encode())
            altered = json.dumps(body).encode()
        else:
            altered = original.replace(value["id"].encode(), (value["id"] + "-modified").encode())
        for reason, bad in (
            ("altered", altered),
            ("expired", sender.encode(value, reference, now=0)[1]),
            ("context", sender.encode(value, reference, run_id="different-run")[1]),
        ):
            try:
                receiver.decode(bad, reference)
            except ValueError as error:
                cases.append(
                    {
                        "sender": sender.local,
                        "receiver": receiver.local,
                        "case": reason,
                        "refused": str(error),
                    }
                )
            else:
                raise ValueError(f"{sender.local}: {reason} control accepted")
    metrics.discard()
    return {"positive": "verified request and correlated response", "cases": cases}
