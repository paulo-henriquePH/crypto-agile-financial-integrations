"""Equivalent *logical* benchmark operation, not financial REST/SOAP endpoints.

Transport must supply real authenticated JWS / WS-Security and TLS separately.
No measurement obtained from these local codecs alone is a protocol benchmark.
"""
import hashlib
import json
from xml.etree import ElementTree as ET

NS = "urn:cafi:bench:1"
SOAP_NS = "http://www.w3.org/2003/05/soap-envelope"
ET.register_namespace("b", NS)
ET.register_namespace("s", SOAP_NS)


def _xml(body):
    if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
        raise ValueError("DTD not permitted")
    return ET.fromstring(body)


def _wrap(content):
    envelope = ET.Element(f"{{{SOAP_NS}}}Envelope")
    ET.SubElement(envelope, f"{{{SOAP_NS}}}Body").append(content)
    return ET.tostring(envelope, encoding="utf-8")


def _body(body, operation_name):
    envelope = _xml(body)
    if envelope.tag != f"{{{SOAP_NS}}}Envelope" or len(envelope) not in (1, 2):
        raise ValueError("invalid SOAP Envelope")
    if len(envelope) == 2 and envelope[0].tag != f"{{{SOAP_NS}}}Header":
        raise ValueError("invalid SOAP Header")
    container = envelope[-1]
    if container.tag != f"{{{SOAP_NS}}}Body" or len(container) != 1:
        raise ValueError("invalid SOAP Body")
    element = container[0]
    if element.tag != f"{{{NS}}}{operation_name}":
        raise ValueError("invalid benchmark SOAP operation")
    return element


def _check(operation):
    if set(operation) != {"id", "data"} or not isinstance(operation["id"], str) or not operation["id"]:
        raise ValueError("invalid benchmark operation")
    if not isinstance(operation["data"], str) or len(operation["data"]) > 8192:
        raise ValueError("invalid synthetic payload")
    return operation


def result(operation):
    _check(operation)
    return {"id": operation["id"], "digest": hashlib.sha256(operation["data"].encode("utf-8")).hexdigest()}


class REST:
    name = "REST"

    @staticmethod
    def request(operation):
        return json.dumps(_check(operation), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    @staticmethod
    def parse_request(body):
        def pairs(items):
            if len(dict(items)) != len(items):
                raise ValueError("duplicate JSON member")
            return dict(items)
        return _check(json.loads(body, object_pairs_hook=pairs))

    @staticmethod
    def response(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

    @staticmethod
    def parse_response(body):
        value = json.loads(body)
        if set(value) != {"id", "digest"}:
            raise ValueError("invalid response")
        return value


class SOAP:
    name = "SOAP"

    @staticmethod
    def request(operation):
        _check(operation)
        root = ET.Element(f"{{{NS}}}Echo")
        ET.SubElement(root, f"{{{NS}}}Id").text = operation["id"]
        ET.SubElement(root, f"{{{NS}}}Data").text = operation["data"]
        return _wrap(root)

    @staticmethod
    def parse_request(body):
        root = _body(body, "Echo")
        if [child.tag for child in root] != [f"{{{NS}}}Id", f"{{{NS}}}Data"]:
            raise ValueError("invalid benchmark XML")
        return _check({"id": root[0].text or "", "data": root[1].text or ""})

    @staticmethod
    def response(value):
        if set(value) != {"id", "digest"}:
            raise ValueError("invalid response")
        root = ET.Element(f"{{{NS}}}EchoResult")
        ET.SubElement(root, f"{{{NS}}}Id").text = value["id"]
        ET.SubElement(root, f"{{{NS}}}Digest").text = value["digest"]
        return _wrap(root)

    @staticmethod
    def parse_response(body):
        root = _body(body, "EchoResult")
        if [child.tag for child in root] != [f"{{{NS}}}Id", f"{{{NS}}}Digest"]:
            raise ValueError("invalid benchmark XML response")
        return {"id": root[0].text or "", "digest": root[1].text or ""}


def operation(seed, index, size):
    import random
    if size < 0 or size > 8192:
        raise ValueError("payload size out of range")
    rng = random.Random(f"{seed}:{index}")
    return {"id": f"synthetic-{seed}-{index}", "data": "".join(rng.choices("ABCDEF0123456789", k=size))}


def exchange(adapter, item, transport, timeout):
    """Transport returns (response_bytes, authenticated_witness); never trust bare bytes.

    The driver, not this codec, must enforce policy, signatures, mTLS and timeout.
    """
    response, authenticated = transport(adapter.name, adapter.request(item), timeout)
    if authenticated is not True:
        raise ValueError("missing authenticated transport witness")
    decoded = adapter.parse_response(response)
    if decoded != result(item):
        raise ValueError("benchmark response mismatch")
    return decoded
