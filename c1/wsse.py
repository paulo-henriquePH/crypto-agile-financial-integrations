"""Restricted SOAP 1.2 WS-Security binding: a single XMLDSig over the actual Body."""
import base64
from functools import cache
from hashlib import sha256
from hmac import compare_digest
from threading import Lock

from lxml import etree

from . import metrics
from .runtime import ROOT, ECDSA, StandardMessage, body, require
from .security import fields
from .soap import child

C, S = body.C, body.S
WSSE = '{http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd}'
WSU = '{http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd}'
DS = '{http://www.w3.org/2000/09/xmldsig#}'
EXC = 'http://www.w3.org/2001/10/xml-exc-c14n#'
SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256'
METHOD = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256'
BODY_ID = 'body'
LOCK = Lock()


def strip_namespace(name):
    return name[1:-1]


def read_envelope(wire):
    body.xml_preflight(wire)
    return etree.fromstring(wire, etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False))


def _canonical(node):
    try:
        with metrics.segment('message.canonicalize'):
            return body.c14n(node)
    except etree.C14NError as exc:
        raise ValueError('XML canonicalization') from exc


def encode(content, sign):
    """Replace the historical wire wrapper; never put a legacy signature on v2."""
    with metrics.segment('message.serialize'):
        return _encode(content, sign)


def _encode(content, sign):
    old = content.getroottree().getroot()
    target = old.find(S + 'Body')
    message = content.getparent()
    message.getparent().replace(message, content)
    return sign_body(target, sign)


def sign_body(target, sign):
    """Restricted XMLDSig for one local SOAP Body, independent of its operation."""
    root = etree.Element(S + 'Envelope', nsmap={'s': strip_namespace(S), 'c': strip_namespace(C),
                        'wsse': strip_namespace(WSSE), 'wsu': strip_namespace(WSU), 'ds': strip_namespace(DS)})
    header = child(root, S + 'Header')
    security = child(header, WSSE + 'Security', **{S + 'mustUnderstand': 'true'})
    root.append(target)
    target.set(WSU + 'Id', BODY_ID)
    sig = child(security, DS + 'Signature')
    info = child(sig, DS + 'SignedInfo')
    child(info, DS + 'CanonicalizationMethod', Algorithm=EXC)
    child(info, DS + 'SignatureMethod', Algorithm=METHOD)
    ref = child(info, DS + 'Reference', URI='#' + BODY_ID)
    child(child(ref, DS + 'Transforms'), DS + 'Transform', Algorithm=EXC)
    child(ref, DS + 'DigestMethod', Algorithm=SHA256)
    child(ref, DS + 'DigestValue', base64.b64encode(sha256(_canonical(target)).digest()).decode())
    signature = sign(_canonical(info))
    require(len(signature) == 64, 'XMLDSig emission signature length')
    child(sig, DS + 'SignatureValue', base64.b64encode(signature).decode())
    return etree.tostring(root, encoding='utf-8')


def measure(template):
    """Same serializer and fixed raw signature width as actual WS-Security emission."""
    # Generated locally from the typed snapshot, not untrusted input. Its
    # length is measured (not rejected during input preflight).
    root = etree.fromstring(template, etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False))
    return len(_encode(root.find(S + 'Body/' + C + 'Message/' + C + 'SignedContent'), lambda _: bytes(64)))


def shape(node, tag, children=(), *, attrs=None, leaf=False):
    require(node.tag == tag and node.attrib == (attrs or {}) and tuple(n.tag for n in node) == children,
            'WS-Security structure')
    if not leaf:
        require(not (node.text or '').strip() and all(not (n.tail or '').strip() for n in node),
                'WS-Security text')
    return tuple(node)


def b64(node, size):
    value = node.text or ''
    require(len(value) == ((size + 2) // 3) * 4, 'XMLDSig value length')
    raw = base64.b64decode(value, validate=True)
    require(len(raw) == size and base64.b64encode(raw).decode() == value, 'XMLDSig base64')
    return raw


@cache
def _content_schema():
    return etree.XMLSchema(file=str(ROOT / 'contracts/schemas/xml/signed-content.xsd'))


def read_signed_body(wire):
    root = read_envelope(wire)
    header, target = shape(root, S + 'Envelope', (S + 'Header', S + 'Body'))
    # Only this specific Body can be a signature target; no wildcard resolver.
    for node in root.iter():
        require(isinstance(node.tag, str), 'XML comments')
        for name in node.attrib:
            if etree.QName(name).localname.lower() == 'id':
                require(node is target and name == WSU + 'Id', 'unexpected XML ID')
    security, = shape(header, S + 'Header', (WSSE + 'Security',))
    sig, = shape(security, WSSE + 'Security', (DS + 'Signature',), attrs={S + 'mustUnderstand': 'true'})
    info, value = shape(sig, DS + 'Signature', (DS + 'SignedInfo', DS + 'SignatureValue'))
    canon, method, ref = shape(info, DS + 'SignedInfo',
                                (DS + 'CanonicalizationMethod', DS + 'SignatureMethod', DS + 'Reference'))
    shape(canon, DS + 'CanonicalizationMethod', attrs={'Algorithm': EXC})
    shape(method, DS + 'SignatureMethod', attrs={'Algorithm': METHOD})
    transforms, digest_method, digest = shape(ref, DS + 'Reference',
        (DS + 'Transforms', DS + 'DigestMethod', DS + 'DigestValue'), attrs={'URI': '#' + BODY_ID})
    transform, = shape(transforms, DS + 'Transforms', (DS + 'Transform',))
    shape(transform, DS + 'Transform', attrs={'Algorithm': EXC})
    shape(digest_method, DS + 'DigestMethod', attrs={'Algorithm': SHA256})
    shape(digest, DS + 'DigestValue', leaf=True)
    shape(value, DS + 'SignatureValue', leaf=True)

    require(target.attrib == {WSU + 'Id': BODY_ID}, 'wrong signature target')
    require(compare_digest(b64(digest, 32), sha256(_canonical(target)).digest()), 'invalid signature')
    return target, _canonical(info), b64(value, 64)


def decode(wire, kid):
    target, signed_info, signature = read_signed_body(wire)
    fault = len(target) == 1 and target[0].tag == S + 'Fault'
    node, = shape(target, S + 'Body', (S + 'Fault' if fault else C + 'SignedContent',),
                  attrs={WSU + 'Id': BODY_ID})
    if fault:
        code, reason, detail = shape(node, S + 'Fault', (S + 'Code', S + 'Reason', S + 'Detail'))
        label, = shape(code, S + 'Code', (S + 'Value',))
        shape(label, S + 'Value', leaf=True)
        prefix = f'{label.prefix}:' if label.prefix else ''
        require(label.text in (prefix + 'Sender', prefix + 'Receiver'), 'SOAP Fault code')
        text, = shape(reason, S + 'Reason', (S + 'Text',))
        shape(text, S + 'Text', leaf=True, attrs={'{http://www.w3.org/XML/1998/namespace}lang': 'en'})
        node, = shape(detail, S + 'Detail', (C + 'SignedContent',))
    with LOCK:
        require(_content_schema().validate(node), 'soap content schema')
    p, payload = fields(node[0]), fields(node[1])
    require(fault == (p['messageType'] == 'ERROR'), 'SOAP Fault/type')
    require(p['signatureProfile'] == 'ECDSA' and p['signers'] == [dict(algorithm=ECDSA, keyId=kid)],
            'unexpected profile')
    return StandardMessage(node, (signed_info,), 'ECDSA', ((ECDSA, kid, signature),)), p, payload
