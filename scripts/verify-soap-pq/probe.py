"""Offline XMLDSig ML-DSA-65 interoperability probe; not a SOAP service gate."""
import base64
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import importlib.metadata
from pathlib import Path
import sys
from types import SimpleNamespace
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature as CryptoInvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from lxml import etree
from signxml import SignatureConfiguration, XMLSigner, XMLVerifier, methods
from signxml.algorithms import SignatureMethod
from signxml.exceptions import InvalidSignature as XMLInvalidSignature

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from c1 import wsse  # noqa: E402
from c1.runtime import ML_DSA  # noqa: E402
from c1.soap import envelope  # noqa: E402

URI = 'http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65'
KEY_ID = 'soap-ml65-probe'
LOCATION = './' + wsse.S + 'Header/' + wsse.WSSE + 'Security/'


def carrier(public_key):
    """Out-of-band test carrier for the pinned SPKI; never placed on the wire."""
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'CAFI SOAP PQ probe')])
    now = datetime.now(UTC)
    return (x509.CertificateBuilder().issuer_name(name).subject_name(name).public_key(public_key)
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=5))
            .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()))


def make_document(kind):
    policy = SimpleNamespace(sender='PLATFORM', recipient='ADMINISTRADOR-DELTA',
                             environment='LAB', signing_key_id=KEY_ID)
    operation = str(uuid4())
    if kind == 'ERROR':
        payload = dict(code='NOT_FOUND', message='Synthetic absence', correlationId=str(uuid4()),
                       retryable=False, details=[])
    else:
        payload = {}
    template = envelope(policy, kind, operation, payload)
    root = etree.fromstring(template)
    content = root.find('.//' + wsse.C + 'SignedContent')
    protected = content.find(wsse.C + 'Protected')
    protected.find(wsse.C + 'SignatureProfile').text = 'ML_DSA'
    protected.find(wsse.C + 'Signers/' + wsse.C + 'Signer').set('algorithm', ML_DSA)
    wire = wsse._encode(content, lambda _: bytes(64))
    root = etree.fromstring(wire)
    signature = root.find(LOCATION + wsse.DS + 'Signature')
    signature.getparent().remove(signature)
    return root


def attach_cafi_signature(root, key):
    signature = etree.SubElement(root.find(LOCATION[:-1]), wsse.DS + 'Signature')
    info = etree.SubElement(signature, wsse.DS + 'SignedInfo')
    etree.SubElement(info, wsse.DS + 'CanonicalizationMethod', Algorithm=wsse.EXC)
    etree.SubElement(info, wsse.DS + 'SignatureMethod', Algorithm=URI)
    reference = etree.SubElement(info, wsse.DS + 'Reference', URI='#body')
    transforms = etree.SubElement(reference, wsse.DS + 'Transforms')
    etree.SubElement(transforms, wsse.DS + 'Transform', Algorithm=wsse.EXC)
    etree.SubElement(reference, wsse.DS + 'DigestMethod', Algorithm=wsse.SHA256)
    etree.SubElement(reference, wsse.DS + 'DigestValue').text = base64.b64encode(
        sha256(wsse._canonical(root.find(wsse.S + 'Body'))).digest()).decode()
    signature_bytes = key.sign(wsse._canonical(info), b'')
    assert len(signature_bytes) == 3309
    etree.SubElement(signature, wsse.DS + 'SignatureValue').text = base64.b64encode(signature_bytes).decode()
    return root


def verify_cafi_shape(root, public_key):
    """Fixed Body/Reference checks independent of SignXML's XMLDSig engine."""
    header, target = wsse.shape(root, wsse.S + 'Envelope', (wsse.S + 'Header', wsse.S + 'Body'))
    for node in root.iter():
        assert isinstance(node.tag, str)
        for attribute in node.attrib:
            if etree.QName(attribute).localname.lower() == 'id':
                assert node is target and attribute == wsse.WSU + 'Id'
    security, = wsse.shape(header, wsse.S + 'Header', (wsse.WSSE + 'Security',))
    signature, = wsse.shape(security, wsse.WSSE + 'Security', (wsse.DS + 'Signature',),
                            attrs={wsse.S + 'mustUnderstand': 'true'})
    info, value = wsse.shape(signature, wsse.DS + 'Signature',
                             (wsse.DS + 'SignedInfo', wsse.DS + 'SignatureValue'))
    canon, method, ref = wsse.shape(info, wsse.DS + 'SignedInfo',
                                    (wsse.DS + 'CanonicalizationMethod', wsse.DS + 'SignatureMethod',
                                     wsse.DS + 'Reference'))
    wsse.shape(canon, wsse.DS + 'CanonicalizationMethod', attrs={'Algorithm': wsse.EXC})
    wsse.shape(method, wsse.DS + 'SignatureMethod', attrs={'Algorithm': URI})
    transforms, digest_method, digest = wsse.shape(
        ref, wsse.DS + 'Reference', (wsse.DS + 'Transforms', wsse.DS + 'DigestMethod',
                                     wsse.DS + 'DigestValue'), attrs={'URI': '#body'})
    transform, = wsse.shape(transforms, wsse.DS + 'Transforms', (wsse.DS + 'Transform',))
    wsse.shape(transform, wsse.DS + 'Transform', attrs={'Algorithm': wsse.EXC})
    wsse.shape(digest_method, wsse.DS + 'DigestMethod', attrs={'Algorithm': wsse.SHA256})
    assert base64.b64decode(digest.text, validate=True) == sha256(wsse._canonical(target)).digest()
    signature_bytes = base64.b64decode(value.text, validate=True)
    assert len(signature_bytes) == 3309
    public_key.verify(signature_bytes, wsse._canonical(info), b'')
    assert target.get(wsse.WSU + 'Id') == 'body'
    signed = target.find(wsse.C + 'SignedContent')
    if signed is None:
        fault, = wsse.shape(target, wsse.S + 'Body', (wsse.S + 'Fault',),
                            attrs={wsse.WSU + 'Id': 'body'})
        code, reason, detail = wsse.shape(fault, wsse.S + 'Fault',
                                          (wsse.S + 'Code', wsse.S + 'Reason', wsse.S + 'Detail'))
        signed, = wsse.shape(detail, wsse.S + 'Detail', (wsse.C + 'SignedContent',))
        assert code is not None and reason is not None
        expected_type = 'ERROR'
    else:
        wsse.shape(target, wsse.S + 'Body', (wsse.C + 'SignedContent',),
                   attrs={wsse.WSU + 'Id': 'body'})
        expected_type = 'QUERY_ADMIN_RECORD'
    assert wsse._content_schema().validate(signed)
    protected = wsse.fields(signed.find(wsse.C + 'Protected'))
    assert protected['messageType'] == expected_type
    assert protected['signatureProfile'] == 'ML_DSA'
    assert protected['signers'] == [dict(algorithm=ML_DSA, keyId=KEY_ID)]
    return target


def verify_signxml(root, cert):
    config = SignatureConfiguration(location=LOCATION, signature_methods=frozenset(
        {SignatureMethod.ML_DSA_65}), signature_context=b'')
    result = XMLVerifier().verify(etree.tostring(root),
                                  x509_cert=cert.public_bytes(serialization.Encoding.PEM),
                                  id_attribute='Id', expect_config=config)
    assert result.signed_xml.tag == wsse.S + 'Body'
    assert result.signature_key == cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return result.signed_xml


def main():
    assert importlib.metadata.version('signxml') == '5.4.0'
    assert SignatureMethod.ML_DSA_65.value == URI
    key = mldsa.MLDSA65PrivateKey.generate()
    cert = carrier(key.public_key())
    negatives = 0
    for kind in ('QUERY_ADMIN_RECORD', 'ERROR'):
        root = make_document(kind)
        attach_cafi_signature(root, key)
        assert verify_signxml(root, cert).tag == verify_cafi_shape(root, key.public_key()).tag
        changes = {
            'altered-body': lambda d: setattr(d.find('.//' + wsse.C + 'MessageType'), 'text',
                                              'REGISTER_OPERATION'),
            'duplicate-body': lambda d: d.append(deepcopy(d.find(wsse.S + 'Body'))),
            'external-reference': lambda d: d.find('.//' + wsse.DS + 'Reference').set(
                'URI', 'https://example.invalid/body'),
            'wrong-method': lambda d: d.find('.//' + wsse.DS + 'SignatureMethod').set(
                'Algorithm', wsse.METHOD),
            'missing-signature': lambda d: d.find(LOCATION + wsse.DS + 'Signature').getparent().remove(
                d.find(LOCATION + wsse.DS + 'Signature')),
        }
        for name, change in changes.items():
            damaged = deepcopy(root)
            change(damaged)
            try:
                verify_cafi_shape(damaged, key.public_key())
            except (AssertionError, ValueError, TypeError, AttributeError, CryptoInvalidSignature):
                negatives += 1
            else:
                raise AssertionError(f'{kind}: accepted {name}')
            if name == 'altered-body':
                try:
                    verify_signxml(damaged, cert)
                except XMLInvalidSignature:
                    negatives += 1
                else:
                    raise AssertionError(f'{kind}: SignXML accepted altered Body')
        try:
            verify_signxml(root, carrier(mldsa.MLDSA65PrivateKey.generate().public_key()))
        except XMLInvalidSignature:
            negatives += 1
        else:
            raise AssertionError(f'{kind}: wrong key accepted')
        # Independent SignXML producer, with the same detached Body and no wire KeyInfo.
        producer = make_document(kind)
        signer = XMLSigner(method=methods.detached, signature_algorithm=URI, digest_algorithm=wsse.SHA256,
                           c14n_algorithm=wsse.EXC, signature_context=b'')
        signature = signer.sign(producer.find(wsse.S + 'Body'), key=key, id_attribute='Id',
                                reference_uri='#body')
        signature.remove(signature.find(wsse.DS + 'KeyInfo'))
        producer.find(LOCATION[:-1]).append(signature)
        verify_cafi_shape(producer, key.public_key())
        verify_signxml(producer, cert)
        print(f'{kind}: CAFI wire shape -> SignXML and SignXML -> CAFI wire shape: passed')
    print(f'{negatives} controlled refusals passed (5 shape/tamper, altered Body via SignXML, wrong key per message).')
    print('Offline probe only; no HTTP, mTLS, PostgreSQL, WSS4J or SOAP service integration.')


if __name__ == '__main__':
    main()
