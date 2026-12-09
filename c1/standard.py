"""Versioned wire choices behind the same C1 identity, scope and correlation boundary."""
from pathlib import Path

from . import ecdsa_wire, jws, metrics, wsse
from .runtime import ECDSA, ML_DSA, private_sign, require
from .security import Boundary, validate_logical


class StandardBoundary(Boundary):
    def __init__(self, direction, keys, **kwargs):
        require(direction.wire == 'jws' or
                (direction.wire, direction.profile) == ('wsse', 'ECDSA'), 'unsupported format/profile')
        for alg, kid in direction.signers:
            require(kid in direction.key_ids and kid in keys and
                    (keys[kid].algorithm, keys[kid].sender) == (alg, direction.sender), 'unprovisioned signer')
        super().__init__(direction, keys, **kwargs)

    def parse_wire(self, wire, route, *, validate=True):
        d = self.policy
        require(route.soap == (d.wire == 'wsse'), 'wire/transport')
        with metrics.segment('message.parse'):
            if route.soap:
                parsed, p, payload = wsse.decode(wire, d.signing_key_id)
            else:
                parsed = jws.decode(wire, d.profile, d.signers, d.version)
                p, payload = parsed.content['protected'], parsed.content['payload']
            if validate or route.soap:
                validate_logical(p, payload, parsed.signatures, route.soap, d.version)
        return parsed, p, payload

    def _verify(self, parsed, session, now):
        for (alg, kid, raw), data in zip(parsed.signatures, parsed.inputs, strict=True):
            key = self.key(kid, session.peer_spki, now, False, alg)
            sig = ecdsa_wire.to_der(self.crypto, raw) if alg == ECDSA else raw
            with metrics.segment('crypto.verify'):
                valid = self.crypto.verify(alg, key.spki, data, sig)
            require(valid, 'invalid signature')
            metrics.mechanism('verified', alg, kid, len(raw), len(key.spki))

    def _encode(self, parsed, xml, secret, local_spki, now):
        def sign(alg, kid, data):
            key = self.key(kid, local_spki, now, True, alg)
            path = Path(secret).with_name('message-ml65.pem') if alg == ML_DSA else secret
            sig = private_sign(self.crypto, self.signing_path(kid, path), key.spki, data, alg)
            raw = ecdsa_wire.to_raw(self.crypto, sig) if alg == ECDSA else sig
            metrics.mechanism('signed', alg, kid, len(raw), len(key.spki))
            return raw

        if xml:
            return wsse.encode(parsed.content, lambda data: sign(*self.policy.signers[0], data))
        return jws.encode(parsed.content, self.policy.profile, self.policy.signers, sign)
