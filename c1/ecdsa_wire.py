"""ECDSA encoding bridge: EVP DER ↔ fixed-width P-256 R || S (JOSE/XMLDSig)."""
import ctypes as c

from tests.contracts.signed_crypto import BYTE, INT, PTR
from .runtime import require


def to_raw(crypto, der):
    data = (c.c_ubyte * len(der)).from_buffer_copy(der)
    cursor = c.cast(data, BYTE)
    read = crypto.bind('d2i_ECDSA_SIG', PTR, c.POINTER(PTR), c.POINTER(BYTE), c.c_long)
    with crypto.owned(read(None, c.byref(cursor), len(der)), 'ECDSA_SIG_free', 'DER signature') as sig:
        require(c.cast(cursor, PTR).value == c.addressof(data) + len(der), 'DER length')
        pad = crypto.bind('BN_bn2binpad', INT, PTR, BYTE, INT)
        out = bytearray()
        for component in ('r', 's'):
            value = crypto.bind('ECDSA_SIG_get0_' + component, PTR, PTR)(sig)
            buf = (c.c_ubyte * 32)()
            require(pad(value, buf, 32) == 32, 'ECDSA component length')
            out.extend(buf)
        return bytes(out)


def to_der(crypto, raw):
    require(len(raw) == 64, 'ECDSA signature length')
    allocate = crypto.bind('ECDSA_SIG_new', PTR)
    read = crypto.bind('BN_bin2bn', PTR, BYTE, INT, PTR)
    free = crypto.bind('BN_free', None, PTR)
    with crypto.owned(allocate(), 'ECDSA_SIG_free', 'ECDSA signature') as sig:
        values = []
        try:
            for value in (raw[:32], raw[32:]):
                bn = read((c.c_ubyte * 32).from_buffer_copy(value), 32, None)
                if not bn:
                    raise RuntimeError('ECDSA component allocation failed')
                values.append(bn)
            if crypto.bind('ECDSA_SIG_set0', INT, PTR, PTR, PTR)(sig, *values) != 1:
                raise RuntimeError('ECDSA component assignment failed')
            values.clear()  # ownership transferred to sig
            write = crypto.bind('i2d_ECDSA_SIG', INT, PTR, c.POINTER(BYTE))
            size = write(sig, None)
            require(8 <= size <= 72, 'DER length')
            data = (c.c_ubyte * size)()
            cursor = c.cast(data, BYTE)
            require(write(sig, c.byref(cursor)) == size, 'DER encoding')
            return bytes(data)
        finally:
            for value in values:
                free(value)
