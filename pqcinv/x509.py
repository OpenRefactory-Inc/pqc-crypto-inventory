"""Read X.509 certificates: their key, signature algorithm, names, dates and fingerprint.

Standard library only (no openssl needed to build the inventory), on top of the DER reader in der.py.
It reads certificates; it never verifies a signature or a chain.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re

from . import der
from . import normalize as n

_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)

# Distinguished name attributes, as OpenSSL writes them.
_DN = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "2.5.4.97": "organizationIdentifier",
    "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
}

# Algorithms der.py does not name.
_MORE_OIDS = {
    "1.2.840.113549.1.1.14": "RSA with SHA-224", "1.2.840.10045.4.3.1": "ECDSA with SHA-224",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}
for _i, _p in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    _MORE_OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = f"SLH-DSA-{_p}"

_CURVE_BITS = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256, "brainpoolP256r1": 256,
               "brainpoolP384r1": 384, "brainpoolP512r1": 512}


def _name(o: str) -> str:
    return _MORE_OIDS.get(o) or der.oid_name(o)


def _b64(body: str) -> bytes:
    try:
        return base64.b64decode("".join(body.split()))
    except (binascii.Error, ValueError):
        return b""                        # not base64: describe() raises on it, as on any garbled DER


def read_pem(text: str) -> list:
    """Every certificate in TEXT, as DER bytes, in the order written. Text around them is ignored. A
    block that is not base64 is there as empty bytes, so the others keep their place in the chain."""
    return [_b64(m.group(1)) for m in _PEM.finditer(text or "")]


def _string(buf, tag, s, e) -> str:
    raw = buf[s:e]
    if tag == 0x1E:                       # BMPString
        return raw.decode("utf-16-be", errors="replace")
    if tag == 0x1C:                       # UniversalString
        return raw.decode("utf-32-be", errors="replace")
    if tag == 0x14:                       # TeletexString (T61): in practice Latin-1
        return raw.decode("latin-1")
    return raw.decode("utf-8", errors="replace")


def _dn(buf, s, e):
    """A distinguished name as OpenSSL prints it ("C=US, O=Example, CN=Example CA"), and its CN. The
    attributes of a multi-valued RDN are joined with "+" ("OU=Sales+OU=EU")."""
    rdns, cn = [], ""
    for _rdn_tag, rs, re_ in der.children(buf, s, e):
        parts = []
        for _seq_tag, as_, ae in der.children(buf, rs, re_):
            kids = der.children(buf, as_, ae)
            if len(kids) != 2:
                continue
            o = der.oid(buf[kids[0][1]:kids[0][2]])
            value = _string(buf, *kids[1])
            label = _DN.get(o, o)
            if label == "CN" and not cn:
                cn = value
            escaped = value.replace("\\", "\\\\").replace(",", "\\,").replace("+", "\\+")
            parts.append(f"{label}={escaped}")
        if parts:
            rdns.append("+".join(parts))
    return ", ".join(rdns), cn


def _spki(buf, start):
    """(key name as classify.py rates it, size in bits or None, key type) of a SubjectPublicKeyInfo.
    The key type is the key's algorithm: "RSA", "RSA-PSS", "EC", or the key name for the others."""
    _, s, e = der.read_tlv(buf, start)
    alg_seq, bitstr = der.children(buf, s, e)[:2]
    alg = der.children(buf, alg_seq[1], alg_seq[2])
    kind = _name(der.oid(buf[alg[0][1]:alg[0][2]]))
    if kind == "ec":
        curve = _name(der.oid(buf[alg[1][1]:alg[1][2]])) if len(alg) > 1 and alg[1][0] == 0x06 else ""
        return n.cert_key("ec", None, curve), _CURVE_BITS.get(curve), "EC"
    if kind in ("rsa", "RSA-PSS"):
        # An RSA-PSS key (id-RSASSA-PSS) is an RSA key limited to PSS signatures: rated by its modulus,
        # and named as other RSA keys are ("RSA-2048"), so it merges with other tools' view of it.
        bits = der.rsa_bits_from_pkcs1(buf, bitstr[1] + 1, bitstr[2])
        return n.cert_key("rsa", bits), bits, "RSA" if kind == "rsa" else kind
    if kind.startswith("SLH-DSA"):
        return kind, None, kind
    key = n.cert_key(kind)
    return key, {"Ed25519": 256, "Ed448": 456}.get(key), key


def _signature(name: str) -> str:
    return name if name.startswith("SLH-DSA") else n.sig_alg(name)


def describe(cert: bytes) -> dict:
    """What a certificate says: key (e.g. "ECDSA P-256", "RSA-2048"), key_bits, key_type (the key's
    algorithm: "RSA", "RSA-PSS", "EC", ...), signature (e.g. "RSA with
    SHA-256"), subject and issuer (readable names) with their CN, not_before and not_after (ISO 8601, UTC),
    serial (hex), fingerprint_sha256 (upper-case hex, as testssl.sh writes it), and self_issued (subject
    and issuer are the same name, as in a root)."""
    tag, s, e = der.read_tlv(cert)
    if tag != 0x30 or e != len(cert):
        raise ValueError("not a DER certificate (truncated, or not a SEQUENCE)")
    tbs, sig_alg = der.children(cert, s, e)[:2]
    f = der.children(cert, tbs[1], tbs[2])
    if f[0][0] == 0xA0:                   # explicit version
        f = f[1:]
    serial, _sig, issuer, validity, subject, pub = f[:6]
    nb, na = der.children(cert, validity[1], validity[2])[:2]
    key, bits, key_type = _spki(cert, der._start_of(cert, pub))
    sa = der.children(cert, sig_alg[1], sig_alg[2])
    subject_dn, subject_cn = _dn(cert, subject[1], subject[2])
    issuer_dn, issuer_cn = _dn(cert, issuer[1], issuer[2])
    return {
        "key": key, "key_bits": bits, "key_type": key_type,
        "signature": _signature(_name(der.oid(cert[sa[0][1]:sa[0][2]]))),
        "subject": subject_dn, "subject_cn": subject_cn, "issuer": issuer_dn, "issuer_cn": issuer_cn,
        "not_before": der._time(cert, *nb), "not_after": der._time(cert, *na),
        "serial": cert[serial[1]:serial[2]].hex(),
        "fingerprint_sha256": hashlib.sha256(cert).hexdigest().upper(),
        "self_issued": cert[subject[1]:subject[2]] == cert[issuer[1]:issuer[2]],
    }
