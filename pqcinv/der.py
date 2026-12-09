"""Just enough DER (ASN.1) reading to describe public keys and certificates.

Used for DKIM keys from DNS and certificates in SAML metadata, so the tool still needs
nothing beyond Python's standard library. It reads; it never verifies signatures.
"""
from __future__ import annotations

import base64
import datetime as dt
import re

_OIDS = {
    # public key algorithms
    "1.2.840.113549.1.1.1": "rsa", "1.2.840.10045.2.1": "ec", "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448", "1.2.840.10040.4.1": "dsa",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    # curves
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    # signature algorithms
    "1.2.840.113549.1.1.4": "RSA with MD5", "1.2.840.113549.1.1.5": "RSA with SHA-1",
    "1.2.840.113549.1.1.11": "RSA with SHA-256", "1.2.840.113549.1.1.12": "RSA with SHA-384",
    "1.2.840.113549.1.1.13": "RSA with SHA-512", "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.1": "ECDSA with SHA-1", "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA with SHA-384", "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
    # names
    "2.5.4.3": "CN",
}


def read_tlv(buf: bytes, i: int = 0):
    """Return (tag, value_start, value_end) for the element at offset i."""
    tag = buf[i]
    i += 1
    ln = buf[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, i, i + ln


def children(buf: bytes, start: int, end: int):
    out, i = [], start
    while i < end:
        tag, s, e = read_tlv(buf, i)
        out.append((tag, s, e))
        i = e
    return out


def oid(raw: bytes) -> str:
    parts = [raw[0] // 40, raw[0] % 40]
    v = 0
    for b in raw[1:]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def oid_name(o: str) -> str:
    return _OIDS.get(o, o)


def _int_bits(raw: bytes) -> int:
    return len(raw.lstrip(b"\x00")) * 8


def rsa_bits_from_pkcs1(buf: bytes, start: int = 0, end: int | None = None):
    """RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }."""
    end = len(buf) if end is None else end
    tag, s, e = read_tlv(buf, start)
    if tag != 0x30:
        return None
    kids = children(buf, s, e)
    if not kids or kids[0][0] != 0x02:
        return None
    return _int_bits(buf[kids[0][1]:kids[0][2]])


def spki(buf: bytes, start: int = 0):
    """Describe a SubjectPublicKeyInfo. Returns (key_type, bits, curve)."""
    tag, s, e = read_tlv(buf, start)
    alg_seq, bitstr = children(buf, s, e)[:2]
    alg_parts = children(buf, alg_seq[1], alg_seq[2])
    key_oid = oid_name(oid(buf[alg_parts[0][1]:alg_parts[0][2]]))
    curve = ""
    if key_oid == "ec" and len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
        curve = oid_name(oid(buf[alg_parts[1][1]:alg_parts[1][2]]))
    bits = None
    if key_oid == "rsa":
        bits = rsa_bits_from_pkcs1(buf, bitstr[1] + 1, bitstr[2])   # skip the unused-bits byte
    return key_oid, bits, curve


def public_key_from_b64(text: str):
    """A base64 key that is either SubjectPublicKeyInfo or a bare PKCS#1 RSA key."""
    raw = base64.b64decode(text + "=" * (-len(text) % 4))
    try:
        return spki(raw)
    except Exception:
        bits = rsa_bits_from_pkcs1(raw)
        if bits:
            return "rsa", bits, ""
        raise


def _time(buf, tag, s, e) -> str:
    """UTCTime (0x17) or GeneralizedTime as ISO 8601 UTC. Seconds may be left out (older CAs wrote
    UTCTime that way) and fractions of a second are dropped."""
    t = buf[s:e].decode()
    m = re.fullmatch(r"(\d{%d})(\d{8})(\d{2})?(?:[.,]\d+)?Z" % (2 if tag == 0x17 else 4), t)
    if not m:
        raise ValueError(f"unreadable time {t!r}")
    fmt = "%y%m%d%H%M" if tag == 0x17 else "%Y%m%d%H%M"
    when = dt.datetime.strptime(m.group(1) + m.group(2), fmt).replace(second=int(m.group(3) or 0))
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _cn(buf, s, e) -> str:
    for _rdn_tag, rs, re_ in children(buf, s, e):
        for _seq_tag, as_, ae in children(buf, rs, re_):
            kids = children(buf, as_, ae)
            if len(kids) == 2 and oid_name(oid(buf[kids[0][1]:kids[0][2]])) == "CN":
                return buf[kids[1][1]:kids[1][2]].decode(errors="replace")
    return ""


def certificate(der: bytes) -> dict:
    """Describe an X.509 certificate: key, signature algorithm, subject, issuer, dates, serial."""
    _, s, e = read_tlv(der)
    tbs, sig_alg = children(der, s, e)[:2]
    f = children(der, tbs[1], tbs[2])
    if f[0][0] == 0xA0:            # explicit version tag
        f = f[1:]
    serial, _sig, issuer, validity, subject, pub = f[:6]
    nb, na = children(der, validity[1], validity[2])[:2]
    key_type, bits, curve = spki(der, _start_of(der, pub))
    sa = children(der, sig_alg[1], sig_alg[2])
    return {
        "key_type": key_type, "bits": bits, "curve": curve,
        "sig_alg": oid_name(oid(der[sa[0][1]:sa[0][2]])),
        "subject": _cn(der, subject[1], subject[2]), "issuer": _cn(der, issuer[1], issuer[2]),
        "not_before": _time(der, *nb), "not_after": _time(der, *na),
        "serial": der[serial[1]:serial[2]].hex(),
    }


def _start_of(der, el):
    """Offset of an element's tag byte, given (tag, value_start, value_end)."""
    tag, vs, ve = el
    ln = ve - vs
    hdr = 2 if ln < 0x80 else 2 + (ln.bit_length() + 7) // 8
    return vs - hdr
