"""When the published standards stop allowing an algorithm: the dates NIST and the IETF set.

Each finding whose algorithm a rule below names gets attrs deprecated_from and disallowed_from, the first
day each status applies (YYYY-MM when the source gives only a month), and expiry_source, the document
that sets them. An algorithm no published document dates gets none: MD5, secp256k1 and Elgamal, for
example, were never NIST-approved, and SSH-1 has no deprecating RFC.

  NIST IR 8547 (final, October 2026): RSA, ECDSA and EdDSA signatures, and finite-field and
      elliptic-curve Diffie-Hellman and RSA key establishment, at 112 bits of security or more, are
      deprecated after 2030 and disallowed after 2035.
  NIST SP 800-131A Rev. 2: RSA and Diffie-Hellman below 2048 bits, curves below 224 bits, and SHA-1
      for signature generation, disallowed after 2013.
  FIPS 186-5 (February 3, 2023): DSA no longer approved for signature generation.
  RFC 6176, RFC 7568, RFC 8996 and RFC 9395: SSL 2.0, SSL 3.0, TLS 1.0 and 1.1, and IKEv1.

The rules live in this one file, so they can be updated as guidance changes.
"""
from __future__ import annotations

import re

from .classify import _bits, is_post_quantum

IR8547 = ("2031-01-01", "2036-01-01", "NIST IR 8547")
SP131A = ("", "2014-01-01", "NIST SP 800-131A Rev. 2")
PROTOCOLS = {
    "SSLv2": ("", "2011-03", "RFC 6176"),
    "SSLv3": ("", "2015-06", "RFC 7568"),
    "TLS 1.0": ("", "2021-03", "RFC 8996"),
    "TLS 1.1": ("", "2021-03", "RFC 8996"),
    "IKEv1": ("", "2023-04", "RFC 9395"),
}
# Categories that name an algorithm in use; the others are versions, settings, answers or not crypto.
_CRYPTO = ("key_exchange", "signature", "certificate", "key", "protocol")
_SMALL_CURVE = re.compile(r"^(ECDSA )?P-192$")
_CURVE = re.compile(r"^(ECDSA |ECDH |EdDSA )?(P-224|P-256|P-384|P-521|X25519|X448|Ed25519|Ed448|"
                    r"brainpoolP256r1|brainpoolP384r1|brainpoolP512r1)$")


def dates(f):
    """(deprecated_from, disallowed_from, source) for finding F's algorithm, or None if no document
    dates it."""
    a = f.algorithm or ""
    if f.category not in _CRYPTO or is_post_quantum(a):
        return None
    if f.category == "protocol":
        return PROTOCOLS.get(a)
    if "MD5" in a:
        return None
    if "SHA-1" in a:
        return SP131A
    if a == "DSA":
        return "", "2023-02-03", "FIPS 186-5"
    if _SMALL_CURVE.match(a):
        return SP131A
    if a.startswith(("RSA", "DH-")):
        bits = _bits(a)
        return SP131A if bits and bits < 2048 else IR8547
    if _CURVE.match(a) or a.startswith(("ECDSA", "ECDH", "EdDSA")):
        return IR8547
    return None


def mark(findings):
    """Add deprecated_from, disallowed_from and expiry_source to the attrs of each finding with a date."""
    for f in findings:
        d = dates(f)
        if d:
            f.attrs = dict(f.attrs or {}, deprecated_from=d[0], disallowed_from=d[1], expiry_source=d[2])
    return findings


def expired(f, today):
    """Since when F's algorithm is disallowed ("2021-03"), or deprecated ("2031-01-01 (deprecated)"), if
    that is on or before TODAY (an ISO date); "" if neither. A month-only date counts from its first day."""
    a = f.attrs or {}
    if a.get("disallowed_from") and a["disallowed_from"] <= today:
        return a["disallowed_from"]
    if a.get("deprecated_from") and a["deprecated_from"] <= today:
        return a["deprecated_from"] + " (deprecated)"
    return ""
