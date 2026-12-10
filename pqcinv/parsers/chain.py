"""The certificates a TLS server sends after its own: its intermediates (and a root, if it sends one).

Output of collectors/02-network/cert-chain.sh: one file per target, chains/<target>.pem, starting with
"# cert-chain target: www.example.com:443" (and "# cert-chain address: 192.0.2.10" for a name pinned to
an address, and "# cert-chain site name: shop.example.com" for a CDN's origin checked with a site's
name, which becomes attrs site_name on every finding), then every certificate the server sent, in
the order sent, as PEM. The first is the server's own certificate, recorded as nmap and testssl.sh
record it (role cert_key); the others are its chain. testssl.sh's intermediate certificates go through the same helpers (parsers/testssl.py).

Each intermediate is a "certificate" finding on the endpoint, its algorithm the key as the leaf's is
named ("ECDSA P-256", "RSA-2048"), so the classifier rates it the same way, with attrs role
("intermediate", or "root" for a self-issued certificate), depth (1 for the one after the server's own
certificate), subject, issuer, not_before, not_after, fingerprint_sha256, key, key_bits, signature and
serial. The same certificate from both sources is merged by its fingerprint (Finding.key).

The server's own certificate carries attrs certs_sent, how many certificates the server sent. One that
sends only its own is not flagged from this collection: a root may be left out of a chain, so a site
whose certificate a root issued sends a complete chain that way, and that can't be told apart from a
missing intermediate without a trust store. Report section 2 says "only its own certificate sent" and
names the issuer. testssl.sh's "chain incomplete" (parsers/testssl.py) is what makes a "compatibility"
finding with attrs {"chain_incomplete": true}, rated review, as some clients can't fill the gap and
fail to connect.

A certificate the X.509 reader can't read is skipped with a warning; the others are still recorded.
"""
from __future__ import annotations

import re
import sys

from ..model import Finding
from .. import normalize as n
from .. import x509

_HEAD = "# cert-chain target:"
CHAIN_ROLES = ("intermediate", "root")
INCOMPLETE = "intermediate certificate not sent"


def sniff(path, head: str) -> bool:
    return head.startswith(_HEAD)


def _describe(cert: bytes, path, what):
    """x509.describe(CERT), or None with a warning when the reader can't read it, so one bad certificate
    costs only its own finding, not the rest of the file."""
    try:
        return x509.describe(cert)
    except Exception as e:                 # garbled or truncated DER, or a form the reader doesn't know
        print(f"warning: {path}: skipped {what}, which could not be read ({type(e).__name__}: {e})",
              file=sys.stderr)
        return None


def _key_attrs(attrs, c):
    """key_bits, and key_type "RSA-PSS" for an RSA key limited to PSS (named "RSA-2048" like any other)."""
    if c["key_bits"]:
        attrs["key_bits"] = c["key_bits"]
    if c["key_type"] == "RSA-PSS":
        attrs["key_type"] = "RSA-PSS"


def chain_finding(asset, port, depth, cert: bytes, source, path):
    """The certificate DEPTH places after the server's own (1 for the first), as a certificate finding;
    None (and a warning) if it can't be read."""
    c = _describe(cert, path, f"certificate {depth} in the chain of {asset}:{port}")
    if c is None:
        return None
    role = "root" if c["self_issued"] else "intermediate"
    attrs = {"role": role, "depth": depth, "subject": c["subject"], "issuer": c["issuer"],
             "not_before": c["not_before"], "not_after": c["not_after"],
             "fingerprint_sha256": c["fingerprint_sha256"], "key": c["key"], "signature": c["signature"],
             "serial": c["serial"]}
    _key_attrs(attrs, c)
    detail =(f"{role} certificate {depth} in the chain: {c['subject']}, {c['key']}, signed with "
              f"{c['signature']} by {c['issuer']}, expires {c['not_after']}")
    return Finding(asset, "certificate", c["key"], source, port, "tls", detail=detail, source_file=path,
                   attrs=attrs)


def leaf_finding(asset, port, cert: bytes, path, certs_sent=None):
    """The server's own certificate, as nmap and testssl.sh record it (role cert_key), so the chain
    collection alone says what a site's own certificate is. Merges with theirs when they name it alike.
    None (and a warning) if it can't be read."""
    c = _describe(cert, path, f"the certificate of {asset}:{port}")
    if c is None:
        return None
    attrs = {"role": "cert_key", "certs_sent": certs_sent, "subject": c["subject"], "issuer": c["issuer"],
             "not_before": c["not_before"], "not_after": c["not_after"],
             "fingerprint_sha256": c["fingerprint_sha256"], "serial": c["serial"], "signature": c["signature"]}
    _key_attrs(attrs, c)
    return Finding(asset, "certificate", c["key"], "openssl", port, "tls",
                   detail=f"server certificate: {c['subject']}, {c['key']}, signed with {c['signature']} by "
                          f"{c['issuer']}", source_file=path, attrs=attrs)


def incomplete_finding(asset, port, source, path, detail) -> Finding:
    return Finding(asset, "compatibility", INCOMPLETE, source, port, "tls", detail=detail, source_file=path,
                   attrs={"chain_incomplete": True})


def parse(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    m = re.search(r"^# cert-chain target:\s*(\S+)", text, re.M)
    if not m:
        return []
    asset, port = n.split_target(m.group(1))
    certs = x509.read_pem(text)
    if not certs:
        return []
    out = [leaf_finding(asset, port, certs[0], path, len(certs))]
    out += [chain_finding(asset, port, depth, der, "openssl", path) for depth, der in enumerate(certs) if depth]
    out = [f for f in out if f]
    m = re.search(r"^# cert-chain site name:\s*(\S+)", text, re.M)
    site = n.host(m.group(1)) if m else ""
    if site and site != n.host(asset):
        for f in out:
            f.attrs = dict(f.attrs, site_name=site)
    return out
