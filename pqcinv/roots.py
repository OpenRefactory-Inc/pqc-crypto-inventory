"""Complete each server's certificate chain with its root, from a trust store.

Servers almost never send their root, as clients already hold it, so the chain cert-chain.sh and
testssl.sh record usually stops at an intermediate. The root that issued the top certificate a server
sent is looked up by name among the self-issued certificates of a trust store (a PEM bundle: the
system's CA bundle by default) and recorded as a certificate finding of the endpoint, role root, one
deeper than that top certificate, with attrs trust_store, the bundle it came from. It is rated by its
key like any certificate in a chain. When the trust store holds no such root, the top certificate gets
attrs root_not_found, the issuer it names, so the report can say so: a private CA, Cloudflare's Origin
CA, or a chain that is missing more than its root.

It matches names, not signatures: like the rest of the inventory it records what is there and doesn't
verify a chain.
"""
from __future__ import annotations

import os
import sys

from . import x509
from .parsers.chain import CHAIN_ROLES, chain_finding

# Where the system keeps its CA bundle: Debian and Ubuntu, Red Hat and Fedora, macOS and Alpine, SUSE.
SYSTEM_STORES = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem",
                 "/etc/ssl/ca-bundle.pem"]


def default_store():
    """The system's CA bundle, or None when none of the usual places has one."""
    return next((p for p in SYSTEM_STORES if os.path.isfile(p)), None)


def load(path):
    """{subject: (DER, description)} for the self-issued certificates in the PEM bundle at PATH. Of
    several roots with one name (a renewed root), the one valid longest."""
    with open(path, encoding="utf-8", errors="replace") as f:
        certs = x509.read_pem(f.read())
    roots = {}
    for der in certs:
        try:
            d = x509.describe(der)
        except Exception:                     # a certificate the reader can't read is no root we can use
            continue
        if d["self_issued"] and (d["subject"] not in roots or d["not_after"] > roots[d["subject"]][1]["not_after"]):
            roots[d["subject"]] = (der, d)
    return roots


def _endpoint(f):
    return f.asset, f.port, (f.attrs or {}).get("site_name", "")


def complete(findings, path):
    """FINDINGS plus the root behind each endpoint's chain, from the trust store at PATH, as the module
    docstring says. Endpoints are those cert-chain.sh or testssl.sh recorded a chain for."""
    try:
        roots = load(path)
    except OSError as e:
        print(f"warning: could not read the trust store {path} ({e}); roots are not recorded", file=sys.stderr)
        return findings
    tops = {}
    for f in findings:
        a = f.attrs or {}
        if f.category != "certificate" or f.port is None:
            continue
        if a.get("role") in CHAIN_ROLES:
            depth = a.get("depth") or 0
        elif a.get("certs_sent"):
            depth = 0                          # cert-chain.sh's record of the server's own certificate
        else:
            continue
        ep = _endpoint(f)
        if a.get("role") == "root":
            tops[ep] = None                    # the server sent its root
        elif tops.get(ep, ()) is not None and (ep not in tops or depth > tops[ep][0]):
            tops[ep] = (depth, a.get("issuer"), a.get("subject"))
    out = list(findings)
    for ep, top in tops.items():
        if top is None or not top[1] or top[1] == top[2]:
            continue
        depth, issuer, subject = top
        found = roots.get(issuer)
        if found is None:
            for f in findings:               # every source's record of that top certificate
                a = f.attrs or {}
                if _endpoint(f) == ep and f.category == "certificate" and a.get("subject") == subject:
                    f.attrs = dict(a, root_not_found=issuer)
            continue
        asset, port, site = ep
        root = chain_finding(asset, port, depth + 1, found[0], "trust-store", path)
        root.attrs.update(role="root", trust_store=path, **({"site_name": site} if site else {}))
        root.detail = f"root from the trust store {path}: " + root.detail
        out.append(root)
    return out
