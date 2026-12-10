"""testssl.sh JSON output (--jsonfile), from --protocols --fs --server-defaults.

testssl.sh sends the name it is given as the site name. A CDN's origin checked with a site's name is
given site:port with --ip, and file_under then files the results under the origin, with the site's
name in each entry's "site_name", which becomes attrs site_name on every finding.

The certificates a server sends after its own (intermediate_cert <#N>, a PEM) and a chain testssl.sh
finds incomplete (cert_chain_of_trust "failed (chain incomplete).") are read as parsers/chain.py says.
"""
from __future__ import annotations

import json
import re

from ..model import Finding
from .. import normalize as n
from .. import x509
from .chain import chain_finding, incomplete_finding

_PROTO_IDS = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS1": "TLS 1.0", "TLS1_1": "TLS 1.1",
              "TLS1_2": "TLS 1.2", "TLS1_3": "TLS 1.3"}


def sniff(path, head: str) -> bool:
    return path.endswith(".json") and '"finding"' in head and '"severity"' in head


def _asset(entry, fallback):
    ip = entry.get("ip", "")
    # testssl writes "name/address": "www.example.com/10.0.0.5", "pq.test/[::1]", or for an address
    # target the address twice ("::1/[::1]", "0:0:0:0:0:0:0:1/[0:0:0:0:0:0:0:1]"). Prefer the first
    # part. The scan-wide entries have an ip of "/", whose first part is empty, so host() returns ""
    # and the fallback is used, as it is when there is no ip at all.
    first = ip.split("/")[0] if ip else ""
    return n.host(first) or n.host(fallback)


def parse(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):                 # --jsonfile-pretty wraps results
        data = [e for s in data.get("scanResult", []) for k, v in s.items() if isinstance(v, list) for e in v]
    out = []
    meta = {}                                 # (asset, port, cert suffix) -> details
    _CERT_META = {"cert_commonName": "subject", "cert_caIssuers": "issuer", "cert_notBefore": "not_before",
                  "cert_notAfter": "not_after", "cert_serialNumber": "serial",
                  "cert_fingerprintSHA256": "fingerprint_sha256"}
    for e in data:
        base = re.sub(r"\s*<.*>$", "", e.get("id", ""))
        if base in _CERT_META and "port" in e:
            suffix = e["id"][len(base):].strip()
            val = str(e.get("finding", ""))
            if base == "cert_commonName":
                val = f"CN={val}"
            elif base == "cert_caIssuers":
                val = f"CN={val}" if "=" not in val and val not in ("--", "") else val
            meta.setdefault((_asset(e, "unknown"), str(e["port"]), suffix), {})[_CERT_META[base]] = val
    for e in data:
        eid = e.get("id", "")
        finding = str(e.get("finding", ""))
        if "port" not in e:
            continue
        try:
            port = int(e.get("port"))
        except (TypeError, ValueError):
            continue
        asset = _asset(e, "unknown")
        base = re.sub(r"\s*<.*>$", "", eid)    # "cert_keySize <hostCert#2>" -> "cert_keySize"

        if base in _PROTO_IDS and finding.startswith("offered"):
            out.append(Finding(asset, "protocol", _PROTO_IDS[base], "testssl", port, "tls",
                               detail=finding, source_file=path))
        elif base in ("FS_ECDHE_curves", "FS_KEMs"):
            if finding.lower().startswith("no "):
                continue
            for g in finding.split():
                out.append(Finding(asset, "key_exchange", n.tls_group(g), "testssl", port, "tls",
                                   detail=f"{base}: {g}", source_file=path))
        elif base == "DH_groups":
            for g in re.findall(r"ffdhe\d+", finding):
                out.append(Finding(asset, "key_exchange", n.tls_group(g), "testssl", port, "tls",
                                   detail=f"DH group {g}", source_file=path))
            if "Group 14" in finding:
                out.append(Finding(asset, "key_exchange", "DH-2048", "testssl", port, "tls",
                                   detail=finding, source_file=path))
        elif base == "cert_keySize":
            attrs = {"role": "cert_key", **meta.get((asset, str(port), eid[len(base):].strip()), {})}
            m = re.search(r"(\d{3,5})\s*bits", finding)
            if m:
                attrs["key_bits"] = int(m.group(1))
            out.append(Finding(asset, "certificate", n.parse_key_text(finding), "testssl", port, "tls",
                               detail=finding, source_file=path, attrs=attrs))
        elif base == "intermediate_cert":
            # The PEM of a certificate the server sent after its own; testssl.sh writes nothing about its
            # key or signature, so they are read from the PEM. "<#1>" is the first after the server's.
            m = re.search(r"#(\d+)", eid)
            certs = x509.read_pem(finding)
            f = chain_finding(asset, port, int(m.group(1)), certs[0], "testssl", path) if m and certs else None
            if f:                             # None: unreadable, skipped with a warning
                out.append(f)
        elif base == "cert_chain_of_trust" and "chain incomplete" in finding:
            out.append(incomplete_finding(asset, port, "testssl", path, f"testssl.sh: {finding}"))
        elif base == "cert_signatureAlgorithm":
            out.append(Finding(asset, "signature", n.sig_alg(finding), "testssl", port, "tls",
                               detail=f"certificate signed with {finding}", source_file=path,
                               attrs={"role": "cert_signature"}))
    site = next((e["site_name"] for e in data if e.get("site_name")), "")
    if site:
        for f in out:
            f.attrs = dict(f.attrs or {}, site_name=site)
    return out


def file_under(path, asset, site):
    """Rewrite the testssl.sh JSON file PATH, written for site:port at a pinned address, so its results
    are ASSET's (the origin) as reached with SITE's name: each entry's "ip", "site/address", becomes
    "asset/address", and gets "site_name"."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    for e in data:
        ip = e.get("ip", "")
        if ip.split("/")[0]:
            e["ip"] = asset + "/" + ip.split("/", 1)[1] if "/" in ip else asset
        e["site_name"] = site
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
