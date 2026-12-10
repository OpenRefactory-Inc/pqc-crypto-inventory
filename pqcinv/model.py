"""The common finding format.

Every parser turns its tool's output into a list of Finding objects.
Everything downstream (classify, merge, report, export) only sees Findings.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Optional

# What part of the crypto a finding describes.
CATEGORIES = (
    "key_exchange",   # TLS groups, SSH kex, KEMs
    "signature",      # SSH host keys, cert signature algorithms, JWT signing
    "certificate",    # the public key inside a certificate
    "protocol",       # TLS / SSH protocol versions
    "key",            # stored keys (cloud KMS, key files)
    "library",        # crypto libraries and runtimes, and their versions
    "policy",         # managed TLS policies (cloud load balancers, system crypto policy)
    "vendor",         # answers from vendors
    "check",          # a check that got no clear answer, e.g. pq-check.sh "unknown"
    "compatibility",  # clients that may fail to connect: a server that breaks on post-quantum offers
                      # (attrs breaks_on_pq), or one that does not send its intermediate certificate
                      # (attrs chain_incomplete)
    "address",        # not crypto: a website name (asset) and an address it resolved to (algorithm),
                      # so the report can line up names and addresses; kept out of the inventory
    "cdn",            # not crypto: a website name (asset) behind a CDN (algorithm), so its scan results are
                      # reported as the CDN's edge; kept out of the inventory
    "origin",         # not crypto: a website name behind a CDN (asset) and its origin server (algorithm,
                      # origin:port), so the report can show both halves; kept out of the inventory
)

# How sure we are that it is used, from weakest to strongest.
OBSERVED = (
    "supported",   # the server offers it (active scan)
    "configured",  # a config or policy selects it
    "present",     # it is installed or stored
    "in_use",      # seen in real traffic or real usage
    "reported",    # a vendor said so
)


@dataclass
class Finding:
    asset: str                       # host, IP, hostname, resource id or product name
    category: str                    # one of CATEGORIES
    algorithm: str                   # normalized name, e.g. "X25519", "ECDSA P-256", "TLS 1.0"
    source: str                      # tool that produced it: nmap, testssl, ssh-audit, zeek, ...
    port: Optional[int] = None
    service: str = ""                # tls, ssh, https-lb, kms, openssl, ...
    observed: str = "supported"      # one of OBSERVED
    detail: str = ""                 # the raw value from the tool
    source_file: str = ""
    # Extra structured details some sources know, used by the CBOM export:
    #   role      cert_key, cert_signature, host_key, sso_key, kms_key; intermediate or root for a
    #             certificate a TLS server sends after its own (with depth, fingerprint_sha256, key,
    #             signature)
    #   subject, issuer, not_before, not_after (ISO 8601), key_id, key_usage, key_bits
    #   site_name the site name sent to reach the asset, when not its own: a CDN's origin checked as
    #             the CDN reaches it. It is part of what the finding describes (key, and the endpoint
    #             rows), as a server hosting several sites can answer each differently.
    attrs: dict = field(default_factory=dict)
    # Filled in by classify.py
    risk: str = ""
    reason: str = ""
    # Filled in by merge.py
    sources: list = field(default_factory=list)

    def key(self) -> tuple:
        """Two findings with the same key describe the same thing. A certificate in a server's chain
        (attrs role intermediate or root) is told apart by its fingerprint, so an intermediate with the
        same key type as the server's own certificate stays its own finding, and the same intermediate
        from testssl.sh and openssl is one. One reached with another site's name (attrs site_name) is
        told apart by that name."""
        a = self.attrs or {}
        k = (self.asset.lower(), self.port, a.get("site_name", ""), self.category, self.algorithm)
        if self.category == "certificate" and a.get("role") in ("intermediate", "root"):
            return k + (str(a.get("fingerprint_sha256", "")).upper(),)
        return k

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        known = {k: d[k] for k in cls.__dataclass_fields__ if k in d}
        return cls(**known)


def write_jsonl(findings, path):
    with open(path, "w", encoding="utf-8") as f:
        for x in findings:
            f.write(json.dumps(x.to_dict(), sort_keys=True) + "\n")


def read_jsonl(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(Finding.from_dict(json.loads(line)))
    return out
