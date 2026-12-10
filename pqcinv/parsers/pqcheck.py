"""Output of collectors/02-network/pq-check.sh: CSV of
target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group.

pq_hybrid_accepted is yes, no or unknown (the check got no clear answer; pq_detail says why).
pq_group is the post-quantum group the server accepted, which may be pure ML-KEM, not a hybrid,
despite the column name. Files without it come from the check that offered only X25519MLKEM768.
default_group may be RSA-N: RSA key exchange on TLS 1.2 or older, read as RSA key transport
with the server's key size.
default_detail is set when default_group was not agreed by the default handshake: a
Diffie-Hellman key OpenSSL refused as too small, whose size was read at security level 0.
Older files have no pq_group or default_detail column, and the oldest no pq_detail and only yes or no.
"""
from __future__ import annotations

import csv
import os

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return os.path.basename(path).startswith("pq-check") and path.endswith(".csv")


def parse(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            target = row.get("target", "")
            host, _, port = target.rpartition(":")
            port = int(port) if port.isdigit() else None
            if row.get("pq_hybrid_accepted") == "yes":
                accepted = (row.get("pq_group") or "").strip() or "X25519MLKEM768"
                out.append(Finding(host, "key_exchange", n.tls_group(accepted), "openssl", port, "tls",
                                   detail=f"server accepted {accepted}", source_file=path))
            elif row.get("pq_hybrid_accepted") == "unknown":
                # Not a key exchange finding: nothing was seen, so it must not count as "no".
                why = (row.get("pq_detail") or "").strip()
                out.append(Finding(host, "check", "post-quantum key exchange: unknown", "openssl", port, "tls",
                                   detail="post-quantum check got no clear answer" + (f": {why}" if why else ""),
                                   source_file=path, attrs={"pq_probe": "unknown", "pq_detail": why}))
            group = (row.get("default_group") or "").strip()
            if group and group != "<NULL>":
                if (row.get("default_detail") or "").strip():
                    detail = (f"a normal OpenSSL 3 client refuses this {group} key as too small; "
                              "size read at security level 0")
                else:
                    detail = f"default handshake negotiated {group}"
                out.append(Finding(host, "key_exchange", n.tls_group(group.split(",")[0]), "openssl", port,
                                   "tls", detail=detail, source_file=path, attrs={"default": True}))
    return out
