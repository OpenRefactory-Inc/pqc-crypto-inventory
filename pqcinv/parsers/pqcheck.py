"""Output of collectors/02-network/pq-check.sh: CSV of target,pq_hybrid_accepted,negotiated_group."""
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
                out.append(Finding(host, "key_exchange", "X25519MLKEM768", "openssl", port, "tls",
                                   detail="server accepted X25519MLKEM768", source_file=path))
            group = (row.get("default_group") or "").strip()
            if group:
                out.append(Finding(host, "key_exchange", n.tls_group(group.split(",")[0]), "openssl", port,
                                   "tls", detail=f"default handshake negotiated {group}", source_file=path,
                                   attrs={"default": True}))
    return out
