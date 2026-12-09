"""Output of collectors/02-network/udp-check.sh: IKE VPN groups and QUIC."""
from __future__ import annotations

import json

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return path.endswith(".jsonl") and ('"pqcinv": "ike"' in head or '"pqcinv": "quic"' in head)


def parse(path):
    out, answered = [], set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            d = json.loads(line)
            t, port = n.host(d.get("target", "")), d.get("port")
            if d.get("pqcinv") == "quic":
                out.append(Finding(t, "protocol", "QUIC", "udp-check", port, "quic", observed="supported",
                                   detail=f"Alt-Svc: {d.get('alt_svc', '')}", source_file=path))
                continue
            if d.get("result") == "no_answer":
                continue
            version = d.get("version", "IKEv2")
            if (t, version) not in answered:
                answered.add((t, version))
                out.append(Finding(t, "protocol", version, "udp-check", port, "ike", observed="supported",
                                   detail=d.get("detail", ""), source_file=path))
            if version == "IKEv2" and d.get("result") == "accepted" and d.get("group"):
                out.append(Finding(t, "key_exchange", d["group"], "udp-check", port, "ike",
                                   observed="supported", detail=f"IKEv2 group {d.get('group_id')}: {d.get('detail', '')}",
                                   source_file=path))
    return out
