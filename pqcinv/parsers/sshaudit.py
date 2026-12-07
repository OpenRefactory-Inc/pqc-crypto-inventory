"""ssh-audit JSON output (ssh-audit -j)."""
from __future__ import annotations

import json

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return path.endswith(".json") and '"banner"' in head and '"kex"' in head


def parse(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    target = d.get("target", "unknown")
    host, _, port = target.rpartition(":")
    host = host.strip("[]") or target
    port = int(port) if port.isdigit() else 22
    banner = d.get("banner") or {}
    out = []
    proto = banner.get("protocol", "2.0")
    out.append(Finding(host, "protocol", "SSH-1" if str(proto).startswith("1") else "SSH-2", "ssh-audit",
                       port, "ssh", detail=banner.get("raw", ""), source_file=path))
    software = banner.get("software") or ""
    if software:
        out.append(Finding(host, "library", software.replace("_", " "), "ssh-audit", port, "ssh",
                           observed="present", detail=banner.get("raw", ""), source_file=path))
    for k in d.get("kex", []):
        name = n.ssh_kex(k.get("algorithm", ""))
        if name:
            out.append(Finding(host, "key_exchange", name, "ssh-audit", port, "ssh",
                               detail=k.get("algorithm", ""), source_file=path))
    for k in d.get("key", []):
        alg = k.get("algorithm", "")
        detail = alg + (f" ({k['keysize']} bits)" if k.get("keysize") else "")
        name = n.ssh_hostkey(alg)
        if name == "RSA" and k.get("keysize"):
            name = f"RSA-{k['keysize']}"
        attrs = {"role": "host_key"}
        if k.get("keysize"):
            attrs["key_bits"] = int(k["keysize"])
        out.append(Finding(host, "signature", name, "ssh-audit", port, "ssh", detail=detail, source_file=path,
                           attrs=attrs))
    return out
