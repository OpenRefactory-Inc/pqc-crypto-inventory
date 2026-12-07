"""Syft JSON output (syft <image> -o json): crypto libraries inside container images."""
from __future__ import annotations

import json
import re

from ..model import Finding
from .host import lib_name, _clean_version

# Language-level crypto packages worth listing. They are not classified by version yet.
_OTHER = re.compile(r"bouncycastle|bcprov|^cryptography$|pycryptodome|golang\.org/x/crypto|^rustls$|^ring$|"
                    r"^node-forge$|^jsonwebtoken$|nimbus-jose|^tink", re.I)


def sniff(path, head: str) -> bool:
    return path.endswith(".json") and '"artifacts"' in head and ('"syft"' in head or '"descriptor"' in head
                                                                  or '"source"' in head)


def parse(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    src = d.get("source") or {}
    meta = src.get("metadata") or {}
    image = meta.get("userInput") or src.get("name") or src.get("target", {}).get("userInput", "") or path
    out = []
    for a in d.get("artifacts", []):
        name, ver = a.get("name", ""), a.get("version", "")
        lib = lib_name(name)
        if name == "stdlib" and str(ver).startswith("go"):
            out.append(Finding(image, "library", f"Go {ver[2:]}", "syft", None, "container",
                               observed="present", detail="Go standard library (crypto/tls)", source_file=path))
        elif lib:
            out.append(Finding(image, "library", f"{lib} {_clean_version(ver)}", "syft", None, "container",
                               observed="present", detail=f"{name} {ver} ({a.get('type', '')})", source_file=path))
        elif _OTHER.search(name):
            out.append(Finding(image, "library", f"{name} {ver}", "syft", None, "container",
                               observed="present", detail=f"{a.get('type', '')} package", source_file=path))
    return out
