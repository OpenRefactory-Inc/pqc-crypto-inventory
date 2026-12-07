"""Output of collectors/03-identity/collect-identity.sh: an SSO provider's published signing keys."""
from __future__ import annotations

import base64
import json

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return path.endswith(".json") and '"pqcinv"' in head and '"jwks"' in head


def _rsa_bits(n_b64: str):
    try:
        pad = "=" * (-len(n_b64) % 4)
        raw = base64.urlsafe_b64decode(n_b64 + pad).lstrip(b"\x00")
        return len(raw) * 8
    except Exception:
        return None


def parse(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    issuer = d.get("issuer", "sso")
    out = []
    for k in (d.get("jwks") or {}).get("keys", []):
        if k.get("use") == "enc":
            continue
        kty, crv, alg = k.get("kty"), k.get("crv", ""), k.get("alg", "")
        if kty == "EC":
            name = n.cert_key("ec", None, crv)
        elif kty == "OKP":
            name = "Ed25519" if crv == "Ed25519" else ("Ed448" if crv == "Ed448" else f"unknown:{crv}")
        elif kty == "RSA":
            bits = _rsa_bits(k.get("n", ""))
            name = f"RSA-{bits}" if bits else "RSA"
        elif alg:
            name = n.jose_alg(alg)
        else:
            name = f"unknown:{kty}"
        attrs = {"role": "sso_key", "key_id": k.get("kid", "")}
        if kty == "RSA" and name.startswith("RSA-"):
            attrs["key_bits"] = int(name[4:])
        out.append(Finding(issuer, "signature", name, "jwks", None, "sso", observed="in_use",
                           detail=f"kid={k.get('kid', '')} kty={kty} alg={alg} crv={crv}".strip(), source_file=path,
                           attrs=attrs))
    return out
