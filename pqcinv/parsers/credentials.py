"""Keys people and automation use: output of collectors/04-hosts/credentials-crypto.sh
(JSON lines tagged {"pqcinv": "cred"}) and collectors/03-identity/github-keys.sh
(JSON tagged {"pqcinv": "github-keys"}).

The same key often shows up several times (in the agent, as a file, in authorized_keys).
Each key's fingerprint is part of its asset name, so those collapse into one finding.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct

from ..model import Finding
from .. import normalize as n

# OpenPGP public-key algorithm ids (RFC 4880, RFC 9580, and the OpenPGP PQC draft)
_GPG_ALGO = {
    "1": "RSA", "2": "RSA", "3": "RSA", "16": "Elgamal", "17": "DSA", "18": "ECDH", "19": "ECDSA",
    "22": "EdDSA", "25": "X25519", "26": "X448", "27": "Ed25519", "28": "Ed448",
    "30": "ML-DSA-65 + Ed25519", "31": "ML-DSA-87 + Ed448",
    "35": "ML-KEM-768 + X25519", "36": "ML-KEM-1024 + X448",
}
_GPG_CURVE = {
    "ed25519": "Ed25519", "ed448": "Ed448", "cv25519": "X25519", "cv448": "X448",
    "nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521", "secp256k1": "secp256k1",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
}


def sniff(path, head: str) -> bool:
    return ('"pqcinv":"cred"' in head or '"pqcinv": "cred"' in head or
            '"pqcinv": "github-keys"' in head or '"pqcinv":"github-keys"' in head)


def ssh_key_name(alg: str, bits=None) -> str:
    """Name an SSH key from ssh-keygen's type (ED25519, ECDSA-SK, RSA ...) and size."""
    a = (alg or "").upper()
    if "MLDSA" in a or "ML-DSA" in a:
        return "ML-DSA"
    if a.startswith("ED25519"):
        return "Ed25519"
    if a.startswith("ED448"):
        return "Ed448"
    if a.startswith("ECDSA"):
        return n.cert_key("ec", int(bits) if str(bits).isdigit() else None)
    if a.startswith("RSA"):
        return f"RSA-{bits}" if str(bits).isdigit() else "RSA"
    if a.startswith("DSA"):
        return "DSA"
    return f"unknown:{alg}"


def _short_fp(fp: str) -> str:
    return (fp or "")[:19]          # "SHA256:" + 12 characters is plenty to tell keys apart


def parse(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    if '"github-keys"' in text[:4096] and text.lstrip().startswith("{") and "\n{" not in text.strip():
        try:
            return _github(json.loads(text), path)
        except json.JSONDecodeError:
            pass
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if r.get("pqcinv") == "github-keys":
            out += _github(r, path)
        elif r.get("pqcinv") == "cred":
            out += _local(r, path)
    return out


def _local(r, path):
    host, user, t = n.host(r.get("host")) or "unknown", r.get("user", "?"), r.get("type")
    who = f"{user}@{host}"
    if t == "ssh_key":
        src = r.get("source", "")
        observed = {"agent": "in_use", "authorized_keys": "configured"}.get(src, "present")
        alg = r.get("alg", "")
        attrs = {"role": "user_key", "key_id": r.get("fingerprint", ""), "key_bits": _int(r.get("bits"))}
        if alg.upper().endswith("-SK"):
            attrs["hardware"] = True
        where = "may log in to this machine" if src == "authorized_keys" else f"SSH key ({src})"
        return [Finding(f"{who} {_short_fp(r.get('fingerprint'))}", "signature", ssh_key_name(alg, r.get("bits")),
                        "credentials", None, "ssh-user-key", observed=observed,
                        detail=f"{where}, {alg} {r.get('bits')}", source_file=path, attrs=attrs)]
    if t == "gpg_key":
        algo = _GPG_ALGO.get(r.get("algo", ""), f"algo {r.get('algo')}")
        curve = (r.get("curve") or "").lower()
        bits = _int(r.get("bits"))
        if "ky" in curve or "mlkem" in curve or algo.startswith("ML-KEM"):
            name = algo if algo.startswith("ML-KEM") else f"ML-KEM hybrid ({curve})"
        elif algo.startswith("ML-DSA"):
            name = algo
        elif curve in _GPG_CURVE:
            base = _GPG_CURVE[curve]
            name = f"ECDSA {base}" if algo == "ECDSA" else base
        elif algo == "RSA":
            name = f"RSA-{bits}" if bits else "RSA"
        elif algo == "Elgamal":
            name = f"DH-{bits}" if bits else "DH-GEX"   # Elgamal rests on the same math as finite-field DH
        else:
            name = algo
        caps = r.get("capabilities", "")
        use = "encryption" if "e" in caps.lower() and "s" not in caps.lower() else "signing"
        return [Finding(f"{who} gpg {r.get('keyid', '')}", "key", name, "credentials", None, "gpg",
                        observed="present", detail=f"OpenPGP {r.get('kind')} key for {use}, {algo} {bits or ''}".strip(),
                        source_file=path,
                        attrs={"role": "gpg_key", "key_id": r.get("keyid", ""), "key_bits": bits})]
    if t == "git_signing":
        kt = (r.get("key_type") or "").split()
        if r.get("format") == "ssh" and len(kt) == 2:
            return [Finding(f"{who} git signing", "signature", ssh_key_name(kt[1], kt[0]), "credentials", None,
                            "git-signing", observed="configured",
                            detail=f"Git signs commits with an SSH key (sign by default: {r.get('sign_commits')})",
                            source_file=path, attrs={"role": "signing_key", "key_bits": _int(kt[0])})]
        return []
    if t == "ssh_client":
        out = []
        asset = f"{who} ssh client"
        for k in (r.get("kexalgorithms") or "").split(","):
            name = n.ssh_kex(k) if k else None
            if name:
                out.append(Finding(asset, "key_exchange", name, "credentials", None, "ssh-client",
                                   observed="configured", detail=f"client offers {k}", source_file=path))
        v = r.get("version", "")
        if v.startswith("OpenSSH_"):
            out.append(Finding(asset, "library", "OpenSSH " + v.split()[0][len("OpenSSH_"):].rstrip(","),
                               "credentials", None, "ssh-client", observed="present", detail=v,
                               source_file=path))
        return out
    return []


def _github(doc, path):
    out = []
    role = {"auth": "user_key", "signing": "signing_key", "deploy": "deploy_key"}
    for k in doc.get("keys", []):
        name, bits, fp = describe_openssh_key(k.get("key", ""))
        kind = k.get("kind", "auth")
        attrs = {"role": role.get(kind, "user_key"), "key_id": fp, "key_bits": bits}
        if "sk-" in (k.get("key") or "")[:20]:
            attrs["hardware"] = True
        label = {"auth": "can push and pull", "signing": "signs commits", "deploy": "deploy key"}.get(kind, kind)
        out.append(Finding(f"github:{k.get('owner', '')} {_short_fp(fp)}", "signature", name, "github", None,
                           "github", observed="present", detail=f"GitHub {kind} key ({label}): {k.get('title', '')}",
                           source_file=path, attrs=attrs))
    return out


def describe_openssh_key(line: str):
    """From an OpenSSH public key line, return (our name, size in bits, SHA256 fingerprint)."""
    parts = (line or "").split()
    if len(parts) < 2:
        return f"unknown:{line[:30]}", None, ""
    ktype, b64 = parts[0], parts[1]
    try:
        blob = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    except Exception:
        return f"unknown:{ktype}", None, ""
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    bits = None
    if ktype == "ssh-rsa":
        try:
            fields, off = [], 0
            for _ in range(3):
                ln = struct.unpack(">I", blob[off:off + 4])[0]
                fields.append(blob[off + 4:off + 4 + ln])
                off += 4 + ln
            bits = len(fields[2].lstrip(b"\x00")) * 8
        except Exception:
            bits = None
        return (f"RSA-{bits}" if bits else "RSA"), bits, fp
    name = n.ssh_hostkey(ktype)
    bits = {"ECDSA P-256": 256, "ECDSA P-384": 384, "ECDSA P-521": 521, "Ed25519": 256}.get(name)
    return name, bits, fp


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
