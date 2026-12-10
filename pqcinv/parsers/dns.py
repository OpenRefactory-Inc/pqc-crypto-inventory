"""Output of collectors/03-identity/dns-crypto.sh: DNSSEC keys, DKIM keys and HTTPS records."""
from __future__ import annotations

import base64
import json
import re
import struct

from ..model import Finding
from .. import der
from .. import normalize as n

# DNSSEC algorithm numbers (IANA "DNS Security Algorithm Numbers").
_DNSSEC = {
    1: "RSA with MD5", 3: "DSA", 5: "RSA with SHA-1", 6: "DSA", 7: "RSA with SHA-1",
    8: "RSA", 10: "RSA", 12: "unknown:ECC-GOST", 13: "ECDSA P-256", 14: "ECDSA P-384",
    15: "Ed25519", 16: "Ed448",
}

# HPKE KEM ids used in ECH configs. 0x0010-0x0021 are from RFC 9180. The post-quantum ids come
# from the IANA HPKE registry and IETF drafts; check them again as the drafts settle.
_HPKE_KEM = {
    0x0010: "P-256", 0x0011: "P-384", 0x0012: "P-521", 0x0020: "X25519", 0x0021: "X448",
    0x0030: "X25519Kyber768Draft00", 0x0040: "ML-KEM-512", 0x0041: "ML-KEM-768",
    0x0042: "ML-KEM-1024", 0x647A: "X-Wing (X25519 + ML-KEM-768)",
}


def sniff(path, head: str) -> bool:
    return path.endswith(".json") and '"pqcinv"' in head and '"dns"' in head


def _keytag(flags, proto, alg, key: bytes) -> int:
    rdata = struct.pack("!HBB", flags, proto, alg) + key
    ac = 0
    for i, b in enumerate(rdata):
        ac += b if i & 1 else b << 8
    return (ac + (ac >> 16)) & 0xFFFF


def _rsa_bits_rfc3110(key: bytes):
    if not key:
        return None
    if key[0] == 0:
        elen, off = int.from_bytes(key[1:3], "big"), 3
    else:
        elen, off = key[0], 1
    return len(key[off + elen:].lstrip(b"\x00")) * 8


def _dnssec(domain, lines, path):
    groups = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        flags, proto, alg = int(parts[0]), int(parts[1]), int(parts[2])
        key = base64.b64decode("".join(parts[3:]))
        name = _DNSSEC.get(alg, f"unknown:DNSSEC algorithm {alg}")
        bits = _rsa_bits_rfc3110(key) if name.startswith("RSA") else None
        if name == "RSA" and bits:
            name = f"RSA-{bits}"
        role = "KSK" if flags & 1 else "ZSK"
        g = groups.setdefault(name, {"tags": [], "bits": bits, "alg": alg})
        g["tags"].append(f"{role} {_keytag(flags, proto, alg, key)}")
    out = []
    for name, g in groups.items():
        detail = f"DNSSEC algorithm {g['alg']}" + (f", {g['bits']}-bit" if g["bits"] else "")
        attrs = {"role": "dnssec_key", "key_id": ", ".join(g["tags"])}
        if g["bits"]:
            attrs["key_bits"] = g["bits"]
        out.append(Finding(domain, "signature", name, "dns", None, "dns", observed="in_use",
                           detail=f"{detail}: {', '.join(g['tags'])}", source_file=path, attrs=attrs))
    return out


def _dkim(domain, entries, path):
    out = []
    for e in entries:
        sel, txt = e.get("selector", ""), e.get("txt", "")
        tags = dict((k.strip().lower(), v.strip()) for k, _, v in
                    (p.partition("=") for p in txt.split(";") if "=" in p))
        p = re.sub(r"\s+", "", tags.get("p", ""))
        if not p:
            continue            # an empty p= means the key was revoked
        kind = tags.get("k", "rsa").lower()
        attrs = {"role": "dkim_key", "key_id": f"{sel}._domainkey.{domain}"}
        if kind == "ed25519":
            name = "Ed25519"
        else:
            try:
                key_type, bits, curve = der.public_key_from_b64(p)
                name = n.cert_key(key_type, bits, curve)
                if bits:
                    attrs["key_bits"] = bits
            except Exception:
                name = f"unknown:DKIM k={kind}"
        out.append(Finding(f"{sel}._domainkey.{domain}", "signature", name, "dns", None, "email",
                           observed="in_use", detail=f"DKIM key, selector {sel}", source_file=path, attrs=attrs))
    return out


def _ech_kems(b64: str):
    raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    total = int.from_bytes(raw[:2], "big")
    i, end, kems = 2, 2 + total, []
    while i + 4 <= end:
        version, length = struct.unpack("!HH", raw[i:i + 4])
        body = raw[i + 4:i + 4 + length]
        if version == 0xFE0D and len(body) >= 3:
            kems.append(int.from_bytes(body[1:3], "big"))
        i += 4 + length
    return kems


def _https(domain, lines, path):
    out = []
    for line in lines:
        host = domain
        if line.startswith("www: "):
            host, line = f"www.{domain}", line[5:]
        m = re.search(r'alpn="?([^"\s]+)"?', line)
        if m and "h3" in m.group(1).split(","):
            out.append(Finding(host, "protocol", "QUIC", "dns", 443, "quic", observed="configured",
                               detail="HTTP/3 (QUIC) advertised in the DNS HTTPS record", source_file=path))
        m = re.search(r'(?:ech|key5)="?([A-Za-z0-9+/=]+)"?', line)
        if m:
            try:
                kems = _ech_kems(m.group(1))
            except Exception:
                kems = []
            for k in kems or [None]:
                name = _HPKE_KEM.get(k, f"unknown:HPKE KEM {k}")
                out.append(Finding(host, "key_exchange", name, "dns", None, "dns", observed="configured",
                                   detail="Encrypted Client Hello (ECH) key in the DNS HTTPS record",
                                   source_file=path, attrs={"role": "ech_key"}))
    return out


def parse(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    domain = n.host(d.get("domain"))
    return (_dnssec(domain, d.get("dnskey", []), path) + _dkim(domain, d.get("dkim", []), path)
            + _https(domain, d.get("https", []), path))
