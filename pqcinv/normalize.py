"""Turn the many spellings tools use into one name per algorithm.

Each tool names the same thing differently. P-256 alone shows up as
secp256r1, prime256v1, nistp256, P-256, "EC 256 bits (curve P-256)",
EC_prime256v1 and ECC_NIST_P256. Every parser calls these helpers so that
classification only has to know one name.
"""
from __future__ import annotations

import ipaddress
import re

from .classify import is_post_quantum

# --- Hosts ------------------------------------------------------------------


def host(raw) -> str:
    """One spelling per host, so findings from different tools land on the same asset.

    An IPv4 or IPv6 address, with or without brackets, comes back in its standard short form
    (2001:DB8:0:0::5, [2001:db8::5] and 2001:0db8:...:0005 all become 2001:db8::5), and a name in
    lowercase. An IPv6 zone (fe80::1%eth0) is kept as written: without it a link-local address
    names no particular server. An IPv4-mapped IPv6 address (::ffff:10.0.0.5) is its IPv4 address,
    which also spares us Python versions writing it differently."""
    s = (raw or "").strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return s.lower()
    return str(getattr(a, "ipv4_mapped", None) or a)


def split_target(text):
    """A target as tools write it, split into (host in host()'s spelling, port or None):
    [2001:db8::5]:443, [2001:db8::5], 2001:db8::5 (a bare IPv6 address has no port), 10.0.0.5:443,
    www.example.com:443, or a bare address or name."""
    s = (text or "").strip()
    if s.startswith("["):
        addr, sep, rest = s[1:].partition("]")
        if sep:
            port = rest[1:] if rest.startswith(":") else ""
            return host(addr), int(port) if port.isdigit() else None
    try:
        ipaddress.ip_address(s)
        return host(s), None            # a whole address, IPv6 included: its last group is no port
    except ValueError:
        pass
    h, sep, port = s.rpartition(":")
    if sep and port.isdigit() and ":" not in h:
        return host(h), int(port)
    return host(s), None


def endpoint(asset, port=None) -> str:
    """asset:port as people write it: an IPv6 address in brackets ([2001:db8::5]:443), so the port
    cannot be read as part of the address. Without a port, the asset as it is."""
    if port in (None, ""):
        return asset
    try:
        v6 = ipaddress.ip_address(asset).version == 6
    except ValueError:
        v6 = False
    return f"[{asset}]:{port}" if v6 else f"{asset}:{port}"


def with_site(text, site=None) -> str:
    """TEXT (an asset or host:port) with the site name sent to reach it, when it isn't its own: a CDN's
    origin checked as the CDN reaches it, "10.0.0.5:443 (shop.example.com)"."""
    return f"{text} ({site})" if site else text


# --- Key exchange groups (TLS named groups, ECDH curves) -------------------

_GROUPS = {
    # classical elliptic curves
    "x25519": "X25519", "ecdhx25519": "X25519", "curve25519": "X25519",
    "x448": "X448", "ecdhx448": "X448",
    "secp192r1": "P-192", "prime192v1": "P-192",
    "secp224r1": "P-224",
    "secp256r1": "P-256", "prime256v1": "P-256", "p-256": "P-256", "p256": "P-256", "nistp256": "P-256",
    "secp384r1": "P-384", "p-384": "P-384", "p384": "P-384", "nistp384": "P-384",
    "secp521r1": "P-521", "p-521": "P-521", "p521": "P-521", "nistp521": "P-521",
    "secp256k1": "secp256k1",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
    # finite-field DH groups
    "ffdhe2048": "DH-2048", "ffdhe3072": "DH-3072", "ffdhe4096": "DH-4096",
    "ffdhe6144": "DH-6144", "ffdhe8192": "DH-8192",
    # post-quantum and hybrid (IANA TLS names)
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "mlkem512": "ML-KEM-512", "mlkem768": "ML-KEM-768", "mlkem1024": "ML-KEM-1024",
    "x25519kyber768draft00": "X25519Kyber768 (draft)",
    # IANA codepoints that older tools print as numbers
    "4588": "X25519MLKEM768", "4587": "SecP256r1MLKEM768", "4589": "SecP384r1MLKEM1024",
    "512": "ML-KEM-512", "513": "ML-KEM-768", "514": "ML-KEM-1024",
    "25497": "X25519Kyber768 (draft)",
    "29": "X25519", "23": "P-256", "24": "P-384", "25": "P-521", "30": "X448",
}


def tls_group(raw: str) -> str:
    """Normalize a TLS named group or curve name."""
    s = (raw or "").strip()
    if not s:
        return "unknown"
    key = s.lower().replace("_", "").replace(" ", "")
    key = re.sub(r"^unknown-?", "", key)          # zeek prints unknown-4588
    if key in _GROUPS:
        return _GROUPS[key]
    m = re.match(r"^dh-?(\d+)$", key)            # nmap: "dh 2048"; pq-check.sh: "DH-2048"
    if m:
        return f"DH-{m.group(1)}"
    m = re.match(r"^rsa-?(\d+)$", key)           # RSA key transport: nmap "rsa 2048"; pq-check.sh "RSA-2048"
    if m:
        return f"RSA key transport ({m.group(1)})"
    if is_post_quantum(s):    # a post-quantum group newer than this table, such as SecP521r1MLKEM1024
        return s
    return f"unknown:{s}"


# --- SSH -------------------------------------------------------------------

_SSH_KEX = [
    (r"^mlkem768x25519", "mlkem768x25519 (hybrid PQ)"),
    (r"^sntrup761x25519", "sntrup761x25519 (hybrid PQ)"),
    (r"^curve25519", "X25519"),
    (r"^curve448", "X448"),
    (r"^ecdh-sha2-nistp256", "P-256"),
    (r"^ecdh-sha2-nistp384", "P-384"),
    (r"^ecdh-sha2-nistp521", "P-521"),
    (r"^diffie-hellman-group1-", "DH-1024"),
    (r"^diffie-hellman-group14-", "DH-2048"),
    (r"^diffie-hellman-group15-", "DH-3072"),
    (r"^diffie-hellman-group16-", "DH-4096"),
    (r"^diffie-hellman-group17-", "DH-6144"),
    (r"^diffie-hellman-group18-", "DH-8192"),
    (r"^diffie-hellman-group-exchange", "DH-GEX"),
    (r"^ext-info|^kex-strict", None),            # protocol extensions, not algorithms
]

_SSH_HOSTKEY = [
    (r"mldsa|ml-dsa", "ML-DSA"),
    (r"ed25519", "Ed25519"),
    (r"ed448", "Ed448"),
    (r"nistp256", "ECDSA P-256"),
    (r"nistp384", "ECDSA P-384"),
    (r"nistp521", "ECDSA P-521"),
    (r"^ssh-rsa$|^ssh-rsa-cert", "RSA with SHA-1"),
    (r"^rsa-sha2-", "RSA"),
    (r"^ssh-dss|dsa", "DSA"),
]


def ssh_kex(raw: str):
    for pat, name in _SSH_KEX:
        if re.search(pat, raw or ""):
            return name
    return f"unknown:{raw}"


def ssh_hostkey(raw: str):
    for pat, name in _SSH_HOSTKEY:
        if re.search(pat, raw or "", re.I):
            return name
    return f"unknown:{raw}"


# --- Certificate keys and signatures ---------------------------------------

def cert_key(key_type: str, bits=None, curve: str = "") -> str:
    """Normalize a certificate's public key."""
    t = (key_type or "").lower()
    c = tls_group(curve) if curve else ""
    if "ml-dsa" in t or "mldsa" in t:
        return key_type.upper().replace("MLDSA", "ML-DSA")
    if "ed25519" in t:
        return "Ed25519"
    if "ed448" in t:
        return "Ed448"
    if t in ("ec", "ecdsa", "id-ecpublickey") or t.startswith("ec"):
        if c and not c.startswith("unknown"):
            return f"ECDSA {c}"
        if bits:
            return {256: "ECDSA P-256", 384: "ECDSA P-384", 521: "ECDSA P-521"}.get(int(bits), f"ECDSA {bits}-bit")
        return "ECDSA (curve unknown)"
    if "rsa" in t:
        return f"RSA-{int(bits)}" if bits else "RSA"
    if "dsa" in t:
        return "DSA"
    return f"unknown:{key_type} {bits or ''}".strip()


def parse_key_text(text: str) -> str:
    """Parse free text like 'EC 256 bits (curve P-256)' or 'RSA 2048 bits (exponent is 65537)'."""
    s = text or ""
    m = re.search(r"(ML-DSA|SLH-DSA)-[\w-]+", s, re.I)       # testssl: "ML-DSA ML-DSA-65"
    if m:
        return m.group(0).upper()
    m = re.search(r"curve\s+([\w-]+)", s, re.I)
    curve = m.group(1) if m else ""
    m = re.search(r"(\d{3,5})\s*bits?", s, re.I)
    bits = int(m.group(1)) if m else None
    first = s.split()[0] if s.split() else ""
    return cert_key(first, bits, curve)


def sig_alg(raw: str) -> str:
    """Normalize a certificate or JWT signature algorithm."""
    s = (raw or "").lower().replace(" ", "").replace("-", "").replace("_", "")
    if not s:
        return "unknown"
    if "mldsa" in s:
        m = re.search(r"mldsa(\d+)", s)
        return f"ML-DSA-{m.group(1)}" if m else "ML-DSA"
    if "slhdsa" in s or "sphincs" in s:
        return "SLH-DSA"
    if "ed25519" in s:
        return "Ed25519"
    if "ed448" in s:
        return "Ed448"
    if "md5" in s:
        return "RSA with MD5" if "rsa" in s else "MD5-based"
    hashm = re.search(r"sha(1|224|256|384|512)", s)
    h = f"SHA-{hashm.group(1)}" if hashm else ""
    if "ecdsa" in s:
        return f"ECDSA with {h}".strip() if h else "ECDSA"
    if "pss" in s:
        return "RSA-PSS"
    if "rsa" in s:
        return f"RSA with {h}" if h else "RSA"
    if "dsa" in s:
        return "DSA"
    return f"unknown:{raw}"


# --- JOSE (JWT) algorithms --------------------------------------------------

_JOSE = {
    "ES256": "ECDSA P-256", "ES384": "ECDSA P-384", "ES512": "ECDSA P-521",
    "ES256K": "ECDSA secp256k1", "EdDSA": "Ed25519", "Ed25519": "Ed25519", "Ed448": "Ed448",
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA", "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87",
    "HS256": "HMAC-SHA-256", "HS384": "HMAC-SHA-384", "HS512": "HMAC-SHA-512",
}


def jose_alg(alg: str) -> str:
    return _JOSE.get(alg or "", f"unknown:{alg}")


# --- Protocols --------------------------------------------------------------

def tls_protocol(raw: str) -> str:
    s = (raw or "").lower().replace(" ", "").replace("_", "").replace(".", "")
    return {
        "sslv2": "SSLv2", "ssl2": "SSLv2", "sslv3": "SSLv3", "ssl3": "SSLv3",
        "tls1": "TLS 1.0", "tlsv1": "TLS 1.0", "tls10": "TLS 1.0", "tlsv10": "TLS 1.0",
        "tls11": "TLS 1.1", "tlsv11": "TLS 1.1",
        "tls12": "TLS 1.2", "tlsv12": "TLS 1.2",
        "tls13": "TLS 1.3", "tlsv13": "TLS 1.3",
    }.get(s, f"unknown:{raw}")


# --- Cloud key and certificate types ---------------------------------------

_AWS_KEYSPEC = {
    "ECC_NIST_P256": "ECDSA P-256", "ECC_NIST_P384": "ECDSA P-384", "ECC_NIST_P521": "ECDSA P-521",
    "ECC_SECG_P256K1": "ECDSA secp256k1",
    "RSA_2048": "RSA-2048", "RSA_3072": "RSA-3072", "RSA_4096": "RSA-4096",
    "SYMMETRIC_DEFAULT": "AES-256", "HMAC_224": "HMAC-SHA-224", "HMAC_256": "HMAC-SHA-256",
    "HMAC_384": "HMAC-SHA-384", "HMAC_512": "HMAC-SHA-512", "SM2": "SM2",
    "ML_DSA_44": "ML-DSA-44", "ML_DSA_65": "ML-DSA-65", "ML_DSA_87": "ML-DSA-87",
    # ACM KeyAlgorithm values
    "EC_prime256v1": "ECDSA P-256", "EC_secp384r1": "ECDSA P-384", "EC_secp521r1": "ECDSA P-521",
    "RSA_1024": "RSA-1024",
}


def aws_key(spec: str) -> str:
    return _AWS_KEYSPEC.get(spec or "", f"unknown:{spec}")
