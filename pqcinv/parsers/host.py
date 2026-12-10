"""Output of collectors/04-hosts/host-crypto.sh: JSON lines tagged {"pqcinv": "host", ...}."""
from __future__ import annotations

import json
import re

from ..model import Finding
from .. import normalize as n

_LIB_NAMES = [
    (r"^(openssl|libssl[\d.]*(t64)?|libssl-dev|openssl-libs)$", "OpenSSL"),
    (r"^(lib)?gnutls[\d.]*(t64)?$", "GnuTLS"),
    (r"^libnss3$|^nss$", "NSS"),
    (r"^libgcrypt[\d.]*(t64)?$", "libgcrypt"),
    (r"wolfssl", "wolfSSL"),
    (r"mbedtls", "Mbed TLS"),
    (r"boringssl", "BoringSSL"),
]


def lib_name(pkg: str):
    for pat, name in _LIB_NAMES:
        if re.search(pat, pkg or "", re.I):
            return name
    return None


def sniff(path, head: str) -> bool:
    return '"pqcinv": "host"' in head or '"pqcinv":"host"' in head


def _clean_version(v: str) -> str:
    m = re.search(r"\d+(\.\d+)+[a-z]?", v or "")
    return m.group(0) if m else (v or "")


# Which loaded library files belong to which package-level library.
_LIB_FILES = {
    "OpenSSL": r"^(libssl|libcrypto)\.so", "GnuTLS": r"^libgnutls", "NSS": r"^(libnss3|libssl3|libsmime3)\.so",
    "libgcrypt": r"^libgcrypt", "wolfSSL": r"^libwolfssl", "Mbed TLS": r"^libmbed",
}


def parse(path):
    out = []
    procs = {}           # host -> [(process, lib file)]
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("pqcinv") != "host":
                continue
            host = n.host(r.get("host")) or "unknown"
            t = r.get("type")
            mk = lambda cat, alg, svc, obs, det: Finding(host, cat, alg, "host-crypto", None, svc,
                                                          observed=obs, detail=det, source_file=path)
            if t == "library":
                name = lib_name(r.get("name", ""))
                if name:
                    out.append(mk("library", f"{name} {_clean_version(r.get('version', ''))}", name.lower(),
                                  "present", f"{r.get('name')} {r.get('version')}"))
            elif t == "openssl_cli":
                out.append(mk("library", f"OpenSSL {_clean_version(r.get('version', ''))}", "openssl",
                              "present", r.get("version", "")))
            elif t == "process_lib":
                procs.setdefault(host, []).append((r.get("process", ""), r.get("lib", "")))
            elif t == "java":
                m = re.search(r'"(\d[\d._]*)"', r.get("version", ""))      # openjdk version "21.0.2"
                jv = m.group(1) if m else _clean_version(r.get("version", ""))
                out.append(mk("library", f"Java {jv}", "java", "in_use",
                              f"{r.get('path')} {r.get('version')}"))
            elif t == "go_runtime":
                out.append(mk("library", f"Go {r.get('version', '')}", "binary", "in_use",
                              f"{r.get('path')} ({r.get('process')}) uses Go's built-in crypto/tls"))
            elif t == "rust_crate":
                out.append(mk("library", f"{r.get('crate')} {r.get('version', '')}", "binary", "in_use",
                              f"{r.get('path')} ({r.get('process')}) is built with this Rust crate"))
            elif t == "embedded_openssl":
                out.append(mk("library", f"OpenSSL {r.get('version', '')}", "binary", "in_use",
                              f"{r.get('path')} ({r.get('process')}) has OpenSSL compiled in"))
            elif t == "sshd":
                for k in (r.get("kexalgorithms") or "").split(","):
                    name = n.ssh_kex(k) if k else None
                    if name:
                        out.append(Finding(host, "key_exchange", name, "host-crypto", 22, "ssh",
                                           observed="configured", detail=k, source_file=path))
                for k in (r.get("hostkeyalgorithms") or "").split(","):
                    if k:
                        out.append(Finding(host, "signature", n.ssh_hostkey(k), "host-crypto", 22, "ssh",
                                           observed="configured", detail=k, source_file=path))
            elif t == "ssh_hostkey":
                alg = (r.get("alg") or "").upper()
                bits = r.get("bits")
                if "ED25519" in alg:
                    name = "Ed25519"
                elif "ECDSA" in alg:
                    name = n.cert_key("ec", int(bits) if str(bits).isdigit() else None)
                elif "RSA" in alg:
                    name = f"RSA-{bits}" if bits else "RSA"
                elif "DSA" in alg:
                    name = "DSA"
                else:
                    name = f"unknown:{alg}"
                attrs = {"role": "host_key"}
                if str(bits).isdigit():
                    attrs["key_bits"] = int(bits)
                out.append(Finding(host, "signature", name, "host-crypto", 22, "ssh", observed="present",
                                   detail=f"SSH host key {r.get('file', '')} {alg} {bits}", source_file=path,
                                   attrs=attrs))
            elif t == "wireguard":
                out += _wireguard(host, r, path)
            elif t == "ipsec_config":
                out += _ipsec_config(host, r, path)
            elif t == "tls_config":
                out += _tls_config(host, r, path)
            elif t == "crypto_policy":
                out.append(mk("policy", f"System crypto policy {r.get('value')}", "os", "configured",
                              r.get("value", "")))
    return out + _fold_processes(out, procs, path)


def _fold_processes(findings, procs, path):
    """Attach "which programs load it" to each installed library, instead of a row per process.
    A library no program loads is marked loaded=False, which classify rates as installed-but-unused.
    Only done for hosts where the process check found something, so a failed check proves nothing."""
    extra = []
    for host, pl in procs.items():
        matched = set()
        for f in findings:
            if f.asset != host or f.category != "library" or f.service == "binary":
                continue
            pat = _LIB_FILES.get(f.algorithm.split(" ")[0])
            if not pat:
                continue
            users = sorted({p for p, lib in pl if re.search(pat, lib)})
            matched.update((p, lib) for p, lib in pl if re.search(pat, lib))
            if users:
                f.observed = "in_use"
                f.detail = f"{f.detail} | loaded by {', '.join(users)}"
                f.attrs = dict(f.attrs or {}, loaded_by=", ".join(users))
            else:
                f.attrs = dict(f.attrs or {}, loaded=False)
        for p, lib in pl:                  # a library outside the package list, e.g. under /opt
            if (p, lib) not in matched:
                extra.append(Finding(host, "library", f"{p}: process uses {lib}", "host-crypto", None, "process",
                                     observed="in_use", detail=lib, source_file=path))
    return extra


def _tls_config(host, r, path):
    out = []
    text = r.get("line", "").split("#", 1)[0]           # comments are not settings
    det = f"{r.get('file', '')}: {text}"
    low = text.lower()
    mk = lambda cat, alg: Finding(host, cat, alg, "host-crypto", None, "tls", observed="configured",
                                  detail=det, source_file=path)
    if re.search(r"ssl_ecdh_curve|groups|curves", low):
        vals = re.split(r"[\s:,]+", re.sub(r"(?i).*?(ssl_ecdh_curve|groups|curves)\s*", "", text).strip(" ;"))
        for v in vals:
            if v and v.lower() not in ("auto", "on"):
                out.append(mk("key_exchange", n.tls_group(v)))
    if re.search(r"ssl_protocols|sslprotocol", low):
        for v in re.findall(r"(?i)(?<![-\w])(SSLv2|SSLv3|TLSv1(?:\.[0-3])?)\b", text):
            if not re.search(r"-\s*" + re.escape(v), text):   # Apache "-TLSv1" means disabled
                out.append(mk("protocol", n.tls_protocol(v)))
    return out


def _wireguard(host, r, path):
    """WireGuard always uses X25519. A pre-shared key on every peer adds protection against
    a future quantum computer reading recorded traffic."""
    peers, psk = int(r.get("peers") or 0), int(r.get("psk_peers") or 0)
    name = "X25519 + PSK" if peers and psk >= peers else "X25519"
    det = f"WireGuard {r.get('interface', '')}: {peers} peers, {psk} with a pre-shared key ({r.get('source', '')})"
    return [Finding(f"{host}/wg:{r.get('interface', '')}", "key_exchange", name, "host-crypto", None, "wireguard",
                    observed="configured", detail=det, source_file=path)]


# IPsec group names in strongSwan and Libreswan configs
_IPSEC_GROUPS = {
    "modp768": "DH-768", "modp1024": "DH-1024", "modp1536": "DH-1536", "modp2048": "DH-2048",
    "modp3072": "DH-3072", "modp4096": "DH-4096", "modp6144": "DH-6144", "modp8192": "DH-8192",
    "ecp192": "P-192", "ecp224": "P-224", "ecp256": "P-256", "ecp384": "P-384", "ecp521": "P-521",
    "curve25519": "X25519", "x25519": "X25519", "curve448": "X448", "x448": "X448",
    "mlkem512": "ML-KEM-512", "mlkem768": "ML-KEM-768", "mlkem1024": "ML-KEM-1024",
    "dh2": "DH-1024", "dh5": "DH-1536", "dh14": "DH-2048", "dh15": "DH-3072", "dh16": "DH-4096",
    "dh19": "P-256", "dh20": "P-384", "dh21": "P-521", "dh31": "X25519", "dh32": "X448",
}


def _ipsec_config(host, r, path):
    text = r.get("line", "").split("#", 1)[0]
    key, _, value = text.partition("=")
    svc = "ipsec"
    out, seen = [], set()
    for tok in re.split(r"[-,;\s+_]+", value.lower()):
        extra = re.match(r"^ke\d(.+)$", tok)      # strongSwan 6: ke1_mlkem768 = additional key exchange
        name = _IPSEC_GROUPS.get(extra.group(1) if extra else tok)
        if name and name not in seen:
            seen.add(name)
            out.append(Finding(host, "key_exchange", name, "host-crypto", 500, svc, observed="configured",
                               detail=f"{r.get('file', '')}: {text.strip()}", source_file=path))
    return out
