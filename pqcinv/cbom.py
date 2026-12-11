"""Export the inventory as a CycloneDX cryptographic bill of materials (CBOM).

CycloneDX 1.6 (also published as ECMA-424) added cryptographic assets to the standard.
This module maps findings onto its model:

  algorithm                 every distinct algorithm (X25519, ECDSA P-256, ML-KEM-768, ...)
                            with primitive, curve, parameter set, OID and security levels
  certificate               every certificate seen, linked to its signature algorithm and public key
  related-crypto-material   public keys (certificates, SSH host keys, SSO keys) and stored keys (KMS)
  protocol                  every TLS or SSH protocol version on every endpoint, linked to the
                            algorithms seen there
  services                  every network endpoint, cloud load balancer, SSO provider and vendor product
  library components        crypto libraries on servers and in container images

The dependencies graph ties them together:
  service -> protocol / certificate / key -> algorithm.

Default output is CycloneDX 1.6. Pass spec="1.7" to also fill in the 1.7-only fields
(algorithmFamily, ellipticCurve, certificate serial number and fingerprint).
Risk levels from classify.py are kept as "pqcinv:" properties.
The output is validated against the official schemas in tests/test_cbom.py.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import uuid

from . import __version__
from .classify import RISK_ORDER
from .merge import pq_key_exchange
from .normalize import endpoint, with_site
from .exposure import worst as exposure_worst

SUPPORTED_SPECS = ("1.6", "1.7")

# ----------------------------------------------------------------------------------------------
# Algorithm catalog: normalized name -> CycloneDX algorithm properties
# ----------------------------------------------------------------------------------------------

# Curves: our name -> (CycloneDX 1.7 ellipticCurve value, OID, classical security bits)
_CURVES = {
    "P-256": ("nist/P-256", "1.2.840.10045.3.1.7", 128),
    "P-384": ("nist/P-384", "1.3.132.0.34", 192),
    "P-521": ("nist/P-521", "1.3.132.0.35", 256),
    "secp256k1": ("secg/secp256k1", "1.3.132.0.10", 128),
    "brainpoolP256r1": ("brainpool/brainpoolP256r1", "1.3.36.3.3.2.8.1.1.7", 128),
    "brainpoolP384r1": ("brainpool/brainpoolP384r1", "1.3.36.3.3.2.8.1.1.11", 192),
    "brainpoolP512r1": ("brainpool/brainpoolP512r1", "1.3.36.3.3.2.8.1.1.13", 256),
}

# RSA and finite-field DH: classical security bits from NIST SP 800-57 Part 1.
_IFC_BITS = {1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256}

_ML_KEM = {"512": (1, "2.16.840.1.101.3.4.4.1"), "768": (3, "2.16.840.1.101.3.4.4.2"),
           "1024": (5, "2.16.840.1.101.3.4.4.3")}
_ML_DSA = {"44": (2, "2.16.840.1.101.3.4.3.17"), "65": (3, "2.16.840.1.101.3.4.3.18"),
           "87": (5, "2.16.840.1.101.3.4.3.19")}
_SIG_HASH_OID = {
    ("RSA", "SHA-1"): "1.2.840.113549.1.1.5", ("RSA", "SHA-224"): "1.2.840.113549.1.1.14",
    ("RSA", "SHA-256"): "1.2.840.113549.1.1.11", ("RSA", "SHA-384"): "1.2.840.113549.1.1.12",
    ("RSA", "SHA-512"): "1.2.840.113549.1.1.13",
    ("ECDSA", "SHA-1"): "1.2.840.10045.4.1", ("ECDSA", "SHA-224"): "1.2.840.10045.4.3.1",
    ("ECDSA", "SHA-256"): "1.2.840.10045.4.3.2", ("ECDSA", "SHA-384"): "1.2.840.10045.4.3.3",
    ("ECDSA", "SHA-512"): "1.2.840.10045.4.3.4",
}

_FUNCS = {
    "key-agree": ["keygen", "keyderive"],
    "kem": ["keygen", "encapsulate", "decapsulate"],
    "signature": ["sign", "verify"],
    "pke": ["encrypt", "decrypt"],
    "block-cipher": ["encrypt", "decrypt"],
    "mac": ["tag"],
}


def algorithm_info(name: str, usage: str = "") -> dict:
    """Return CycloneDX algorithm properties for one of our normalized algorithm names.

    Keys: primitive, family (1.7 only), curve, ellipticCurve (1.7 only), parameterSetIdentifier,
    classicalSecurityLevel, nistQuantumSecurityLevel, oid, hybrid.
    """
    i: dict = {}
    m = None

    def kem(param, family="ML-KEM", hybrid=""):
        i.update(primitive="kem", parameterSetIdentifier=param)
        if family:
            i["family"] = family
        if param in _ML_KEM:
            i["nistQuantumSecurityLevel"], oid = _ML_KEM[param]
            if not hybrid:
                i["oid"] = oid
        if hybrid:
            i["hybrid"] = hybrid

    if name == "X25519MLKEM768":
        kem("768", hybrid="X25519 + ML-KEM-768")
    elif name == "SecP256r1MLKEM768":
        kem("768", hybrid="P-256 + ML-KEM-768")
    elif name == "SecP384r1MLKEM1024":
        kem("1024", hybrid="P-384 + ML-KEM-1024")
    elif name.startswith("mlkem768x25519"):
        kem("768", hybrid="X25519 + ML-KEM-768 (SSH)")
    elif name.startswith("sntrup761x25519"):
        kem("sntrup761", family="", hybrid="X25519 + Streamlined NTRU Prime 761 (SSH)")
    elif "Kyber768" in name:
        kem("768", family="", hybrid="X25519 + Kyber768 draft (pre-standard)")
    elif (m := re.match(r"^ML-KEM-(\d+)$", name)):
        kem(m.group(1))
    elif re.search(r"ml-?kem", name, re.I):
        # A post-quantum group newer than the names above: an ML-KEM key exchange, parameters unknown.
        i.update(primitive="kem", family="ML-KEM")
    elif (m := re.match(r"^ML-DSA-(\d+)$", name)) or name == "ML-DSA":
        i.update(primitive="signature", family="ML-DSA")
        if m:
            i["parameterSetIdentifier"] = m.group(1)
            if m.group(1) in _ML_DSA:
                i["nistQuantumSecurityLevel"], i["oid"] = _ML_DSA[m.group(1)]
    elif name.startswith("SLH-DSA"):
        i.update(primitive="signature", family="SLH-DSA")
        lvl = re.search(r"(128|192|256)", name)
        if lvl:
            i["parameterSetIdentifier"] = name[len("SLH-DSA-"):] or lvl.group(1)
            i["nistQuantumSecurityLevel"] = {"128": 1, "192": 3, "256": 5}[lvl.group(1)]
    elif name in ("X25519", "X448"):
        bits = 128 if name == "X25519" else 224
        curve = "Curve25519" if name == "X25519" else "Curve448"
        i.update(primitive="key-agree", family="ECDH", curve=curve, ellipticCurve=f"other/{curve}",
                 classicalSecurityLevel=bits, nistQuantumSecurityLevel=0,
                 oid="1.3.101.110" if name == "X25519" else "1.3.101.111")
    elif name in _CURVES:
        ec, oid, bits = _CURVES[name]
        i.update(primitive="key-agree", family="ECDH", curve=name, ellipticCurve=ec, oid=oid,
                 classicalSecurityLevel=bits, nistQuantumSecurityLevel=0)
    elif (m := re.match(r"^ECDSA (.+)$", name)) and m.group(1) in _CURVES:
        ec, oid, bits = _CURVES[m.group(1)]
        i.update(primitive="signature", family="ECDSA", curve=m.group(1), ellipticCurve=ec, oid=oid,
                 classicalSecurityLevel=bits, nistQuantumSecurityLevel=0)
    elif name in ("Ed25519", "Ed448"):
        i.update(primitive="signature", family="EdDSA", curve=name, ellipticCurve=f"other/{name}",
                 classicalSecurityLevel=128 if name == "Ed25519" else 224, nistQuantumSecurityLevel=0,
                 oid="1.3.101.112" if name == "Ed25519" else "1.3.101.113")
    elif (m := re.match(r"^(RSA|ECDSA) with (SHA-\d+|MD5)$", name)):
        fam = "RSASSA-PKCS1" if m.group(1) == "RSA" else "ECDSA"
        i.update(primitive="signature", family=fam, nistQuantumSecurityLevel=0)
        oid = _SIG_HASH_OID.get((m.group(1), m.group(2))) or (
            "1.2.840.113549.1.1.4" if m.group(2) == "MD5" else None)
        if oid:
            i["oid"] = oid
    elif name == "RSA-PSS":
        i.update(primitive="signature", family="RSASSA-PSS", nistQuantumSecurityLevel=0,
                 oid="1.2.840.113549.1.1.10")
    elif (m := re.match(r"^RSA key transport \((\d+)\)$", name)):
        bits = int(m.group(1))
        i.update(primitive="pke", family="RSAES-PKCS1", parameterSetIdentifier=str(bits),
                 nistQuantumSecurityLevel=0, oid="1.2.840.113549.1.1.1")
        if bits in _IFC_BITS:
            i["classicalSecurityLevel"] = _IFC_BITS[bits]
    elif (m := re.match(r"^RSA(?:-(\d+))?$", name)):
        encrypt = usage.upper() in ("ENCRYPT_DECRYPT", "ENCRYPT")
        i.update(primitive="pke" if encrypt else "signature",
                 family="RSAES-OAEP" if encrypt else "RSASSA-PKCS1",
                 nistQuantumSecurityLevel=0, oid="1.2.840.113549.1.1.1")
        if m.group(1):
            bits = int(m.group(1))
            i["parameterSetIdentifier"] = str(bits)
            if bits in _IFC_BITS:
                i["classicalSecurityLevel"] = _IFC_BITS[bits]
    elif (m := re.match(r"^DH-(\d+)$", name)) or name == "DH-GEX":
        i.update(primitive="key-agree", family="FFDH", nistQuantumSecurityLevel=0)
        if m:
            bits = int(m.group(1))
            i["parameterSetIdentifier"] = str(bits)
            if bits in _IFC_BITS:
                i["classicalSecurityLevel"] = _IFC_BITS[bits]
    elif name.startswith("ECDSA"):
        i.update(primitive="signature", family="ECDSA", nistQuantumSecurityLevel=0)
    elif name == "DSA":
        i.update(primitive="signature", family="DSA", nistQuantumSecurityLevel=0)
    elif (m := re.match(r"^AES-(\d+)$", name)):
        bits = int(m.group(1))
        i.update(primitive="block-cipher", family="AES", parameterSetIdentifier=str(bits),
                 classicalSecurityLevel=bits)
        lvl = {128: 1, 192: 3, 256: 5}.get(bits)
        if lvl:
            i["nistQuantumSecurityLevel"] = lvl
    elif (m := re.match(r"^HMAC-SHA-(\d+)$", name)):
        i.update(primitive="mac", family="HMAC", parameterSetIdentifier=f"SHA-{m.group(1)}")
    elif name == "SM2":
        i.update(primitive="signature", family="SM2", nistQuantumSecurityLevel=0)
    else:
        i["primitive"] = "unknown"
    if i.get("primitive") in _FUNCS:
        i["cryptoFunctions"] = _FUNCS[i["primitive"]]
    return i


# ----------------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------------

def _slug(s) -> str:
    return re.sub(r"[^A-Za-z0-9._:@-]+", "_", str(s)).strip("_")


def _where(f) -> str:
    """Where F was seen: host:port, with the site name sent to reach it when not its own."""
    return with_site(endpoint(f.asset, f.port), (f.attrs or {}).get("site_name"))


def _exposure(findings):
    """Who can see the endpoint: public, internal or unknown (exposure.py), from its findings."""
    return exposure_worst((f.attrs or {}).get("exposure", "unknown") for f in findings)


def _pq_key_exchange(findings):
    """merge.pq_key_exchange, the rule assets.csv uses, with no answer written as no."""
    return pq_key_exchange(findings) or "no"


def _worst(findings):
    ranked = sorted(findings, key=lambda f: RISK_ORDER.index(f.risk) if f.risk in RISK_ORDER else 99)
    return ranked[0] if ranked else None


def _props(**kv):
    return [{"name": f"pqcinv:{k.replace('_', '-')}", "value": str(v)} for k, v in kv.items()
            if v not in (None, "", [])]


_DATE_FORMATS = ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
                 "%Y-%m-%d %H:%M", "%Y-%m-%d", "%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%S.%f%z")


def rfc3339(value):
    """Tools write dates many ways. CycloneDX needs RFC 3339. Assume UTC when no zone is given."""
    if not value:
        return None
    s = str(value).strip().replace("+00:00", "Z")
    for fmt in _DATE_FORMATS:
        try:
            d = dt.datetime.strptime(s.replace("Z", "+0000") if "%z" in fmt else s, fmt)
        except ValueError:
            continue
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return None


def _proto_props(name, spec="1.6"):
    if name.startswith("IKEv"):
        return "ike", name[4:]
    if name == "QUIC":
        return ("quic" if spec != "1.6" else "other"), "1"
    if name.startswith("SSH"):
        return "ssh", {"SSH-2": "2.0", "SSH-1": "1.0"}.get(name, name)
    if name.startswith("TLS "):
        return "tls", name[4:]
    return "tls", name                     # SSLv2, SSLv3


# ----------------------------------------------------------------------------------------------
# The export
# ----------------------------------------------------------------------------------------------

class _Builder:
    def __init__(self, spec):
        if spec not in SUPPORTED_SPECS:
            raise ValueError(f"CycloneDX spec must be one of {SUPPORTED_SPECS}")
        self.spec = spec
        self.components = {}     # bom-ref -> component
        self.services = {}       # bom-ref -> service
        self.deps = {}           # bom-ref -> set of bom-refs
        self.alg_findings = {}   # algorithm bom-ref -> findings that use it

    # -- algorithms ------------------------------------------------------------------------
    def algorithm(self, name, f=None, usage=""):
        ref = f"crypto/algorithm/{_slug(name)}"
        if ref not in self.components:
            info = algorithm_info(name, usage)
            ap = {"primitive": info["primitive"]}
            for k in ("parameterSetIdentifier", "curve", "classicalSecurityLevel",
                      "nistQuantumSecurityLevel", "cryptoFunctions"):
                if k in info:
                    ap[k] = info[k]
            if self.spec == "1.7":
                if info.get("family"):
                    ap["algorithmFamily"] = info["family"]
                if info.get("ellipticCurve"):
                    ap["ellipticCurve"] = info["ellipticCurve"]
            cp = {"assetType": "algorithm", "algorithmProperties": ap}
            if info.get("oid"):
                cp["oid"] = info["oid"]
            comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp,
                    "evidence": {"occurrences": []}}
            if info.get("hybrid"):
                comp["description"] = f"Hybrid key exchange: {info['hybrid']}"
            self.components[ref] = comp
            self.deps.setdefault(ref, set())
            self.alg_findings[ref] = []
        if f is not None:
            self.alg_findings[ref].append(f)
            occ = self.components[ref]["evidence"]["occurrences"]
            loc = {"location": _where(f),
                   "additionalContext": f"{f.category} on {f.service or 'n/a'}, seen by "
                                        f"{', '.join(f.sources or [f.source])} ({f.observed})"}
            if loc not in occ:
                occ.append(loc)
        return ref

    # -- keys ----------------------------------------------------------------------------------
    def key(self, f, kind, ref_hint):
        alg_ref = self.algorithm(f.algorithm, f, f.attrs.get("key_usage", ""))
        ref = f"crypto/key/{_slug(ref_hint)}"
        if ref not in self.components:
            rp = {"type": kind, "algorithmRef": alg_ref}
            if f.attrs.get("key_id"):
                rp["id"] = str(f.attrs["key_id"])
            bits = f.attrs.get("key_bits") or _bits_from_name(f.algorithm)
            if bits:
                rp["size"] = int(bits)
            state = {"Enabled": "active", "Disabled": "suspended"}.get(f.attrs.get("state", ""))
            if state:
                rp["state"] = state
            self.components[ref] = {
                "type": "cryptographic-asset", "bom-ref": ref,
                "name": f"{f.algorithm} {kind} ({_where(f)})",
                "cryptoProperties": {"assetType": "related-crypto-material",
                                     "relatedCryptoMaterialProperties": rp},
                "properties": _props(risk=f.risk, reason=f.reason, asset=_where(f),
                                     sources=", ".join(f.sources or [f.source])),
            }
            self.deps.setdefault(ref, set()).add(alg_ref)
        return ref

    # -- certificates --------------------------------------------------------------------------
    def certificate(self, key_f, sig_f):
        """A certificate component for the certificate finding KEY_F, its signature algorithm from SIG_F
        (the endpoint's certificate signature finding) or else from KEY_F's attrs. A certificate in a
        server's chain (role intermediate or root) is one component per fingerprint, whichever endpoints
        send it, each such endpoint an occurrence."""
        a = key_f.attrs
        fp = str(a.get("fingerprint_sha256") or "").lower()
        chain = a.get("role") in ("intermediate", "root") and bool(fp)
        if chain:
            ref = f"crypto/certificate/{_slug(fp)}"
        else:
            ref = f"crypto/certificate/{_slug(_where(key_f))}/{_slug(a.get('subject') or key_f.algorithm)}"
        if ref in self.components:
            if chain:
                self._occurrence(self.components[ref], key_f)
            return ref
        if chain:
            key_ref = self.key(key_f, "public-key", f"certificate/{fp}")
            self.components[key_ref]["name"] = f"{key_f.algorithm} public-key ({a.get('subject') or fp})"
            self.components[key_ref]["properties"] = _props(risk=key_f.risk, reason=key_f.reason)
        else:
            key_ref = self.key(key_f, "public-key", f"{_where(key_f)}/certificate/{a.get('subject', '')}")
        cert = {"certificateFormat": "X.509", "subjectPublicKeyRef": key_ref}
        if a.get("subject"):
            cert["subjectName"] = a["subject"]
        if a.get("issuer") and a.get("issuer") != "--":
            cert["issuerName"] = a["issuer"]
        for src, dst in (("not_before", "notValidBefore"), ("not_after", "notValidAfter")):
            d = rfc3339(a.get(src))
            if d:
                cert[dst] = d
        deps = {key_ref}
        if sig_f is not None:
            sig_ref = self.algorithm(sig_f.algorithm, sig_f)
        elif a.get("signature"):
            sig_ref = self.algorithm(a["signature"])
        else:
            sig_ref = None
        if sig_ref:
            cert["signatureAlgorithmRef"] = sig_ref
            deps.add(sig_ref)
        if self.spec == "1.7":
            if a.get("serial"):
                cert["serialNumber"] = str(a["serial"])
            if re.fullmatch(r"[a-f0-9]{64}", fp):
                cert["fingerprint"] = {"alg": "SHA-256", "content": fp}
        worst = _worst([key_f] + ([sig_f] if sig_f else []))
        name = a.get("subject") or f"certificate at {_where(key_f)}"
        sources = ", ".join(sorted(set((key_f.sources or [key_f.source]) +
                                       ((sig_f.sources or [sig_f.source]) if sig_f else []))))
        if chain:
            props = _props(risk=worst.risk, reason=worst.reason, role=a["role"], sources=sources)
        else:
            props = _props(risk=worst.risk, reason=worst.reason, asset=_where(key_f), sources=sources)
        self.components[ref] = {
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cert},
            "properties": props,
        }
        if chain:
            self._occurrence(self.components[ref], key_f)
        self.deps.setdefault(ref, set()).update(deps)
        return ref

    @staticmethod
    def _occurrence(comp, f):
        """Record that the endpoint of F sends this chain certificate, and where in its chain."""
        occ = comp.setdefault("evidence", {}).setdefault("occurrences", [])
        loc = {"location": _where(f),
               "additionalContext": f"{f.attrs.get('role')} certificate {f.attrs.get('depth', '')} in the chain "
                                    f"sent on {f.service or 'n/a'}, seen by {', '.join(f.sources or [f.source])}"}
        if loc not in occ:
            occ.append(loc)

    # -- protocols -----------------------------------------------------------------------------
    def protocol(self, f, alg_refs):
        ptype, version = _proto_props(f.algorithm, self.spec)
        ref = f"crypto/protocol/{_slug(_where(f))}/{_slug(f.algorithm)}"
        refs = sorted(alg_refs)
        if version == "1.2":   # hybrid post-quantum groups need TLS 1.3
            refs = [r for r in refs
                    if self.components[r]["cryptoProperties"]["algorithmProperties"]["primitive"] != "kem"]
        pp = {"type": ptype, "version": version}
        if refs:
            pp["cryptoRefArray"] = refs
        self.components[ref] = {
            "type": "cryptographic-asset", "bom-ref": ref, "name": f"{f.algorithm} on {_where(f)}",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
            "properties": _props(risk=f.risk, reason=f.reason, asset=_where(f), observed=f.observed,
                                 sources=", ".join(f.sources or [f.source])),
        }
        self.deps.setdefault(ref, set()).update(refs)
        return ref

    # -- libraries -----------------------------------------------------------------------------
    def library(self, f):
        name, _, version = f.algorithm.partition(" ")
        ref = f"library/{_slug(f.asset)}/{_slug(f.algorithm)}"
        if ref not in self.components:
            comp = {"type": "library", "bom-ref": ref, "name": name,
                    "properties": _props(risk=f.risk, reason=f.reason, asset=f.asset,
                                         found_in=f.service, sources=", ".join(f.sources or [f.source]))}
            if version:
                comp["version"] = version
            self.components[ref] = comp
            self.deps.setdefault(ref, set())
        return ref

    # -- services ------------------------------------------------------------------------------
    def service(self, ref, name, endpoint=None, **props):
        if ref not in self.services:
            s = {"bom-ref": ref, "name": name}
            if endpoint:
                s["endpoints"] = [endpoint]
            p = _props(**props)
            if p:
                s["properties"] = p
            self.services[ref] = s
            self.deps.setdefault(ref, set())
        return ref

    # -- finish --------------------------------------------------------------------------------
    def finish(self):
        for ref, fs in self.alg_findings.items():
            w = _worst(fs)
            if w is not None:
                a = next((f.attrs for f in fs if (f.attrs or {}).get("expiry_source")), {})
                self.components[ref]["properties"] = _props(
                    risk=w.risk, reason=w.reason, deprecated_from=a.get("deprecated_from"),
                    disallowed_from=a.get("disallowed_from"), expiry_source=a.get("expiry_source"))
            if not self.components[ref]["evidence"]["occurrences"]:
                del self.components[ref]["evidence"]
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": self.spec,
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tools": {"components": [{"type": "application", "name": "pqc-crypto-inventory",
                                          "version": __version__}]},
                "properties": _props(risk_levels=", ".join(RISK_ORDER)),
            },
            "components": sorted(self.components.values(), key=lambda c: c["bom-ref"]),
        }
        if self.services:
            bom["services"] = sorted(self.services.values(), key=lambda s: s["bom-ref"])
        bom["dependencies"] = [{"ref": r, "dependsOn": sorted(d)} if d else {"ref": r}
                               for r, d in sorted(self.deps.items())]
        return bom


def _bits_from_name(name):
    m = re.search(r"(?:RSA-|AES-|DH-)(\d{3,5})$", name or "")
    if m:
        return int(m.group(1))
    m = re.search(r"P-(256|384|521)$|secp256k1", name or "")
    if m:
        return int(m.group(1)) if m.group(1) else 256
    return {"Ed25519": 256, "X25519": 256, "Ed448": 456, "X448": 448}.get(name)


# Other endpoints that get a service entry: our service tag -> a readable label.
_OTHER_SERVICES = {
    "dns": "DNS (DNSSEC and HTTPS records)", "email": "email signing (DKIM)", "saml": "SAML identity provider",
    "ike": "IPsec VPN (IKE)", "ipsec": "IPsec VPN settings", "wireguard": "WireGuard VPN", "quic": "QUIC (HTTP/3)",
    "ec2": "EC2 key pair", "rds": "RDS database", "private-ca": "AWS Private CA",
}


def to_cbom(findings, spec="1.6"):
    b = _Builder(spec)
    by_endpoint = {}
    for f in findings:
        # The CDN-to-origin setting (service cloudfront-origin) is left out: it is the minimum protocol a
        # CDN, as a client, may use to reach an origin, not a protocol seen on an endpoint, and "HTTP
        # only" is no cryptographic protocol. A CycloneDX protocol asset would put it on the wrong
        # endpoint. It is in inventory.csv and the report.
        if f.service in ("cloudfront-origin", "cloudflare-origin"):
            continue
        by_endpoint.setdefault((f.asset, f.port, (f.attrs or {}).get("site_name", "")), []).append(f)

    for (asset, port, site), fs in by_endpoint.items():
        if all(f.category in ("check", "compatibility") for f in fs):
            continue    # a check with no answer (nothing listening, name not found), or only a
            #             compatibility problem: no crypto seen to record
        where = with_site(endpoint(asset, port), site)    # a site's name at a CDN's origin is its own service
        children = set()
        alg_refs = set()

        # Algorithms negotiated or offered on this endpoint
        for f in fs:
            if f.category == "key_exchange":
                alg_refs.add(b.algorithm(f.algorithm, f))

        # Certificates: pair each certificate key with the certificate signature on the same endpoint
        # A certificate in the chain the server sends (role intermediate or root) has its own signature
        # algorithm, in its attrs; it is linked from the service, not from the protocol.
        sigs = [f for f in fs if f.category == "signature" and f.attrs.get("role") == "cert_signature"]
        for f in fs:
            if f.category == "certificate" and f.attrs.get("role") in ("intermediate", "root"):
                children.add(b.certificate(f, None))
            elif f.category == "certificate":
                cref = b.certificate(f, sigs[0] if len(sigs) == 1 else None)
                children.add(cref)
                if sigs and len(sigs) == 1:
                    alg_refs.add(b.components[cref]["cryptoProperties"]["certificateProperties"]
                                 ["signatureAlgorithmRef"])
        if len(sigs) > 1:      # several certificates, pairing unknown: still record the algorithms
            for s in sigs:
                alg_refs.add(b.algorithm(s.algorithm, s))

        # Keys: SSH host keys, SSO signing keys, KMS keys
        for f in fs:
            role = f.attrs.get("role")
            if f.category == "signature" and role in ("host_key", "sso_key", "user_key", "signing_key",
                                                      "deploy_key", "dnssec_key", "dkim_key"):
                kref = b.key(f, "public-key", f"{where}/{role}/{f.algorithm}/{f.attrs.get('key_id', '')}")
                children.add(kref)
                alg_refs.add(b.components[kref]["cryptoProperties"]["relatedCryptoMaterialProperties"]
                             ["algorithmRef"])
            elif f.category == "key":
                kind = ("secret-key" if re.match(r"^(AES|HMAC)", f.algorithm)
                        else "public-key" if role == "gpg_key" else "key")
                children.add(b.key(f, kind, where if f.attrs.get("key_id", "") in where
                                   else f"{where}/{f.attrs.get('key_id', '')}"))
            elif f.category == "signature" and role is None:
                alg_refs.add(b.algorithm(f.algorithm, f))   # e.g. algorithms reported by a vendor

        # Protocol versions on this endpoint, linked to everything seen there
        for f in fs:
            if f.category == "protocol":
                children.add(b.protocol(f, alg_refs))

        # Libraries on servers and in images
        for f in fs:
            if f.category == "library" and "process uses" not in f.algorithm:
                children.add(b.library(f))

        # The service that ties it together
        svc = next((f.service for f in fs if f.service), "")
        worst = _worst(fs)
        edge = next((f.attrs["cdn"] for f in fs if (f.attrs or {}).get("cdn")), "")   # answered by a CDN edge
        if port is not None and svc in ("tls", "ssh"):
            sref = b.service(f"service/{_slug(where)}", where, f"{svc}://{endpoint(asset, port)}",
                             service=svc, pq_key_exchange=_pq_key_exchange(fs),
                             worst_risk=worst.risk if worst else "", cdn=edge, site_name=site,
                             exposure=_exposure(fs))
            b.deps[sref].update(children)
        elif any(f.category == "policy" for f in fs):
            pol = [f for f in fs if f.category == "policy"]
            sref = b.service(f"service/lb/{_slug(where)}", where, None, service=svc,
                             tls_policy=", ".join(f.algorithm for f in pol), worst_risk=worst.risk,
                             reason=worst.reason, cdn=edge)
            b.deps[sref].update(children)
        elif svc == "sso":
            sref = b.service(f"service/sso/{_slug(asset)}", asset,
                             asset if re.match(r"^https?://", asset) else None,
                             service="sso", worst_risk=worst.risk if worst else "")
            b.deps[sref].update(children)
        elif svc in _OTHER_SERVICES:
            sref = b.service(f"service/{svc}/{_slug(where)}", where, None, service=_OTHER_SERVICES[svc],
                             worst_risk=worst.risk if worst else "",
                             pq_key_exchange=_pq_key_exchange(fs))
            b.deps[sref].update(children | alg_refs)
        elif svc == "vendor":
            v = next((f for f in fs if f.category == "vendor"), None)
            sref = b.service(f"service/vendor/{_slug(asset)}", asset, None, service="vendor",
                             post_quantum=v.algorithm if v else "", worst_risk=worst.risk if worst else "",
                             answer=v.detail if v else "")
            b.deps[sref].update(children)

    return b.finish()


def write_cbom(findings, path, spec="1.6"):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_cbom(findings, spec), f, indent=2)
