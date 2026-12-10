"""Give every finding a risk level and a one-line reason.

Risk levels, most urgent first:

  weak-now            Broken or deprecated today, quantum or not. Fix first.
  ec256               Key exchange on a 256-bit elliptic curve (P-256, X25519). Not quantum-safe,
                      and traffic recorded today could be read later. Under suspicion since December 2026.
  ec256-sig           A signature, certificate or stored key on a 256-bit curve (P-256, Ed25519).
                      Not quantum-safe, but recorded traffic isn't at risk from it. Plan the change.
  quantum-vulnerable  Fine against today's attackers, broken by a future quantum computer.
  review              Not enough information to decide. A person should look.
  pq-ready            Post-quantum or hybrid post-quantum. This is the goal.
  ok                  Not affected (symmetric crypto, modern protocol versions).

The rules live in this one file so they can be updated as guidance changes.
"""
from __future__ import annotations

import re

RISK_ORDER = ["weak-now", "ec256", "ec256-sig", "quantum-vulnerable", "review", "pq-ready", "ok"]

_PQ = re.compile(r"MLKEM|ML-KEM|ML-DSA|SLH-DSA|sntrup761|mlkem|\bLMS\b|\bXMSS\b", re.I)


def is_post_quantum(name: str) -> bool:
    """Whether NAME is a post-quantum or hybrid post-quantum algorithm by its name alone."""
    return bool(_PQ.search(name or ""))


_EC256 = re.compile(r"^(ECDSA )?(P-256|X25519|Ed25519|secp256k1|brainpoolP256r1)$")
_QV_EC = re.compile(r"^(ECDSA )?(P-384|P-521|X448|Ed448|brainpoolP384r1|brainpoolP512r1)$")


def _version_tuple(text: str):
    m = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def _bits(text: str):
    """Key size from names like RSA-2048, DH-3072 or 'RSA key transport (2048)'. Not from SHA-256."""
    m = re.search(r"(?:RSA-|DH-|\()(\d{3,5})", text or "")
    return int(m.group(1)) if m else None


def classify_one(f, nss: bool = False) -> tuple[str, str]:
    """nss=True adds the CNSA notes that only bind US national security systems."""
    a = f.algorithm
    cat = f.category

    if a.startswith("unknown") and cat == "protocol" and f.service == "cloudfront-origin":
        who = (f.attrs or {}).get("cdn") or "The CDN"
        return "review", (f"{who} connects to your server over HTTPS, but the TLS versions it allows were not "
                          "recorded (no OriginSslProtocols). Check the origin's SSL protocols setting.")
    if a.startswith("unknown") and cat == "protocol" and f.service == "cloudflare-origin":
        return "review", ("Cloudflare's SSL mode for this zone was not recorded, so how it connects to your server "
                          "is unknown. Check the zone's SSL/TLS encryption mode.")

    if a.startswith("unknown"):
        return "review", "Unrecognized algorithm name. Check the raw detail."

    if cat == "check":
        why = (f.attrs or {}).get("pq_detail", "")
        return "review", ("Couldn't tell whether this server supports post-quantum key exchange"
                          + (f": {why}" if why else "") + ". Check it again.")

    if cat == "compatibility" and (f.attrs or {}).get("chain_incomplete"):
        return "review", ("Server does not send its intermediate certificate; some clients will fail to "
                          "connect. Configure the server to send the full chain.")

    if cat == "compatibility":
        return "weak-now", ("Browsers that offer post-quantum key exchange (current Chrome, Firefox and Edge) "
                            "may fail to connect: this server drops or resets connections that offer it, "
                            "usually because of an old load balancer, firewall or TLS library.")

    # Vendor answers are classified by what they say.
    if cat == "vendor":
        low = a.lower()
        if low.startswith("post-quantum: yes"):
            return "pq-ready", "Vendor reports post-quantum support today."
        if low.startswith("post-quantum: planned"):
            return "quantum-vulnerable", "Vendor plans post-quantum support. Track the date."
        if low.startswith("post-quantum: no"):
            return "quantum-vulnerable", "Vendor has no post-quantum support or plan."
        return "review", "Vendor answer is missing or unclear. Follow up."

    # Post-quantum anything wins first, so hybrids like SecP256r1MLKEM768 are not flagged as P-256.
    if _PQ.search(a):
        if "sntrup761" in a:
            return "pq-ready", "Hybrid post-quantum, but not a NIST standard. Prefer ML-KEM when available."
        if "draft" in a.lower():
            return "review", "Pre-standard Kyber draft. Move to the final ML-KEM group."
        return "pq-ready", "Post-quantum or hybrid post-quantum."

    if cat == "protocol" and f.service == "cloudflare-origin":
        if a == "HTTPS, origin certificate not checked":
            return "review", ("Cloudflare connects to your server over HTTPS but doesn't check its certificate "
                              "(SSL mode Full), so anyone on the path to your server can pose as it. Use Full "
                              "(strict).")
        if a == "HTTPS, origin certificate checked":
            return "ok", ("Cloudflare connects to your server over HTTPS and checks its certificate. It offers "
                          "post-quantum key exchange to origins by default; step 2's check of the origin says "
                          "whether your server accepts it.")

    if cat == "protocol" and f.service in ("cloudfront-origin", "cloudflare-origin"):
        # How the CDN connects to the origin server behind it: a setting, not what a server accepts.
        who = (f.attrs or {}).get("cdn") or "The CDN"
        if a == "HTTP only":
            return "weak-now", (f"{who} connects to your server over plain HTTP, so that connection is "
                                "unencrypted. Use HTTPS only to the origin.")
        if a == "HTTP when visitors use HTTP":
            return "weak-now", (f"{who} uses HTTP to the origin when visitors use HTTP (origin protocol policy "
                                "match-viewer, and visitors may use HTTP), so that connection can be unencrypted. "
                                "Use HTTPS only to the origin, or redirect visitors to HTTPS.")
        if a in ("SSLv3", "TLS 1.0", "TLS 1.1"):
            return "weak-now", (f"{who} may connect to your server with {a}, which is deprecated. Allow only "
                                "TLS 1.2 to the origin.")
        attrs = f.attrs or {}
        if attrs.get("origin_protocol_policy") == "match-viewer" and attrs.get("viewer_policy_known") == "no":
            return "review", (f"{who} uses HTTP to the origin when visitors use HTTP (match-viewer), and the "
                              "distribution's viewer protocol policy was not recorded. Run step 6 again, or "
                              "check that visitors are redirected to HTTPS.")
        if a == "TLS 1.2":
            return "ok", (f"{who} connects to your server with TLS 1.2. Fine today, but hybrid post-quantum key "
                          "exchange needs TLS 1.3.")

    if cat == "protocol":
        if a in ("SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "SSH-1"):
            if f.observed == "configured":
                return "weak-now", (f"{a} is deprecated, and a config file turns it on. Turn it off. Another "
                                    "setting may override this one; Step 2's scan shows what servers accept.")
            return "weak-now", f"{a} is deprecated. Turn it off."
        if a == "IKEv1":
            return "weak-now", "IKEv1 is deprecated (RFC 9395). Move the VPN to IKEv2."
        if a == "QUIC":
            return "ok", "QUIC uses TLS 1.3 key exchange. Step 2 checks the groups over TCP; they usually match."
        if a == "TLS 1.2":
            return "ok", "Fine today, but hybrid post-quantum key exchange needs TLS 1.3."
        return "ok", "Current protocol version."

    if cat == "library":
        return _classify_library(f)

    if cat == "policy" and f.service == "cloudflare":
        attrs = f.attrs or {}
        if attrs.get("min_tls") in ("TLS 1.0", "TLS 1.1"):
            return "weak-now", (f"Cloudflare's edge accepts {attrs['min_tls']} for this site, which is deprecated. "
                                "Set the minimum TLS version to 1.2.")
        if attrs.get("tls_1_3") == "off":
            return "quantum-vulnerable", ("TLS 1.3 is off at Cloudflare's edge for this site, so visitors can't "
                                          "use post-quantum key exchange, which needs it. Turn TLS 1.3 on.")
        return "review", ("This setting only sets the TLS versions. Check the hostname with Step 2 to see "
                          "whether post-quantum key exchange is offered.")

    if cat == "policy":
        if re.search(r"PQ|post.?quantum", a, re.I):
            return "pq-ready", "Managed policy with post-quantum key exchange."
        if re.search(r"2016|TLS-1-0|TLS10|-1-0-|2015|TLS_1_0|^TLSv1$|SSLv3", a):
            return "weak-now", "Managed policy that likely still allows TLS 1.0. Check and replace."
        if f.service in ("cloudfront", "apigateway"):
            return "review", ("This setting only sets the minimum TLS version. Check the hostname with "
                              "Step 2 to see whether post-quantum key exchange is offered.")
        return "quantum-vulnerable", "Managed policy without post-quantum key exchange."

    if a == "X25519 + PSK":
        return "review", ("WireGuard with a pre-shared key on every peer. The key protects recorded traffic "
                          "from a future quantum computer if it was shared securely. Check how it was shared.")

    # Weak today
    if re.search(r"SHA-1|MD5", a):
        return "weak-now", "Uses SHA-1 or MD5 for signatures."
    if a == "DSA":
        return "weak-now", "DSA is deprecated."
    if a.startswith(("DH-", "RSA")):
        bits = _bits(a)
        if a == "DH-GEX":
            return "quantum-vulnerable", "Diffie-Hellman group exchange. Not quantum-safe."
        if bits and bits < 2048:
            return "weak-now", f"{bits}-bit key is too small today."
        if "key transport" in a:
            return "quantum-vulnerable", "RSA key transport: no forward secrecy, not quantum-safe."
        if nss and a.startswith("RSA") and bits and bits < 3072:
            return "quantum-vulnerable", "Not quantum-safe, and below the CNSA 1.0 minimum of 3072 bits."
        return "quantum-vulnerable", "Not quantum-safe."

    if re.match(r"^(ECDSA )?P-(192|224)$", a):
        return "weak-now", "Curve too small for today's security levels."

    # 256-bit curves: key exchange is urgent (traffic recorded now can be read later); signatures and
    # stored keys are not exposed that way, so they get their own, lower level.
    if _EC256.match(a):
        usage = str((f.attrs or {}).get("key_usage", "")).upper()
        # X25519 only ever does key agreement, e.g. a GPG encryption subkey: files encrypted to it can be
        # recorded now and read later, just like traffic.
        agreement = a == "X25519" or "AGREE" in usage or "ENCRYPT" in usage
        if cat == "key_exchange" or agreement:
            return "ec256", ("256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today "
                             "could be read later. Under suspicion since Dec 2026.")
        return "ec256-sig", ("256-bit elliptic curve signature or key. Not quantum-safe and under suspicion "
                             "since Dec 2026, but recorded traffic isn't at risk from it. Plan the change.")

    # Other classical public key
    if _QV_EC.match(a) or a.startswith(("ECDSA", "RSA")):
        if nss and _QV_EC.match(a):
            return "quantum-vulnerable", "Not quantum-safe. Acceptable as a bridge (CNSA 1.0)."
        return "quantum-vulnerable", "Not quantum-safe."

    # Symmetric and hashes
    if re.match(r"^(AES|HMAC|ChaCha20)", a):
        if a == "AES-128" and nss:
            return "ok", "Fine for most uses. National security systems need AES-256."
        return "ok", "Symmetric crypto. Not directly affected."

    return "review", "No rule matched. A person should look."


def _classify_library(f):
    risk, reason = _library_rule(f)
    if f.source == "syft" and risk == "review":
        return "review", "Installed in the container image. Check whether the app actually uses it."
    if (f.attrs or {}).get("loaded") is False and risk != "weak-now":
        return "ok", ("Installed, but no running program had it loaded when the server was checked. "
                      "Recheck if that changes. " + f"(Otherwise: {reason})")
    return risk, reason


def _library_rule(f):
    a = f.algorithm
    low = a.lower()
    if "process uses" in low:
        return "review", "A running program loads this crypto library. Check its settings."
    v = _version_tuple(a)
    if low.startswith("openssl") and v:
        if v < (3, 0):
            return "weak-now", "OpenSSL before 3.0 is out of support."
        if v < (3, 5):
            return "quantum-vulnerable", "No built-in ML-KEM or ML-DSA. Upgrade to OpenSSL 3.5 or newer."
        return "pq-ready", "OpenSSL 3.5+ includes ML-KEM and ML-DSA."
    if low.startswith(("java", "jdk", "openjdk")) and v:
        major = v[0] if v[0] > 1 else v[1]          # handles "1.8.0" style
        if major < 24:
            return "quantum-vulnerable", "JDK before 24 has no built-in ML-KEM or ML-DSA."
        return "pq-ready", "JDK 24+ includes ML-KEM and ML-DSA."
    if low.startswith("go ") and v:
        if v < (1, 23):
            return "quantum-vulnerable", "Go before 1.23 has no post-quantum key exchange in crypto/tls."
        if v < (1, 24):
            return "review", "Go 1.23 offers only the pre-standard Kyber draft. Go 1.24+ uses ML-KEM by default."
        return "pq-ready", "Go 1.24+ offers hybrid ML-KEM key exchange by default in crypto/tls."
    if low.startswith("rustls ") and v:
        if v < (0, 23, 27):
            return "quantum-vulnerable", "rustls before 0.23.27 does not use post-quantum key exchange by default."
        if v < (0, 23, 48):
            return "pq-ready", ("rustls 0.23.27+ uses post-quantum key exchange by default, unless the project "
                                "turned off default features. 0.23.48+ always prefers it.")
        return "pq-ready", "rustls 0.23.48+ always prefers post-quantum key exchange."
    if re.match(r"^ring \d", low):
        return "quantum-vulnerable", "The ring crate has no post-quantum support. Move to a provider like aws-lc-rs."
    if low.startswith(("aws-lc-rs ", "aws-lc-sys ")):
        return "pq-ready", "AWS-LC supports ML-KEM."
    if low.startswith("openssh") and v:
        if v < (9, 0):
            return "quantum-vulnerable", "OpenSSH before 9.0 does not default to post-quantum key exchange."
        return "pq-ready", "OpenSSH 9.0+ supports hybrid post-quantum key exchange."
    return "review", "Crypto library found. Check whether this version supports post-quantum."


def classify(findings, nss: bool = False):
    for f in findings:
        f.risk, f.reason = classify_one(f, nss)
    return findings


FALLBACK_REASON = ("Classical fallback. Post-quantum key exchange is offered here too, and up-to-date software "
                   "picks it first; the fallback is for older software. Remove it once that is upgraded.")


def adjust_for_endpoints(findings):
    """Rate key exchange in the context of its endpoint, after merging.

    A server that offers hybrid post-quantum key exchange must still offer classical groups to older
    clients. Rating it by those fallbacks would flag a well-configured server as a problem. So when an
    endpoint offers post-quantum key exchange and nothing shows that a default connection is classical,
    its classical groups count as fallbacks. Two exceptions keep their rating: groups that are weak today,
    and groups seen in real traffic ("in_use"), because then real clients are using them.
    """
    by_ep = {}
    for f in findings:
        if f.category == "key_exchange":
            by_ep.setdefault((f.asset, f.port), []).append(f)
    for fs in by_ep.values():
        pq = any(f.risk == "pq-ready" for f in fs)
        default_classical = any((f.attrs or {}).get("default") and f.risk != "pq-ready" for f in fs)
        if not pq or default_classical:
            continue
        for f in fs:
            if f.risk in ("ec256", "quantum-vulnerable") and f.observed != "in_use":
                f.risk, f.reason = "ok", FALLBACK_REASON
                f.attrs = dict(f.attrs or {}, fallback=True)
    return findings
