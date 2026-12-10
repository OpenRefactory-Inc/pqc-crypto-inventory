"""Who can see a finding: anyone on the internet (public), only someone inside (internal), or unknown.

Key exchange anyone can record today can be decrypted once a quantum computer breaks it, so public
findings come first. The answer is taken from how a finding was found, never guessed:

- public: a public source (public DNS, OpenID Connect keys, SAML metadata); a CDN's edge (attrs cdn)
  or the settings of one (CloudFront, API Gateway, Cloudflare's edge); a website name step 2 scanned
  that resolved only to public addresses, and those addresses.
- internal: a private address, or a name that resolved only to private ones; what the host,
  container and people's-key collectors found; other cloud settings.
- unknown: anything else, such as a public address no public name points to: a scan from inside
  SCAN_RANGES can't tell whether the internet reaches it.
"""
from __future__ import annotations

import ipaddress

from .normalize import host

PUBLIC_SOURCES = {"dns", "jwks", "saml"}
INTERNAL_SOURCES = {"host-crypto", "credentials", "syft", "aws", "cloudflare"}
# Settings, read through a cloud API, of an edge anyone reaches.
PUBLIC_EDGE_SERVICES = {"cloudfront", "apigateway", "cloudflare"}
NETWORK_SOURCES = {"nmap", "testssl", "openssl", "ssh-audit", "udp-check", "zeek", "trust-store"}


def _ip(text):
    try:
        return ipaddress.ip_address(host(text).split("%")[0])
    except ValueError:
        return None


def _of_addresses(addrs):
    ips = [ip for ip in map(_ip, addrs) if ip]
    if ips and all(ip.is_global for ip in ips):
        return "public"
    if ips and not any(ip.is_global for ip in ips):
        return "internal"
    return "unknown"


def _of_host(asset, names):
    ip = _ip(asset)
    if ip is not None:
        if not ip.is_global:
            return "internal"
        # A public address is public when a name that resolved only to public addresses points to it.
        named = [n for n in names.values() if ip in {_ip(a) for a in n.get("addresses") or []}]
        return "public" if any(_of_addresses(n["addresses"]) == "public" for n in named) else "unknown"
    n = names.get(host(asset))
    return _of_addresses(n.get("addresses") or []) if n else "unknown"


def of(f, names):
    """public, internal or unknown for the finding F. NAMES is merge.split_names' {name: {"addresses"}}."""
    sources = set(f.sources or [f.source])
    if sources & PUBLIC_SOURCES or (f.attrs or {}).get("cdn") and f.service in ("tls", "quic"):
        return "public"
    if f.service in PUBLIC_EDGE_SERVICES and sources & {"aws", "cloudflare"}:
        return "public"
    if sources & NETWORK_SOURCES:
        return _of_host(f.asset, names)
    if sources & INTERNAL_SOURCES:
        return "internal"
    return "unknown"


def mark(findings, names):
    """Set attrs exposure on every finding."""
    names = {host(k): v for k, v in (names or {}).items()}
    for f in findings:
        f.attrs = dict(f.attrs or {}, exposure=of(f, names))
    return findings


def worst(values):
    """An endpoint's exposure from its findings': public if any is, internal if all are, else unknown."""
    values = set(values)
    return "public" if "public" in values else "internal" if values == {"internal"} else "unknown"
