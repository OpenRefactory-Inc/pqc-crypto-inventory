"""Pick the website names step 2 may scan.

Names come from DOMAINS and from the certificate log lookup (ct-hostnames-<domain>.txt). A name is
scanned only if it resolves and every address it resolves to, IPv4 and IPv6, is inside SCAN_RANGES:
a name that points elsewhere (SaaS, a CDN, third-party hosting) is outside the scan permission.
Such a name is pinned to the first of its addresses, in the resolver's order, where nmap found TLS
services, and becomes one target per TLS port found there: "name:port address" (IPv6 address
unbracketed). The scanners connect to that address and send the name as the site name, so a later
DNS answer pointing elsewhere can't take the scan outside SCAN_RANGES. Names outside, and names with
no TLS service found at any of their addresses, go to a review list with their addresses and the
reason, and are not scanned.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field

from .normalize import endpoint, split_target

_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
_NAME = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")

DOES_NOT_RESOLVE = "does not resolve"
OUTSIDE = "outside SCAN_RANGES"
PARTLY_OUTSIDE = "only some addresses inside SCAN_RANGES"
NO_TLS = "no TLS service found at its addresses"


def behind(cdn):
    """The review reason for a name outside SCAN_RANGES that is behind CDN."""
    return f"behind {cdn}"


def _is_address(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def clean_name(text):
    """The name in TEXT, lowercased, without a leading "*." or a trailing dot; "" if it is not a
    valid host name (an email address, an IP address, a wildcard inside the name, ...)."""
    name = text.strip().lower()
    if name.startswith("*."):
        name = name[2:]
    name = name.rstrip(".")
    if len(name) > 253 or not _NAME.match(name) or _is_address(name):
        return ""
    return name


def read_names(domains, files):
    """The names in DOMAINS (space-separated) and in FILES (one per line), cleaned, in first-seen
    order, without duplicates or invalid names."""
    raw = list((domains or "").split())
    for path in files:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw += f.read().splitlines()
    return list(dict.fromkeys(n for n in map(clean_name, raw) if n))


def parse_ranges(text):
    """SCAN_RANGES as networks. Supports CIDR blocks and single addresses, IPv4 and IPv6. Any other
    nmap form (10.0.0.1-20, host names) matches nothing and gets a warning. Returns
    (networks, warnings)."""
    nets, warnings = [], []
    for item in (text or "").split():
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            warnings.append(f"SCAN_RANGES entry '{item}' is not a CIDR block or a single address, so no "
                            "website name is matched against it.")
    return nets, warnings


def parse_found(lines):
    """The TLS services nmap found, from addr:port lines (IPv6 bracketed, as step 2's tls-targets.txt
    has them before names are added): {address: [ports, in first-seen order]}. Other lines, such as
    name:port, are skipped."""
    found = {}
    for line in lines:
        host, port = split_target(line)
        if port is None:
            continue
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            continue
        ports = found.setdefault(addr, [])
        if port not in ports:
            ports.append(port)
    return found


def resolve(name):
    """Every IPv4 and IPv6 address NAME resolves to, in the resolver's order without duplicates;
    [] if it does not resolve."""
    try:
        infos = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return list(dict.fromkeys(i[4][0].split("%")[0] for i in infos if i[0] in (socket.AF_INET, socket.AF_INET6)))


@dataclass
class Checked:
    targets: list = field(default_factory=list)   # "name:port address", one per TLS port at that address
    mapping: list = field(default_factory=list)   # (name, address, scanned ports), one per address of a
    #                                               scanned name; ports "443 8443" at the pinned address, else ""
    review: list = field(default_factory=list)    # (name, [addresses], reason)
    cdn: list = field(default_factory=list)       # (name, CDN, matched_by, [addresses]) for names behind a CDN


def check_names(names, networks, found, resolve=resolve, cdn_of=None):
    """Check NAMES against NETWORKS (from parse_ranges) and pin each one inside to an address in
    FOUND (from parse_found), as the module docstring says. CDN_OF (cdn.detector) recognizes the
    names outside SCAN_RANGES that are behind a CDN: their review reason is "behind <CDN>", and they
    are listed in .cdn."""
    out = Checked()
    for name in names:
        addrs = _addresses(name, resolve)
        shown = [str(a) for a in addrs]
        inside = [a for a in addrs if any(a.version == n.version and a in n for n in networks)]
        pinned = next((a for a in addrs if found.get(a)), None)
        if not addrs:
            out.review.append((name, shown, DOES_NOT_RESOLVE))
        elif len(inside) < len(addrs):
            found_cdn = cdn_of(name, shown) if cdn_of else None
            if found_cdn:
                out.cdn.append((name, found_cdn[0], found_cdn[1], shown))
                out.review.append((name, shown, behind(found_cdn[0])))
            else:
                out.review.append((name, shown, PARTLY_OUTSIDE if inside else OUTSIDE))
        elif pinned is None:
            out.review.append((name, shown, NO_TLS))
        else:
            ports = sorted(found[pinned])
            out.targets += [f"{name}:{p} {pinned}" for p in ports]
            out.mapping += [(name, str(a), " ".join(map(str, ports)) if a == pinned else "") for a in addrs]
    return out


def _addresses(name, resolve):
    addrs = []
    for a in resolve(name):
        try:
            addrs.append(ipaddress.ip_address(a))
        except ValueError:
            continue
    return list(dict.fromkeys(addrs))


@dataclass
class Origins:
    targets: list = field(default_factory=list)   # "origin:port address site": the site's name is sent
    mapping: list = field(default_factory=list)   # (origin name, address, scanned port or ""), as Checked.mapping
    rows: list = field(default_factory=list)      # (site, origin, port, "yes" or "no", reason not scanned)
    warnings: list = field(default_factory=list)


def check_origins(lines, networks, found, resolve=resolve):
    """CDN_ORIGINS lines, "site origin:port" (origin a name or an address, an IPv6 address in brackets;
    port 443 if left out): the origin servers behind CDN-fronted sites. An origin is scanned as its own
    target only inside SCAN_RANGES. An address origin is added when nmap found a TLS service on that
    port there. A name origin follows the rule for website names: every address it resolves to inside
    SCAN_RANGES, pinned to the first of them where nmap found a TLS service on that port. Either way
    the target is "origin:port address site": the scanners connect to the address and send the site's
    name, as the CDN does, so a server hosting several sites answers for this one. Every line gets a
    row saying whether it is scanned and, if not, why."""
    out = Origins()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        site = clean_name(parts[0]) if len(parts) == 2 else ""
        origin, port = split_target(parts[1]) if len(parts) == 2 else ("", None)
        if not site or not origin:
            out.warnings.append(f"CDN_ORIGINS line '{line}' is not 'site origin:port', so it is skipped.")
            continue
        port = port or 443
        try:
            addrs, is_addr = [ipaddress.ip_address(origin)], True
        except ValueError:
            addrs, is_addr = _addresses(origin, resolve), False
        inside = [a for a in addrs if any(a.version == n.version and a in n for n in networks)]
        pinned = next((a for a in addrs if port in found.get(a, [])), None)
        why = ""
        if not addrs:
            why = DOES_NOT_RESOLVE
        elif len(inside) < len(addrs):
            why = PARTLY_OUTSIDE if inside else OUTSIDE
        elif is_addr and pinned is None:
            why = f"no TLS service found on port {port}"
        elif is_addr:
            out.targets.append(f"{endpoint(origin, port)} {origin} {site}")
        elif pinned is None:
            why = f"no TLS service found on port {port} at its addresses"
        else:
            out.targets.append(f"{origin}:{port} {pinned} {site}")
            out.mapping += [(origin, str(a), str(port) if a == pinned else "") for a in addrs]
        out.rows.append((site, origin, port, "no" if why else "yes", why))
    return out


def cloud_origins(findings, listed=()):
    """CDN_ORIGINS-style lines, "site origin:port", for the origins step 6 found: the "origin" findings
    of its CloudFront and Cloudflare files. Left out: a site in LISTED (named in CDN_ORIGINS, which wins),
    and origins with no TLS connection from the CDN to check (no port: an S3 bucket, a VPC origin or a
    Cloudflare Tunnel; or HTTP only)."""
    lines = []
    for f in findings:
        a = f.attrs or {}
        if f.category != "origin" or not a.get("port") or str(a.get("to_origin", "")).startswith("HTTP only"):
            continue
        site = clean_name(f.asset)
        line = f"{site} {endpoint(a.get('origin') or '', a['port'])}"
        if site and site not in listed and line not in lines:
            lines.append(line)
    return lines


def check_extra(lines, resolve=resolve, cdn_of=None):
    """The names in EXTRA_TLS_TARGETS lines ("name:port" or "name:port address") that are behind a
    CDN, as (name, CDN, matched_by, [addresses]). They are scanned whatever this says: this only
    lets the report mark them as CDN edges. A line pinned to an address (often the origin, to get past
    the CDN) is decided by that address alone, as the scan reached it: an edge only when the address
    is in a CDN's ranges, whatever the name's CNAME chain or public addresses say."""
    out = []
    for raw in lines:
        parts = raw.split()
        if not parts or parts[0].startswith("#"):
            continue
        name = clean_name(split_target(parts[0])[0])
        if not name or not cdn_of:
            continue
        if len(parts) > 1:
            addrs = [str(a) for a in _addresses(parts[1], lambda a: [a])]
            found_cdn = cdn_of(None, addrs) if addrs else None
        else:
            addrs = [str(a) for a in _addresses(name, resolve)]
            found_cdn = cdn_of(name, addrs)
        if found_cdn:
            out.append((name, found_cdn[0], found_cdn[1], addrs))
    return out
