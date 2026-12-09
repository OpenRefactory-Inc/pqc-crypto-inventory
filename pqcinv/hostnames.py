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

_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
_NAME = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")

DOES_NOT_RESOLVE = "does not resolve"
OUTSIDE = "outside SCAN_RANGES"
PARTLY_OUTSIDE = "only some addresses inside SCAN_RANGES"
NO_TLS = "no TLS service found at its addresses"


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
        host, sep, port = line.strip().rpartition(":")
        if not sep or not port.isdigit():
            continue
        try:
            addr = ipaddress.ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host)
        except ValueError:
            continue
        ports = found.setdefault(addr, [])
        if int(port) not in ports:
            ports.append(int(port))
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


def check_names(names, networks, found, resolve=resolve):
    """Check NAMES against NETWORKS (from parse_ranges) and pin each one inside to an address in
    FOUND (from parse_found), as the module docstring says."""
    out = Checked()
    for name in names:
        addrs = []
        for a in resolve(name):
            try:
                addrs.append(ipaddress.ip_address(a))
            except ValueError:
                continue
        addrs = list(dict.fromkeys(addrs))
        shown = [str(a) for a in addrs]
        inside = [a for a in addrs if any(a.version == n.version and a in n for n in networks)]
        pinned = next((a for a in addrs if found.get(a)), None)
        if not addrs:
            out.review.append((name, shown, DOES_NOT_RESOLVE))
        elif len(inside) < len(addrs):
            out.review.append((name, shown, PARTLY_OUTSIDE if inside else OUTSIDE))
        elif pinned is None:
            out.review.append((name, shown, NO_TLS))
        else:
            ports = sorted(found[pinned])
            out.targets += [f"{name}:{p} {pinned}" for p in ports]
            out.mapping += [(name, str(a), " ".join(map(str, ports)) if a == pinned else "") for a in addrs]
    return out
