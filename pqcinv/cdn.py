"""Recognize names behind a CDN, from data.

The rule table is pqcinv/data/cdn.json: for each CDN its name, the CNAME suffixes its customers point
their names at (d111111abcdef8.cloudfront.net, shop.example.com.edgekey.net, ...), and the address
ranges it publishes, with where and when they were copied. The ranges are a local copy: a scan never
fetches them. A maintainer refreshes the copy with "python3 -m pqcinv cdn-ranges --refresh", which
reads each CDN's ranges_source. Nothing else in the code names a CDN: add one by adding it to the table.

A name is behind a CDN when a name in its CNAME chain ends in one of a CDN's suffixes (matched_by
"cname"), or else when one of its addresses is in one of a CDN's ranges (matched_by "address"). The
first CDN in the table order that matches wins.
"""
from __future__ import annotations

import datetime as dt
import functools
import ipaddress
import json
import os
import socket

TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "cdn.json")


def load(path=None):
    """The CDN rule table: a list of {"name", "cname_suffixes", "ranges", ...}, in match order."""
    with open(path or TABLE, encoding="utf-8") as f:
        table = json.load(f)["cdns"]
    for c in table:
        c["_suffixes"] = [s.lower().strip(".") for s in c.get("cname_suffixes", [])]
        c["_nets"] = [ipaddress.ip_network(r, strict=False) for r in c.get("ranges", [])]
    return table


@functools.lru_cache(maxsize=1)
def _default():
    return load()


def default_table():
    """The table in the package, loaded once."""
    return _default()


def _ends_with(name, suffix):
    return name == suffix or name.endswith("." + suffix)


def match(names, addresses, table):
    """(CDN name, "cname" or "address") for a name whose CNAME chain is NAMES (the name, its aliases
    and its canonical name, in any order) and that resolves to ADDRESSES; None if no CDN matches."""
    chain = [n.lower().rstrip(".") for n in names if n]
    for c in table:
        if any(_ends_with(n, s) for n in chain for s in c["_suffixes"]):
            return c["name"], "cname"
    addrs = []
    for a in addresses:
        try:
            addrs.append(ipaddress.ip_address(str(a).split("%")[0]))
        except ValueError:
            continue
    for c in table:
        if any(a.version == n.version and a in n for a in addrs for n in c["_nets"]):
            return c["name"], "address"
    return None


def chain(name):
    """The names in NAME's CNAME chain the resolver tells us: the canonical name (the end of the
    chain) from getaddrinfo, and the aliases gethostbyname_ex reports. [] if it does not resolve."""
    out = []
    try:
        for info in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP, flags=socket.AI_CANONNAME):
            if info[3]:
                out.append(info[3])
    except (socket.gaierror, UnicodeError, OSError):
        pass
    try:
        canonical, aliases, _ = socket.gethostbyname_ex(name)
        out += [canonical] + list(aliases)
    except (socket.gaierror, socket.herror, UnicodeError, OSError):
        pass
    return list(dict.fromkeys(n.lower().rstrip(".") for n in out if n))


def detector(table, chain=chain):
    """A function (name, addresses) -> (CDN, matched_by) or None, for hostnames.check_names. With name
    None it decides from the addresses alone, without a CNAME chain."""
    return lambda name, addresses: match([name] + chain(name) if name else [], addresses, table)


# -- refreshing the copy of the published ranges (maintainers only, never during a scan) --------------

def _ranges_from(source, text):
    kind = source.get("format")
    if kind == "lines":
        return text.split()
    if kind == "aws-ip-ranges":
        d = json.loads(text)
        svc = source["service"]
        return ([p["ip_prefix"] for p in d.get("prefixes", []) if p.get("service") == svc]
                + [p["ipv6_prefix"] for p in d.get("ipv6_prefixes", []) if p.get("service") == svc])
    if kind == "fastly-public-ip-list":
        d = json.loads(text)
        return d.get("addresses", []) + d.get("ipv6_addresses", [])
    raise ValueError(f"unknown ranges_source format {kind!r}")


def fetch(url):
    import urllib.request
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read().decode("utf-8")


def refresh(path=None, fetch=fetch, today=None):
    """Re-read every CDN's published ranges from its ranges_source and write them into the table at
    PATH, with today's date as ranges_copied. CDNs without a ranges_source are left as they are.
    Returns {CDN: number of ranges}."""
    path = path or TABLE
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    counts = {}
    for c in doc["cdns"]:
        sources = c.get("ranges_source") or []
        if not sources:
            continue
        ranges = []
        for s in sources:
            ranges += _ranges_from(s, fetch(s["url"]))
        nets = list(dict.fromkeys(str(ipaddress.ip_network(r.strip(), strict=False)) for r in ranges if r.strip()))
        if not nets:
            raise ValueError(f"no ranges found for {c['name']}; table left unchanged")
        c["ranges"] = nets
        c["ranges_copied"] = (today or dt.date.today()).isoformat()
        counts[c["name"]] = len(nets)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    return counts
