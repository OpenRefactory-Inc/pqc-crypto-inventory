"""Merge findings that describe the same thing, and roll them up per endpoint."""
from __future__ import annotations

from collections import OrderedDict

from .classify import RISK_ORDER
from .model import OBSERVED, Finding
from .normalize import endpoint, host
from .exposure import worst as worst_exposure


def merge(findings):
    """Collapse duplicates. The same P-256 group on the same port seen by nmap, testssl and
    Zeek becomes one finding with three sources and the strongest 'observed' value."""
    groups: "OrderedDict[tuple, list]" = OrderedDict()
    for f in findings:
        groups.setdefault(f.key(), []).append(f)
    out = []
    for items in groups.values():
        first = items[0]
        m = Finding.from_dict(first.to_dict())
        m.sources = sorted({x.source for x in items})
        m.observed = max((x.observed for x in items), key=lambda o: OBSERVED.index(o) if o in OBSERVED else -1)
        details = []
        for x in items:
            if x.detail and x.detail not in details:
                details.append(x.detail)
        m.detail = " | ".join(details[:3]) + (" | ..." if len(details) > 3 else "")
        files = []
        for x in items:
            if x.source_file and x.source_file not in files:
                files.append(x.source_file)
        m.source_file = "; ".join(files[:3]) + ("; ..." if len(files) > 3 else "")
        m.source = m.sources[0] if len(m.sources) == 1 else "multiple"
        attrs = {}
        for x in items:                       # first source to know a detail wins
            for k, v in (x.attrs or {}).items():
                if v not in (None, "") and k not in attrs:
                    attrs[k] = v
        m.attrs = attrs
        out.append(m)
    return sort_findings(out)


def sort_findings(findings):
    findings.sort(key=lambda f: (RISK_ORDER.index(f.risk) if f.risk in RISK_ORDER else 99, f.asset,
                                 f.port or 0, f.category, f.algorithm))
    return findings


def worst(risks):
    ranked = [r for r in RISK_ORDER if r in risks]
    return ranked[0] if ranked else ""


def pq_key_exchange(findings):
    """Does this endpoint do post-quantum key exchange? yes, no, unknown, or "" when nothing says.

    yes if any source saw a post-quantum key exchange. Else no if the endpoint has TLS protocol
    findings and none is TLS 1.3 (hybrid needs TLS 1.3), or if testssl listed its key exchange
    groups (testssl knows the post-quantum groups; nmap 7.94 does not, so nmap alone does not
    settle it). Else unknown if the post-quantum check got no clear answer. Else no if any key
    exchange was seen. Used by rollup and the CBOM, so both say the same."""
    kex = [f for f in findings if f.category == "key_exchange"]
    if any(f.risk == "pq-ready" for f in kex):
        return "yes"
    tls = {f.algorithm for f in findings if f.category == "protocol" and f.service == "tls"}
    if tls and "TLS 1.3" not in tls:
        return "no"
    if any("testssl" in (f.sources or [f.source]) for f in kex):
        return "no"
    if any((f.attrs or {}).get("pq_probe") == "unknown" for f in findings):
        return "unknown"
    return "no" if kex else ""


def split_names(findings):
    """Take out the "address" findings, the addresses each scanned website name resolved to.
    Returns (the other findings, {name: {"addresses": [addresses], "scanned_at": the address it was
    scanned at, "ports": {the TLS ports it was scanned on there}}}), names and addresses in host()'s
    spelling."""
    rest, names = [], {}
    for f in findings:
        if f.category == "address":
            n = names.setdefault(host(f.asset), {"addresses": [], "scanned_at": "", "ports": set()})
            addr = host(f.algorithm)
            if addr not in n["addresses"]:
                n["addresses"].append(addr)
            ports = (f.attrs or {}).get("scanned_ports") or []
            if ports:
                n["scanned_at"] = n["scanned_at"] or addr
                n["ports"].update(ports)
        else:
            rest.append(f)
    return rest, names


def split_cdn(findings, names=None):
    """Take out the "cdn" and "origin" findings. Returns (the other findings, {"edges": {name: CDN},
    "aliases": {name: CDN}, "origins": {site: [{"origin", "port", "to_origin", "scanned", "reason",
    "listed"}, ...]}}), names in host()'s spelling, listed true for an origin in CDN_ORIGINS. An origin listed both in CDN_ORIGINS
    and by AWS is one entry, with what each knows; whether it was scanned, and why not, come from
    CDN_ORIGINS (cdn-origins.csv) whatever the order the files are read in.

    The DNS step 2 saw wins over AWS data: a name that only AWS says is behind a CDN (a CloudFront
    alias) is not an edge when NAMES (from split_names) shows step 2 resolved it inside SCAN_RANGES
    and scanned it there. It is in "aliases" instead, so its rows can say so."""
    rest, edges, origins, by_aws_only = [], {}, {}, {}
    for f in findings:
        if f.category == "cdn":
            name = host(f.asset)
            if name not in edges:
                edges[name], by_aws_only[name] = f.algorithm, True
            by_aws_only[name] = by_aws_only[name] and f.source == "aws"
        elif f.category == "origin":
            a = f.attrs or {}
            entry = {"origin": host(a.get("origin") or f.algorithm), "port": a.get("port", ""),
                     "to_origin": a.get("to_origin", ""), "scanned": a.get("scanned", ""),
                     "reason": a.get("reason", ""), "listed": f.source == "cdn-origins"}
            items = origins.setdefault(host(f.asset), [])
            same = next((x for x in items if (x["origin"], str(x["port"])) == (entry["origin"], str(entry["port"]))),
                        None)
            if same is None:
                items.append(entry)
            else:
                same["to_origin"] = same["to_origin"] or entry["to_origin"]
                if entry["listed"] or (not same["listed"] and (entry["scanned"] == "yes" or not same["scanned"])):
                    same["scanned"], same["reason"] = entry["scanned"], entry["reason"]
                same["listed"] = same["listed"] or entry["listed"]
        else:
            rest.append(f)
    names = {host(name): n for name, n in (names or {}).items()}
    aliases = {name: which for name, which in edges.items()
               if by_aws_only[name] and (names.get(name) or {}).get("scanned_at")}
    for name in aliases:
        del edges[name]
    return rest, {"edges": edges, "origins": origins, "aliases": aliases}


def alias_note(which, scanned_at):
    return (f"A {which} alias, but it resolved to your own server ({scanned_at}, inside SCAN_RANGES) when "
            f"scanned, so these results are that server's, not the {which} edge's.")


def edge_note(which):
    return (f"Only the connection from visitors to {which} was checked; the connection from {which} to your "
            "server was not.")


def mark_cdn_edges(findings, cdns):
    """Say on each TLS or QUIC finding of a name behind a CDN which CDN answered: attrs["cdn"], and a
    note at the start of the detail. Its scan results describe the CDN's edge, not the server behind
    it. (Not in the reason: the CBOM shares one reason across every endpoint of an algorithm.)"""
    edges = (cdns or {}).get("edges", {})
    for f in findings:
        which = edges.get(host(f.asset))
        if which and f.port is not None and f.service in ("tls", "quic"):
            f.attrs = dict(f.attrs or {}, cdn=which)
            note = f"Answered by the {which} edge, not your server."
            if not (f.detail or "").startswith(note):
                f.detail = f"{note} {f.detail or ''}".strip()
    return findings


def rollup(findings, names=None, cdns=None):
    """One row per network endpoint or other asset: does it do post-quantum key exchange, and what is
    its worst problem? NAMES (from split_names) lines up an endpoint scanned by name with the
    addresses it resolved to, and the other way round: only TLS rows on the ports the name was
    scanned on, on both sides, as the name's other rows (DNS, SSH, other ports) come from elsewhere.
    CDNS (from split_cdn) marks the network rows of a name behind a CDN with the CDN, in the cdn
    column: those results are the CDN's edge."""
    edges, aliases = (cdns or {}).get("edges", {}), (cdns or {}).get("aliases", {})
    # Looked up in host()'s spelling on both sides, so an asset or name written another way still
    # lines up.
    names = {host(name): n for name, n in (names or {}).items()}
    by_address = {}
    for name, n in sorted(names.items()):
        for a in n["addresses"]:
            by_address.setdefault(host(a), []).append((name, n["ports"]))
    assets: "OrderedDict[tuple, dict]" = OrderedDict()
    for f in findings:
        site = (f.attrs or {}).get("site_name", "")    # a CDN's origin reached with a site's name
        k = (f.asset, f.port, f.service, site)
        a = assets.setdefault(k, {"asset": f.asset, "port": f.port or "", "service": f.service, "site_name": site,
                                  "kex": [], "auth": [], "protocols": [], "other": [], "risks": set(),
                                  "sources": set(), "pq_kex": False, "default_classical": "",
                                  "fallbacks": [], "pq_unknown": [], "pq_unknown_why": [],
                                  "breaks": [], "classical_only": [], "chain_incomplete": False,
                                  "findings": []})
        a["findings"].append(f)
        a["risks"].add(f.risk)
        a["sources"].update(f.sources or [f.source])
        if f.category == "key_exchange":
            a["kex"].append(f.algorithm)
            if f.risk == "pq-ready":
                a["pq_kex"] = True
            elif (f.attrs or {}).get("classical_only"):
                a["classical_only"].append(f.algorithm)
            elif (f.attrs or {}).get("default"):
                a["default_classical"] = f.algorithm
            if (f.attrs or {}).get("fallback"):
                a["fallbacks"].append(f.algorithm)
        elif f.category in ("signature", "certificate", "key"):
            a["auth"].append(f.algorithm)
        elif f.category == "protocol":
            a["protocols"].append(f.algorithm)
        elif (f.attrs or {}).get("pq_probe") == "unknown":
            a["pq_unknown"].append(f.reason)
            if f.attrs.get("pq_detail"):
                a["pq_unknown_why"].append(f.attrs["pq_detail"])
        elif f.category == "compatibility" and (f.attrs or {}).get("chain_incomplete"):
            a["chain_incomplete"] = True
        elif f.category == "compatibility":
            a["breaks"].append(f.reason)
        else:
            a["other"].append(f.algorithm)
    rows = []
    for a in assets.values():
        pq = pq_key_exchange(a["findings"])
        notes = []
        protos = set(a["protocols"])
        if a["service"] == "tls" and protos and "TLS 1.3" not in protos:
            notes.append("No TLS 1.3, so hybrid post-quantum key exchange is not possible.")
        if a["breaks"]:
            notes.append("Breaks when a client offers post-quantum key exchange: browsers that offer it "
                         "may fail to connect.")
        if a["chain_incomplete"]:
            notes.append("Does not send its intermediate certificate: some clients will fail to connect.")
        if pq == "unknown":
            notes.extend(dict.fromkeys(a["pq_unknown"]))
        elif pq == "no" and a["service"] in ("tls", "ssh") and not a["breaks"]:
            notes.append("No post-quantum key exchange offered or seen.")
        if a["site_name"]:
            notes.insert(0, f"Checked sending {a['site_name']} as the site name, as a CDN reaches this origin for "
                            "that site.")
        if a["fallbacks"]:
            notes.append("Offers post-quantum key exchange, which up-to-date software uses. Classical "
                         f"fallbacks for older software: {', '.join(dict.fromkeys(a['fallbacks']))}.")
        if a["pq_kex"] and a["default_classical"]:
            notes.append("Supports post-quantum key exchange, but a default connection still uses "
                         f"{a['default_classical']}.")
        key, port = host(a["asset"]), a["port"]
        edge = edges.get(key, "") if port not in (None, "") else ""
        if edge and a["service"] == "tls":
            notes.insert(0, edge_note(edge))
        addrs, scanned_at, by_names = [], "", []
        if a["service"] == "tls":
            n = names.get(key)
            if n and port in n["ports"]:
                addrs, scanned_at = n["addresses"], n["scanned_at"]
            by_names = [name for name, ports in by_address.get(key, []) if port in ports]
        if addrs and key in aliases:
            notes.insert(0, alias_note(aliases[key], scanned_at))
        if addrs:
            notes.append(f"Scanned by name at {scanned_at} (resolved to {', '.join(addrs)}), so rows for "
                         f"{'that address' if len(addrs) == 1 else 'those addresses'} may be the same server.")
        elif by_names:
            notes.append(f"{', '.join(by_names)} resolved to this address and "
                         f"{'was' if len(by_names) == 1 else 'were'} scanned by name too.")
        rows.append({
            "asset": a["asset"],
            "port": a["port"],
            "service": a["service"],
            "pq_key_exchange": pq,
            "worst_risk": worst(a["risks"]),
            "key_exchange": ", ".join(dict.fromkeys(a["kex"])),
            "signatures_keys_certs": ", ".join(dict.fromkeys(a["auth"])),
            "protocols": ", ".join(dict.fromkeys(a["protocols"])),
            "other": ", ".join(dict.fromkeys(a["other"])),
            "sources": ", ".join(sorted(a["sources"])),
            # The addresses a name resolved to, or the names that resolved to an address.
            "also_known_as": ", ".join(addrs or by_names),
            "notes": " ".join(notes),
            # host:port ready to use, an IPv6 address in brackets ([2001:db8::5]:443); blank without a port.
            "endpoint": endpoint(a["asset"], a["port"]) if a["port"] not in (None, "") else "",
            # The site name sent to reach this endpoint, for a CDN's origin checked as the CDN reaches it.
            "site_name": a["site_name"],
            # Who can see it: public if any finding is, internal if all are, else unknown (exposure.py).
            "exposure": worst_exposure((f.attrs or {}).get("exposure", "unknown") for f in a["findings"]),
            # The CDN that answered, for a name behind a CDN: these results are its edge, not the server.
            "cdn": edge,
            # Why the post-quantum check got no answer, for the report. Not an assets.csv column.
            "pq_unknown_reasons": "; ".join(dict.fromkeys(a["pq_unknown_why"])) if pq == "unknown" else "",
            # Breaks on post-quantum offers, and the classical key exchange it agrees on without
            # them, for the report. Not assets.csv columns.
            "breaks_on_pq": bool(a["breaks"]),
            "classical_only": ", ".join(dict.fromkeys(a["classical_only"])),
            # Scanned by name: the addresses it resolved to, and the one it was scanned at, for the
            # report. Not assets.csv columns.
            "resolved_to": list(addrs),
            "scanned_at": scanned_at,
        })
    rows.sort(key=lambda r: (RISK_ORDER.index(r["worst_risk"]) if r["worst_risk"] in RISK_ORDER else 99,
                             r["asset"], str(r["port"]), r["site_name"]))
    return rows
