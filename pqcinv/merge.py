"""Merge findings that describe the same thing, and roll them up per endpoint."""
from __future__ import annotations

from collections import OrderedDict

from .classify import RISK_ORDER
from .model import OBSERVED, Finding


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


def rollup(findings):
    """One row per network endpoint or other asset: does it do post-quantum key exchange, and what is
    its worst problem?"""
    assets: "OrderedDict[tuple, dict]" = OrderedDict()
    for f in findings:
        k = (f.asset, f.port, f.service)
        a = assets.setdefault(k, {"asset": f.asset, "port": f.port or "", "service": f.service,
                                  "kex": [], "auth": [], "protocols": [], "other": [], "risks": set(),
                                  "sources": set(), "pq_kex": False, "default_classical": "",
                                  "fallbacks": [], "pq_unknown": [], "pq_unknown_why": [],
                                  "breaks": [], "classical_only": [], "findings": []})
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
        if pq == "unknown":
            notes.extend(dict.fromkeys(a["pq_unknown"]))
        elif pq == "no" and a["service"] in ("tls", "ssh") and not a["breaks"]:
            notes.append("No post-quantum key exchange offered or seen.")
        if a["fallbacks"]:
            notes.append("Offers post-quantum key exchange, which up-to-date software uses. Classical "
                         f"fallbacks for older software: {', '.join(dict.fromkeys(a['fallbacks']))}.")
        if a["pq_kex"] and a["default_classical"]:
            notes.append("Supports post-quantum key exchange, but a default connection still uses "
                         f"{a['default_classical']}.")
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
            "notes": " ".join(notes),
            # Why the post-quantum check got no answer, for the report. Not an assets.csv column.
            "pq_unknown_reasons": "; ".join(dict.fromkeys(a["pq_unknown_why"])) if pq == "unknown" else "",
            # Breaks on post-quantum offers, and the classical key exchange it agrees on without
            # them, for the report. Not assets.csv columns.
            "breaks_on_pq": bool(a["breaks"]),
            "classical_only": ", ".join(dict.fromkeys(a["classical_only"])),
        })
    rows.sort(key=lambda r: (RISK_ORDER.index(r["worst_risk"]) if r["worst_risk"] in RISK_ORDER else 99,
                             r["asset"], str(r["port"])))
    return rows
