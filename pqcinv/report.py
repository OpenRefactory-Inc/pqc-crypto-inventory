"""Write the inventory as CSV files and a Markdown report ranked by what to fix first."""
from __future__ import annotations

import csv
import re
import datetime as dt
from collections import Counter

from .classify import RISK_ORDER
from .expiry import expired
from .normalize import endpoint, host, with_site

INVENTORY_COLUMNS = ["risk", "asset", "port", "service", "category", "algorithm", "observed", "reason",
                     "sources", "detail", "source_file", "exposure", "deprecated_from", "disallowed_from",
                     "expiry_source"]
ASSET_COLUMNS = ["worst_risk", "asset", "port", "service", "pq_key_exchange", "key_exchange",
                 "signatures_keys_certs", "protocols", "other", "sources", "also_known_as", "notes",
                 "cdn", "site_name", "exposure", "endpoint"]

# What to fix first. Each section is (title, explanation, test).
SECTIONS = [
    ("1. Weak today", "Broken or deprecated regardless of quantum computers. Fix these first.",
     lambda f: f.risk == "weak-now"),
    ("2. Certificates on 256-bit curves",
     "Chrome stops trusting P-256 CA certificates on March 15, 2027. Includes the intermediates and roots "
     "behind each site.",
     lambda f: f.risk == "ec256-sig" and f.category == "certificate"),
    ("3. Key exchange on 256-bit curves",
     "Turn on hybrid post-quantum key exchange (for example X25519MLKEM768) where the software supports it.",
     lambda f: f.risk == "ec256"),
    ("4. Signing keys on 256-bit curves",
     "Long-lived keys first. Move to P-384 or RSA-3072 as a bridge, then ML-DSA when supported.",
     lambda f: f.risk == "ec256-sig" and f.category != "certificate"),
    ("5. Not quantum-safe", "Plan a replacement and a date for each.",
     lambda f: f.risk == "quantum-vulnerable"),
    ("6. Needs a human", "Not enough information to rate automatically.",
     lambda f: f.risk == "review"),
]


def write_csv(rows, path, columns):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def inventory_rows(findings):
    for f in findings:
        d = f.to_dict()
        d["sources"] = ", ".join(f.sources or [f.source])
        d["port"] = f.port if f.port is not None else ""
        for k in ("exposure", "deprecated_from", "disallowed_from", "expiry_source"):
            d[k] = (f.attrs or {}).get(k, "")
        yield d


def _cell(s):
    """S for a table cell, whole: a "|" would end the cell and a line break the row."""
    return str(s if s is not None else "").replace("|", "/").replace("\n", " ")


_CHAIN_ROLES = ("intermediate", "root")


def _split_reason(reason):
    """(first sentence, the rest) of a finding's reason. A sentence ends at a full stop followed by a
    capital, so "TLS 1.0" and "(CNSA 1.0)" don't end one."""
    parts = re.split(r"(?<=\.)\s+(?=[A-Z])", reason or "", maxsplit=1)
    return parts[0], parts[1] if len(parts) > 1 else ""


def _what(f):
    """The "What" column: a certificate in a server's chain says so."""
    role = (f.attrs or {}).get("role")
    return f"{role} certificate" if f.category == "certificate" and role in _CHAIN_ROLES else f.category


def _chain_cert(f):
    a = f.attrs or {}
    return (f"{a.get('subject') or '?'} ({f.algorithm}, expires {str(a.get('not_after') or '?')[:10]})"
            + (", from the trust store" if a.get("trust_store") else ""))


def _not_recorded(rows, eps, max_rows):
    """Section 2's sites with no chain recorded (cert-chain.sh failed and no testssl.sh chain), whose own
    certificate a CA issued: their intermediates are unknown."""
    sites = []
    for f in rows:
        a = f.attrs or {}
        if f.port is None or a.get("role") in _CHAIN_ROLES or _ep(f) in eps:
            continue
        if a.get("subject") and a.get("subject") == a.get("issuer"):
            continue                          # self-signed: there is no chain behind it
        site = with_site(endpoint(f.asset, f.port), a.get("site_name"))
        if site not in sites:
            sites.append(site)
    if not sites:
        return []
    more = f" and {len(sites) - max_rows} more" if len(sites) > max_rows else ""
    return [f"Intermediate certificates not recorded for {', '.join(sites[:max_rows])}{more}: check them by hand "
            "(openssl s_client -showcerts -connect host:port).", ""]


def _ep(f):
    """The endpoint F is on: asset, port, and the site name sent to reach it, if not its own."""
    return f.asset, f.port, (f.attrs or {}).get("site_name", "")


def _chains(findings, rows, max_rows):
    """Section 2's tables: the certificates each site sends after its own, and the sites whose own
    certificate is fine but whose chain has a certificate on a 256-bit curve (or one weak today). Then
    the sites of ROWS (section 2's findings) whose chain was not recorded."""
    eps = {}
    for f in findings:
        a = f.attrs or {}
        new = {"own": [], "chain": [], "incomplete": False}
        if f.category == "certificate" and a.get("role") in _CHAIN_ROLES:
            eps.setdefault(_ep(f), new)["chain"].append(f)
        elif f.category == "compatibility" and a.get("chain_incomplete"):
            eps.setdefault(_ep(f), new)["incomplete"] = True
        elif f.category == "certificate" and a.get("certs_sent"):
            eps.setdefault(_ep(f), new)      # cert-chain.sh recorded what this site sends
    if not eps:
        return _not_recorded(rows, eps, max_rows)
    for f in findings:
        if f.category == "certificate" and _ep(f) in eps and \
                (f.attrs or {}).get("role") not in _CHAIN_ROLES:
            eps[_ep(f)]["own"].append(f)
    keys = sorted(eps, key=lambda k: (k[0], k[1] or 0, k[2]))
    L = ["#### The chain behind each site", "",
         "Certificates each site sends after its own, in order. Roots the site doesn't send come from the "
         "trust store.", "",
         "| Site | Port | Own certificate | Intermediate certificates |", "| --- | --- | --- | --- |"]
    for k in keys[:max_rows]:
        e = eps[k]
        chain = sorted(e["chain"], key=lambda f: (f.attrs or {}).get("depth") or 0)
        sent = "; ".join(_chain_cert(f) for f in chain)
        if not chain and any((o.attrs or {}).get("certs_sent") == 1 for o in e["own"]):
            # Not flagged: a root may be left out, so this is a complete chain if a root issued it.
            issuer = next(((o.attrs or {}).get("issuer") for o in e["own"] if (o.attrs or {}).get("issuer")), "?")
            sent = f"only its own certificate sent (issuer: {issuer})"
        if e["incomplete"]:
            sent = (sent + "; " if sent else "") + "intermediate not sent: some clients will fail to connect"
        missing = next(((f.attrs or {}).get("root_not_found") for f in e["chain"] + e["own"]
                        if (f.attrs or {}).get("root_not_found")), "")
        if missing:
            sent = (sent + "; " if sent else "") + f"root not in the trust store (issuer: {missing})"
        own = ", ".join(dict.fromkeys(f.algorithm for f in e["own"])) or "not recorded"
        L.append(f"| {_cell(with_site(k[0], k[2]))} | {k[1] or ''} | {_cell(own)} | {_cell(sent)} |")
    if len(keys) > max_rows:
        L.append(f"\n{len(keys) - max_rows} more in inventory.csv.")
    L.append("")
    bad = ("weak-now", "ec256-sig")
    fine = [(k, f) for k in keys for f in sorted(eps[k]["chain"], key=lambda f: (f.attrs or {}).get("depth") or 0)
            if f.risk in bad and eps[k]["own"] and not any(o.risk in bad for o in eps[k]["own"])]
    L += ["#### Sites whose own certificate is fine but whose intermediate is not", "",
          "A certificate in the chain is on a 256-bit curve or weak today: browsers that distrust it distrust the "
          "site.", ""]
    if not fine:
        L += ["None.", ""]
        return L + _not_recorded(rows, eps, max_rows)
    L += ["| Site | Port | Own certificate | Intermediate | Key | Expires | Risk |",
          "| --- | --- | --- | --- | --- | --- | --- |"]
    for (asset, port, site), f in fine[:max_rows]:
        own = ", ".join(dict.fromkeys(o.algorithm for o in eps[(asset, port, site)]["own"]))
        L.append(f"| {_cell(with_site(asset, site))} | {port or ''} | "
                 f"{_cell(own)} | {_cell((f.attrs or {}).get('subject'))} | "
                 f"{f.algorithm} | {str((f.attrs or {}).get('not_after') or '')[:10]} | {f.risk} |")
    if len(fine) > max_rows:
        L.append(f"\n{len(fine) - max_rows} more in inventory.csv.")
    L.append("")
    return L + _not_recorded(rows, eps, max_rows)


def _sites_behind_cdn(assets, cdns, max_rows):
    """The "Sites behind a CDN" section: each site with the CDN's edge and its origin side by side.
    CDNS is merge.split_cdn's {"edges", "origins"}."""
    edges, origins = (cdns or {}).get("edges", {}), (cdns or {}).get("origins", {})
    aliases = (cdns or {}).get("aliases", {})   # a CDN's alias that step 2 scanned at your own server
    sites = sorted(set(edges) | set(origins))
    if not sites:
        return []
    by_ep = {(host(a["asset"]), str(a["port"]), a["service"], a.get("site_name", "")): a for a in assets}
    rows = []
    for site in sites:
        tls = [a for a in assets if host(a["asset"]) == site and a["service"] == "tls" and a["port"] != ""
               and not a.get("site_name")]
        if site in aliases:
            edge_pq = "not the edge: resolved to your server"
        elif not tls:
            edge_pq = "not scanned"
        elif len(tls) == 1:
            edge_pq = tls[0]["pq_key_exchange"] or "not checked"
        else:
            edge_pq = ", ".join(f"{a['port']}: {a['pq_key_exchange'] or 'not checked'}" for a in tls)
        which = edges.get(site) or aliases.get(site) or "not recognized"
        for o in origins.get(site) or [None]:
            if o is None:
                rows.append((site, which, edge_pq, "unknown", "", "origin unknown: add it to CDN_ORIGINS"))
                continue
            # Checked with the site's name, as the CDN reaches it; older results were checked without it.
            ep = (o["origin"], str(o["port"]), "tls")
            same = by_ep.get(ep + (site,)) or by_ep.get(ep + ("",))
            if same:
                pq = same["pq_key_exchange"] or "not checked"
            elif o["scanned"] == "yes":
                pq = "scanned, no result"
            else:
                pq = f"not scanned: {o['reason'] or 'unknown'}"
            rows.append((site, which, edge_pq, endpoint(o["origin"], o["port"] or None), o["to_origin"], pq))
    L = ["## Sites behind a CDN", "",
         "Edges are checked only for names in EXTRA_TLS_TARGETS. Origins are checked when listed in CDN_ORIGINS "
         "or found by step 6, and inside SCAN_RANGES; the result is what the origin accepts from this tool, which "
         "may differ from what it agrees with the CDN. CDN to origin is the CDN's setting, from AWS or Cloudflare.",
         "",
         "| Site | CDN | Edge post-quantum | Origin | CDN to origin | Origin post-quantum |",
         "| --- | --- | --- | --- | --- | --- |"]
    for r in rows[:max_rows]:
        L.append("| " + " | ".join(_cell(c) for c in r) + " |")
    if len(rows) > max_rows:
        L.append(f"\n{len(rows) - max_rows} more not shown.")
    L.append("")
    return L


def markdown(findings, assets, used, max_rows=200, cdns=None):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    counts = Counter(f.risk for f in findings)
    # A CDN edge is not counted as an endpoint: only the visitor side of it was checked.
    edges = [a for a in assets if a.get("cdn") and a["pq_key_exchange"] in ("yes", "no")]
    endpoints = [a for a in assets if a["pq_key_exchange"] in ("yes", "no") and not a.get("cdn")]
    # Public first: anyone can record their key exchange today and decrypt it later.
    no_pq = sorted((a for a in endpoints if a["pq_key_exchange"] == "no"), key=lambda a: a.get("exposure") != "public")
    unknown = [a for a in assets if a["pq_key_exchange"] == "unknown"]
    breaks = [a for a in assets if a.get("breaks_on_pq")]
    L = []
    L.append("# Cryptographic inventory report")
    L.append("")
    L.append(f"Generated {now} from {sum(used.values())} result files "
             f"({', '.join(f'{k}: {v}' for k, v in sorted(used.items()))}).")
    L.append("")
    L.append("## Summary")
    L.append("")
    L.append("| Risk | Findings |")
    L.append("| --- | --- |")
    for r in RISK_ORDER:
        L.append(f"| {r} | {counts.get(r, 0)} |")
    L.append("")
    if endpoints:
        L.append(f"**{len(no_pq)} of {len(endpoints)} endpoints** do not support post-quantum key exchange.")
        public = sum(a.get("exposure") == "public" for a in no_pq)
        if public:
            one = public == 1
            L.append("")
            L.append(f"**{public} of them {'is' if one else 'are'} public** and listed first: anyone can record "
                     f"{'its' if one else 'their'} traffic today and decrypt it once a quantum computer can.")
        L.append("")
    if edges:
        y = sum(a["pq_key_exchange"] == "yes" for a in edges)
        n = len(edges) - y
        # "more" and "above" only follow the endpoint count when it is there.
        more = " more" if endpoints else ""
        yes_part = f"**{y}{more} accept{'s' if y == 1 else ''} post-quantum key exchange only at a CDN edge**"
        no_part = f"{n} CDN edge{'' if n == 1 else 's'} {'does' if n == 1 else 'do'} not"
        line = (f"{yes_part}, and {no_part}." if y and n else f"{yes_part}." if y
                else f"{no_part} accept post-quantum key exchange.")
        L.append(f"{line} Only the visitor side was checked, so they are not counted "
                 f"{'above' if endpoints else 'as endpoints'} (see Sites behind a CDN).")
        L.append("")
    if breaks:
        one = len(breaks) == 1
        L.append(f"**{len(breaks)} endpoint{'' if one else 's'}** break{'s' if one else ''} when a client offers "
                 "post-quantum key exchange: browsers may fail to connect today.")
        L.append("")
    today = dt.date.today().isoformat()
    past = [(f, expired(f, today)) for f in findings]
    past = [(f, since) for f, since in past if since]
    if past:
        one = len(past) == 1
        L.append(f"**{len(past)} finding{'' if one else 's'}** use{'s' if one else ''} an algorithm or protocol "
                 "its standard no longer allows (see Expired algorithms).")
        L.append("")
    if unknown:
        one = len(unknown) == 1
        L.append(f"**{len(unknown)} endpoint{'' if one else 's'}** could not be checked for post-quantum key "
                 f"exchange and {'is' if one else 'are'} not counted above.")
        L.append("")
    if breaks:
        L.append("## Endpoints that break on post-quantum offers")
        L.append("")
        L.append("These drop connections that offer post-quantum key exchange, as Chrome, Firefox and Edge do. "
                 "Usually an old load balancer, firewall or TLS library in front of the server. Fix these first.")
        L.append("")
        L.append("| Asset | Port | Service | Key exchange without post-quantum offers |")
        L.append("| --- | --- | --- | --- |")
        for a in breaks[:max_rows]:
            L.append(f"| {_cell(with_site(a['asset'], a.get('site_name')))} | {a['port']} | {a['service']} | "
                     f"{_cell(a['classical_only'])} |")
        if len(breaks) > max_rows:
            L.append(f"\n{len(breaks) - max_rows} more in assets.csv.")
        L.append("")
    if no_pq:
        L.append("## Endpoints without post-quantum key exchange")
        L.append("")
        L.append("| Asset | Port | Service | Exposure | Key exchange | Worst risk | Notes |")
        L.append("| --- | --- | --- | --- | --- | --- | --- |")
        for a in no_pq[:max_rows]:
            L.append(f"| {_cell(with_site(a['asset'], a.get('site_name')))} | {a['port']} | {a['service']} | "
                     f"{a.get('exposure') or 'unknown'} | {_cell(a['key_exchange'])} | "
                     f"{a['worst_risk']} | {_cell(a['notes'])} |")
        if len(no_pq) > max_rows:
            L.append(f"\n{len(no_pq) - max_rows} more in assets.csv.")
        L.append("")
    if unknown:
        L.append("## Endpoints that could not be checked")
        L.append("")
        L.append("No clear answer from the post-quantum check. Check these again.")
        L.append("")
        L.append("| Asset | Port | Service | Why |")
        L.append("| --- | --- | --- | --- |")
        for a in unknown[:max_rows]:
            L.append(f"| {_cell(with_site(a['asset'], a.get('site_name')))} | {a['port']} | {a['service']} | "
                     f"{_cell(a.get('pq_unknown_reasons') or 'no answer')} |")
        if len(unknown) > max_rows:
            L.append(f"\n{len(unknown) - max_rows} more in assets.csv.")
        L.append("")
    by_name = [a for a in assets if a.get("resolved_to")]
    if by_name:
        by_ep = {(host(a["asset"]), str(a["port"]), a["service"]): a for a in assets if not a.get("site_name")}
        L.append("## Names and the addresses they resolved to")
        L.append("")
        L.append("A name and its address are usually one server, listed and counted under both above. Different "
                 "results suggest several servers or a load balancer.")
        L.append("")
        L.append("| Name | Port | Scanned at | Resolved to | Post-quantum (name) | Post-quantum (addresses) |")
        L.append("| --- | --- | --- | --- | --- | --- |")
        for a in by_name[:max_rows]:
            pq = []
            for addr in a["resolved_to"]:
                same = by_ep.get((host(addr), str(a["port"]), a["service"]))
                pq.append(f"{addr}: {(same['pq_key_exchange'] or 'not checked') if same else 'not scanned'}")
            L.append(f"| {_cell(a['asset'])} | {a['port']} | {a['scanned_at']} | "
                     f"{_cell(', '.join(a['resolved_to']))} | "
                     f"{a['pq_key_exchange'] or 'not checked'} | {_cell('; '.join(pq))} |")
        if len(by_name) > max_rows:
            L.append(f"\n{len(by_name) - max_rows} more in assets.csv.")
        L.append("")
    L += _sites_behind_cdn(assets, cdns, max_rows)
    if past:
        L.append(f"## Expired algorithms ({len(past)})")
        L.append("")
        L.append("Past the date their standard stopped allowing them. The dates of the others are in inventory.csv.")
        L.append("")
        L.append("| Asset | Port | What | Algorithm | Since | Source |")
        L.append("| --- | --- | --- | --- | --- | --- |")
        for f, since in past[:max_rows]:
            asset = with_site(f.asset, (f.attrs or {}).get("site_name"))
            L.append(f"| {_cell(asset)} | {f.port or ''} | {_what(f)} | {_cell(f.algorithm)} | {since} | "
                     f"{f.attrs['expiry_source']} |")
        if len(past) > max_rows:
            L.append(f"\n{len(past) - max_rows} more in inventory.csv.")
        L.append("")
    L.append("## What to fix first")
    L.append("")
    for title, why, test in SECTIONS:
        rows = [f for f in findings if test(f)]
        chains = _chains(findings, rows, max_rows) if title.startswith("2.") else []
        L.append(f"### {title} ({len(rows)})")
        L.append("")
        # A reason two or more rows share shows its first sentence in the table, and the rest of it once
        # here; a reason one row has shows in full.
        shared = Counter(f.reason for f in rows)
        L.append(why)
        L.append("")
        for reason, n in shared.most_common():
            short, rest = _split_reason(reason)
            if n > 1 and rest:
                L.append(f"- **{_cell(short)}** {_cell(rest)}")
        if any(n > 1 and _split_reason(r)[1] for r, n in shared.items()):
            L.append("")
        if not rows:
            L.append("Nothing found.")
            L.append("")
            L += chains
            continue
        L.append("| Asset | Port | What | Algorithm | Seen by | Why |")
        L.append("| --- | --- | --- | --- | --- | --- |")
        for f in rows[:max_rows]:
            asset = with_site(f.asset, (f.attrs or {}).get("site_name"))
            L.append(f"| {_cell(asset)} | {f.port or ''} | {_what(f)} | {_cell(f.algorithm)} | "
                     f"{', '.join(f.sources or [f.source])} | "
                     f"{_cell(_split_reason(f.reason)[0] if shared[f.reason] > 1 else f.reason)} |")
        if len(rows) > max_rows:
            L.append(f"\n{len(rows) - max_rows} more in inventory.csv.")
        L.append("")
        L += chains
    pq = [f for f in findings if f.risk == "pq-ready"]
    L.append(f"## Already post-quantum ({len(pq)})")
    L.append("")
    if pq:
        L.append("| Asset | Port | What | Algorithm | Seen by | Notes |")
        L.append("| --- | --- | --- | --- | --- | --- |")
    for f in pq[:max_rows]:
        edge = (f.attrs or {}).get("cdn")
        asset = with_site(f.asset, (f.attrs or {}).get("site_name"))
        L.append(f"| {_cell(asset)} | {f.port or ''} | {_what(f)} | {_cell(f.algorithm)} | "
                 f"{', '.join(f.sources or [f.source])} | {f'At the {edge} edge.' if edge else ''} |")
    if len(pq) > max_rows:
        L.append(f"\n{len(pq) - max_rows} more in inventory.csv.")
    if not pq:
        L.append("Nothing yet.")
    L.append("")
    L.append("---")
    L.append("")
    L.append("Ratings are automatic: check each finding before acting on it. Track owners and dates in "
             "inventory.csv.")
    return "\n".join(L) + "\n"
