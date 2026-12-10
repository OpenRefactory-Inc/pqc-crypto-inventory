"""Write the inventory as CSV files and a Markdown report ranked by what to fix first."""
from __future__ import annotations

import csv
import datetime as dt
from collections import Counter

from .classify import RISK_ORDER
from .normalize import endpoint, host, with_site

INVENTORY_COLUMNS = ["risk", "asset", "port", "service", "category", "algorithm", "observed", "reason",
                     "sources", "detail", "source_file", "exposure"]
ASSET_COLUMNS = ["worst_risk", "asset", "port", "service", "pq_key_exchange", "key_exchange",
                 "signatures_keys_certs", "protocols", "other", "sources", "also_known_as", "notes",
                 "cdn", "site_name", "exposure", "endpoint"]

# What to fix first. Each section is (title, explanation, test).
SECTIONS = [
    ("1. Weak today", "Broken or deprecated regardless of quantum computers. Fix these first.",
     lambda f: f.risk == "weak-now"),
    ("2. Certificates on 256-bit curves",
     "Chrome stops trusting P-256 root and intermediate CA certificates from March 15, 2027. The "
     "intermediate certificates each site sends, and the root behind them, are rated too. After the table: the chain behind each site, "
     "and the sites whose own certificate is fine but whose intermediate is not.",
     lambda f: f.risk == "ec256-sig" and f.category == "certificate"),
    ("3. Key exchange on 256-bit curves",
     "Turn on hybrid post-quantum key exchange (for example X25519MLKEM768) where the software supports it.",
     lambda f: f.risk == "ec256"),
    ("4. Signing keys on 256-bit curves",
     "Long-lived keys first. Move to P-384 or RSA-3072 as a bridge, then ML-DSA when supported.",
     lambda f: f.risk == "ec256-sig" and f.category != "certificate"),
    ("5. Not quantum-safe", "Plan a replacement and a date for each.",
     lambda f: f.risk == "quantum-vulnerable"),
    ("6. Needs a human", "Not enough information to classify automatically.",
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
        d["exposure"] = (f.attrs or {}).get("exposure", "")
        yield d


def _cell(s, limit=90):
    s = str(s if s is not None else "").replace("|", "/").replace("\n", " ")
    return s if len(s) <= limit else s[: limit - 3] + "..."


_CHAIN_ROLES = ("intermediate", "root")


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
         "The certificates each site sends after its own, in order: subject, key and expiry. A root the site "
         "doesn't send is added from the trust store.", "",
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
        L.append(f"| {_cell(with_site(k[0], k[2]), 60)} | {k[1] or ''} | {_cell(own, 40)} | {_cell(sent, 200)} |")
    if len(keys) > max_rows:
        L.append(f"\n{len(keys) - max_rows} more in inventory.csv.")
    L.append("")
    bad = ("weak-now", "ec256-sig")
    fine = [(k, f) for k in keys for f in sorted(eps[k]["chain"], key=lambda f: (f.attrs or {}).get("depth") or 0)
            if f.risk in bad and eps[k]["own"] and not any(o.risk in bad for o in eps[k]["own"])]
    L += ["#### Sites whose own certificate is fine but whose intermediate is not", "",
          "The site's own certificate is not on a 256-bit curve, but a certificate in the chain it sends is "
          "(or is weak today), so browsers that stop trusting it stop trusting the site.", ""]
    if not fine:
        L += ["None.", ""]
        return L + _not_recorded(rows, eps, max_rows)
    L += ["| Site | Port | Own certificate | Intermediate | Key | Expires | Risk |",
          "| --- | --- | --- | --- | --- | --- | --- |"]
    for (asset, port, site), f in fine[:max_rows]:
        own = ", ".join(dict.fromkeys(o.algorithm for o in eps[(asset, port, site)]["own"]))
        L.append(f"| {_cell(with_site(asset, site), 60)} | {port or ''} | "
                 f"{_cell(own, 40)} | {_cell((f.attrs or {}).get('subject'))} | "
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
         "A visitor connects to the CDN's edge, and the CDN connects to your server, the origin. Step 2 checks the "
         "edge only for a name in EXTRA_TLS_TARGETS, since a CDN's addresses are outside SCAN_RANGES; the origin "
         "is checked only when it is listed in CDN_ORIGINS or step 6 found it, and is inside SCAN_RANGES. Origin "
         "post-quantum is what the origin accepts from this tool, not what the CDN and the origin agree on. CDN to "
         "origin is the setting the CDN uses for that connection, where AWS or Cloudflare told us.", "",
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
            L.append(f"**{public} of them {'is' if one else 'are'} public**, reachable by name from the internet or at a "
                     f"CDN's edge: anyone can record {'its' if one else 'their'} key exchange today and decrypt it once "
                     "a quantum computer can, so start there. They are listed first below.")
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
        L.append(f"{line} Only the connection from visitors to the CDN was checked there, not the CDN's "
                 "connection to the server behind it, so they are not counted "
                 f"{'above' if endpoints else 'as endpoints'}. See \"Sites behind a CDN\".")
        L.append("")
    if breaks:
        one = len(breaks) == 1
        L.append(f"**{len(breaks)} endpoint{'' if one else 's'}** break{'s' if one else ''} when a client offers "
                 "post-quantum key exchange, so browsers may fail to connect today. See the list below.")
        L.append("")
    if unknown:
        one = len(unknown) == 1
        L.append(f"**{len(unknown)} endpoint{'' if one else 's'}** could not be checked for post-quantum key "
                 f"exchange, so {'it is' if one else 'they are'} not counted above. See the list below.")
        L.append("")
    if breaks:
        L.append("## Endpoints that break on post-quantum offers")
        L.append("")
        L.append("These drop or reset connections that offer post-quantum key exchange, and answer only "
                 "classical offers. Current Chrome, Firefox and Edge offer it, so their users may fail to "
                 "connect. The cause is usually an old load balancer, firewall or TLS library in front of the "
                 "server. Fix these first.")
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
                     f"{a['worst_risk']} | {_cell(a['notes'], 120)} |")
        if len(no_pq) > max_rows:
            L.append(f"\n{len(no_pq) - max_rows} more in assets.csv.")
        L.append("")
    if unknown:
        L.append("## Endpoints that could not be checked")
        L.append("")
        L.append("The post-quantum check got no clear answer from these. A person should check them again.")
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
        L.append("Step 2 scanned these website names, which resolved only to addresses inside SCAN_RANGES. "
                 "A name and its address are usually the same server, so it may be listed above under both, "
                 "and counted under each. Different results for a name and its address can mean several "
                 "servers or a load balancer behind the address.")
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
                     f"{a['pq_key_exchange'] or 'not checked'} | {_cell('; '.join(pq), 120)} |")
        if len(by_name) > max_rows:
            L.append(f"\n{len(by_name) - max_rows} more in assets.csv.")
        L.append("")
    L += _sites_behind_cdn(assets, cdns, max_rows)
    L.append("## What to fix first")
    L.append("")
    for title, why, test in SECTIONS:
        rows = [f for f in findings if test(f)]
        chains = _chains(findings, rows, max_rows) if title.startswith("2.") else []
        L.append(f"### {title} ({len(rows)})")
        L.append("")
        L.append(why)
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
            L.append(f"| {_cell(asset, 60)} | {f.port or ''} | {_what(f)} | {_cell(f.algorithm, 50)} | "
                     f"{', '.join(f.sources or [f.source])} | {_cell(f.reason)} |")
        if len(rows) > max_rows:
            L.append(f"\n{len(rows) - max_rows} more in inventory.csv.")
        L.append("")
        L += chains
    pq = [f for f in findings if f.risk == "pq-ready"]
    L.append(f"## Already post-quantum ({len(pq)})")
    L.append("")
    for f in pq[:max_rows]:
        edge = (f.attrs or {}).get("cdn")
        L.append(f"- {with_site(endpoint(f.asset, f.port or None), (f.attrs or {}).get('site_name'))}: "
                 f"{f.algorithm} ({f.category})"
                 + (f", at the {edge} edge" if edge else ""))
    if not pq:
        L.append("Nothing yet.")
    L.append("")
    L.append("---")
    L.append("")
    L.append("Automatic classification is a starting point. Check every finding before acting on it, "
             "and add owners and dates in inventory.csv.")
    return "\n".join(L) + "\n"
