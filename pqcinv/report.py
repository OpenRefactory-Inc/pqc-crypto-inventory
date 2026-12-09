"""Write the inventory as CSV files and a Markdown report ranked by what to fix first."""
from __future__ import annotations

import csv
import datetime as dt
from collections import Counter

from .classify import RISK_ORDER
from .normalize import endpoint, host

INVENTORY_COLUMNS = ["risk", "asset", "port", "service", "category", "algorithm", "observed", "reason",
                     "sources", "detail", "source_file"]
ASSET_COLUMNS = ["worst_risk", "asset", "port", "service", "pq_key_exchange", "key_exchange",
                 "signatures_keys_certs", "protocols", "other", "sources", "also_known_as", "notes",
                 "endpoint"]

# What to fix first. Each section is (title, explanation, test).
SECTIONS = [
    ("1. Weak today", "Broken or deprecated regardless of quantum computers. Fix these first.",
     lambda f: f.risk == "weak-now"),
    ("2. Certificates on 256-bit curves",
     "Google stops trusting P-256 root and intermediate CA certificates after March 17, 2027. "
     "Check the issuing CA of each of these.",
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
        yield d


def _cell(s, limit=90):
    s = str(s if s is not None else "").replace("|", "/").replace("\n", " ")
    return s if len(s) <= limit else s[: limit - 3] + "..."


def markdown(findings, assets, used, max_rows=200):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    counts = Counter(f.risk for f in findings)
    endpoints = [a for a in assets if a["pq_key_exchange"] in ("yes", "no")]
    no_pq = [a for a in endpoints if a["pq_key_exchange"] == "no"]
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
            L.append(f"| {_cell(a['asset'])} | {a['port']} | {a['service']} | {_cell(a['classical_only'])} |")
        if len(breaks) > max_rows:
            L.append(f"\n{len(breaks) - max_rows} more in assets.csv.")
        L.append("")
    if no_pq:
        L.append("## Endpoints without post-quantum key exchange")
        L.append("")
        L.append("| Asset | Port | Service | Key exchange | Worst risk | Notes |")
        L.append("| --- | --- | --- | --- | --- | --- |")
        for a in no_pq[:max_rows]:
            L.append(f"| {_cell(a['asset'])} | {a['port']} | {a['service']} | {_cell(a['key_exchange'])} | "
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
            L.append(f"| {_cell(a['asset'])} | {a['port']} | {a['service']} | "
                     f"{_cell(a.get('pq_unknown_reasons') or 'no answer')} |")
        if len(unknown) > max_rows:
            L.append(f"\n{len(unknown) - max_rows} more in assets.csv.")
        L.append("")
    by_name = [a for a in assets if a.get("resolved_to")]
    if by_name:
        by_ep = {(host(a["asset"]), str(a["port"]), a["service"]): a for a in assets}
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
    L.append("## What to fix first")
    L.append("")
    for title, why, test in SECTIONS:
        rows = [f for f in findings if test(f)]
        L.append(f"### {title} ({len(rows)})")
        L.append("")
        L.append(why)
        L.append("")
        if not rows:
            L.append("Nothing found.")
            L.append("")
            continue
        L.append("| Asset | Port | What | Algorithm | Seen by | Why |")
        L.append("| --- | --- | --- | --- | --- | --- |")
        for f in rows[:max_rows]:
            L.append(f"| {_cell(f.asset, 60)} | {f.port or ''} | {f.category} | {_cell(f.algorithm, 50)} | "
                     f"{', '.join(f.sources or [f.source])} | {_cell(f.reason)} |")
        if len(rows) > max_rows:
            L.append(f"\n{len(rows) - max_rows} more in inventory.csv.")
        L.append("")
    pq = [f for f in findings if f.risk == "pq-ready"]
    L.append(f"## Already post-quantum ({len(pq)})")
    L.append("")
    for f in pq[:max_rows]:
        L.append(f"- {endpoint(f.asset, f.port or None)}: {f.algorithm} ({f.category})")
    if not pq:
        L.append("Nothing yet.")
    L.append("")
    L.append("---")
    L.append("")
    L.append("Automatic classification is a starting point. Check every finding before acting on it, "
             "and add owners and dates in inventory.csv.")
    return "\n".join(L) + "\n"
