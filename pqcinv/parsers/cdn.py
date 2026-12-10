"""cdn.csv and cdn-origins.csv from step 2. Not cryptography: these findings mark the names behind a
CDN, so their scan results are reported as the CDN's edge, and line each site up with its origin
server. They are taken out before classification (merge.split_cdn) and stay out of the inventory and
CBOM.

  cdn.csv          name,cdn,matched_by,addresses: a name behind a CDN, and how it was recognized
                   (cname or address), for "cdn" findings.
  cdn-origins.csv  site,origin,port,scanned,reason: a CDN_ORIGINS line, whether the origin was
                   scanned and why not, for "origin" findings.
"""
from __future__ import annotations

import csv
import os

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    base = os.path.basename(path)
    return base.startswith("cdn") and base.endswith(".csv") and (
        head.startswith("name,cdn,") or head.startswith("site,origin,"))


def parse(path):
    out = []
    with open(path, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for row in rows:
        if "cdn" in row:
            name, which = n.host(row.get("name")), (row.get("cdn") or "").strip()
            if name and which:
                out.append(Finding(name, "cdn", which, "cdn-check", detail=f"{name} is behind {which}",
                                   source_file=path,
                                   attrs={"matched_by": row.get("matched_by") or "",
                                          "addresses": (row.get("addresses") or "").split()}))
        else:
            site, origin = n.host(row.get("site")), n.host(row.get("origin"))
            port = int(row["port"]) if (row.get("port") or "").isdigit() else ""
            if site and origin:
                out.append(Finding(site, "origin", n.endpoint(origin, port), "cdn-origins",
                                   detail=f"{site} is served from {n.endpoint(origin, port)}", source_file=path,
                                   attrs={"origin": origin, "port": port, "to_origin": "",
                                          "scanned": row.get("scanned") or "", "reason": row.get("reason") or ""}))
    return out
