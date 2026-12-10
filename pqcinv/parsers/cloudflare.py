"""Output of collectors/06-cloud/cloudflare-collect.sh: one JSON file per zone, tagged "cloudflare".

  {"pqcinv": "cloudflare", "zone": "example.com",
   "settings": {"ssl", "always_use_https", "min_tls_version", "tls_1_3"},
   "authenticated_origin_pulls": true or false,
   "records": [{"type", "name", "content", "proxied"}],
   "certificate_packs": [{"type", "status", "certificate_authority",
                          "certificates": [{"hosts", "issuer", "signature", "expires_on", "status"}]}]}

A part the token could not read is null and gives no findings.

Each proxied A, AAAA or CNAME record is a site behind Cloudflare and names its origin: the record's
address, or the name a CNAME points at. It gives:
- a "cdn" finding, so the site's scan results are reported as Cloudflare's edge (not cryptography);
- an "origin" finding, lining the site up with its origin in the report (not cryptography). A CNAME to
  *.cfargotunnel.com is a Cloudflare Tunnel: there is no address to scan;
- the zone's SSL mode, how Cloudflare connects to that origin, as a protocol finding of service
  cloudflare-origin, rated as CloudFront's origin setting is. off and flexible send HTTP to the origin.
  full and strict use the visitor's protocol, so HTTP when visitors may use HTTP (always_use_https off);
  full does not check the origin's certificate; strict and origin_pull do;
- the edge's minimum TLS version and whether TLS 1.3 is on, as a policy finding of service cloudflare
  on port 443.
Each edge certificate is a signature finding with its signature algorithm (Cloudflare's API gives no
key size), its issuer and expiry date.
"""
from __future__ import annotations

import json
import re

from ..model import Finding
from .. import normalize as n
from .aws import FOUND_LATER, NO_TLS

CDN = "Cloudflare"
TUNNEL = "Cloudflare Tunnel"


def sniff(path, head: str) -> bool:
    return path.endswith(".json") and re.search(r'"pqcinv"\s*:\s*"cloudflare"', head) is not None


def _to_origin(settings, aop):
    """(algorithm of the cloudflare-origin finding, the port Cloudflare uses, the setting in words)."""
    ssl = (settings or {}).get("ssl")
    visitors_http = (settings or {}).get("always_use_https") != "on"
    if ssl in ("off", "flexible"):
        return "HTTP only", 80, f"HTTP only (SSL mode {ssl})"
    if ssl in ("full", "strict") and visitors_http:
        return "HTTP when visitors use HTTP", 443, f"HTTP when visitors use HTTP (SSL mode {ssl})"
    if ssl == "full":
        alg = "HTTPS, origin certificate not checked"
    elif ssl in ("strict", "origin_pull"):
        alg = "HTTPS, origin certificate checked"
    else:
        return "unknown:SSL mode not recorded", 443, "SSL mode not recorded"
    return alg, 443, f"{alg} (SSL mode {ssl})" + (", client certificate sent" if aop else "")


def parse(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    zone = d.get("zone", "")
    settings, aop = d.get("settings"), d.get("authenticated_origin_pulls")
    out = []
    sites = []
    for r in d.get("records") or []:
        if not r.get("proxied") or r.get("type") not in ("A", "AAAA", "CNAME"):
            continue
        site, origin = n.host(r.get("name")), n.host(r.get("content"))
        if not site or not origin:
            continue
        det = f"Cloudflare zone {zone}: {r.get('type')} {site} -> {origin}"
        if site not in sites:
            sites.append(site)
            # Not cryptography: marks the name as a Cloudflare edge, taken out before classification.
            out.append(Finding(site, "cdn", CDN, "cloudflare", detail=det, source_file=path,
                               attrs={"matched_by": "cloudflare"}))
        if r.get("type") == "CNAME" and (origin == "cfargotunnel.com" or origin.endswith(".cfargotunnel.com")):
            out.append(Finding(site, "origin", origin, "cloudflare", detail=det, source_file=path,
                               attrs={"origin": origin, "port": "", "to_origin": TUNNEL, "scanned": "no",
                                      "reason": f"{TUNNEL}: no address to scan"}))
            continue
        if settings is None:
            continue
        alg, port, setting = _to_origin(settings, aop)
        out.append(Finding(site, "origin", n.endpoint(origin, port), "cloudflare", detail=det, source_file=path,
                           attrs={"origin": origin, "port": port, "to_origin": setting, "scanned": "no",
                                  "reason": NO_TLS if alg == "HTTP only" else FOUND_LATER}))
        # The asset names the site and the origin, so each origin's setting is its own finding.
        out.append(Finding(f"{site} -> {n.endpoint(origin, port)}", "protocol", alg, "cloudflare", None,
                           "cloudflare-origin", observed="configured", detail=f"{det}: {setting}",
                           source_file=path, attrs={"cdn": CDN, "origin": origin, "origin_port": port,
                                                    "authenticated_origin_pulls": aop}))
    if settings is not None:
        low = n.tls_protocol("TLSv" + str(settings.get("min_tls_version") or "")) \
            if settings.get("min_tls_version") else ""
        tls13 = settings.get("tls_1_3")
        pol = f"minimum {low or 'TLS version not recorded'}, TLS 1.3 {'on' if tls13 in ('on', 'zrt') else tls13 or '?'}"
        for site in sites:
            out.append(Finding(site, "policy", pol, "cloudflare", 443, "cloudflare", observed="configured",
                               detail=f"Cloudflare zone {zone} edge settings", source_file=path,
                               attrs={"min_tls": low, "tls_1_3": tls13 or ""}))
    for pack in d.get("certificate_packs") or []:
        for c in pack.get("certificates") or []:
            if not c.get("signature") or (c.get("status") or "active") != "active":
                continue
            hosts = c.get("hosts") or []
            asset = n.host(hosts[0].removeprefix("*.")) if hosts else zone
            out.append(Finding(asset, "signature", n.sig_alg(c["signature"]), "cloudflare", None, "cloudflare",
                               observed="present",
                               detail=f"Cloudflare {pack.get('type', '')} edge certificate for {', '.join(hosts)}, "
                                      f"issued by {c.get('issuer', '')}",
                               source_file=path,
                               attrs={"role": "cert_signature", "issuer": c.get("issuer", ""),
                                      "not_after": c.get("expires_on", ""), "subject": f"CN={hosts[0] if hosts else zone}"}))
    return out
