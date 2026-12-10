"""Output of collectors/02-network/pq-check.sh: CSV of
target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq.

pq_hybrid_accepted is yes, no or unknown (the check got no clear answer; pq_detail says why).
pq_group is the post-quantum group the server accepted, which may be pure ML-KEM, not a hybrid,
despite the column name. Files without it come from the check that offered only X25519MLKEM768.
default_group may be RSA-N: RSA key exchange on TLS 1.2 or older, read as RSA key transport
with the server's key size.
default_detail is set when default_group was not agreed by the default handshake: a
Diffie-Hellman key OpenSSL refused as too small, whose size was read at security level 0, or a
group agreed only when no post-quantum group was offered, or both.
breaks_on_pq is yes when the server answered only a classical offer: it drops or resets post-quantum
offers. That becomes a "compatibility" finding, not a key exchange, and default_group is the
classical group it agreed on.
site_name is the site name sent instead of the target's own, for a CDN's origin checked as the CDN
reaches it; it becomes attrs site_name on the row's findings, so each site's result is kept apart.
Older files have no site_name, breaks_on_pq, pq_group or default_detail column, and the oldest no
pq_detail and only yes or no.
"""
from __future__ import annotations

import csv
import os

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return os.path.basename(path).startswith("pq-check") and path.endswith(".csv")


def parse(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            target = row.get("target", "")
            host, port = n.split_target(target)
            first = len(out)
            if row.get("pq_hybrid_accepted") == "yes":
                accepted = (row.get("pq_group") or "").strip() or "X25519MLKEM768"
                out.append(Finding(host, "key_exchange", n.tls_group(accepted), "openssl", port, "tls",
                                   detail=f"server accepted {accepted}", source_file=path))
            elif row.get("pq_hybrid_accepted") == "unknown":
                # Not a key exchange finding: nothing was seen, so it must not count as "no".
                why = (row.get("pq_detail") or "").strip()
                out.append(Finding(host, "check", "post-quantum key exchange: unknown", "openssl", port, "tls",
                                   detail="post-quantum check got no clear answer" + (f": {why}" if why else ""),
                                   source_file=path, attrs={"pq_probe": "unknown", "pq_detail": why}))
            breaks = (row.get("breaks_on_pq") or "").strip() == "yes"
            if breaks:
                # Not a key exchange finding: it says which clients fail, not what is negotiated.
                out.append(Finding(host, "compatibility", "breaks when offered post-quantum key exchange",
                                   "openssl", port, "tls",
                                   detail="no answer to post-quantum offers; answered a classical-only offer",
                                   source_file=path, attrs={"breaks_on_pq": True}))
            group = (row.get("default_group") or "").strip()
            if group and group != "<NULL>":
                attrs = {"default": True}
                too_small = "too small" in (row.get("default_detail") or "")
                if breaks:
                    detail = f"{group} agreed only when no post-quantum group was offered"
                    if too_small:
                        detail += ("; a normal OpenSSL 3 client refuses this key as too small; "
                                   "size read at security level 0")
                    attrs["classical_only"] = True
                elif (row.get("default_detail") or "").strip():
                    detail = (f"a normal OpenSSL 3 client refuses this {group} key as too small; "
                              "size read at security level 0")
                else:
                    detail = f"default handshake negotiated {group}"
                out.append(Finding(host, "key_exchange", n.tls_group(group.split(",")[0]), "openssl", port,
                                   "tls", detail=detail, source_file=path, attrs=attrs))
            site = n.host(row.get("site_name"))
            if site and site != host:
                for f in out[first:]:
                    f.attrs = dict(f.attrs or {}, site_name=site)
    return out
