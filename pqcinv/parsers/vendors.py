"""collectors/07-vendors/vendor-answers.csv, filled in by hand from vendor replies."""
from __future__ import annotations

import csv
import os

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return os.path.basename(path).startswith("vendor-answers") and path.endswith(".csv")


def parse(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row.get("vendor") or "").lstrip().startswith("#"):
                continue                      # comment lines in the template
            product = (row.get("product") or row.get("vendor") or "").strip()
            if not product:
                continue
            pq = (row.get("pq_support") or "unknown").strip().lower()
            date = (row.get("pq_date") or "").strip()
            label = f"post-quantum: {pq}" + (f" ({date})" if date else "")
            det = f"answered {row.get('answer_date', '')}. {row.get('notes', '')}".strip()
            out.append(Finding(product, "vendor", label, "vendor", None, "vendor", observed="reported",
                               detail=det, source_file=path))
            for kex in (row.get("key_exchange") or "").split(";"):
                if kex.strip():
                    out.append(Finding(product, "key_exchange", n.tls_group(kex.strip()), "vendor", None,
                                       "vendor", observed="reported", detail=kex.strip(), source_file=path))
            for sig in (row.get("signatures") or "").split(";"):
                if sig.strip():
                    alg = n.jose_alg(sig.strip())
                    if alg.startswith("unknown"):
                        alg = n.parse_key_text(sig.strip())
                    out.append(Finding(product, "signature", alg, "vendor", None, "vendor", observed="reported",
                                       detail=sig.strip(), source_file=path))
    return out
