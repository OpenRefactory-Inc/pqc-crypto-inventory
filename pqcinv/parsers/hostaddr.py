"""hostname-addresses.csv from step 2: name,address,scanned_ports, one row for each address a scanned
website name resolved to; scanned_ports lists the ports the name was scanned on at that address
("443 8443"), and is empty for the addresses it was not scanned at. Not cryptography: these
"address" findings let the report line up an endpoint scanned by name with the same server scanned
by address, and stay out of the inventory and CBOM."""
from __future__ import annotations

import csv
import os

from ..model import Finding


def sniff(path, head: str) -> bool:
    return os.path.basename(path).startswith("hostname-addresses") and path.endswith(".csv")


def parse(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            name = (row.get("name") or "").strip().lower()
            addr = (row.get("address") or "").strip().lower()
            ports = [int(p) for p in (row.get("scanned_ports") or "").split() if p.isdigit()]
            if name and addr:
                out.append(Finding(name, "address", addr, "resolver", detail=f"{name} resolved to {addr}",
                                   source_file=path, attrs={"scanned_ports": ports}))
    return out
