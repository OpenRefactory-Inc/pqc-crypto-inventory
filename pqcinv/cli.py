"""Command line: pqc-inventory build <results-dir> [--out <dir>]"""
from __future__ import annotations

import argparse
import os
import re
import sys

from . import __version__
from .cbom import write_cbom
from .classify import adjust_for_endpoints, classify
from .merge import merge, rollup, sort_findings, split_names
from .model import write_jsonl
from .parsers import parse_dir
from .report import ASSET_COLUMNS, INVENTORY_COLUMNS, inventory_rows, markdown, write_csv


def cmd_build(args):
    if not os.path.isdir(args.results):
        print(f"error: {args.results} is not a directory", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    print(f"Reading results from {args.results}", file=sys.stderr)
    raw, used, skipped = parse_dir(args.results, verbose=args.verbose)
    # The addresses website names resolved to are not findings: they only line up names and addresses.
    raw, names = split_names(raw)
    if not raw:
        print("No findings. Did the collectors write anything into the results folder?", file=sys.stderr)
        return 1
    findings = sort_findings(adjust_for_endpoints(merge(classify(raw, nss=args.nss))))
    assets = rollup(findings, names)

    write_jsonl(findings, os.path.join(args.out, "findings.jsonl"))
    write_csv(inventory_rows(findings), os.path.join(args.out, "inventory.csv"), INVENTORY_COLUMNS)
    write_csv(assets, os.path.join(args.out, "assets.csv"), ASSET_COLUMNS)
    with open(os.path.join(args.out, "report.md"), "w", encoding="utf-8") as f:
        f.write(markdown(findings, assets, used))
    write_cbom(findings, os.path.join(args.out, "cbom.json"), spec=args.cbom_spec)

    print(f"{len(raw)} raw findings from {sum(used.values())} files, merged into {len(findings)}.",
          file=sys.stderr)
    if args.verbose and skipped:
        print(f"{len(skipped)} files were not recognized and were skipped.", file=sys.stderr)
    print(f"Wrote report.md, inventory.csv, assets.csv, findings.jsonl and cbom.json "
          f"(CycloneDX {args.cbom_spec}) to {args.out}", file=sys.stderr)
    return 0


def cmd_targets(args):
    """Write TLS and SSH host:port lists from an nmap XML file, for the detailed scanners."""
    import xml.etree.ElementTree as ET
    tls, ssh = [], []
    root = ET.parse(args.nmap_xml).getroot()
    for host in root.iter("host"):
        addr = host.find("address").get("addr")
        for port in host.iter("port"):
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            target = f"[{addr}]:{port.get('portid')}" if ":" in addr else f"{addr}:{port.get('portid')}"
            svc = port.find("service")
            name = svc.get("name", "") if svc is not None else ""
            tunnel = svc.get("tunnel", "") if svc is not None else ""
            scripts = {s.get("id") for s in port.findall("script")}
            if name == "ssh" or "ssh2-enum-algos" in scripts:
                ssh.append(target)
            elif tunnel == "ssl" or scripts & {"ssl-cert", "ssl-enum-ciphers"} or name in ("https", "ssl"):
                tls.append(target)
    for path, items in ((args.tls, tls), (args.ssh, ssh)):
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write("".join(t + "\n" for t in sorted(set(items))))
    print(f"{len(set(tls))} TLS and {len(set(ssh))} SSH targets", file=sys.stderr)
    return 0


def cmd_hostnames(args):
    """Write the website names step 2 may scan, each pinned to an address where nmap found TLS
    services ("name:port address" lines), a name,address,scanned_ports CSV with one row per address
    of each, and a review CSV of the names left out, with their addresses and why."""
    import csv
    from . import hostnames
    nets, warnings = hostnames.parse_ranges(args.ranges)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    names = hostnames.read_names(args.domains, args.names_files)
    with open(args.found, encoding="utf-8") as f:
        found = hostnames.parse_found(f.read().splitlines())
    got = hostnames.check_names(names, nets, found, resolve=hostnames.resolve)
    with open(args.targets, "w", encoding="utf-8") as f:
        f.write("".join(t + "\n" for t in got.targets))
    if args.map:
        with open(args.map, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["name", "address", "scanned_ports"])
            w.writerows(got.mapping)
    if args.review:
        with open(args.review, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["name", "addresses", "reason"])
            w.writerows((n, " ".join(a), why) for n, a, why in got.review)
    scanned = len({n for n, _, ports in got.mapping if ports})
    print(f"{len(names)} website names: {scanned} resolve only to addresses inside SCAN_RANGES, with TLS "
          f"services found there, and will be scanned ({len(got.targets)} targets), {len(got.review)} will not"
          + (f" (see {args.review})" if args.review and got.review else "") + ".", file=sys.stderr)
    return 0


def cmd_pq_groups(args):
    """Print the post-quantum TLS groups in "openssl list -tls-groups" output read from stdin, one
    per line, in the order pq-check.sh offers them: X25519MLKEM768 first, as browsers use it; then
    the other hybrids (a classical part before ML-KEM, such as SecP256r1MLKEM768) in OpenSSL's
    order; then pure ML-KEM (names that start with it), strongest first, so ML-KEM-512 is last.
    Uses the classifier's own rule for what is post-quantum, so pq-check.sh tries new groups as
    they come."""
    from .classify import is_post_quantum
    names = dict.fromkeys(g for g in re.split(r"[:\s]+", sys.stdin.read()) if is_post_quantum(g))

    def rank(g):
        if g == "X25519MLKEM768":
            return (0, 0)
        pure = re.match(r"ML-?KEM-?(\d*)", g, re.I)
        if not pure:
            return (1, 0)                       # hybrid: keep OpenSSL's order (the sort is stable)
        return (2, -int(pure.group(1) or 0))   # pure ML-KEM: strongest first

    for g in sorted(names, key=rank):
        print(g)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="pqc-inventory",
                                description="Build a cryptographic inventory from scanner output.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="parse, classify and merge all results into an inventory")
    b.add_argument("results", help="folder with collector output (searched recursively)")
    b.add_argument("--out", default="inventory", help="output folder (default: ./inventory)")
    b.add_argument("--cbom-spec", choices=["1.6", "1.7"], default="1.6",
                   help="CycloneDX version for cbom.json (default 1.6, also published as ECMA-424)")
    b.add_argument("--nss", action="store_true",
                   help="add the CNSA notes that apply to US national security systems")
    b.add_argument("--cbom", action="store_true", help=argparse.SUPPRESS)  # cbom.json is always written now
    b.add_argument("-v", "--verbose", action="store_true", help="list every file and its finding count")
    b.set_defaults(func=cmd_build)
    t = sub.add_parser("targets", help="write TLS and SSH target lists from nmap XML")
    t.add_argument("nmap_xml")
    t.add_argument("--tls", help="file for TLS host:port targets")
    t.add_argument("--ssh", help="file for SSH host:port targets")
    t.set_defaults(func=cmd_targets)
    h = sub.add_parser("hostnames", help="pick the website names whose every address is inside SCAN_RANGES "
                                         "and pin each to an address where nmap found TLS services")
    h.add_argument("names_files", nargs="*", help="files with one name per line (ct-hostnames-<domain>.txt)")
    h.add_argument("--ranges", default="", help="SCAN_RANGES: CIDR blocks and single addresses")
    h.add_argument("--domains", default="", help="DOMAINS: space-separated names")
    h.add_argument("--found", required=True,
                   help="the TLS services nmap found: a file of addr:port lines (IPv6 bracketed)")
    h.add_argument("--targets", required=True,
                   help="file for 'name:port address' targets (IPv6 address unbracketed)")
    h.add_argument("--map", help="CSV file for name,address,scanned_ports rows of the targets")
    h.add_argument("--review", help="CSV file for the names left out, with their addresses and why")
    h.set_defaults(func=cmd_hostnames)
    g = sub.add_parser("pq-groups", help="pick the post-quantum groups from 'openssl list -tls-groups' on stdin")
    g.set_defaults(func=cmd_pq_groups)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
