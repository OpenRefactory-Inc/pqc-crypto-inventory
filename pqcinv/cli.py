"""Command line: pqc-inventory build <results-dir> [--out <dir>]"""
from __future__ import annotations

import argparse
import os
import re
import sys

from . import __version__
from .cbom import write_cbom
from . import expiry
from .classify import adjust_for_endpoints, classify
from .merge import mark_cdn_edges, merge, rollup, sort_findings, split_cdn, split_names
from . import exposure, roots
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
    # Nor are the names behind a CDN and their origins: they mark CDN edges and line sites up with origins.
    raw, cdns = split_cdn(raw, names)
    if not raw:
        print("No findings. Did the collectors write anything into the results folder?", file=sys.stderr)
        return 1
    # The root behind each chain a server sent, from a trust store (servers rarely send their root).
    store = roots.default_store() if args.trust_store is None else (None if args.trust_store == "none"
                                                                    else args.trust_store)
    if store:
        raw = roots.complete(raw, store)
    findings = sort_findings(mark_cdn_edges(expiry.mark(adjust_for_endpoints(merge(classify(raw, nss=args.nss)))), cdns))
    findings = exposure.mark(findings, names)     # who can see each: public, internal or unknown
    assets = rollup(findings, names, cdns)

    write_jsonl(findings, os.path.join(args.out, "findings.jsonl"))
    write_csv(inventory_rows(findings), os.path.join(args.out, "inventory.csv"), INVENTORY_COLUMNS)
    write_csv(assets, os.path.join(args.out, "assets.csv"), ASSET_COLUMNS)
    with open(os.path.join(args.out, "report.md"), "w", encoding="utf-8") as f:
        f.write(markdown(findings, assets, used, cdns=cdns))
    write_cbom(findings, os.path.join(args.out, "cbom.json"), spec=args.cbom_spec)

    print(f"{len(raw)} raw findings from {sum(used.values())} files, merged into {len(findings)}.",
          file=sys.stderr)
    if args.verbose and skipped:
        print(f"{len(skipped)} files were not recognized and were skipped.", file=sys.stderr)
    print(f"Wrote report.md, inventory.csv, assets.csv, findings.jsonl and cbom.json "
          f"(CycloneDX {args.cbom_spec}) to {args.out}", file=sys.stderr)
    return 0


def cmd_targets(args):
    """Write TLS and SSH host:port lists from nmap XML files (an IPv4 and an IPv6 run), for the
    detailed scanners."""
    import xml.etree.ElementTree as ET
    tls, ssh = [], []
    hosts = [h for path in args.nmap_xml for h in ET.parse(path).getroot().iter("host")]
    for host in hosts:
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
    from . import cdn, hostnames
    nets, warnings = hostnames.parse_ranges(args.ranges)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    names = hostnames.read_names(args.domains, args.names_files)
    with open(args.found, encoding="utf-8") as f:
        found = hostnames.parse_found(f.read().splitlines())
    cdn_of = cdn.detector(cdn.load(), chain=cdn.chain)
    got = hostnames.check_names(names, nets, found, resolve=hostnames.resolve, cdn_of=cdn_of)
    cdn_rows = list(got.cdn)
    if args.extra:
        with open(args.extra, encoding="utf-8") as f:
            cdn_rows += hostnames.check_extra(f.read().splitlines(), resolve=hostnames.resolve, cdn_of=cdn_of)
    lines = []
    if args.origins:
        with open(args.origins, encoding="utf-8") as f:
            lines = f.read().splitlines()
    if args.cloud:
        # The origins step 6 found on its last run; a site in CDN_ORIGINS keeps what is listed there.
        from .parsers import detect
        listed = {hostnames.clean_name(x.split()[0]) for x in lines if len(x.split()) == 2 and not x.startswith("#")}
        found_by_cloud = []
        for fn in sorted(os.listdir(args.cloud)) if os.path.isdir(args.cloud) else []:
            hit = detect(os.path.join(args.cloud, fn))
            if hit and hit[0] in ("aws", "cloudflare"):
                found_by_cloud += hit[1].parse(os.path.join(args.cloud, fn))
        lines += hostnames.cloud_origins(found_by_cloud, listed)
    origins = hostnames.Origins()
    if lines:
        origins = hostnames.check_origins(lines, nets, found, resolve=hostnames.resolve)
        for w in origins.warnings:
            print(f"warning: {w}", file=sys.stderr)
    with open(args.targets, "w", encoding="utf-8") as f:
        f.write("".join(t + "\n" for t in got.targets + origins.targets))
    if args.map:
        with open(args.map, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["name", "address", "scanned_ports"])
            w.writerows(got.mapping + origins.mapping)
    if args.cdn:
        seen = set()
        with open(args.cdn, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["name", "cdn", "matched_by", "addresses"])
            for name, which, by, addrs in cdn_rows:
                if name not in seen:
                    seen.add(name)
                    w.writerow([name, which, by, " ".join(addrs)])
    if args.origins_out and (args.origins or args.cloud):
        with open(args.origins_out, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["site", "origin", "port", "scanned", "reason"])
            w.writerows(origins.rows)
    if args.review:
        with open(args.review, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["name", "addresses", "reason"])
            w.writerows((n, " ".join(a), why) for n, a, why in got.review)
    scanned = len({n for n, _, ports in got.mapping if ports})
    print(f"{len(names)} website names: {scanned} resolve only to addresses inside SCAN_RANGES, with TLS "
          f"services found there, and will be scanned ({len(got.targets)} targets), {len(got.review)} will not"
          + (f" (see {args.review})" if args.review and got.review else "") + ".", file=sys.stderr)
    if cdn_rows:
        print(f"{len({r[0] for r in cdn_rows})} names are behind a CDN"
              + (f" (see {args.cdn})" if args.cdn else "") + ".", file=sys.stderr)
    if origins.rows:
        print(f"{sum(r[3] == 'yes' for r in origins.rows)} of {len(origins.rows)} CDN origins are inside "
              "SCAN_RANGES and will be scanned" + (f" (see {args.origins_out})" if args.origins_out else "") + ".",
              file=sys.stderr)
    return 0


def cmd_cdn_ranges(args):
    """Show the CDN rule table, or, for maintainers, refresh its copy of the CDNs' published address
    ranges. A scan never runs this: it uses the copy in the package."""
    from . import cdn
    if args.refresh:
        for name, n in cdn.refresh(args.table).items():
            print(f"{name}: {n} ranges", file=sys.stderr)
        print(f"Wrote {args.table or cdn.TABLE}", file=sys.stderr)
        return 0
    for c in cdn.load(args.table):
        ranges = c.get("ranges") or []
        where = (f"{len(ranges)} address ranges copied {c.get('ranges_copied', '')}" if ranges
                 else c.get("ranges_note", "no address ranges"))
        suffixes = c.get("cname_suffixes") or []
        cnames = f"CNAME *.{', *.'.join(suffixes)}" if suffixes else "no CNAME suffixes"
        print(f"{c['name']}: {cnames}; {where}")
    return 0


def cmd_testssl_site(args):
    """File a testssl.sh JSON file, written for a site's name at a CDN's origin, under the origin."""
    from .parsers.testssl import file_under
    file_under(args.json, args.asset, args.site)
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
    b.add_argument("--trust-store", help="PEM bundle of root CAs to complete each server's chain with its root "
                                         "(default: the system's CA bundle; 'none' to leave chains as sent)")
    b.add_argument("-v", "--verbose", action="store_true", help="list every file and its finding count")
    b.set_defaults(func=cmd_build)
    t = sub.add_parser("targets", help="write TLS and SSH target lists from nmap XML")
    t.add_argument("nmap_xml", nargs="+")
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
    h.add_argument("--extra", help="EXTRA_TLS_TARGETS: its names are checked for a CDN, never left out")
    h.add_argument("--cdn", help="CSV file for name,cdn,matched_by,addresses of the names behind a CDN")
    h.add_argument("--origins", help="CDN_ORIGINS: 'site origin:port' lines; the origins inside SCAN_RANGES "
                                     "are added to the targets")
    h.add_argument("--cloud", help="step 6's results folder: the origins its CloudFront and Cloudflare files name "
                                   "are checked as CDN_ORIGINS lines are, unless CDN_ORIGINS lists the site")
    h.add_argument("--origins-out", help="CSV file for site,origin,port,scanned,reason of each CDN_ORIGINS line")
    h.set_defaults(func=cmd_hostnames)
    c = sub.add_parser("cdn-ranges", help="show the CDN rule table; --refresh (maintainers only) re-reads the "
                                          "address ranges the CDNs publish")
    c.add_argument("--refresh", action="store_true", help="fetch the published ranges and rewrite the table")
    c.add_argument("--table", help="the table file (default: the one in the package)")
    c.set_defaults(func=cmd_cdn_ranges)
    g = sub.add_parser("pq-groups", help="pick the post-quantum groups from 'openssl list -tls-groups' on stdin")
    g.set_defaults(func=cmd_pq_groups)
    s = sub.add_parser("testssl-site", help="file a testssl.sh JSON file checked with a site's name at a CDN's "
                                            "origin under the origin (step 2 runs this)")
    s.add_argument("json")
    s.add_argument("--asset", required=True, help="the origin: a name or an address")
    s.add_argument("--site", required=True, help="the site name testssl.sh sent")
    s.set_defaults(func=cmd_testssl_site)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
