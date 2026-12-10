"""Find result files and send each one to the parser that understands it.

Files are recognized by their content, not their folder, so you can drop tool output
anywhere under the results directory.
"""
from __future__ import annotations

import os
import sys

from . import aws, cdn, chain, cloudflare, credentials, dns, host, hostaddr, jwks, nmap, pqcheck, saml, sshaudit, syft, testssl, udp, vendors, zeek

# Order matters: the more specific sniffers go first.
PARSERS = [
    ("credentials", credentials),
    ("aws", aws),
    ("cloudflare", cloudflare),
    ("jwks", jwks),
    ("dns", dns),
    ("saml", saml),
    ("udp", udp),
    ("host-crypto", host),
    ("vendors", vendors),
    ("pq-check", pqcheck),
    ("cert-chain", chain),
    ("hostname-addresses", hostaddr),
    ("cdn", cdn),
    ("nmap", nmap),
    ("ssh-audit", sshaudit),
    ("testssl", testssl),
    ("syft", syft),
    ("zeek", zeek),
]

_SKIP_DIRS = {".git", "__pycache__", "node_modules"}


def detect(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            head = f.read(8192)
    except OSError:
        return None
    for name, mod in PARSERS:
        if mod.sniff(path, head):
            return name, mod
    return None


def parse_dir(root, verbose=False):
    findings, used, skipped = [], {}, []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            path = os.path.join(dirpath, fn)
            hit = detect(path)
            if not hit:
                skipped.append(path)
                continue
            name, mod = hit
            try:
                got = mod.parse(path)
            except Exception as e:  # one bad file should not stop the run
                print(f"warning: could not parse {path} as {name}: {e}", file=sys.stderr)
                continue
            findings += got
            used.setdefault(name, 0)
            used[name] += 1
            if verbose:
                print(f"  {name:12s} {len(got):5d} findings  {path}", file=sys.stderr)
    return findings, used, skipped
