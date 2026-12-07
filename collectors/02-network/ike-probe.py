#!/usr/bin/env python3
"""Ask an IKEv2 VPN server which key exchange groups it accepts. Standard library only.

ike-scan can't do this: its IKEv2 offer is fixed to old SHA-1 and MD5 settings, so modern
servers just say "no proposal chosen". This probe sends one IKE_SA_INIT per group. Each
offers a wide set of modern ciphers but only that one group, plus a deliberately mismatched
key share. A server that accepts the group answers INVALID_KE_PAYLOAD and names the group it
wants (RFC 7296, section 1.3). One that doesn't answers NO_PROPOSAL_CHOSEN. No tunnel is
built, and no keys or secrets are sent.

It tests the main key exchange only. Post-quantum "additional key exchanges" (RFC 9370) are
not probed yet; the host collector reads them from strongSwan configs instead.

Usage: ike-probe.py HOST [HOST ...] > ike.jsonl     (UDP port 500)
"""
from __future__ import annotations

import json
import os
import socket
import struct
import sys
import time

GROUPS = {
    1: "DH-768", 2: "DH-1024", 5: "DH-1536", 14: "DH-2048", 15: "DH-3072", 16: "DH-4096",
    19: "P-256", 20: "P-384", 21: "P-521", 31: "X25519", 32: "X448",
    # ML-KEM as the main key exchange, per the IANA IKEv2 registry. Check as drafts settle.
    35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024",
}
NOTIFY = {14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD", 16390: "COOKIE"}


def _transform(ttype, tid, keylen=None, last=False):
    attr = struct.pack("!HH", 0x800E, keylen) if keylen else b""
    body = struct.pack("!BBH", ttype, 0, tid) + attr
    return struct.pack("!BBH", 0 if last else 3, 0, 4 + len(body)) + body


def _proposal(num, transforms, last):
    body = b"".join(_transform(*t[:3], last=(i == len(transforms) - 1)) for i, t in enumerate(transforms))
    head = struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(transforms))
    return head + body


def _packet(group, cookie=None):
    integ = [(3, 12), (3, 13), (3, 14), (3, 2)]          # SHA2-256/384/512, SHA1
    prf = [(2, 5), (2, 6), (2, 7), (2, 2)]
    cbc = [(1, 12, 256), (1, 12, 128)] + prf + integ + [(4, group)]
    aead = [(1, 20, 256), (1, 20, 128), (1, 28)] + prf + [(4, group)]
    sa = _proposal(1, cbc, False) + _proposal(2, aead, True)
    ke_group = 2      # a 128-byte group-2 share. For any other group this is a deliberate mismatch.
    ke_data = os.urandom(128)
    nonce = os.urandom(32)
    payloads = []
    if cookie is not None:
        n = struct.pack("!BBH", 0, 0, 16390) + cookie
        payloads.append((41, n))
    payloads += [(33, sa), (34, struct.pack("!HH", ke_group, 0) + ke_data), (40, nonce)]
    body = b""
    for i, (_t, data) in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        body += struct.pack("!BBH", nxt, 0, 4 + len(data)) + data
    spi = os.urandom(8)
    hdr = spi + b"\0" * 8 + struct.pack("!BBBBII", payloads[0][0], 0x20, 34, 0x08, 0, 28 + len(body))
    return hdr + body


def _parse(resp):
    """Return ('accepted'|'rejected'|'other', detail, cookie)."""
    if len(resp) < 28:
        return "other", "short reply", None
    nxt, off, saw_sa = resp[16], 28, False
    while nxt and off + 4 <= len(resp):
        _, _, plen = struct.unpack("!BBH", resp[off:off + 4])
        data = resp[off + 4:off + plen]
        if nxt == 41 and len(data) >= 4:
            spi_size = data[1]
            ntype = struct.unpack("!H", data[2:4])[0]
            ndata = data[4 + spi_size:]
            if ntype == 17 and len(ndata) >= 2:
                return "accepted", f"server wants group {struct.unpack('!H', ndata[:2])[0]}", None
            if ntype == 14:
                return "rejected", "NO_PROPOSAL_CHOSEN", None
            if ntype == 16390:
                return "cookie", "", ndata
            if ntype < 16384:
                return "other", NOTIFY.get(ntype, f"error notify {ntype}"), None
        if nxt == 33:
            saw_sa = True
        nxt = resp[off]
        off += plen
    return ("accepted", "server chose the proposal", None) if saw_sa else ("other", "no notify", None)


def probe(host, group, timeout=3.0):
    addr = socket.getaddrinfo(host, 500, type=socket.SOCK_DGRAM)[0]
    s = socket.socket(addr[0], socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        cookie = None
        for _ in range(2):
            s.sendto(_packet(group, cookie), addr[4])
            try:
                resp, _ = s.recvfrom(4096)
            except socket.timeout:
                return "no_answer", "no reply"
            result, detail, cookie = _parse(resp)
            if result != "cookie":
                return result, detail
        return "other", "cookie loop"
    finally:
        s.close()


def main(hosts):
    for host in hosts:
        answered = False
        for g, name in GROUPS.items():
            try:
                result, detail = probe(host, g)
            except OSError as e:
                result, detail = "error", str(e)
            if result in ("no_answer", "error") and not answered:
                print(json.dumps({"pqcinv": "ike", "target": host, "port": 500, "result": "no_answer",
                                  "detail": detail}))
                break
            answered = True
            print(json.dumps({"pqcinv": "ike", "target": host, "port": 500, "version": "IKEv2",
                              "group_id": g, "group": name, "result": result, "detail": detail}))
            time.sleep(0.2)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
