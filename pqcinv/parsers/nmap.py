"""nmap XML output, with the ssl-enum-ciphers, ssl-cert and ssh2-enum-algos scripts."""
from __future__ import annotations

import xml.etree.ElementTree as ET

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return path.endswith(".xml") and "<nmaprun" in head


def _table(el, key):
    for t in el.findall("table"):
        if t.get("key") == key:
            return t
    return None


def _elem(el, key):
    for e in el.findall("elem"):
        if e.get("key") == key:
            return (e.text or "").strip()
    return ""


def parse(path):
    out = []
    root = ET.parse(path).getroot()
    for host in root.iter("host"):
        addr_el = host.find("address")
        addr = n.host(addr_el.get("addr")) if addr_el is not None else "unknown"
        # Findings are filed under the address nmap connected to. Its PTR name goes into attrs only:
        # filed under that name, they would merge with what was found by connecting to the name,
        # which may be another server.
        hn = host.find("hostnames/hostname")
        ptr = n.host(hn.get("name")) if hn is not None and hn.get("name") not in (None, "", "localhost") else ""
        asset = addr
        for port in host.iter("port"):
            portid = int(port.get("portid"))
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            for script in port.findall("script"):
                sid = script.get("id")
                if sid == "ssh2-enum-algos":
                    found = _ssh(script, asset, portid, path)
                elif sid == "ssl-enum-ciphers":
                    found = _tls(script, asset, portid, path)
                elif sid == "ssl-cert":
                    found = _cert(script, asset, portid, path)
                else:
                    continue
                if ptr:
                    for f in found:
                        f.attrs["ptr_name"] = ptr
                out += found
    return out


def _ssh(script, asset, port, path):
    out = []
    out.append(Finding(asset, "protocol", "SSH-2", "nmap", port, "ssh", detail="ssh2-enum-algos", source_file=path))
    kex = _table(script, "kex_algorithms")
    for e in (kex.findall("elem") if kex is not None else []):
        name = n.ssh_kex(e.text or "")
        if name:
            out.append(Finding(asset, "key_exchange", name, "nmap", port, "ssh", detail=e.text, source_file=path))
    hk = _table(script, "server_host_key_algorithms")
    for e in (hk.findall("elem") if hk is not None else []):
        out.append(Finding(asset, "signature", n.ssh_hostkey(e.text or ""), "nmap", port, "ssh",
                           detail=e.text, source_file=path, attrs={"role": "host_key"}))
    return out


def _tls(script, asset, port, path):
    out = []
    for proto in script.findall("table"):
        pname = proto.get("key") or ""
        if not pname.upper().startswith(("TLS", "SSL")):
            continue
        out.append(Finding(asset, "protocol", n.tls_protocol(pname), "nmap", port, "tls", detail=pname,
                           source_file=path))
        ciphers = _table(proto, "ciphers")
        seen = set()
        for c in (ciphers.findall("table") if ciphers is not None else []):
            kex = _elem(c, "kex_info")
            if kex and kex not in seen:
                seen.add(kex)
                out.append(Finding(asset, "key_exchange", n.tls_group(kex), "nmap", port, "tls",
                                   detail=f"{pname} {kex}", source_file=path))
    return out


def _dn(table):
    if table is None:
        return ""
    parts = [f"{_short(e.get('key'))}={(e.text or '').strip()}" for e in table.findall("elem")]
    return ", ".join(parts)


def _short(key):
    return {"commonName": "CN", "organizationName": "O", "organizationalUnitName": "OU",
            "countryName": "C", "stateOrProvinceName": "ST", "localityName": "L"}.get(key, key)


def _cert_attrs(script, bits):
    a = {"role": "cert_key", "subject": _dn(_table(script, "subject")), "issuer": _dn(_table(script, "issuer"))}
    val = _table(script, "validity")
    if val is not None:
        a["not_before"] = _elem(val, "notBefore")
        a["not_after"] = _elem(val, "notAfter")
    if bits.isdigit():
        a["key_bits"] = int(bits)
    a["fingerprint_sha1"] = _elem(script, "sha1")
    return a


def _cert(script, asset, port, path):
    out = []
    pub = _table(script, "pubkey")
    if pub is not None:
        ktype = _elem(pub, "type")
        bits = _elem(pub, "bits")
        curve = ""
        ec = _table(pub, "ecdhparams")
        if ec is not None:
            cp = _table(ec, "curve_params")
            if cp is not None:
                curve = _elem(cp, "curve")
        subj = _table(script, "subject")
        cn = _elem(subj, "commonName") if subj is not None else ""
        out.append(Finding(asset, "certificate", n.cert_key(ktype, int(bits) if bits.isdigit() else None, curve),
                           "nmap", port, "tls", detail=f"CN={cn} {ktype} {bits} {curve}".strip(),
                           source_file=path, attrs=_cert_attrs(script, bits)))
    sig = _elem(script, "sig_algo")
    if sig:
        out.append(Finding(asset, "signature", n.sig_alg(sig), "nmap", port, "tls",
                           detail=f"certificate signed with {sig}", source_file=path,
                           attrs={"role": "cert_signature"}))
    return out
