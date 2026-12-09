"""Zeek ssl.log, ssh.log and x509.log, in JSON (LogAscii::use_json=T) or the default TSV format."""
from __future__ import annotations

import json
import os

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    base = os.path.basename(path)
    if not base.endswith(".log") and not base.endswith(".log.json"):
        return False
    return any(k in head for k in ('"curve"', '"kex_alg"', '"certificate.', "#path\tssl", "#path\tssh",
                                   "#path\tx509", '"server_name"', '"host_key_alg"'))


def _rows(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.readline()
        f.seek(0)
        if first.startswith("{"):
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue
            return
        fields, unset = [], "-"
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#unset_field"):
                unset = line.split("\t")[1]
            elif line.startswith("#") or not fields:
                continue
            else:
                vals = line.split("\t")
                yield {k: v for k, v in zip(fields, vals) if v != unset and v != "(empty)"}


def _iso(v):
    """Zeek writes times as epoch seconds. Return ISO 8601, or the value as it was."""
    if v in (None, ""):
        return ""
    try:
        import datetime as dt
        return dt.datetime.fromtimestamp(float(v), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return str(v)


def parse(path):
    out = []
    for r in _rows(path):
        host = n.host(r.get("server_name") or r.get("id.resp_h"))
        try:
            port = int(r.get("id.resp_p")) if r.get("id.resp_p") is not None else None
        except ValueError:
            port = None
        if "kex_alg" in r or "host_key_alg" in r:
            if r.get("kex_alg"):
                name = n.ssh_kex(r["kex_alg"])
                if name:
                    out.append(Finding(host, "key_exchange", name, "zeek", port, "ssh", observed="in_use",
                                       detail=r["kex_alg"], source_file=path))
            if r.get("host_key_alg"):
                out.append(Finding(host, "signature", n.ssh_hostkey(r["host_key_alg"]), "zeek", port, "ssh",
                                   observed="in_use", detail=r["host_key_alg"], source_file=path,
                                   attrs={"role": "host_key"}))
        elif "certificate.key_alg" in r or "certificate.key_type" in r:
            subj = r.get("certificate.subject", "")
            asset = subj or r.get("fingerprint", "certificate")
            key = n.cert_key(r.get("certificate.key_type") or r.get("certificate.key_alg", ""),
                             r.get("certificate.key_length"), r.get("certificate.curve", ""))
            attrs = {"role": "cert_key", "subject": subj, "issuer": r.get("certificate.issuer", ""),
                     "not_before": _iso(r.get("certificate.not_valid_before")),
                     "not_after": _iso(r.get("certificate.not_valid_after")),
                     "serial": r.get("certificate.serial", "")}
            if r.get("certificate.key_length"):
                attrs["key_bits"] = int(float(r["certificate.key_length"]))
            out.append(Finding(asset, "certificate", key, "zeek", None, "tls", observed="in_use",
                               detail=subj, source_file=path, attrs=attrs))
            if r.get("certificate.sig_alg"):
                out.append(Finding(asset, "signature", n.sig_alg(r["certificate.sig_alg"]), "zeek", None, "tls",
                                   observed="in_use", detail=r["certificate.sig_alg"], source_file=path,
                                   attrs={"role": "cert_signature"}))
        elif "version" in r or "curve" in r:
            if not host:
                continue
            if r.get("version"):
                out.append(Finding(host, "protocol", n.tls_protocol(r["version"]), "zeek", port, "tls",
                                   observed="in_use", detail=r["version"], source_file=path))
            if r.get("curve"):
                out.append(Finding(host, "key_exchange", n.tls_group(r["curve"]), "zeek", port, "tls",
                                   observed="in_use", detail=r["curve"], source_file=path))
    return out
