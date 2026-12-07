"""SAML metadata XML, as published by an identity provider (Okta, Entra ID, ADFS, Google, Keycloak...).

The signing certificates in <KeyDescriptor use="signing"> are what your apps trust to sign logins.
Collected by collectors/03-identity/collect-identity.sh from SAML_METADATA_URLS.
"""
from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET

from ..model import Finding
from .. import der
from .. import normalize as n

_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
_DS = "http://www.w3.org/2000/09/xmldsig#"


def sniff(path, head: str) -> bool:
    return _MD in head and "EntityDescriptor" in head


def parse(path):
    root = ET.parse(path).getroot()
    entities = [root] if root.tag == f"{{{_MD}}}EntityDescriptor" else root.iter(f"{{{_MD}}}EntityDescriptor")
    out, seen = [], set()
    for ent in entities:
        entity_id = ent.get("entityID", "saml-idp")
        for kd in ent.iter(f"{{{_MD}}}KeyDescriptor"):
            if kd.get("use", "signing") != "signing":
                continue
            for c in kd.iter(f"{{{_DS}}}X509Certificate"):
                b64 = re.sub(r"\s+", "", c.text or "")
                if not b64 or b64 in seen:
                    continue
                seen.add(b64)
                try:
                    info = der.certificate(base64.b64decode(b64))
                except Exception as e:
                    out.append(Finding(entity_id, "certificate", "unknown:unreadable certificate", "saml",
                                       None, "saml", observed="in_use", detail=str(e), source_file=path))
                    continue
                key = n.cert_key(info["key_type"], info["bits"], info["curve"])
                attrs = {"role": "cert_key", "subject": f"CN={info['subject']}", "issuer": f"CN={info['issuer']}",
                         "not_before": info["not_before"], "not_after": info["not_after"],
                         "serial": info["serial"]}
                if info["bits"]:
                    attrs["key_bits"] = info["bits"]
                detail = f"SAML signing certificate {info['subject']}, expires {info['not_after']}"
                out.append(Finding(entity_id, "certificate", key, "saml", None, "saml", observed="in_use",
                                   detail=detail, source_file=path, attrs=attrs))
                out.append(Finding(entity_id, "signature", info["sig_alg"], "saml", None, "saml",
                                   observed="in_use", detail=detail, source_file=path,
                                   attrs={"role": "cert_signature", "subject": f"CN={info['subject']}"}))
    return out
