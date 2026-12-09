"""Output of collectors/06-cloud/aws-collect.sh: JSON tagged aws-lb, aws-acm or aws-kms."""
from __future__ import annotations

import json

from ..model import Finding
from .. import normalize as n


def sniff(path, head: str) -> bool:
    return path.endswith(".json") and '"pqcinv"' in head and '"aws-' in head


def parse(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    kind, region = d.get("pqcinv"), d.get("region", "")
    out = []
    if kind == "aws-lb":
        for l in d.get("listeners", []):
            if not l.get("SslPolicy"):
                continue
            asset = l.get("LoadBalancerName") or l.get("ListenerArn", "")
            out.append(Finding(asset, "policy", l["SslPolicy"], "aws", l.get("Port"), "https-lb",
                               observed="configured", detail=f"{region} {l.get('ListenerArn', '')}",
                               source_file=path))
    elif kind == "aws-acm":
        for c in d.get("certificates", []):
            out.append(Finding(n.host(c.get("DomainName")), "certificate", n.aws_key(c.get("KeyAlgorithm", "")),
                               "aws", None, "acm", observed="present",
                               detail=f"{region} expires {c.get('NotAfter', '')} {c.get('CertificateArn', '')}",
                               source_file=path,
                               attrs={"role": "cert_key", "subject": f"CN={c.get('DomainName', '')}",
                                      "not_after": c.get("NotAfter", ""), "key_id": c.get("CertificateArn", "")}))
    elif kind == "aws-kms":
        for k in d.get("keys", []):
            if k.get("KeyState") in ("PendingDeletion", "Disabled"):
                continue
            out.append(Finding(f"kms:{region}:{k.get('KeyId', '')}", "key", n.aws_key(k.get("KeySpec", "")),
                               "aws", None, "kms", observed="present",
                               detail=f"usage {k.get('KeyUsage', '')}, manager {k.get('KeyManager', '')}",
                               source_file=path,
                               attrs={"role": "kms_key", "key_id": k.get("KeyId", ""),
                                      "key_usage": k.get("KeyUsage", ""), "state": k.get("KeyState", "")}))
    elif kind == "aws-ec2-keys":
        for k in d.get("keys", []):
            alg = "Ed25519" if k.get("KeyType") == "ed25519" else "RSA"
            out.append(Finding(f"ec2-key:{region}:{k.get('KeyName', '')}", "signature", alg, "aws", None, "ec2",
                               observed="present", detail=f"EC2 SSH key pair {k.get('KeyName', '')} ({k.get('KeyType', '')})",
                               source_file=path,
                               attrs={"role": "user_key", "key_id": k.get("KeyPairId", "")}))
    elif kind == "aws-apigw":
        for dmn in d.get("domains", []):
            if dmn.get("SecurityPolicy"):
                out.append(Finding(n.host(dmn.get("DomainName")), "policy", dmn["SecurityPolicy"], "aws", 443,
                                   "apigateway", observed="configured", detail=f"{region} API Gateway custom domain",
                                   source_file=path))
    elif kind == "aws-rds":
        for db in d.get("databases", []):
            ca = db.get("CACertificateIdentifier") or ""
            out.append(Finding(f"rds:{region}:{db.get('DBInstanceIdentifier', '')}", "certificate", _rds_ca(ca),
                               "aws", None, "rds", observed="configured",
                               detail=f"{db.get('Engine', '')} database, server certificate from {ca}",
                               source_file=path, attrs={"role": "cert_key", "issuer": ca}))
    elif kind == "aws-pca":
        for ca in d.get("authorities", []):
            if ca.get("Status") in ("DELETED", "FAILED"):
                continue
            asset = f"pca:{region}:{(ca.get('Arn') or '').rsplit('/', 1)[-1]}"
            subj = f"CN={ca.get('CommonName') or ''}"
            det = f"{ca.get('Type', '')} private CA {ca.get('CommonName', '')}, {ca.get('Status', '')}"
            out.append(Finding(asset, "certificate", n.aws_key(ca.get("KeyAlgorithm", "")), "aws", None, "private-ca",
                               observed="present", detail=det, source_file=path,
                               attrs={"role": "cert_key", "subject": subj, "not_after": ca.get("NotAfter", ""),
                                      "key_id": ca.get("Arn", "")}))
            if ca.get("SigningAlgorithm"):
                out.append(Finding(asset, "signature", n.sig_alg(ca["SigningAlgorithm"]), "aws", None, "private-ca",
                                   observed="present", detail=det, source_file=path,
                                   attrs={"role": "cert_signature", "subject": subj}))
    elif kind == "aws-cloudfront":
        for dist in d.get("distributions", []):
            names = dist.get("Aliases") or [dist.get("DomainName", "")]
            for host in map(n.host, names):
                pol = dist.get("MinimumProtocolVersion") or ""
                if dist.get("DefaultCertificate"):
                    pol = pol or "TLSv1"   # the default *.cloudfront.net certificate allows TLS 1.0
                out.append(Finding(host, "policy", pol, "aws", 443, "cloudfront", observed="configured",
                                   detail=f"CloudFront distribution {dist.get('Id', '')}", source_file=path))
    return out


# The CA behind an RDS server certificate, by its identifier.
_RDS_CA = {"rds-ca-2019": "RSA-2048", "rds-ca-rsa2048-g1": "RSA-2048", "rds-ca-rsa4096-g1": "RSA-4096",
           "rds-ca-ecc384-g1": "ECDSA P-384"}


def _rds_ca(ca):
    return _RDS_CA.get(ca, f"unknown:RDS CA {ca}")
