"""Output of collectors/06-cloud/aws-collect.sh: JSON tagged aws-lb, aws-acm or aws-kms."""
from __future__ import annotations

import json

from ..model import Finding
from .. import cdn, normalize as n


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
            # The CDN's name comes from the CDN table, by the distribution's own *.cloudfront.net name.
            found = cdn.match([dist.get("DomainName", "")], [], cdn.default_table())
            which = found[0] if found else ""
            for host in map(n.host, names):
                pol = dist.get("MinimumProtocolVersion") or ""
                if dist.get("DefaultCertificate"):
                    pol = pol or "TLSv1"   # the default *.cloudfront.net certificate allows TLS 1.0
                out.append(Finding(host, "policy", pol, "aws", 443, "cloudfront", observed="configured",
                                   detail=f"CloudFront distribution {dist.get('Id', '')}", source_file=path))
                for o in dist.get("Origins") or []:
                    out += _cloudfront_origin(host, dist, o, which, path)
                if which:
                    # Not cryptography: marks the name as a CDN edge, taken out before classification.
                    out.append(Finding(host, "cdn", which, "aws", detail=f"CloudFront distribution {dist.get('Id', '')}",
                                       source_file=path, attrs={"matched_by": "aws"}))
    return out


# Why an origin step 6 found isn't scanned, until step 2's check lines up with it (cdn-origins.csv).
FOUND_LATER = "found by step 6 after step 2 ran"
NO_TLS = "HTTP only: no TLS connection to check"

# CloudFront's OriginSslProtocols, oldest first.
_ORIGIN_PROTOCOLS = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"]


def _cloudfront_origin(site, dist, o, which, path):
    """One distribution origin, for the site name SITE: an "origin" finding (not cryptography: it lines
    the site up with its origin in the report) and, for a custom origin, the TLS setting CloudFront
    uses to reach it, as a protocol finding of service cloudfront-origin: "HTTP only", "HTTP when
    visitors use HTTP" (match-viewer on a distribution that lets visitors use HTTP), or the oldest
    protocol it allows. S3 bucket origins have no such setting."""
    name = n.host(o.get("DomainName"))
    det = f"CloudFront distribution {dist.get('Id', '')} to origin {name}"
    # S3 bucket origins have no protocol setting; a VPC origin keeps it on the VPC origin, not here.
    kind = "S3 bucket" if o.get("S3") else "VPC origin" if o.get("VPC") else ""
    if kind:
        return [Finding(site, "origin", name, "aws", detail=det, source_file=path,
                        attrs={"origin": name, "port": "", "to_origin": kind, "scanned": "no", "reason": kind})]
    policy = o.get("OriginProtocolPolicy") or ""
    allowed = [p for p in _ORIGIN_PROTOCOLS if p in (o.get("OriginSslProtocols") or [])]
    # The distribution's viewer protocol policies (default and other cache behaviors); None in older
    # files that did not collect them.
    viewer = dist.get("ViewerProtocolPolicies")
    if policy == "http-only":
        alg, port, setting = "HTTP only", o.get("HTTPPort") or 80, "HTTP only"
    elif policy == "match-viewer" and "allow-all" in (viewer or []):
        # A visitor using HTTP makes CloudFront use HTTP to the origin.
        alg, port = "HTTP when visitors use HTTP", o.get("HTTPSPort") or 443
        setting = f"{alg} ({policy})"
    else:
        alg = n.tls_protocol(allowed[0]) if allowed else "unknown:no OriginSslProtocols"
        port = o.get("HTTPSPort") or 443
        setting = (f"{alg} allowed" if allowed else "TLS versions not recorded") + (
            f" ({policy})" if policy and policy != "https-only" else "")
    det += f": {policy or 'no protocol policy'}, {' '.join(allowed) or 'no SSL protocols listed'}"
    return [Finding(site, "origin", n.endpoint(name, port), "aws", detail=det, source_file=path,
                    attrs={"origin": name, "port": port, "to_origin": setting, "scanned": "no",
                           # Step 2 checks it on its next run (#26), unless no TLS reaches it.
                           "reason": NO_TLS if alg == "HTTP only" else FOUND_LATER}),
            # The asset names the site and the origin ("www.example.com -> origin.example.com:443"), so each
            # origin's setting is its own finding, not merged with another origin's or the site's own.
            Finding(f"{site} -> {n.endpoint(name, port)}", "protocol", alg, "aws", None, "cloudfront-origin",
                    observed="configured", detail=det, source_file=path, attrs={"cdn": which, "origin": name, "origin_port": port,
                                             "origin_protocol_policy": policy,
                                             "viewer_policy_known": "yes" if viewer is not None else "no"})]


# The CA behind an RDS server certificate, by its identifier.
_RDS_CA = {"rds-ca-2019": "RSA-2048", "rds-ca-rsa2048-g1": "RSA-2048", "rds-ca-rsa4096-g1": "RSA-4096",
           "rds-ca-ecc384-g1": "ECDSA P-384"}


def _rds_ca(ca):
    return _RDS_CA.get(ca, f"unknown:RDS CA {ca}")
