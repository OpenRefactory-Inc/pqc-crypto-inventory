# Cryptographic inventory report

Generated 2026-12-07 02:10 from 33 result files (aws: 8, credentials: 2, dns: 3, host-crypto: 3, jwks: 1, nmap: 2, pq-check: 2, saml: 1, ssh-audit: 1, syft: 1, testssl: 4, udp: 1, vendors: 1, zeek: 3).

## Summary

| Risk | Findings |
| --- | --- |
| weak-now | 15 |
| ec256 | 15 |
| ec256-sig | 24 |
| quantum-vulnerable | 48 |
| review | 7 |
| pq-ready | 19 |
| ok | 58 |

**12 of 21 endpoints** do not support post-quantum key exchange.

## Endpoints without post-quantum key exchange

| Asset | Port | Service | Key exchange | Worst risk | Notes |
| --- | --- | --- | --- | --- | --- |
| 10.0.3.22 | 22 | ssh | DH-1024 | weak-now | No post-quantum key exchange offered or seen. |
| vm |  | tls | P-256, X25519 | weak-now | No post-quantum key exchange offered or seen. |
| vpn-gw.lab | 500 | ipsec | DH-1024, P-256, DH-2048, P-384 | weak-now |  |
| vpn.lab.example | 500 | ike | DH-1024, P-256, DH-2048, P-384 | weak-now |  |
| 10.0.3.20 | 22 | ssh | X25519 | ec256 | No post-quantum key exchange offered or seen. |
| 127.0.0.1 | 8443 | tls | P-256, X25519, DH-2048, DH-3072, DH-4096, DH-6144, DH-8192, P-384, P-521, X448 | ec256 | No post-quantum key exchange offered or seen. |
| 127.0.0.1 | 9443 | tls | P-256, X25519, DH-2048, P-384, P-521, RSA key transport (2048), X448 | ec256 | No TLS 1.3, so hybrid post-quantum key exchange is not possible. No post-quantum key exchange offered or seen. |
| Acme SSO |  | vendor | X25519 | ec256 |  |
| app.example.com | 443 | tls | X25519 | ec256 | No post-quantum key exchange offered or seen. |
| backup.vendor.example | 443 | tls | P-256 | ec256 | No TLS 1.3, so hybrid post-quantum key exchange is not possible. No post-quantum key exchange offered or seen. |
| lab.example |  | dns | X25519 | ec256 |  |
| vpn-gw.lab/wg:wg0 |  | wireguard | X25519 | ec256 |  |

## What to fix first

### 1. Weak today (15)

Broken or deprecated regardless of quantum computers. Fix these first.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 10.0.3.22 | 22 | key_exchange | DH-1024 | zeek | 1024-bit key is too small today. |
| 10.0.3.22 | 22 | signature | RSA with SHA-1 | zeek | Uses SHA-1 or MD5 for signatures. |
| CN=legacy-printer.example.com |  | certificate | RSA-1024 | zeek | 1024-bit key is too small today. |
| CN=legacy-printer.example.com |  | signature | RSA with SHA-1 | zeek | Uses SHA-1 or MD5 for signatures. |
| d222222abcdef8.cloudfront.net | 443 | policy | TLSv1 | aws | Managed policy that likely still allows TLS 1.0. Check and replace. |
| google._domainkey.lab.example |  | signature | RSA-1024 | dns | 1024-bit key is too small today. |
| legacy-api.example.com | 443 | policy | TLS_1_0 | aws | Managed policy that likely still allows TLS 1.0. Check and replace. |
| legacy-printer.example.com | 8443 | protocol | TLS 1.0 | zeek | TLS 1.0 is deprecated. Turn it off. |
| legacy.example |  | signature | RSA-1024 | dns | 1024-bit key is too small today. |
| old-alb | 443 | policy | ELBSecurityPolicy-2016-08 | aws | Managed policy that likely still allows TLS 1.0. Check and replace. |
| old.example |  | signature | RSA with SHA-1 | dns | Uses SHA-1 or MD5 for signatures. |
| vm |  | protocol | TLS 1.0 | host-crypto | TLS 1.0 is deprecated, and a config file turns it on. Turn it off. Another setting may ... |
| vm |  | protocol | TLS 1.1 | host-crypto | TLS 1.1 is deprecated, and a config file turns it on. Turn it off. Another setting may ... |
| vpn-gw.lab | 500 | key_exchange | DH-1024 | host-crypto | 1024-bit key is too small today. |
| vpn.lab.example | 500 | key_exchange | DH-1024 | udp-check | 1024-bit key is too small today. |

### 2. Certificates on 256-bit curves (5)

Google stops trusting P-256 root and intermediate CA certificates after March 17, 2027. The intermediate certificates each site sends are rated too. After the table: the chain behind each site, and the sites whose own certificate is fine but whose intermediate is not.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 127.0.0.1 | 8443 | certificate | ECDSA P-256 | nmap, testssl | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| CN=backup.vendor.example |  | certificate | ECDSA P-256 | zeek | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| http://www.okta.example/exk1example |  | certificate | ECDSA P-256 | saml | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| pca:us-east-1:11111111-2222-3333-4444-555555555555 |  | certificate | ECDSA P-256 | aws | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| www.example.com |  | certificate | ECDSA P-256 | aws | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |

### 3. Key exchange on 256-bit curves (15)

Turn on hybrid post-quantum key exchange (for example X25519MLKEM768) where the software supports it.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 10.0.3.20 | 22 | key_exchange | X25519 | zeek | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 8443 | key_exchange | P-256 | nmap, testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 8443 | key_exchange | X25519 | nmap, openssl, testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 9443 | key_exchange | P-256 | nmap, testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 9443 | key_exchange | X25519 | testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| Acme SSO |  | key_exchange | X25519 | vendor | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| app.example.com | 443 | key_exchange | X25519 | openssl, zeek | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| backup.vendor.example | 443 | key_exchange | P-256 | zeek | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| lab.example |  | key_exchange | X25519 | dns | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| root@dev-laptop gpg 554B517C954D6E53 |  | key | X25519 | credentials | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| vm |  | key_exchange | P-256 | host-crypto | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| vm |  | key_exchange | X25519 | host-crypto | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| vpn-gw.lab | 500 | key_exchange | P-256 | host-crypto | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| vpn-gw.lab/wg:wg0 |  | key_exchange | X25519 | host-crypto | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| vpn.lab.example | 500 | key_exchange | P-256 | udp-check | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |

### 4. Signing keys on 256-bit curves (19)

Long-lived keys first. Move to P-384 or RSA-3072 as a bridge, then ML-DSA when supported.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 10.0.3.20 | 22 | signature | Ed25519 | zeek | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| 10.0.3.21 | 22 | signature | Ed25519 | zeek | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| 127.0.0.1 | 2222 | signature | ECDSA P-256 | nmap, ssh-audit | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| 127.0.0.1 | 2222 | signature | Ed25519 | nmap, ssh-audit | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| Acme SSO |  | signature | ECDSA P-256 | vendor | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| ec2-key:us-east-1:bastion |  | signature | Ed25519 | aws | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| ed._domainkey.lab.example |  | signature | Ed25519 | dns | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| github:alice SHA256:JvYyucPr9hQX |  | signature | Ed25519 | github | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| github:bob SHA256:XW2Pf9wAmrF0 |  | signature | ECDSA P-256 | github | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| https://login.example.com |  | signature | ECDSA P-256 | jwks | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| https://login.example.com |  | signature | Ed25519 | jwks | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| kms:us-east-1:2222-bbbb |  | key | ECDSA P-256 | aws | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| lab.example |  | signature | ECDSA P-256 | dns | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| root@dev-laptop SHA256:JvYyucPr9hQX |  | signature | Ed25519 | credentials | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| root@dev-laptop SHA256:XW2Pf9wAmrF0 |  | signature | ECDSA P-256 | credentials | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| root@dev-laptop git signing |  | signature | Ed25519 | credentials | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| root@dev-laptop gpg E6DD97DD94E5E179 |  | key | Ed25519 | credentials | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| vm | 22 | signature | ECDSA P-256 | host-crypto | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| vm | 22 | signature | Ed25519 | host-crypto | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |

### 5. Not quantum-safe (48)

Plan a replacement and a date for each.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 127.0.0.1 | 8443 | key_exchange | DH-2048 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | key_exchange | DH-3072 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | key_exchange | DH-4096 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | key_exchange | DH-6144 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | key_exchange | DH-8192 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | key_exchange | P-384 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | key_exchange | P-521 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | key_exchange | X448 | testssl | Not quantum-safe. |
| 127.0.0.1 | 8443 | signature | ECDSA with SHA-256 | nmap, testssl | Not quantum-safe. |
| 127.0.0.1 | 9443 | certificate | RSA-2048 | nmap, testssl | Not quantum-safe. |
| 127.0.0.1 | 9443 | key_exchange | DH-2048 | nmap, testssl | Not quantum-safe. |
| 127.0.0.1 | 9443 | key_exchange | P-384 | testssl | Not quantum-safe. |
| 127.0.0.1 | 9443 | key_exchange | P-521 | testssl | Not quantum-safe. |
| 127.0.0.1 | 9443 | key_exchange | RSA key transport (2048) | nmap | RSA key transport: no forward secrecy, not quantum-safe. |
| 127.0.0.1 | 9443 | key_exchange | X448 | testssl | Not quantum-safe. |
| 127.0.0.1 | 9443 | signature | RSA with SHA-256 | nmap, testssl | Not quantum-safe. |
| 127.0.0.1 | 10443 | certificate | ECDSA P-384 | nmap, testssl | Not quantum-safe. |
| 127.0.0.1 | 10443 | signature | ECDSA with SHA-256 | nmap, testssl | Not quantum-safe. |
| Acme SSO |  | vendor | post-quantum: planned (2027-Q2) | vendor | Vendor plans post-quantum support. Track the date. |
| CN=backup.vendor.example |  | signature | ECDSA with SHA-256 | zeek | Not quantum-safe. |
| VPNCo Gateway |  | signature | RSA-3072 | vendor | Not quantum-safe. |
| api.example.com |  | certificate | RSA-2048 | aws | Not quantum-safe. |
| ec2-key:us-east-1:deploy-2019 |  | signature | RSA | aws | Not quantum-safe. |
| github:carol SHA256:eUoAaPumIORv |  | signature | ECDSA P-384 | github | Not quantum-safe. |
| github:example-org/api SHA256:8sdud5//nUPy |  | signature | RSA-3072 | github | Not quantum-safe. |
| http://www.okta.example/exk1example |  | certificate | RSA-2048 | saml | Not quantum-safe. |
| http://www.okta.example/exk1example |  | signature | ECDSA with SHA-256 | saml | Not quantum-safe. |
| http://www.okta.example/exk1example |  | signature | RSA with SHA-256 | saml | Not quantum-safe. |
| https://login.example.com |  | signature | RSA-2048 | jwks | Not quantum-safe. |
| legacy.example |  | signature | RSA-2048 | dns | Not quantum-safe. |
| pca:us-east-1:11111111-2222-3333-4444-555555555555 |  | signature | ECDSA with SHA-256 | aws | Not quantum-safe. |
| rds:us-east-1:analytics |  | certificate | ECDSA P-384 | aws | Not quantum-safe. |
| rds:us-east-1:orders-db |  | certificate | RSA-2048 | aws | Not quantum-safe. |
| registry.example.com/billing-api:1.4.2 |  | library | OpenSSL 3.0.13 | syft | No built-in ML-KEM or ML-DSA. Upgrade to OpenSSL 3.5 or newer. |
| root@dev-laptop SHA256:8sdud5//nUPy |  | signature | RSA-3072 | credentials | Not quantum-safe. |
| root@dev-laptop SHA256:eUoAaPumIORv |  | signature | ECDSA P-384 | credentials | Not quantum-safe. |
| root@dev-laptop gpg 5BA459F63F4FDA3E |  | key | RSA-4096 | credentials | Not quantum-safe. |
| selector1._domainkey.lab.example |  | signature | RSA-2048 | dns | Not quantum-safe. |
| vm |  | library | OpenSSL 3.0.13 | host-crypto | No built-in ML-KEM or ML-DSA. Upgrade to OpenSSL 3.5 or newer. |
| vm | 22 | signature | ECDSA P-384 | host-crypto | Not quantum-safe. |
| vm | 22 | signature | ECDSA P-521 | host-crypto | Not quantum-safe. |
| vm | 22 | signature | RSA | host-crypto | Not quantum-safe. |
| vm | 22 | signature | RSA-3072 | host-crypto | Not quantum-safe. |
| vpn-gw.lab | 500 | key_exchange | DH-2048 | host-crypto | Not quantum-safe. |
| vpn-gw.lab | 500 | key_exchange | P-384 | host-crypto | Not quantum-safe. |
| vpn.lab.example | 500 | key_exchange | DH-2048 | udp-check | Not quantum-safe. |
| vpn.lab.example | 500 | key_exchange | P-384 | udp-check | Not quantum-safe. |
| web-alb | 443 | policy | ELBSecurityPolicy-TLS13-1-2-2021-06 | aws | Managed policy without post-quantum key exchange. |

### 6. Needs a human (7)

Not enough information to classify automatically.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| PayrollNow |  | vendor | post-quantum: unknown | vendor | Vendor answer is missing or unclear. Follow up. |
| api.example.com | 443 | policy | TLS_1_2 | aws | This setting only sets the minimum TLS version. Check the hostname with Step 2 to see w... |
| build-server |  | library | Go 1.23.4 | host-crypto | Go 1.23 offers only the pre-standard Kyber draft. Go 1.24+ uses ML-KEM by default. |
| registry.example.com/billing-api:1.4.2 |  | library | GnuTLS 3.8.3 | syft | Installed in the container image. Check whether the app actually uses it. |
| registry.example.com/billing-api:1.4.2 |  | library | NSS 3.98 | syft | Installed in the container image. Check whether the app actually uses it. |
| registry.example.com/billing-api:1.4.2 |  | library | libgcrypt 1.10.3 | syft | Installed in the container image. Check whether the app actually uses it. |
| www.example.com | 443 | policy | TLSv1.2_2021 | aws | This setting only sets the minimum TLS version. Check the hostname with Step 2 to see w... |

## Already post-quantum (19)

- 10.0.3.21:22: mlkem768x25519 (hybrid PQ) (key_exchange)
- 127.0.0.1:2222: sntrup761x25519 (hybrid PQ) (key_exchange)
- 127.0.0.1:2222: OpenSSH 9.6p1 (library)
- 127.0.0.1:10443: X25519MLKEM768 (key_exchange)
- 127.0.0.1:11443: ML-DSA-65 (certificate)
- 127.0.0.1:11443: X25519MLKEM768 (key_exchange)
- 127.0.0.1:11443: ML-DSA-65 (signature)
- VPNCo Gateway: X25519MLKEM768 (key_exchange)
- VPNCo Gateway: post-quantum: yes (vendor)
- api-alb:443: ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 (policy)
- build-server: Go 1.26.1 (library)
- build-server: aws-lc-rs 1.16.2 (library)
- build-server: rustls 0.23.41 (library)
- kms:us-east-1:4444-dddd: ML-DSA-65 (key)
- old-zeek.example.com:443: X25519MLKEM768 (key_exchange)
- root@dev-laptop ssh client: sntrup761x25519 (hybrid PQ) (key_exchange)
- root@dev-laptop ssh client: OpenSSH 9.6p1 (library)
- vm:22: sntrup761x25519 (hybrid PQ) (key_exchange)
- www.example.com:443: X25519MLKEM768 (key_exchange)

---

Automatic classification is a starting point. Check every finding before acting on it, and add owners and dates in inventory.csv.
