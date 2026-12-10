# Cryptographic inventory report

Generated 2026-12-09 03:17 from 40 result files (aws: 9, cdn: 2, credentials: 2, dns: 3, host-crypto: 3, hostname-addresses: 1, jwks: 1, nmap: 2, pq-check: 3, saml: 1, ssh-audit: 1, syft: 1, testssl: 6, udp: 1, vendors: 1, zeek: 3).

## Summary

| Risk | Findings |
| --- | --- |
| weak-now | 18 |
| ec256 | 18 |
| ec256-sig | 25 |
| quantum-vulnerable | 53 |
| review | 10 |
| pq-ready | 23 |
| ok | 58 |

**17 of 28 endpoints** do not support post-quantum key exchange.

**1 of them is public**, reachable by name from the internet or at a CDN's edge: anyone can record its key exchange today and decrypt it once a quantum computer can, so start there. They are listed first below.

**2 more accept post-quantum key exchange only at a CDN edge**. Only the connection from visitors to the CDN was checked there, not the CDN's connection to the server behind it, so they are not counted above. See "Sites behind a CDN".

**1 endpoint** breaks when a client offers post-quantum key exchange, so browsers may fail to connect today. See the list below.

**1 endpoint** could not be checked for post-quantum key exchange, so it is not counted above. See the list below.

## Endpoints that break on post-quantum offers

These drop or reset connections that offer post-quantum key exchange, and answer only classical offers. Current Chrome, Firefox and Edge offer it, so their users may fail to connect. The cause is usually an old load balancer, firewall or TLS library in front of the server. Fix these first.

| Asset | Port | Service | Key exchange without post-quantum offers |
| --- | --- | --- | --- |
| legacy-lb.example.com | 443 | tls | X25519 |

## Endpoints without post-quantum key exchange

| Asset | Port | Service | Exposure | Key exchange | Worst risk | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| lab.example |  | dns | public | X25519 | ec256 |  |
| 10.0.3.22 | 22 | ssh | internal | DH-1024 | weak-now | No post-quantum key exchange offered or seen. |
| legacy-lb.example.com | 443 | tls | unknown | X25519 | weak-now | Breaks when a client offers post-quantum key exchange: browsers that offer it may fail to connect. |
| legacy-printer.example.com | 8443 | tls | unknown |  | weak-now | No TLS 1.3, so hybrid post-quantum key exchange is not possible. No post-quantum key exchange offered or seen. |
| old-portal.example.com | 443 | tls | unknown | DH-1024 | weak-now | No post-quantum key exchange offered or seen. |
| vm |  | tls | internal | P-256, X25519 | weak-now | No post-quantum key exchange offered or seen. |
| vpn-gw.lab | 500 | ipsec | internal | DH-1024, P-256, DH-2048, P-384 | weak-now |  |
| vpn.lab.example | 500 | ike | unknown | DH-1024, P-256, DH-2048, P-384 | weak-now |  |
| 10.0.0.30 | 443 | tls | internal | X25519 | ec256 | No post-quantum key exchange offered or seen. |
| 10.0.3.20 | 22 | ssh | internal | X25519 | ec256 | No post-quantum key exchange offered or seen. |
| 127.0.0.1 | 8443 | tls | internal | P-256, X25519, DH-2048, DH-3072, DH-4096, DH-6144, DH-8192, P-384, P-521, X448 | ec256 | No post-quantum key exchange offered or seen. |
| 127.0.0.1 | 9443 | tls | internal | P-256, X25519, DH-2048, P-384, P-521, RSA key transport (2048), X448 | ec256 | No TLS 1.3, so hybrid post-quantum key exchange is not possible. No post-quantum key exchange offered or seen. |
| Acme SSO |  | vendor | unknown | X25519 | ec256 |  |
| app.example.com | 443 | tls | unknown | X25519 | ec256 | No post-quantum key exchange offered or seen. |
| backup.vendor.example | 443 | tls | unknown | P-256 | ec256 | No TLS 1.3, so hybrid post-quantum key exchange is not possible. No post-quantum key exchange offered or seen. |
| vpn-gw.lab/wg:wg0 |  | wireguard | internal | X25519 | ec256 |  |
| mail.example.com | 993 | tls | unknown | RSA key transport (2048) | quantum-vulnerable | No post-quantum key exchange offered or seen. |

## Endpoints that could not be checked

The post-quantum check got no clear answer from these. A person should check them again.

| Asset | Port | Service | Why |
| --- | --- | --- | --- |
| 10.0.0.40 | 443 | tls | timed out |

## Names and the addresses they resolved to

Step 2 scanned these website names, which resolved only to addresses inside SCAN_RANGES. A name and its address are usually the same server, so it may be listed above under both, and counted under each. Different results for a name and its address can mean several servers or a load balancer behind the address.

| Name | Port | Scanned at | Resolved to | Post-quantum (name) | Post-quantum (addresses) |
| --- | --- | --- | --- | --- | --- |
| portal.example.com | 443 | 10.0.0.21 | 10.0.0.21 | yes | 10.0.0.21: yes |

## Sites behind a CDN

A visitor connects to the CDN's edge, and the CDN connects to your server, the origin. Step 2 checks the edge only for a name in EXTRA_TLS_TARGETS, since a CDN's addresses are outside SCAN_RANGES; the origin is checked only when it is listed in CDN_ORIGINS or step 6 found it, and is inside SCAN_RANGES. Origin post-quantum is what the origin accepts from this tool, not what the CDN and the origin agree on. CDN to origin is the setting the CDN uses for that connection, where AWS or Cloudflare told us.

| Site | CDN | Edge post-quantum | Origin | CDN to origin | Origin post-quantum |
| --- | --- | --- | --- | --- | --- |
| d222222abcdef8.cloudfront.net | CloudFront | not scanned | unknown |  | origin unknown: add it to CDN_ORIGINS |
| media.example.com | CloudFront | not scanned | media-origin.example.com:443 | HTTP when visitors use HTTP (match-viewer) | not scanned: found by step 6 after step 2 ran |
| static.example.com | Cloudflare | yes | 10.0.0.30:443 |  | no |
| www.example.com | CloudFront | yes | unknown |  | origin unknown: add it to CDN_ORIGINS |

## What to fix first

### 1. Weak today (18)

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
| legacy-lb.example.com | 443 | compatibility | breaks when offered post-quantum key exchange | openssl | Browsers that offer post-quantum key exchange (current Chrome, Firefox and Edge) may fa... |
| legacy-printer.example.com | 8443 | protocol | TLS 1.0 | zeek | TLS 1.0 is deprecated. Turn it off. |
| legacy.example |  | signature | RSA-1024 | dns | 1024-bit key is too small today. |
| media.example.com -> media-origin.example.com:443 |  | protocol | HTTP when visitors use HTTP | aws | CloudFront uses HTTP to the origin when visitors use HTTP (origin protocol policy match... |
| old-alb | 443 | policy | ELBSecurityPolicy-2016-08 | aws | Managed policy that likely still allows TLS 1.0. Check and replace. |
| old-portal.example.com | 443 | key_exchange | DH-1024 | openssl | 1024-bit key is too small today. |
| old.example |  | signature | RSA with SHA-1 | dns | Uses SHA-1 or MD5 for signatures. |
| vm |  | protocol | TLS 1.0 | host-crypto | TLS 1.0 is deprecated, and a config file turns it on. Turn it off. Another setting may ... |
| vm |  | protocol | TLS 1.1 | host-crypto | TLS 1.1 is deprecated, and a config file turns it on. Turn it off. Another setting may ... |
| vpn-gw.lab | 500 | key_exchange | DH-1024 | host-crypto | 1024-bit key is too small today. |
| vpn.lab.example | 500 | key_exchange | DH-1024 | udp-check | 1024-bit key is too small today. |

### 2. Certificates on 256-bit curves (6)

Chrome stops trusting P-256 root and intermediate CA certificates from March 15, 2027. The intermediate certificates each site sends, and the root behind them, are rated too. After the table: the chain behind each site, and the sites whose own certificate is fine but whose intermediate is not.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 127.0.0.1 | 8443 | certificate | ECDSA P-256 | nmap, testssl | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| CN=backup.vendor.example |  | certificate | ECDSA P-256 | zeek | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| http://www.okta.example/exk1example |  | certificate | ECDSA P-256 | saml | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| pca:us-east-1:11111111-2222-3333-4444-555555555555 |  | certificate | ECDSA P-256 | aws | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| pq.test | 47601 | intermediate certificate | ECDSA P-256 | testssl | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |
| www.example.com |  | certificate | ECDSA P-256 | aws | 256-bit elliptic curve signature or key. Not quantum-safe and under suspicion since Dec... |

#### The chain behind each site

The certificates each site sends after its own, in order: subject, key and expiry. A root the site doesn't send is added from the trust store.

| Site | Port | Own certificate | Intermediate certificates |
| --- | --- | --- | --- |
| pq.test | 47601 | RSA-2048 | CN=Test-Int-P256 (ECDSA P-256, expires 2026-12-11); root not in the trust store (issuer: CN=Test-Root) |
| pq.test | 47602 | RSA-2048 | intermediate not sent: some clients will fail to connect |

#### Sites whose own certificate is fine but whose intermediate is not

The site's own certificate is not on a 256-bit curve, but a certificate in the chain it sends is (or is weak today), so browsers that stop trusting it stop trusting the site.

| Site | Port | Own certificate | Intermediate | Key | Expires | Risk |
| --- | --- | --- | --- | --- | --- | --- |
| pq.test | 47601 | RSA-2048 | CN=Test-Int-P256 | ECDSA P-256 | 2026-12-11 | ec256-sig |

### 3. Key exchange on 256-bit curves (18)

Turn on hybrid post-quantum key exchange (for example X25519MLKEM768) where the software supports it.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 10.0.0.30 | 443 | key_exchange | X25519 | openssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 10.0.3.20 | 22 | key_exchange | X25519 | zeek | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 8443 | key_exchange | P-256 | nmap, testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 8443 | key_exchange | X25519 | nmap, openssl, testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 9443 | key_exchange | P-256 | nmap, testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| 127.0.0.1 | 9443 | key_exchange | X25519 | testssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| Acme SSO |  | key_exchange | X25519 | vendor | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| app.example.com | 443 | key_exchange | X25519 | openssl, zeek | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| backup.vendor.example | 443 | key_exchange | P-256 | zeek | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| lab.example |  | key_exchange | X25519 | dns | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| legacy-lb.example.com | 443 | key_exchange | X25519 | openssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| root@dev-laptop gpg 554B517C954D6E53 |  | key | X25519 | credentials | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
| shop.example.com | 443 | key_exchange | X25519 | openssl | 256-bit elliptic curve key exchange. Not quantum-safe: traffic recorded today could be ... |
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

### 5. Not quantum-safe (53)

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
| mail.example.com | 993 | key_exchange | RSA key transport (2048) | openssl | RSA key transport: no forward secrecy, not quantum-safe. |
| pca:us-east-1:11111111-2222-3333-4444-555555555555 |  | signature | ECDSA with SHA-256 | aws | Not quantum-safe. |
| pq.test | 47601 | certificate | RSA-2048 | testssl | Not quantum-safe. |
| pq.test | 47601 | signature | ECDSA with SHA-256 | testssl | Not quantum-safe. |
| pq.test | 47602 | certificate | RSA-2048 | testssl | Not quantum-safe. |
| pq.test | 47602 | signature | ECDSA with SHA-256 | testssl | Not quantum-safe. |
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

### 6. Needs a human (10)

Not enough information to classify automatically.

| Asset | Port | What | Algorithm | Seen by | Why |
| --- | --- | --- | --- | --- | --- |
| 10.0.0.40 | 443 | check | post-quantum key exchange: unknown | openssl | Couldn't tell whether this server supports post-quantum key exchange: timed out. Check ... |
| PayrollNow |  | vendor | post-quantum: unknown | vendor | Vendor answer is missing or unclear. Follow up. |
| api.example.com | 443 | policy | TLS_1_2 | aws | This setting only sets the minimum TLS version. Check the hostname with Step 2 to see w... |
| build-server |  | library | Go 1.23.4 | host-crypto | Go 1.23 offers only the pre-standard Kyber draft. Go 1.24+ uses ML-KEM by default. |
| media.example.com | 443 | policy | TLSv1.2_2021 | aws | This setting only sets the minimum TLS version. Check the hostname with Step 2 to see w... |
| pq.test | 47602 | compatibility | intermediate certificate not sent | testssl | Server does not send its intermediate certificate; some clients will fail to connect. C... |
| registry.example.com/billing-api:1.4.2 |  | library | GnuTLS 3.8.3 | syft | Installed in the container image. Check whether the app actually uses it. |
| registry.example.com/billing-api:1.4.2 |  | library | NSS 3.98 | syft | Installed in the container image. Check whether the app actually uses it. |
| registry.example.com/billing-api:1.4.2 |  | library | libgcrypt 1.10.3 | syft | Installed in the container image. Check whether the app actually uses it. |
| www.example.com | 443 | policy | TLSv1.2_2021 | aws | This setting only sets the minimum TLS version. Check the hostname with Step 2 to see w... |

## Already post-quantum (23)

- 10.0.0.21:443: X25519MLKEM768 (key_exchange)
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
- portal.example.com:443: X25519MLKEM768 (key_exchange)
- root@dev-laptop ssh client: sntrup761x25519 (hybrid PQ) (key_exchange)
- root@dev-laptop ssh client: OpenSSH 9.6p1 (library)
- shop.example.com:443: SecP256r1MLKEM768 (key_exchange)
- static.example.com:443: X25519MLKEM768 (key_exchange), at the Cloudflare edge
- vm:22: sntrup761x25519 (hybrid PQ) (key_exchange)
- www.example.com:443: X25519MLKEM768 (key_exchange), at the CloudFront edge

---

Automatic classification is a starting point. Check every finding before acting on it, and add owners and dates in inventory.csv.
