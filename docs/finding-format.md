# The common finding format

Every parser turns its tool's output into findings with the same fields.
`findings.jsonl` holds one finding per line as JSON.

| Field | Example | Meaning |
| --- | --- | --- |
| `asset` | `10.0.2.10`, `2001:db8::5`, `www.example.com`, `kms:us-east-1:2222-bbbb` | What the finding is about: a host, hostname, cloud resource, image or product. Every parser writes a host one way, so the same server seen by several tools is one asset: an address in its standard short form, without brackets and in lowercase (`[2001:DB8:0:0::5]` and `2001:0db8:0000:0000:0000:0000:0000:0005` become `2001:db8::5`; an IPv6 zone such as `%eth0` is kept; an IPv4-mapped address such as `::ffff:10.0.0.5` becomes `10.0.0.5`), and a name in lowercase. Where an address and a port are written together, in the report and the CBOM, an IPv6 address is in brackets: `[2001:db8::5]:443`. |
| `port` | `443` | Network port, if there is one. |
| `service` | `tls`, `ssh`, `https-lb`, `kms`, `container` | The kind of service. |
| `category` | `key_exchange` | One of `key_exchange`, `signature`, `certificate`, `protocol`, `key`, `library`, `policy`, `vendor`, `check`, `compatibility`, `address`. `check` is a check that got no clear answer, such as pq-check.sh `unknown`: rated `review`, with `attrs` `{"pq_probe": "unknown", "pq_detail": "timed out"}`. `compatibility` is a problem that makes some clients fail to connect, such as a server that breaks when offered post-quantum key exchange (pq-check.sh `breaks_on_pq`): rated `weak-now`, with `attrs` `{"breaks_on_pq": true}`, or a server that does not send its intermediate certificate (algorithm `intermediate certificate not sent`, from testssl.sh "chain incomplete"; a cert-chain.sh file with only the server's own certificate is not flagged, as a certificate a root issued needs no intermediate, and that certificate's finding has `attrs` `{"certs_sent": 1}`): rated `review`, with `attrs` `{"chain_incomplete": true}`. Neither is a key exchange, and neither becomes a CBOM asset. `address` is not cryptography: a website name step 2 scanned (`asset`) and an address it resolved to (`algorithm`), from `hostname-addresses.csv`, with `attrs` `{"scanned_ports": [443, 8443]}` at the address the name was scanned at (empty at the others). The build takes these out before classifying, uses them to line up the name's TLS rows on those ports with the same ports of its addresses in `assets.csv` (`also_known_as`) and the report, and leaves them out of the inventory files and the CBOM. `cdn` and `origin` are not cryptography either: `cdn` is a name behind a CDN (`asset`) and the CDN (`algorithm`), from step 2's `cdn.csv` or a CloudFront distribution's names, with `attrs` `{"matched_by": "cname"}` (or `address`, `aws`); `origin` is a site behind a CDN (`asset`) and its origin server (`algorithm`, `origin:port`), from `cdn-origins.csv` or a CloudFront distribution, with `attrs` `{"origin", "port", "to_origin", "scanned", "reason"}`. The build takes them out too, marks the TLS findings of a name behind a CDN with `attrs` `{"cdn": "CloudFront"}` and a note in `detail`, and lines up sites and origins in `assets.csv` (`cdn`) and the report. A name that only AWS says is behind a CDN is not marked when `hostname-addresses.csv` shows step 2 scanned it at an address inside `SCAN_RANGES`; its row says it is an alias that resolved to your own server. The CDN-to-origin setting is a `protocol` finding of service `cloudfront-origin` whose `asset` names the site and the origin (`www.example.com -> origin.example.com:443`), so each origin's setting is its own finding; it is left out of the CBOM. |
| `algorithm` | `X25519`, `ECDSA P-256`, `TLS 1.0`, `OpenSSL 3.0.13` | The normalized name. Each algorithm has exactly one spelling. |
| `observed` | `in_use` | How sure we are it is used: `supported` < `configured` < `present` < `in_use` < `reported`. |
| `risk` | `ec256` | `weak-now`, `ec256`, `ec256-sig`, `quantum-vulnerable`, `review`, `pq-ready` or `ok`. |
| `reason` | `256-bit elliptic curve...` | One line explaining the risk. |
| `sources` | `["nmap", "testssl", "zeek"]` | Every tool that reported it. |
| `detail` | `FS_ECDHE_curves: X25519` | The raw value from the tool(s). |
| `source_file` | `results/02-network/testssl/...json` | Where it came from. |
| `attrs` | `{"role": "cert_key", "subject": "CN=www.example.com", "not_after": "2027-06-01T00:00:00Z"}` | Extra details some sources know: `role` (`cert_key`, `cert_signature`, `host_key`, `sso_key`, `kms_key`, `user_key`, `signing_key`, `deploy_key`, `gpg_key`, and `intermediate` or `root` for a certificate a TLS server sends after its own: a `certificate` finding of the endpoint whose algorithm is its key, such as `ECDSA P-256`, with `depth` (1 for the first after the server's own), `subject`, `issuer`, `not_before`, `not_after`, `fingerprint_sha256`, `key`, `key_bits`, `signature` and `serial`, read from the certificate itself), `trust_store` (on a `root` the build took from a trust store, as servers rarely send theirs: the PEM bundle it came from), `root_not_found` (on the top certificate a server sent, when the trust store holds no root of that issuer: the issuer's name), `hardware` (a security-key-backed SSH key), `site_name` (the site name sent to reach a CDN's origin, as the CDN does; part of what the finding describes, so each site at an origin is its own row in `assets.csv` and its own CBOM service), `exposure` (set by the build on every finding: `public`, `internal` or `unknown`, who can see it; see the README), `deprecated_from`, `disallowed_from` and `expiry_source` (set by the build on a finding whose algorithm a published document dates: the first days it is deprecated and disallowed, and the document; see `pqcinv/expiry.py`), `subject`, `issuer`, `not_before`, `not_after`, `serial`, `key_id`, `key_usage`, `key_bits`. Used for the CBOM. |

## Normalized algorithm names

| Kind | Names |
| --- | --- |
| Classical key exchange | `X25519`, `X448`, `P-256`, `P-384`, `P-521`, `secp256k1`, `DH-2048` (and other sizes), `DH-GEX`, `RSA key transport (2048)` |
| Post-quantum key exchange | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `ML-KEM-512/768/1024`, `mlkem768x25519 (hybrid PQ)`, `sntrup761x25519 (hybrid PQ)` |
| Keys and signatures | `ECDSA P-256`, `ECDSA P-384`, `ECDSA P-521`, `Ed25519`, `Ed448`, `RSA-2048` (and other sizes), `RSA`, `DSA`, `RSA with SHA-1`, `ECDSA with SHA-256` |
| Post-quantum signatures | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-...` |
| Protocols | `SSLv2`, `SSLv3`, `TLS 1.0` to `TLS 1.3`, `SSH-1`, `SSH-2` |
| Anything unrecognized | `unknown:<raw value>`, classified as `review` |

## Merging

Two findings are the same when `asset`, `port`, `category` and `algorithm` match, and, for an
intermediate or root certificate a server sends, its `fingerprint_sha256` too: so an intermediate with
the same key type as the site's own certificate stays its own finding, and the same intermediate seen by
testssl.sh and cert-chain.sh is one.
Merged findings keep every source and the strongest `observed` value.
