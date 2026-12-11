# pqc-crypto-inventory

Find the cryptography in the software you run, and get one ranked list of what to fix
for the move to post-quantum cryptography.

You probably don't have the source code for most of what your company runs: web servers,
databases, VPNs, SSO, vendor appliances, SaaS. This tool looks at your systems as they run, without
their source code (the network, the servers and the cloud), and works whatever language the
software is written in.

It takes your side's view, not an attacker's. It uses the access you give it in `config.env`
(your network ranges, SSH to your servers, your cloud accounts, a copy of your traffic) to answer
"where is all our cryptography, and is each connection safe?", including connections an outsider
can't reach, such as the one from a CDN to the server behind it. A step without the access it
needs is skipped with a warning. An attacker sees only part of this: public DNS, certificate logs
and what answers from the internet, such as a CDN's edge. That part matters most when deciding
what to protect first, since key exchange anyone can record today can be decrypted later, but the
inventory doesn't mark it yet. The results map your systems, including the servers a CDN hides,
so share them as carefully as a network diagram.

It uses scanners you may already know (nmap, testssl.sh, ssh-audit, Zeek, Syft, the AWS CLI).
What it adds is the part nobody wants to do by hand: it reads all their different output formats,
puts every finding into one common format, decides how risky each one is, merges duplicates
and writes a report that says what to fix first.

> **Only scan networks and systems you own or have written permission to test.**
> Tell your security and network teams before you run anything. Scans can trip alarms.

## What you get

`run-all.sh` writes these files to `./inventory`:

| File | What it is |
| --- | --- |
| `report.md` | Start here. Endpoints without post-quantum key exchange, the algorithms already past the date their standard stopped allowing them, then findings ranked by what to fix first. |
| `inventory.csv` | One row per finding. Open it in a spreadsheet and add owners and dates. `exposure` says who can see it: `public`, `internal` or `unknown` (see below). `deprecated_from` and `disallowed_from` are the first days the algorithm is deprecated and disallowed, and `expiry_source` the document that says so: NIST IR 8547 (RSA, ECDSA, EdDSA and Diffie-Hellman: deprecated after 2030, disallowed after 2035), NIST SP 800-131A Rev. 2 (keys below 2048 bits, curves below 224 bits, SHA-1 signatures: disallowed after 2013), FIPS 186-5 (DSA) and the RFCs that deprecate SSL, TLS 1.0 and 1.1, and IKEv1. Blank when no published document dates it (see `pqcinv/expiry.py`). The CBOM carries them on each algorithm. |
| `assets.csv` | One row per endpoint or asset: does it do post-quantum key exchange, and what is its worst problem? `also_known_as` lines up an endpoint scanned by name with the addresses the name resolved to, and the other way round. `endpoint` is host:port ready to use, with an IPv6 address in brackets (`[2001:db8::5]:443`), and is blank for assets without a port. `site_name` is set on a CDN's origin checked with a site's name: one row per site at that origin, apart from the origin's row without a site name. `exposure` is `public` if any of its findings is, `internal` if all are, else `unknown`. |
| `cbom.json` | A CycloneDX cryptographic bill of materials (CBOM), validated against the official schema. For other tools. |
| `findings.jsonl` | The findings in this tool's own format, with every detail. |

**Who can see it.** The inventory takes your side's view, so it also holds what only someone inside
can reach. Each finding's `exposure` says which, taken from how it was found and never guessed:
`public` for public DNS, OpenID Connect keys and SAML metadata, a CDN's edge and its settings, and a
website name that resolved only to public addresses (and those addresses); `internal` for private
addresses and names that resolve only to them, and for what the host, container, people's-key and
cloud collectors found; `unknown` for the rest, such as a public address no public name points to,
as a scan from inside `SCAN_RANGES` can't tell whether the internet reaches it. Anyone can record a
public endpoint's key exchange today and decrypt it once a quantum computer can, so the report counts
the public endpoints without post-quantum key exchange and lists them first. The CBOM has it too,
as the service property `pqcinv:exposure`.

Every finding gets one of these risk levels:

| Risk | Meaning |
| --- | --- |
| `weak-now` | Broken or deprecated today, quantum or not. TLS 1.0, SHA-1 signatures, 1024-bit keys. |
| `ec256` | Key exchange on a 256-bit elliptic curve (P-256, X25519), including encryption keys like GPG X25519 subkeys. Not quantum-safe, and traffic or files recorded today could be read later. Under suspicion since December 2026. |
| `ec256-sig` | A signature, certificate or signing key on a 256-bit curve (P-256, Ed25519). Not quantum-safe and under suspicion, but recorded traffic isn't at risk from it. Plan the change; public P-256 CA certificates have a deadline. |
| `quantum-vulnerable` | Fine today, broken by a future quantum computer. RSA, P-384, finite-field DH. |
| `review` | Not enough information to decide. A person should look. |
| `pq-ready` | Post-quantum or hybrid: ML-KEM, X25519MLKEM768, ML-DSA. This is the goal. |
| `ok` | Not affected: symmetric crypto, current protocol versions. |

The rules are in one file, [`pqcinv/classify.py`](pqcinv/classify.py), so they are easy to read and update.

## Quick start

```bash
git clone <this repo> && cd pqc-crypto-inventory
cp config.env.example config.env
# Edit config.env: your ranges, domains, and SCAN_I_HAVE_PERMISSION=yes
./run-all.sh --playbook quick
```

You need bash, Python 3.9+ (no extra packages), `jq`, `curl` and `nmap`.
For better results also install [testssl.sh](https://testssl.sh), [ssh-audit](https://github.com/jtesta/ssh-audit)
(`pip install ssh-audit`) and OpenSSL 3.5 or newer for the post-quantum check.

## Playbooks

| Playbook | Steps | When to use it |
| --- | --- | --- |
| `quick` | 2, 3, 8 | A first answer fast. Needs only a laptop and permission to scan. |
| `full` | 2 to 8 | The real inventory. Adds servers, containers, traffic, cloud and vendors. |
| `full-extras` | 2 to 8 and extras | Adds eBPF tracing on servers and a schedule to keep it current. |

## The steps

| Step | Collector | What it finds |
| --- | --- | --- |
| 1. List what you run | `config.env` | Your ranges, domains, servers, images, cloud accounts and vendors. |
| 2. Scan your network | `collectors/02-network/` | Every TLS and SSH service, what it supports, whether it accepts post-quantum key exchange, and the certificate chain each TLS service sends. Over UDP: the key exchange groups each IPsec VPN gateway accepts, whether old IKEv1 still works, and which web hosts offer QUIC. |
| 3. Certificates, login keys and DNS | `collectors/03-identity/` | Public certificates from Certificate Transparency, the signing keys of your SSO (OpenID Connect and SAML) and of CI token issuers such as GitHub Actions, and (with `GITHUB_ORG`) the SSH and signing keys your organization's members and repos have registered on GitHub, or those of a personal account and its repos. From DNS: DNSSEC signing keys, DKIM email signing keys and Encrypted Client Hello keys. |
| 4. Servers, containers and credentials | `collectors/04-hosts/` | Crypto libraries installed and loaded, crypto built into running programs (the Go version, Rust crates like rustls and ring, or a compiled-in OpenSSL), SSH and web server settings, WireGuard and strongSwan VPN settings, container image libraries, and the keys people use: SSH keys in the agent, in `~/.ssh` and in `authorized_keys`, GPG keys, Git commit signing, and whether the SSH client asks for post-quantum key exchange. |
| 5. Listen to your network | `collectors/05-network-listen/` | What real traffic uses, in both directions, from Zeek logs. |
| 6. Cloud settings | `collectors/06-cloud/aws-collect.sh`, `collectors/06-cloud/cloudflare-collect.sh` | On AWS: load balancer, CloudFront and API Gateway TLS settings, each CloudFront distribution's origins and the protocol CloudFront uses to reach them, ACM certificates, KMS keys, EC2 SSH key pairs, Private CA authorities, and the CA behind each RDS database's certificate. On Cloudflare: each zone's proxied DNS records (the sites and their origins), its SSL mode (how Cloudflare reaches the origins), Authenticated Origin Pulls, the edge's minimum TLS version and TLS 1.3, and the edge certificates. |
| 7. Ask your vendors | `collectors/07-vendors/` | Questions to send, and a CSV for the answers. |
| 8. Put it together | `pqc-inventory build` | The report and inventory files above. |

Step 2 scans website names as well as addresses: the names in `DOMAINS`, plus the names step 3
found in certificate logs (`ct-hostnames-<domain>.txt`, for the domains now in `DOMAINS`) on its
last run, so run step 3 once (the quick playbook does, after step 2) and those are scanned from the
next run on. To stay within your scan permission, a name is scanned only if every IPv4 and IPv6
address it resolves to is inside `SCAN_RANGES` (matched against CIDR blocks and single addresses;
other nmap forms such as `10.0.0.1-20` get a warning and match nothing). It is then pinned to the
first of those addresses, in the resolver's order, where nmap found TLS services, and scanned on
every TLS port nmap found there. Its lines in `results/02-network/tls-targets.txt` read
`name:port address` (an IPv6 address without brackets): testssl.sh and pq-check.sh connect to that
address and send the name as the site name (SNI), so a DNS answer that changes between the check
and the scan (round-robin or geographic DNS) can't take the scan outside `SCAN_RANGES`. Names that
don't resolve, point outside (SaaS, CDNs, third-party hosting), are only partly inside, or have no
TLS service nmap found at any of their addresses are listed with their addresses and the reason in
`results/02-network/hostnames-review.csv` and not scanned. Add one to `EXTRA_TLS_TARGETS` if you
have permission to scan it: those are always scanned, unchecked, at whatever the name resolves to
then (or at an address you add after it). The addresses of each scanned name go into
`results/02-network/hostname-addresses.csv`, with the ports scanned at the pinned address in
`scanned_ports`, so the report shows a name next to its addresses instead of as an unrelated
server. Set `SCAN_HOSTNAMES=no` to scan addresses only.

Many public sites sit behind a CDN, so a scan of the site's name checks only the CDN's edge: the
connection from visitors to the CDN, not the one from the CDN to your server (the origin). Step 2
recognizes the CDNs in [`pqcinv/data/cdn.json`](pqcinv/data/cdn.json), a rule table kept as data:
a name is behind a CDN when a name in its CNAME chain ends in one of the CDN's suffixes
(`*.cloudfront.net`, `*.edgekey.net`, `*.akamaiedge.net`, `*.fastly.net`, `*.cdn.cloudflare.net`,
`*.azureedge.net`, ...) or one of its addresses is in the address ranges the CDN publishes
(CloudFront, Cloudflare and Fastly; Akamai and Azure publish no simple list, so they are found by
CNAME only). The ranges are a copy in the package, with the date they were copied: a scan never
fetches them. `pqc-inventory cdn-ranges` shows the table; maintainers refresh the copy with
`pqc-inventory cdn-ranges --refresh`. A name outside `SCAN_RANGES` behind a CDN is listed in
`hostnames-review.csv` with the reason `behind <CDN>`, so it isn't mistaken for a third-party
service. The names behind a CDN, from `DOMAINS`, the certificate logs and `EXTRA_TLS_TARGETS`, go
into `results/02-network/cdn.csv` (`name,cdn,matched_by,addresses`; `matched_by` is `cname` or
`address`). When you scan one through `EXTRA_TLS_TARGETS`, its findings say which CDN answered,
`assets.csv` has the CDN in its `cdn` column with a note that only the visitor side was checked, and
the report's headline count leaves it out: it is counted on its own line instead. A line pinned to
an address (`www.example.com:443 192.0.2.10`, often the origin, to get past the CDN) is judged by
that address only: it is a CDN edge only when the address is in a CDN's published ranges.

To check the other half, list your origins in the file `CDN_ORIGINS` names, one `site origin:port`
per line (`www.example.com origin.example.com:443`, `shop.example.com 192.0.2.10:8443`, or
`[2001:db8::10]:443`). An origin is scanned like any other target, and only inside `SCAN_RANGES`:
an address is added when nmap found TLS on that port there, and a name is pinned as website names
are, to the first of its addresses where nmap found TLS on that port. Each check sends the site's
name, as the CDN does (Cloudflare by default), since a server hosting several sites picks its
certificate and settings by that name: `www.example.com origin.example.com:443` becomes the target
`origin.example.com:443 10.0.0.6 www.example.com`. Its results are the origin's for that site, kept
apart from the origin checked without a name and from its other sites, with the site in the
`site_name` column of `assets.csv` and after the origin in the report
(`10.0.0.5:443 (shop.example.com)`). testssl.sh checks each origin once, without a site name, since a server's TLS
versions, groups and ciphers rarely depend on it; `TESTSSL_EACH_SITE=yes` runs it for each site name too. Step 2 also checks the origins step 6 found on its last run
(CloudFront's and Cloudflare's), the same way, so run step 6 once for these; a site listed in
`CDN_ORIGINS` keeps what is listed there. Origins with no TLS connection from the CDN to check (HTTP
only, S3 buckets, VPC origins, Cloudflare Tunnels) are listed but not scanned.
`results/02-network/cdn-origins.csv` says for each origin whether it was scanned and, if not, why. The report's "Sites behind a CDN" table shows each
site with its CDN, whether the edge accepts post-quantum key exchange, its origin and whether the
origin does. The edge is only checked for a name in `EXTRA_TLS_TARGETS`: step 2 doesn't scan a name
behind a CDN by itself, since its addresses are the CDN's, so on a default run the edge reads "not
scanned". testssl.sh checks the edge once per CDN, zone (the domain in `DOMAINS` a name falls under) and
port, since a CDN applies TLS settings per zone; each name still gets its own certificate and
post-quantum check, and `TESTSSL_EACH_SITE=yes` runs testssl.sh for every name. The origin's answer is what the origin accepts from this tool's OpenSSL client, not what
the CDN and the origin agree on, which depends on what the CDN offers; step 5 (Zeek), watching
traffic to the origin, sees that handshake. Run step 2 from somewhere that can reach the origin:
origins behind a CDN often accept connections only from the CDN's addresses, and some ask the CDN
for a client certificate (Cloudflare's Authenticated Origin Pulls), so a check from elsewhere reads
"no TLS service found" or can't complete. `CDN_ORIGINS`, `cdn-origins.csv` and the report name the
servers a CDN hides; share them with care. On AWS, step 6 also reads each CloudFront distribution's origins and records the
setting CloudFront uses to reach each one as its own finding (service `cloudfront-origin`): "HTTP
only" is rated weak-now (unencrypted), and so is `match-viewer` on a distribution whose viewer
protocol policy lets visitors use HTTP (CloudFront then uses HTTP to the origin too); an origin that
allows TLS 1.0 or 1.1 is rated weak-now as well. An HTTPS origin whose TLS versions were not
recorded, and `match-viewer` in an older file without the viewer protocol policy, are rated review.
A CloudFront alias that step 2 resolved inside `SCAN_RANGES` and scanned there is not marked as a
CDN edge: what was scanned is your own server.

On Cloudflare, step 6 reads each zone with a read-only API token (`CLOUDFLARE_API_TOKEN`, with Zone
Read, DNS Read, Zone Settings Read and SSL and Certificates Read; set it in the environment, not in
`config.env`). `CLOUDFLARE_ZONES` limits it to the zones named. Each proxied A, AAAA or CNAME record
is a site behind Cloudflare: it is marked as a Cloudflare edge and lined up with its origin, the
record's address or the name it points at, without `CDN_ORIGINS`. The zone's SSL mode is how
Cloudflare reaches that origin, recorded as its own finding (service `cloudflare-origin`): Off and
Flexible send HTTP to the origin and are rated weak-now, and so are Full and Full (strict) when
visitors may use HTTP (Always Use HTTPS off), since Cloudflare then uses HTTP to the origin too. Full
doesn't check the origin's certificate and is rated review; Full (strict) and Strict are ok.
Cloudflare offers post-quantum key exchange to origins by default, so whether that connection is
post-quantum depends on the origin, which step 2 checks on its next run. A
CNAME to `*.cfargotunnel.com` is a Cloudflare Tunnel: listed, with no address to scan. The edge's
minimum TLS version is rated weak-now below 1.2, TLS 1.3 turned off is quantum-vulnerable (no
post-quantum key exchange without it), and each edge certificate is recorded by its signature
algorithm and issuer (the API gives no key size). Origin Rules that send another site name or port,
and load balancer pools, are not read yet.

Step 2 also records the certificate chain behind each site, since browsers judge a site by every
certificate in it: Chrome stops trusting P-256 root and intermediate CA certificates from March 15,
2027 ([Google's announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)),
whatever the site's own certificate is. `collectors/02-network/cert-chain.sh` connects to each
line of `tls-targets.txt` as pq-check.sh does (a pinned name at its address, with the name as the site
name; an address with no site name; within `PQ_CHECK_TIMEOUT` seconds; OpenSSL 3.5 or newer, from
`OPENSSL` or the PATH) and writes every certificate the server sends, in order, to
`results/02-network/chains/<target>.pem`. testssl.sh records the intermediates too, when it is
installed. The build reads each intermediate's key, signature algorithm, subject, issuer and expiry
from the certificate itself, records it as a certificate finding of the endpoint (`role`
`intermediate`, or `root` for a self-signed root a server sends), rated like the site's own
certificate, so a P-256 intermediate is in report section 2 and an RSA one is not quantum-safe. The
same intermediate from testssl.sh and cert-chain.sh is one finding. Section 2 also lists the chain
behind each site, and the sites whose own certificate is fine but whose intermediate is not, such as
an RSA certificate issued by a P-256 intermediate. A server that testssl.sh finds "chain
incomplete" is rated review: it does not send its intermediate certificate, and some clients will
fail to connect. A server that sends only its own certificate is not flagged from cert-chain.sh
alone, since a certificate a root issued needs no intermediate (and roots may be left out); the
chain table says "only its own certificate sent" and names its issuer. A site in section 2 whose
chain was not recorded at all is named, so you can check its intermediates by hand. cert-chain.sh
asks again offering only classical groups when a server drops or resets the post-quantum offer
OpenSSL 3.5 makes by default, and skips a certificate the build can't read with a warning.

Servers almost never send their root, so the build completes each chain from a trust store: the
system's CA bundle by default (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`
or `/etc/ssl/cert.pem`), or the PEM bundle `pqc-inventory build --trust-store FILE` names (`none`
leaves chains as sent). The root whose name is the issuer of the top certificate a server sent is
recorded as a certificate of the endpoint (`role` `root`, `trust_store` the bundle), rated by its key
like the intermediates, so a P-256 root is in section 2, and the chain table shows it "from the trust
store". A chain whose root the trust store doesn't hold (a private CA, Cloudflare's Origin CA, or a
missing intermediate) says "root not in the trust store" and names the issuer. Roots are matched by
name; no signature is verified.

You can run any collector on its own. You can also skip the collectors and drop tool output
you already have into `results/`: files are recognized by their content, not their name.
Then run `./run-all.sh --build-only`.

## Supported inputs

| Tool | Output it reads |
| --- | --- |
| nmap | XML (`-oX`) with `ssl-cert`, `ssl-enum-ciphers`, `ssh2-enum-algos` |
| testssl.sh | JSON (`--jsonfile`) from `--protocols --fs --server-defaults`, including the intermediate certificates the server sends (`intermediate_cert`, read from their PEM) and a chain it finds incomplete (`cert_chain_of_trust`). A name target is checked with the name as the site name (SNI); a name pinned to an address is checked at that address with `--ip` |
| ssh-audit | JSON (`-j`) |
| pq-check.sh | CSV from `collectors/02-network/pq-check.sh` (needs OpenSSL 3.5+). It offers each post-quantum group that OpenSSL lists, one per handshake: X25519MLKEM768 first, then the other hybrids, then pure ML-KEM strongest first (ML-KEM-512 last); `pq_group` names the first one accepted. If OpenSSL's group list can't be read it warns and offers only X25519MLKEM768. `pq_hybrid_accepted` is `unknown`, not `no`, when no group was accepted and the server gave no clear answer (timed out, connection refused or reset, or, when no group got a "no shared group" alert, any other TLS alert); the report lists those endpoints to check again, unless testssl or the TLS versions already settle it. TLS 1.2 RSA key exchange is recorded as `default_group` `RSA-N`, with the server's key size. `default_detail` is set when a Diffie-Hellman key too small for OpenSSL 3 had its size read at security level 0. When X25519MLKEM768 gets no answer (or a TLS alert other than "no shared group") and the default handshake agrees on nothing, one more handshake offers only classical groups; if that works, `breaks_on_pq` is `yes`, rated weak-now and listed near the top of the report, as browsers may fail to connect. If X25519MLKEM768 timed out, it is offered once more after the classical offer works, and a server that then answers it gets the normal `yes` or `no`. So a host that never answers costs up to two time limits, and one that drops only post-quantum offers up to three. `PQ_CHECK_TIMEOUT` sets the seconds per handshake (default 15). Targets are `name:port`, `192.0.2.1:port` or `[2001:db8::1]:port`, one per line; a name is sent as the site name (SNI) in every handshake, an address is not, as the protocol forbids it. A name may be pinned to an address with a second field, `www.example.com:443 192.0.2.1` or `www.example.com:443 2001:db8::1` (no brackets): it is then checked at that address, and the `target` column still says `www.example.com:443`. A third field is the site name to send instead, for a CDN's origin checked as the CDN reaches it (`10.0.0.5:443 10.0.0.5 shop.example.com`); the `site_name` column records it, and that row's findings are kept apart from the origin's other sites. Older files without `site_name` still parse |
| cert-chain.sh | `chains/<target>.pem` from `collectors/02-network/cert-chain.sh` (needs OpenSSL 3.5+): a `# cert-chain target: name:port` line (and `# cert-chain address:` for a pinned name, and `# cert-chain site name:` for a CDN's origin checked with a site's name), then every certificate the server sent, in order, as PEM (`openssl s_client -showcerts`). The first is the site's own certificate; the rest are its intermediate certificates, read with the package's own X.509 reader (no openssl needed to build). Targets, the time limit (`PQ_CHECK_TIMEOUT`) and the site name are handled as in pq-check.sh |
| hostname-addresses.csv | `name,address,scanned_ports` CSV from step 2, one row per address of each scanned website name; `scanned_ports` lists the ports the name was scanned on at the address it was pinned to, and is empty for its other addresses. Not cryptography: it lines up names and addresses in `assets.csv` and the report |
| cdn.csv, cdn-origins.csv | CSV from step 2: `name,cdn,matched_by,addresses` for each name behind a CDN, and `site,origin,port,scanned,reason` for each `CDN_ORIGINS` line. Not cryptography: they mark CDN edges and line up sites with their origins in `assets.csv` (the `cdn` column) and the report |
| ike-probe.py | JSON lines from `collectors/02-network/udp-check.sh`: IKEv2 groups, plus IKEv1 via ike-scan if installed |
| dig | JSON from `collectors/03-identity/dns-crypto.sh`: DNSKEY, DKIM TXT and HTTPS records |
| SAML metadata | XML from your identity provider, fetched by `collect-identity.sh` from `SAML_METADATA_URLS` |
| Zeek | `ssl.log`, `ssh.log`, `x509.log`, JSON or TSV |
| host-crypto.sh | JSON lines from `collectors/04-hosts/host-crypto.sh` |
| credentials-crypto.sh | JSON lines from `collectors/04-hosts/credentials-crypto.sh` (public key details only, no comments) |
| GitHub | JSON from `collectors/03-identity/github-keys.sh` (needs the `gh` CLI) |
| Syft | JSON (`-o json`) |
| AWS CLI | JSON from `collectors/06-cloud/aws-collect.sh`. CloudFront files from before origins were collected still parse |
| Cloudflare API | `cloudflare-<zone>.json` from `collectors/06-cloud/cloudflare-collect.sh`: the zone's DNS records, SSL mode, edge settings, Authenticated Origin Pulls and edge certificates. A part the token couldn't read is `null` and gives no findings |
| OpenID Connect | JWKS from `collectors/03-identity/collect-identity.sh` |
| Vendors | `vendor-answers.csv` |

## The CBOM

`cbom.json` follows the cryptography part of CycloneDX, the OWASP bill-of-materials standard.
CycloneDX 1.6 added it in 2024 and is also published as Ecma standard ECMA-424. The default is 1.6;
set `CBOM_SPEC=1.7` in `config.env` (or `--cbom-spec 1.7`) for the newer version.

| CycloneDX | What goes in it |
| --- | --- |
| `algorithm` asset | Every distinct algorithm, with primitive (`kem`, `key-agree`, `signature`, ...), curve, parameter set, OID, classical security level and NIST quantum security level (0 means not quantum-safe). 1.7 adds the algorithm family and the standard curve name. |
| `certificate` asset | Every certificate seen, with subject, issuer, validity dates, a link to its signature algorithm and a link to its public key. 1.7 adds the serial number and SHA-256 fingerprint. The intermediate certificates sites send are certificate assets too, one per certificate (by fingerprint), with each endpoint that sends it in `evidence.occurrences` and a link from each endpoint's service. |
| `related-crypto-material` asset | Certificate public keys, SSH host keys, SSO signing keys, DNSSEC and DKIM keys and cloud KMS keys, each linked to its algorithm, with key size and state where known. |
| `protocol` asset | Each TLS, SSH or IKE version on each endpoint, and QUIC, linked to the algorithms seen there. (QUIC is type `quic` in 1.7 and `other` in 1.6, which has no QUIC type.) |
| `library` component | Crypto libraries on servers and in container images, with versions. |
| `services` | Each network endpoint, VPN, DNS zone, email signing key, cloud load balancer, SSO provider and vendor product. |
| `dependencies` | The graph: service, then protocol, certificate and key, then algorithm. |

Risk levels are kept as `pqcinv:risk` and `pqcinv:reason` properties, so tools that read CycloneDX
see them too. Each algorithm lists where it was seen in its `evidence.occurrences`.

One simplification to know about: a protocol is linked to every algorithm seen on its endpoint
(except that post-quantum KEMs are left off TLS 1.2, which can't use them).

The common finding format is described in [`docs/finding-format.md`](docs/finding-format.md).
To add a tool, write a parser in `pqcinv/parsers/` with a `sniff()` and a `parse()` function.

## Credentials: run it on laptops too

`credentials-crypto.sh` finds the long-lived keys people use: SSH keys, GPG keys and Git signing keys.
`run-on-hosts.sh` runs it on every server (as root, so it covers every account), and `run-all.sh`
runs it for you on the machine you start from. Engineers' laptops hold keys too, so ask each person
to run it once and drop the output in `results/04-hosts/`:

```bash
./collectors/04-hosts/credentials-crypto.sh > "$(hostname)-$(whoami)-credentials.jsonl"
```

It reads only public information (key types, sizes and fingerprints) and leaves out key comments,
which often hold email addresses. The same key seen in the agent, on disk, in `authorized_keys` and on
GitHub shows up under the same fingerprint, so you can tell where each key is trusted.

## What it covers, and what it doesn't

This map is here so the gaps are visible instead of silent. "Partly" means some of it is seen, and the note says what's missing.

| Area | Covered? | How, or what's missing |
| --- | --- | --- |
| TLS and SSH services | Yes | Steps 2 and 5. Only on the ports in `SCAN_PORTS`, so add any STARTTLS ports (SMTP 25 and 587, IMAP 143, LDAP 389) you use. |
| Post-quantum key exchange in TLS | Yes | Step 2's check, which also tells "supported" apart from "used by default". |
| Public certificates | Yes | Step 3, from Certificate Transparency. |
| DNSSEC, DKIM and ECH keys | Yes | Step 3, from DNS. DKIM needs your selector names, because DNS can't list them. |
| SSO signing keys (OpenID Connect and SAML) | Yes | Step 3. |
| CI token signing keys | Yes | Step 3, through the issuer's OpenID configuration. |
| Developer keys (SSH, GPG, Git signing) | Yes | Steps 3 and 4. |
| IPsec VPNs | Partly | Step 2 finds the main IKEv2 key exchange groups. Post-quantum "additional key exchanges" (RFC 9370) are only read from strongSwan configs on hosts, not probed over the network. |
| WireGuard | Partly | Step 4 reads the settings on hosts you can log in to. It can't be seen from the network. |
| QUIC (HTTP/3) | Partly | Step 2 and the DNS check find where it's offered. Its key exchange groups aren't probed directly; they usually match the TCP side. |
| Linux servers and containers | Yes | Step 4. |
| Crypto built into programs | Partly | Go, Rust and compiled-in OpenSSL. Not crypto bundled inside Python packages or other language libraries. |
| AWS | Yes | Step 6. |
| Sites behind a CDN | Partly | Step 2 recognizes CDN names and checks the CDN's edge; the origin when you list it in `CDN_ORIGINS` or step 6 found it on CloudFront or Cloudflare, and it is inside `SCAN_RANGES`. The CDN-to-origin setting is read from CloudFront and Cloudflare (step 6). |
| Cloudflare | Partly | Step 6: sites, origins, SSL mode, edge settings and certificates. Not yet Origin Rules or load balancer pools. |
| Azure, Google Cloud | Not yet | Contributions welcome. |
| SaaS and appliances | Partly | Step 7: vendor answers, not measurement. |
| Windows servers and laptops | Not yet | The host and credential collectors are bash. No Windows certificate store, Schannel, IIS or RDP settings. |
| Internal PKI | Not yet | Private CAs (Active Directory Certificate Services, Vault, step-ca), client certificates, and certificates or keystores on disk. AWS Private CA is the exception, through step 6. |
| Kubernetes | Not yet | Service mesh mTLS (Istio, Linkerd), ingress TLS settings, cert-manager and secrets. Only what step 2 reaches over the network. |
| Secrets managers and HSMs | Not yet | Except AWS KMS. |
| Software signing keys | Not yet | Package repository keys, container signing (cosign), code signing and Secure Boot keys. |
| Hardware authenticators | Not yet | Smart cards, YubiKey PIV and passkeys. |
| Crypto inside your own code | No | Use a source-code scanner such as CBOMkit alongside this tool. |

## Fixing what you find

This tool finds problems; it doesn't change anything. For SSH and PGP keys, Seth Larson's
[How to find and upgrade SSH and PGP keys using P-256, ED25519, and Curve25519](https://sethmlarson.dev/how-to-find-and-upgrade-256-bit-curve-keys)
walks through the fixes: turning on `mlkem768x25519-sha256` key exchange in `ssh_config`, generating
replacement keys, the hardware-key and password-manager catches, and removing old keys from services.

## Known limits

- **See the coverage map above.** Windows, internal PKI, Kubernetes, secrets managers and software
  signing keys are not covered yet.
- **It only sees connection-level crypto.** Crypto inside an application (signing a token,
  encrypting a database column) needs a source-code scan.
- **Each method has blind spots.** Network scans miss outgoing-only programs. TLS 1.3 hides certificates
  from traffic capture. The host check reads the crypto built into Go and Rust programs and compiled-in
  OpenSSL, but not every language's (Java's is covered by its runtime version). SaaS needs vendor
  answers. That's why the full playbook layers all of them.
- **How endpoints are rated.** A server that offers hybrid post-quantum key exchange still has to offer
  classical groups to older clients. Those fallbacks are listed in the notes and rated `ok`, so a
  well-configured server isn't flagged for them. Two exceptions keep their rating: groups weak today,
  and groups seen in real traffic, since then real clients are using them.
- **Installed isn't the same as loaded.** A crypto library that no running program had loaded when a
  server was checked is rated `ok`, with the reason saying so (unless it's out of support). A program
  that only starts later, like a nightly job, won't be counted, so rerun the check now and then.
- **A CDN edge is not your server.** A scan of a name behind a CDN checks only the connection from
  visitors to the CDN. The edge's answer is shown, but not counted in the headline as post-quantum
  ready, and the connection from the CDN to your server is checked only through the origins in
  `CDN_ORIGINS` (inside `SCAN_RANGES`). The CDN-to-origin TLS setting is known only for CloudFront.
  CDNs are recognized from `pqcinv/data/cdn.json`: a CDN not in it, or one whose addresses changed
  since the ranges were copied, isn't recognized; Akamai and Azure only by CNAME, so a name pointed
  at them by address (an A record) isn't.
- **The same machine can show up twice.** A website name step 2 scanned is shown next to the
  addresses it resolved to (`also_known_as` in `assets.csv`, and a table in the report, which
  also says which address it was scanned at), on its TLS rows on the ports it was scanned on and
  the same ports of those addresses, but both rows stay, as a name and its address can reach different servers behind a load balancer. Other
  names, such as one from a cloud account or one listed in `EXTRA_TLS_TARGETS`, aren't matched to
  addresses.
- **One spelling per address.** Each tool writes an IPv6 address its own way (`[2001:db8::5]`,
  `2001:DB8:0:0::5`, fully expanded), so the build writes every address in its short form
  (`2001:db8::5`, and an IPv4-mapped address such as `::ffff:10.0.0.5` as `10.0.0.5`) and every
  name in lowercase. That way one server seen by nmap, testssl.sh,
  pq-check.sh and ssh-audit is one row per port. Where an address and a port are written together, an
  IPv6 address is in brackets (`[2001:db8::5]:443`) so the port can't be read as part of it.
- **CNSA notes are off by default.** CNSA 1.0 and 2.0 only bind US national security systems. Set
  `NATIONAL_SECURITY_SYSTEMS=yes` (or `build --nss`) to add notes like "below the CNSA minimum of
  3072 bits".
- **Supported isn't the same as used.** A library can support post-quantum key exchange and still not
  use it by default, for example when a project turns off a library's default features. The network
  scan checks both, and the report notes endpoints that accept post-quantum key exchange but don't use
  it by default.
- **nmap is for discovery.** Version 7.94 doesn't recognize post-quantum groups or ML-DSA certificates.
  testssl.sh and the post-quantum check are the authority for those.
- **The classification is a starting point.** Check every finding before acting on it.
- **Post-quantum support changes fast.** Library versions and cloud policy names in the rules
  reflect what was known in late 2026.

## Testing

```bash
pip install jsonschema rfc3339-validator   # only needed for the CBOM schema tests
python3 -m unittest discover -s tests
```

Every test run validates the CBOM against the official CycloneDX 1.6 and 1.7 JSON schemas
(copied into `tests/schema`), with strict date and IRI checks, and checks that every internal
reference points to something that exists.

`tests/fixtures/real` holds real output captured from a lab: OpenSSL 3.0 and 3.5 `s_server`
(P-256, RSA, P-384 with hybrid ML-KEM, and an ML-DSA-65 certificate), OpenSSH 9.6, nmap 7.94,
testssl.sh 3.3dev, ssh-audit, Syft 1.18, the host collector, the DNS collector against BIND 9.18
zones signed with ECDSA P-256, RSA-SHA256 and RSA-SHA1 keys (with DKIM and ECH records), and the
IKEv2 probe against strongSwan 5.9.
`tests/fixtures/synthetic` holds hand-written samples for Zeek, AWS, JWKS, SAML metadata and vendor answers,
which the lab could not produce. Real-world samples of those are very welcome.

## License

Apache License 2.0. See [LICENSE](LICENSE).

This tool runs other people's tools and reads their output; it doesn't bundle any of them.
All are free to use. All but nmap are open source:
[nmap](https://nmap.org) (Nmap Public Source License),
[testssl.sh](https://testssl.sh) (GPL 2.0),
[ssh-audit](https://github.com/jtesta/ssh-audit) (MIT),
[Zeek](https://zeek.org) (BSD),
[Syft](https://github.com/anchore/syft) (Apache 2.0),
[OpenSSL](https://www.openssl.org) (Apache 2.0),
[dig from BIND](https://www.isc.org/bind/) (MPL 2.0),
[ike-scan](https://github.com/royhills/ike-scan) (GPL 3.0, optional),
[wireguard-tools](https://www.wireguard.com) (GPL 2.0, optional),
[bpftrace](https://github.com/bpftrace/bpftrace) (Apache 2.0, optional)
and the [AWS CLI](https://aws.amazon.com/cli/) (Apache 2.0).
The CycloneDX schemas in `tests/schema` are from the [CycloneDX project](https://cyclonedx.org) (Apache 2.0).
