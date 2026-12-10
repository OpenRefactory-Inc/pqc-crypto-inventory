# What the Crypto Inventory Looks At, Step by Step

Five of the tool's eight steps do the real looking: steps 2 to 6. This doc walks through each one. For every check it says what is looked at, how, and what you can expect to find.

The other steps are short. Step 1 is filling in `config.env` with your network ranges, domains, servers and cloud accounts. Step 7 is asking vendors questions, and step 8 combines everything into a report and a CBOM. Both get a few lines at the end.

One rule covers every check below: scan only systems you own or have written permission to test, and tell your security and network teams first. Nothing scans until `SCAN_I_HAVE_PERMISSION=yes` is set.

The tool takes your side's view, not an attacker's. Each check uses the access you give it in `config.env`, such as your network ranges, SSH to your servers and your cloud accounts, so it can reach what an outsider can't, like the server behind a CDN. A check without the access it needs is skipped with a warning. The results map your systems, so share them with care.

## Step 2: Scan the network

Step 2 finds every service that sets up an encrypted connection and asks it what it supports. It talks to each service over the network, so the language a service is written in doesn't matter. Every TLS and SSH connection starts with a handshake that names its algorithms in the clear.

**Finding TLS and SSH services**

- **How:** nmap scans your network ranges on the ports you list. It grabs each server's certificate and its list of TLS ciphers and SSH algorithms. No root access is needed.
- **What you'll find:** every open TLS and SSH port, the TLS versions each allows, its key exchange groups, and its certificate's key, signature, owner and expiry date. Expect old appliances with TLS 1.0, printers with RSA-1024 certificates, and many P-256 certificates.
- **Gap:** nmap only checks the ports you list, so add mail and directory ports (25, 587, 143, 389). It also doesn't recognize post-quantum groups yet, which is why the next checks exist.

**Website names**

- **How:** the tool also checks your domains and the names step 3 found in certificate logs on its last run. A name is scanned only if it points inside your ranges; the rest are listed for review.
- **What you'll find:** the site people actually visit, not just the default site a shared server shows. The report lines up each name with its addresses.

**A closer look at TLS**

- **How:** testssl.sh connects to each TLS service nmap found and tests every protocol, group and certificate detail.
- **What you'll find:** the full list of key exchange groups, including post-quantum hybrids like X25519MLKEM768, plus key sizes and certificate fingerprints. This is where you first see which servers are already post-quantum ready.

**A closer look at SSH**

- **How:** ssh-audit connects to each SSH service.
- **What you'll find:** the server software and version, its key exchange methods and its host keys with their sizes. Recent OpenSSH servers offer post-quantum hybrids such as mlkem768x25519; older ones offer only classical curves and Diffie-Hellman.

**Supported versus used**

- **How:** OpenSSL 3.5 offers each TLS server every post-quantum group it knows, one connection at a time, then makes an ordinary connection.
- **What you'll find:** whether the server accepts post-quantum key exchange, with which group, and what a normal client actually gets, with its size (P-256, DH-1024, RSA-2048). A server can support post-quantum key exchange and still hand most clients a classical curve. The report calls that out.
- **Also flagged:** a server that doesn't answer is listed as not checked, not as a "no". A server that breaks when offered post-quantum key exchange, as some old load balancers do, is flagged, since browsers that offer it can't connect.

**Certificate chains**

- **How:** OpenSSL collects the certificates each server sends. testssl.sh's copy is read too.
- **What you'll find:** the intermediate certificates behind each site, and the root behind them, taken from your system's trusted roots since servers rarely send it. Chrome stops trusting P-256 roots and intermediates from March 15, 2027, so a site with a fine certificate can still be at risk. The report lists these, and says when a chain ends at a root your system doesn't trust, such as a private CA.

**Sites behind a CDN**

- **How:** names are matched against a list of CDNs, such as CloudFront, Cloudflare, Fastly and Akamai. A name behind a CDN points at the CDN's addresses, so it isn't scanned unless you list it in `EXTRA_TLS_TARGETS`. The server behind it, its origin, is checked when step 6 found it on CloudFront or Cloudflare, or when you list it in `CDN_ORIGINS`, with the site's name, as the CDN reaches it.
- **What you'll find:** which sites a CDN answers for. A CDN covers only the visitor's half of the connection, so the report counts these sites separately and shows the edge and the origin side by side, each as checked or not.
- **Gap:** the origin's answer is what it accepts from this tool, not what the CDN and the origin agree on. Step 5 sees that handshake if Zeek watches traffic to the origin. Origins often accept connections only from the CDN, so run step 2 from somewhere that can reach them.

**IPsec VPN gateways**

- **How:** a small probe sends one IKEv2 opening message per key exchange group to UDP port 500. A gateway that accepts the group says so; one that doesn't refuses. No tunnel is built and no secrets are sent. If you don't list your gateways, a UDP scan finds them (this needs root).
- **What you'll find:** the groups each VPN gateway accepts, from weak Diffie-Hellman (DH-1024) to P-256, X25519 and ML-KEM. VPNs carry long-lived traffic, so a weak group here matters more than most.
- **Old IKEv1:** if ike-scan is installed, the tool also checks whether the deprecated IKEv1 still works. It only tries old ciphers, so an IKEv1 gateway limited to modern ones can slip through.

**QUIC (HTTP/3)**

- **How:** the tool asks each web host for its headers and looks for one that offers HTTP/3. DNS records (step 3) show the same thing.
- **What you'll find:** which hosts also accept QUIC over UDP. QUIC uses the same TLS 1.3 key exchange, so it usually matches what the TCP checks found, but that isn't tested directly.

## Step 3: Check certificates, login keys and DNS

Step 3 reads cryptography that your organization publishes on purpose. Most of it is public, so no scanning is involved, only lookups. These keys tend to live for years, which makes them worth finding early.

**Public certificates**

- **How:** the tool looks up your domains in Certificate Transparency logs through crt.sh. Every publicly trusted certificate is recorded there.
- **What you'll find:** a list of hostnames that have certificates. It isn't a finding by itself. Step 2 scans these names on its next run, if they point inside your ranges.

**Single sign-on signing keys (OpenID Connect)**

- **How:** each identity provider publishes its signing keys at a standard public address. The tool fetches them; no account is needed.
- **What you'll find:** the keys that sign your users' login tokens, usually RSA-2048 and sometimes P-256. Every app that trusts those logins depends on these keys.

**CI token signing keys**

- **How:** the same lookup, pointed at your CI system's token issuer, such as GitHub Actions.
- **What you'll find:** the keys that sign the tokens your build pipelines use to deploy to the cloud.

**Single sign-on signing certificates (SAML)**

- **How:** the tool downloads each identity provider's SAML metadata file and reads the signing certificates inside it.
- **What you'll find:** each certificate's key type and size, signature algorithm and expiry date. These are often RSA-2048 with a lifetime of several years. Some providers only show the metadata to signed-in admins.

**Keys published in DNS**

- **How:** dig looks up three kinds of DNS record for each of your domains.
- **What you'll find:**
  - **DNSSEC keys**, which sign your DNS answers. Many zones use algorithm 13, which is P-256, so expect this to show up under the 256-bit curve concern.
  - **DKIM keys**, which sign your outgoing email. Old RSA-1024 keys are common and weak today. DNS can't list them, so the tool tries about 30 common names plus any you add.
  - **Encrypted Client Hello keys**, if your sites use it. These are usually X25519.

**GitHub organization keys**

- **How:** the GitHub CLI lists the keys registered by your organization's members and repositories. You need to be signed in as an org member, and as an admin of a repo to see its deploy keys.
- **What you'll find:** each person's SSH login and signing keys and each repo's deploy keys, with their type and size. Expect a mix of Ed25519, ECDSA P-256 and RSA keys, some of them many years old.

## Step 4: Look at servers, containers and keys

Step 4 looks inside the machines. It finds crypto the network can't see: programs that only make outgoing connections, libraries waiting to be used, and keys stored on disk. The server checks run over SSH on each host in your list, and need key-based login and passwordless sudo. Most of them need root.

**Installed crypto libraries**

- **How:** the tool asks the package manager (dpkg, rpm or apk) which crypto libraries are installed, and runs `openssl version`.
- **What you'll find:** OpenSSL, GnuTLS, NSS, libgcrypt and others, with versions. The version says a lot. OpenSSL 3.5 and newer support post-quantum key exchange, and OpenSSL 1.1 is out of support.

**Which programs use them**

- **How:** the tool reads which libraries each running program has loaded.
- **What you'll find:** "OpenSSL is loaded by sshd and nginx", for example. Libraries that nothing loads are marked as installed but unused, which cuts a lot of noise. A program that only runs at night won't be seen, so rerun the check now and then.

**Java runtimes**

- **How:** the tool finds running Java programs and asks each one for its version.
- **What you'll find:** the JDK versions in use. Java ships its own crypto, so its version stands in for what that crypto can do.

**Crypto built into programs**

- **How:** Go and Rust programs carry their crypto inside the program file. The tool reads version markers from each running program: the Go version it was built with, Rust crypto packages like rustls and ring, and any OpenSSL compiled in. You can also point it at programs that aren't running.
- **What you'll find:** which Go and Rust services are post-quantum ready. Go 1.24 and later use post-quantum key exchange by default; ring has no post-quantum support at all.
- **Gap:** crypto bundled inside Python packages and other language libraries on servers isn't seen. Container scans (below) do see it.

**SSH server settings and host keys**

- **How:** the tool reads the SSH server's effective settings and the fingerprint of each host key.
- **What you'll find:** the key exchange methods the server allows and its host key types and sizes. Many servers still keep an old RSA or ECDSA host key alongside Ed25519.

**Web and mail server settings**

- **How:** the tool reads the TLS lines in nginx, Apache, HAProxy, lighttpd, Postfix and Dovecot configs. Comments are ignored.
- **What you'll find:** the TLS versions and groups each config turns on. Ubuntu's default nginx config, for example, still lists TLS 1.0 and 1.1. A setting elsewhere can override a line, so step 2 has the final word on what a server accepts.

**System crypto policy**

- **How:** on Red Hat, Fedora and CentOS, the tool reads the system-wide crypto policy.
- **What you'll find:** the policy name, such as DEFAULT or FUTURE, which sets limits for every program on the machine.

**VPN settings on the host**

- **How:** the tool reads WireGuard's status or config files and the proposal lines in strongSwan configs. It writes only counts and algorithm names, never keys or peer addresses.
- **What you'll find:** how many WireGuard peers have a pre-shared key, which adds protection against future quantum attacks, and the groups each IPsec connection offers. This is the only way to see WireGuard; it never answers network probes.

**People's keys**

- **How:** a separate script reads the public side of the keys a person uses: SSH keys in the agent and in `~/.ssh`, the keys allowed to log in, GPG keys, and Git signing settings. Each person runs it on their own laptop; on a server, root can cover every account.
- **What you'll find:** key types and sizes, whether a key lives on a hardware token, and which SSH key exchange methods the person's client offers. Expect old RSA keys, many Ed25519 keys and some GPG keys on 256-bit curves. Only public information is read.

**Container images**

- **How:** Syft lists the packages inside each image in your list. It needs pull access to private registries.
- **What you'll find:** crypto libraries and versions, the Go version, and language crypto packages like Bouncy Castle, Python's cryptography, node-forge and Tink. Libraries with a version rule get a real rating. The rest are marked for review, because being in an image doesn't mean the app uses them.

**Optional: tracing live TLS calls**

- **How:** with root and bpftrace, a short script counts TLS handshakes per program for a few minutes. You run it by hand on each server.
- **What you'll find:** which programs actually make TLS connections through OpenSSL. Go, Rust and Java programs don't show up, since they don't use OpenSSL's library.

## Step 5: Listen to real traffic

Step 5 shows what connections actually use, not just what servers offer. It's also the only step that sees traffic in both directions, including programs that only connect out to the internet.

**Watching handshakes with Zeek**

- **How:** Zeek, a network monitor, watches a copy of your traffic and logs every TLS and SSH handshake. Your network team sets up a mirror port that sends it that copy. The tool then reads the logs; a week or more of them gives a fair picture.
- **What you'll find:** the key exchange groups, TLS versions and SSH methods that real clients and servers settle on. This is where you catch the surprises: an internal service still on TLS 1.0, a vendor appliance phoning home with weak Diffie-Hellman, or a server that supports post-quantum key exchange that no client is using yet.
- **Gap:** TLS 1.3 encrypts certificates, so Zeek only logs certificates from older TLS 1.2 connections. Steps 2 and 3 cover certificates instead.

## Step 6: Check cloud settings (AWS and Cloudflare)

Step 6 reads your AWS accounts' crypto settings through the AWS CLI. It only reads; it changes nothing. You need a CLI profile for each account, and the AWS managed SecurityAudit policy covers every permission it uses. Anything it isn't allowed to read is skipped with a warning.

It looks at eight services in each account and region:

- **Load balancer listeners:** the TLS security policy on each. Older policies still allow TLS 1.0, and only some newer ones offer post-quantum key exchange.
- **CloudFront distributions and API Gateway domains:** the minimum TLS version each allows. That setting doesn't say whether post-quantum key exchange is offered, so the report suggests checking the hostname with step 2. For CloudFront, the tool also reads how it connects to the servers behind it; plain HTTP or TLS 1.0 there is weak today.
- **Certificate Manager (ACM) certificates:** each certificate's key type and expiry date. Expect mostly RSA-2048, with some P-256.
- **KMS keys:** each key's type and what it's used for. AES keys are fine. RSA and elliptic-curve keys used for signing or encryption are not quantum-safe.
- **EC2 key pairs:** the type of each SSH key pair, RSA or Ed25519.
- **Private CA:** each private certificate authority's key and signing algorithm. A private root CA lives for years, so its algorithm matters.
- **RDS databases:** which certificate authority signs each database's server certificate: RSA-2048, RSA-4096 or P-384.

Step 6 also reads Cloudflare, with a read-only API token:

- **Sites and their origins:** each proxied DNS record names a site behind Cloudflare and the server behind it, so you don't have to list origins by hand.
- **How Cloudflare reaches the origin:** the zone's SSL mode. Flexible sends visitors' traffic to your server as plain HTTP, which is weak today. Full encrypts it but doesn't check your server's certificate. Cloudflare offers post-quantum key exchange to origins by default, so what's left is whether your server accepts it.
- **The edge:** the minimum TLS version, whether TLS 1.3 is on (post-quantum key exchange needs it), and the signature algorithm of each edge certificate.

Azure and Google Cloud aren't covered yet.

## Steps 7 and 8 in brief

**Step 7: Ask your vendors.** SaaS tools and closed appliances can't be scanned, so you ask. The repo has a short list of questions to send, and a spreadsheet for the answers: does the product support post-quantum cryptography, by when, and with which algorithms. These are vendor claims, not measurements, and the report labels them that way.

**Step 8: Put it all together.** The tool reads every result file from steps 2 to 7 and turns each into findings in one common format. It gives each algorithm and each host a single name (P-256 has five spellings across these tools), rates every finding, and merges duplicates. A server that offers post-quantum key exchange isn't marked down for the classical fallbacks it keeps for older clients. The result is five files: a report ranked by what to fix first, a spreadsheet of findings, a spreadsheet of endpoints, the raw findings, and a CBOM in the CycloneDX standard.
