"""Issue #15: an IPv6 server is one asset whichever tool saw it and however the address was written."""
import csv
import json
import os
import shutil
import tempfile
import unittest

from pqcinv.cli import main
from pqcinv.normalize import endpoint, host, split_target
from pqcinv.parsers import testssl
from test_cbom import HAVE_JSONSCHEMA, validator

PQ_HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq\n"

# nmap writes the bare address; TLS 1.3 with X25519 on 443 and SSH on 22.
NMAP_XML = (
    '<?xml version="1.0"?><nmaprun><host><address addr="2001:db8::5" addrtype="ipv6"/><ports>'
    '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/>'
    '<script id="ssh2-enum-algos"><table key="kex_algorithms"><elem>curve25519-sha256</elem></table>'
    '</script></port>'
    '<port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/>'
    '<script id="ssl-enum-ciphers"><table key="TLSv1.3"><table key="ciphers"><table>'
    '<elem key="kex_info">ecdh_x25519</elem><elem key="name">TLS_AKE_WITH_AES_128_GCM_SHA256</elem>'
    '</table></table></table></script>'
    '<script id="ssl-cert"><table key="subject"><elem key="commonName">www.example.com</elem></table>'
    '<table key="pubkey"><elem key="type">ec</elem><elem key="bits">256</elem><table key="ecdhparams">'
    '<table key="curve_params"><elem key="curve">prime256v1</elem></table></table></table>'
    '<elem key="sig_algo">ecdsa-with-SHA256</elem></script>'
    '</port></ports></host></nmaprun>')

# ssh-audit, given the address in another spelling.
SSH_AUDIT = {"banner": {"protocol": "2.0", "raw": "SSH-2.0-OpenSSH_9.6", "software": "OpenSSH_9.6"},
             "target": "[2001:DB8:0:0::5]:22",
             "kex": [{"algorithm": "mlkem768x25519-sha256"}, {"algorithm": "curve25519-sha256"}],
             "key": [{"algorithm": "ssh-ed25519", "keysize": 256}]}


def testssl_json(ip, port="443"):
    """A testssl.sh 3.2.0 --jsonfile result with the given "ip" field, as testssl.sh -6 writes it."""
    return [{"id": "engine_problem", "ip": "/", "port": "443", "severity": "WARN", "finding": "x"},
            {"id": "TLS1_3", "ip": ip, "port": port, "severity": "OK", "finding": "offered with final"},
            {"id": "FS_KEMs", "ip": ip, "port": port, "severity": "OK", "finding": "X25519MLKEM768"}]


class HostSpelling(unittest.TestCase):
    def test_ipv6_spellings_are_one_address(self):
        for raw in ("2001:db8::5", "2001:DB8:0:0::5", "[2001:db8::5]", "2001:0db8:0000:0000:0000:0000:0000:0005",
                    " [2001:DB8::5] "):
            self.assertEqual(host(raw), "2001:db8::5", raw)

    def test_names_are_lowercased_and_ipv4_is_unchanged(self):
        self.assertEqual(host("WWW.Example.COM"), "www.example.com")
        self.assertEqual(host("10.0.0.5"), "10.0.0.5")
        self.assertEqual(host("[::1]"), "::1")
        self.assertEqual(host("0:0:0:0:0:0:0:1"), "::1")

    def test_zone_is_kept(self):
        self.assertEqual(host("[FE80::1%eth0]"), "fe80::1%eth0")

    def test_empty_stays_empty(self):
        self.assertEqual(host(""), "")
        self.assertEqual(host(None), "")

    def test_ipv4_mapped_ipv6_is_the_ipv4_address(self):
        # Python before 3.13 writes ::ffff:a00:5, 3.13 and later ::ffff:10.0.0.5; both are 10.0.0.5.
        for raw in ("::ffff:10.0.0.5", "[::FFFF:10.0.0.5]", "::ffff:a00:5", "0:0:0:0:0:ffff:0a00:0005"):
            self.assertEqual(host(raw), "10.0.0.5", raw)


class Testssl(unittest.TestCase):
    """The "ip" field testssl.sh 3.2.0 writes, checked against a local ::1 server."""

    def assets(self, ip):
        path = os.path.join(self.tmp, "testssl.json")
        with open(path, "w") as f:
            json.dump(testssl_json(ip, "47502"), f)
        return {(x.asset, x.port) for x in testssl.parse(path)}

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_name_pinned_to_an_ipv6_address_keeps_the_name(self):    # -6 --ip=[::1] pq.test:47502
        self.assertEqual(self.assets("pq.test/[::1]"), {("pq.test", 47502)})

    def test_ipv6_address_target(self):                                 # -6 [::1]:47502
        self.assertEqual(self.assets("::1/[::1]"), {("::1", 47502)})

    def test_expanded_ipv6_address_target_is_shortened(self):          # -6 [0:0:0:0:0:0:0:1]:47502
        self.assertEqual(self.assets("0:0:0:0:0:0:0:1/[0:0:0:0:0:0:0:1]"), {("::1", 47502)})

    def test_name_is_lowercased(self):
        self.assertEqual(self.assets("PQ.Test/[::1]"), {("pq.test", 47502)})


class TargetsWithoutBracketsOrPorts(unittest.TestCase):
    """pq-check.sh and ssh-audit targets in every form, including a bare IPv6 address and a bare name."""

    FORMS = {"[2001:DB8::5]:8443": ("2001:db8::5", 8443), "2001:db8::5": ("2001:db8::5", None),
             "10.0.0.5:443": ("10.0.0.5", 443), "Example.com:443": ("example.com", 443),
             "example.com": ("example.com", None)}

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_pq_check(self):
        from pqcinv.parsers import pqcheck
        path = os.path.join(self.tmp, "pq-check.csv")
        for target, want in self.FORMS.items():
            with open(path, "w") as f:
                f.write(PQ_HEADER + f"{target},yes,X25519MLKEM768,,,X25519MLKEM768,\n")
            self.assertEqual({(x.asset, x.port) for x in pqcheck.parse(path)}, {want}, target)

    def test_ssh_audit_defaults_to_port_22(self):
        from pqcinv.parsers import sshaudit
        path = os.path.join(self.tmp, "ssh-audit.json")
        for target, (h, port) in self.FORMS.items():
            with open(path, "w") as f:
                json.dump(SSH_AUDIT | {"target": target}, f)
            self.assertEqual({(x.asset, x.port) for x in sshaudit.parse(path)}, {(h, port or 22)}, target)


class Udp(unittest.TestCase):
    def test_ike_and_quic_targets_are_written_one_way(self):
        from pqcinv.parsers import udp
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "udp-check.jsonl")
            with open(path, "w") as f:
                f.write(json.dumps({"pqcinv": "ike", "target": "[2001:DB8::5]", "port": 500, "version": "IKEv2",
                                    "group_id": 31, "group": "X25519", "result": "accepted"}) + "\n")
                f.write(json.dumps({"pqcinv": "quic", "target": "VPN.Example.com", "port": 443}) + "\n")
            self.assertEqual({x.asset for x in udp.parse(path)}, {"2001:db8::5", "vpn.example.com"})


class OneServer(unittest.TestCase):
    """The same IPv6 server seen by nmap, pq-check.sh, testssl.sh and ssh-audit, with a website name
    that resolved to it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        res = os.path.join(cls.tmp, "results", "02-network")
        os.makedirs(res)
        with open(os.path.join(res, "nmap-1.xml"), "w") as f:
            f.write(NMAP_XML)
        with open(os.path.join(res, "pq-check.csv"), "w") as f:
            f.write(PQ_HEADER + "[2001:db8::5]:443,yes,X25519MLKEM768,,,X25519MLKEM768,\n"
                                "www.example.com:443,yes,X25519MLKEM768,,,X25519MLKEM768,\n")
        with open(os.path.join(res, "testssl-1.json"), "w") as f:
            json.dump(testssl_json("2001:0db8:0000:0000:0000:0000:0000:0005/[2001:0db8::5]"), f)
        with open(os.path.join(res, "ssh-audit-1.json"), "w") as f:
            json.dump(SSH_AUDIT, f)
        with open(os.path.join(res, "hostname-addresses.csv"), "w") as f:
            f.write("name,address,scanned_ports\nWWW.example.com,2001:DB8::5,443\n")
        cls.out = os.path.join(cls.tmp, "inventory")
        assert main(["build", os.path.join(cls.tmp, "results"), "--out", cls.out]) == 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def rows(self):
        with open(os.path.join(self.out, "assets.csv")) as f:
            return list(csv.DictReader(f))

    def read(self, name):
        with open(os.path.join(self.out, name)) as f:
            return f.read()

    def test_tls_findings_on_443_are_one_row(self):
        tls = [r for r in self.rows() if r["port"] == "443" and r["asset"] != "www.example.com"]
        self.assertEqual([(r["asset"], r["service"]) for r in tls], [("2001:db8::5", "tls")])
        r = tls[0]
        self.assertEqual(r["sources"], "nmap, openssl, testssl")
        self.assertEqual(r["pq_key_exchange"], "yes")
        self.assertIn("X25519MLKEM768", r["key_exchange"])
        self.assertIn("X25519", r["key_exchange"].split(", "))
        self.assertIn("P-256", r["signatures_keys_certs"])
        self.assertEqual(r["protocols"], "TLS 1.3")

    def test_ssh_is_its_own_row_under_the_same_asset(self):
        ssh = [r for r in self.rows() if r["port"] == "22"]
        self.assertEqual([(r["asset"], r["service"]) for r in ssh], [("2001:db8::5", "ssh")])
        self.assertEqual(ssh[0]["sources"], "nmap, ssh-audit")

    def test_every_finding_is_filed_under_the_short_address(self):
        assets = {json.loads(line)["asset"] for line in self.read("findings.jsonl").splitlines()}
        self.assertEqual(assets, {"2001:db8::5", "www.example.com"})

    def test_name_and_address_line_up(self):
        rows = {r["asset"]: r for r in self.rows() if r["port"] == "443"}
        self.assertEqual(rows["www.example.com"]["also_known_as"], "2001:db8::5")
        self.assertEqual(rows["2001:db8::5"]["also_known_as"], "www.example.com")
        md = self.read("report.md")
        self.assertIn("| www.example.com | 443 | 2001:db8::5 | 2001:db8::5 | yes | 2001:db8::5: yes |", md)

    def test_assets_csv_has_a_ready_made_endpoint_column(self):
        rows = self.rows()
        self.assertEqual(list(rows[0])[-1], "endpoint")
        got = {(r["asset"], r["port"]): r["endpoint"] for r in rows}
        self.assertEqual(got[("2001:db8::5", "443")], "[2001:db8::5]:443")
        self.assertEqual(got[("2001:db8::5", "22")], "[2001:db8::5]:22")
        self.assertEqual(got[("www.example.com", "443")], "www.example.com:443")

    def test_endpoint_is_blank_for_an_asset_without_a_port(self):
        from pqcinv.classify import classify
        from pqcinv.merge import rollup
        from pqcinv.model import Finding
        rows = rollup(classify([Finding("signing-key", "key", "RSA-2048", "aws"),
                                Finding("10.0.0.5", "key_exchange", "X25519", "openssl", 443, "tls")]))
        got = {r["asset"]: r["endpoint"] for r in rows}
        self.assertEqual(got, {"signing-key": "", "10.0.0.5": "10.0.0.5:443"})

    def test_report_writes_ipv6_endpoints_in_brackets(self):
        md = self.read("report.md")
        self.assertIn("[2001:db8::5]:443", md)
        self.assertIn("| 2001:db8::5 | 443 | key_exchange | X25519MLKEM768 |", md)
        self.assertNotIn("2001:db8::5:443", md)

    def test_cbom_endpoint_is_bracketed(self):
        bom = json.loads(self.read("cbom.json"))
        svc = {s["name"]: s for s in bom["services"]}
        self.assertEqual(svc["[2001:db8::5]:443"]["endpoints"], ["tls://[2001:db8::5]:443"])
        self.assertEqual(svc["[2001:db8::5]:22"]["endpoints"], ["ssh://[2001:db8::5]:22"])

    def test_cbom_bom_refs_have_no_brackets_and_are_unique(self):
        bom = json.loads(self.read("cbom.json"))
        refs = [x["bom-ref"] for x in bom["components"] + bom["services"]]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual([r for r in refs if "[" in r or "]" in r], [])
        self.assertIn("service/2001:db8::5_:443", refs)

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator rfc3987")
    def test_cbom_is_valid_cyclonedx(self):
        bom = json.loads(self.read("cbom.json"))
        for spec in ("1.6", "1.7"):
            self.assertEqual([e.message for e in validator(spec).iter_errors(bom | {"specVersion": spec})], [])


class SplitTarget(unittest.TestCase):
    """host:port as the tools write a target, into the host (in host()'s spelling) and the port."""

    def test_every_form(self):
        for raw, want in [
            ("[2001:DB8::5]:443", ("2001:db8::5", 443)),
            ("[2001:db8::5]", ("2001:db8::5", None)),
            ("2001:db8::5", ("2001:db8::5", None)),          # not host 2001:db8: port 5
            ("2001:0db8:0:0:0:0:0:5", ("2001:db8::5", None)),
            ("::1", ("::1", None)),
            ("[fe80::1%eth0]:22", ("fe80::1%eth0", 22)),
            ("10.0.0.5:8443", ("10.0.0.5", 8443)),
            ("10.0.0.5", ("10.0.0.5", None)),
            ("[::ffff:10.0.0.5]:443", ("10.0.0.5", 443)),
            ("WWW.Example.com:443", ("www.example.com", 443)),
            ("example.com", ("example.com", None)),           # not asset ""
            (" example.com:22 ", ("example.com", 22)),
            ("", ("", None)),
        ]:
            self.assertEqual(split_target(raw), want, raw)


def build(files):
    """Run the build on result files {relative path: text}; return the assets.csv rows."""
    with tempfile.TemporaryDirectory() as tmp:
        for rel, text in files.items():
            path = os.path.join(tmp, "results", rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        out = os.path.join(tmp, "inventory")
        assert main(["build", os.path.join(tmp, "results"), "--out", out]) == 0
        with open(os.path.join(out, "assets.csv")) as f:
            return list(csv.DictReader(f))


class EveryParserWritesHostsOneWay(unittest.TestCase):
    def test_host_crypto_and_ssh_audit_are_one_ssh_row(self):
        host_line = {"pqcinv": "host", "host": "Web01", "type": "sshd", # diffie-hellman-group14 only host-crypto sees
                     "kexalgorithms": "curve25519-sha256,diffie-hellman-group14-sha256",
                     "hostkeyalgorithms": "ssh-ed25519"}
        rows = build({"04-hosts/host-crypto.jsonl": json.dumps(host_line) + "\n",
                      "02-network/ssh-audit-1.json": json.dumps(SSH_AUDIT | {"target": "Web01:22"})})
        ssh = [(r["asset"], r["port"], r["sources"]) for r in rows if r["service"] == "ssh"]
        self.assertEqual(ssh, [("web01", "22", "host-crypto, ssh-audit")])

    def test_host_crypto_tls_config_is_filed_under_the_lowercase_host(self):
        from pqcinv.parsers import host
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "host-crypto.jsonl")
            with open(path, "w") as f:
                f.write(json.dumps({"pqcinv": "host", "host": "Web01", "type": "tls_config",
                                    "line": "ssl_ecdh_curve X25519MLKEM768:X25519;"}) + "\n")
            self.assertEqual({x.asset for x in host.parse(path)}, {"web01"})

    def test_dns_and_udp_quic_rows_merge(self):
        dns = {"pqcinv": "dns", "domain": "Example.com", "https": ['www: 1 . alpn="h3,h2"']}
        udp = {"pqcinv": "quic", "target": "www.example.com", "port": 443, "alt_svc": 'h3=":443"'}
        rows = build({"03-dns/dns-example.com.json": json.dumps(dns),
                      "02-network/udp-check.jsonl": json.dumps(udp) + "\n"})
        quic = [(r["asset"], r["port"], r["sources"]) for r in rows if r["service"] == "quic"]
        self.assertEqual(quic, [("www.example.com", "443", "dns, udp-check")])

    def test_dns_names_are_lowercase(self):
        from pqcinv.parsers import dns
        d = {"pqcinv": "dns", "domain": "Example.COM", "https": ['1 . alpn="h3"', 'www: 1 . alpn="h3"'],
             "dnskey": ["Example.COM. 3600 IN DNSKEY 257 3 13 AAAA"]}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "dns.json")
            with open(path, "w") as f:
                json.dump(d, f)
            self.assertEqual({x.asset for x in dns.parse(path)}, {"example.com", "www.example.com"})

    def test_cloud_host_names_are_lowercase_but_identifiers_are_not(self):
        from pqcinv.parsers import aws
        cases = [({"pqcinv": "aws-cloudfront", "distributions": [{"Id": "E1", "Aliases": ["CDN.Example.com"],
                                                                  "MinimumProtocolVersion": "TLSv1.2_2021"}]},
                  {"cdn.example.com"}),
                 ({"pqcinv": "aws-apigw", "region": "us-east-1",
                   "domains": [{"DomainName": "API.Example.com", "SecurityPolicy": "TLS_1_2"}]},
                  {"api.example.com"}),
                 ({"pqcinv": "aws-lb", "region": "us-east-1",
                   "listeners": [{"LoadBalancerName": "Prod-LB", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
                                  "Port": 443}]},
                  {"Prod-LB"})]
        with tempfile.TemporaryDirectory() as tmp:
            for d, want in cases:
                path = os.path.join(tmp, "aws.json")
                with open(path, "w") as f:
                    json.dump(d, f)
                self.assertEqual({x.asset for x in aws.parse(path)}, want, d["pqcinv"])

    def test_credentials_host_is_lowercase(self):
        from pqcinv.parsers import credentials
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cred.jsonl")
            with open(path, "w") as f:
                f.write(json.dumps({"pqcinv": "cred", "host": "Web01", "user": "Alice", "type": "ssh_client",
                                    "kexalgorithms": "curve25519-sha256"}) + "\n")
            self.assertEqual({x.asset for x in credentials.parse(path)}, {"Alice@web01 ssh client"})


class LookupsDoNotDependOnSpelling(unittest.TestCase):
    """Names and addresses line up even when a producer skipped host(): findings filed under
    [2001:DB8::5] and WWW.example.com, an address finding from hostname-addresses.csv in another
    spelling."""

    @classmethod
    def setUpClass(cls):
        from pqcinv.classify import classify
        from pqcinv.merge import rollup, split_names
        from pqcinv.model import Finding
        from pqcinv.report import markdown
        raw = [Finding("www.example.com", "address", "2001:db8::5", "resolver", attrs={"scanned_ports": [443]}),
               Finding("Web.Example.com", "address", "[2001:DB8::6]", "resolver", attrs={"scanned_ports": [443]}),
               Finding("[2001:DB8::5]", "key_exchange", "X25519MLKEM768", "openssl", 443, "tls"),
               Finding("WWW.example.com", "key_exchange", "X25519MLKEM768", "openssl", 443, "tls"),
               Finding("2001:db8::6", "key_exchange", "X25519", "openssl", 443, "tls"),
               Finding("web.example.com", "key_exchange", "X25519", "openssl", 443, "tls")]
        rest, names = split_names(raw)
        cls.rows = {r["asset"]: r for r in rollup(classify(rest), names)}
        cls.md = markdown(classify(rest), list(cls.rows.values()), {"test": 1})

    def test_address_row_names_the_name(self):
        self.assertEqual(self.rows["[2001:DB8::5]"]["also_known_as"], "www.example.com")
        self.assertEqual(self.rows["2001:db8::6"]["also_known_as"], "web.example.com")

    def test_name_row_names_the_address(self):
        self.assertEqual(self.rows["WWW.example.com"]["also_known_as"], "2001:db8::5")
        self.assertEqual(self.rows["web.example.com"]["also_known_as"], "2001:db8::6")

    def test_report_finds_the_address_row(self):
        self.assertIn("| WWW.example.com | 443 | 2001:db8::5 | 2001:db8::5 | yes | 2001:db8::5: yes |", self.md)
        self.assertIn("| web.example.com | 443 | 2001:db8::6 | 2001:db8::6 | no | 2001:db8::6: no |", self.md)


class CbomRefsOfOtherAssets(unittest.TestCase):
    def test_a_certificate_subject_with_brackets_keeps_its_bom_ref(self):
        from pqcinv.cbom import to_cbom
        from pqcinv.classify import classify
        from pqcinv.model import Finding
        f = Finding("10.0.0.5", "certificate", "ECDSA P-256", "nmap", 443, "tls",
                    attrs={"role": "cert_key", "subject": "CN=Test [Lab] CA"})
        refs = {c["bom-ref"] for c in to_cbom(classify([f]))["components"]}
        self.assertIn("crypto/certificate/10.0.0.5:443/CN_Test_Lab_CA", refs)


class Endpoint(unittest.TestCase):
    def test_ipv6_in_brackets_others_as_they_are(self):
        self.assertEqual(endpoint("2001:db8::5", 443), "[2001:db8::5]:443")
        self.assertEqual(endpoint("10.0.0.5", 443), "10.0.0.5:443")
        self.assertEqual(endpoint("www.example.com", 443), "www.example.com:443")
        self.assertEqual(endpoint("2001:db8::5"), "2001:db8::5")
        self.assertEqual(endpoint("kms:us-east-1:key", None), "kms:us-east-1:key")


if __name__ == "__main__":
    unittest.main()
