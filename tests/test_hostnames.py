"""Website names as TLS targets in step 2 (issue #14).

Names come from DOMAINS and the certificate log lookup's ct-hostnames-*.txt. A name is scanned
only if every address it resolves to is inside SCAN_RANGES; the rest go to a review file.
"""
import csv
import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from pqcinv import hostnames
from pqcinv.classify import classify
from pqcinv.cli import main
from pqcinv.model import Finding
from pqcinv.parsers import detect
from test_cbom import HAVE_JSONSCHEMA, validator
from pqcinv.hostnames import check_names, parse_found, parse_ranges, read_names

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASH = shutil.which("bash") or "/bin/bash"
RANGES = "10.0.0.0/24 192.0.2.7 2001:db8:1::/64 2001:db8:2::5"


def resolver(table):
    """A resolver that answers from TABLE (name -> addresses); unknown names do not resolve."""
    return lambda name: list(table.get(name, []))


# Where nmap found TLS services: the addr:port lines of step 2's tls-targets.txt before names are added.
FOUND = ["10.0.0.4:443", "10.0.0.5:443", "10.0.0.5:8443", "10.0.0.6:443", "192.0.2.7:443",
         "[2001:db8:1::10]:443", "[2001:db8:1::1]:443", "[2001:db8:2::5]:443"]


class NameFilter(unittest.TestCase):
    def check(self, table, names=None, found=FOUND):
        nets, _ = parse_ranges(RANGES)
        return check_names(names or sorted(table), nets, parse_found(found), resolve=resolver(table))

    def test_name_with_every_address_inside_is_pinned_to_its_address_on_each_tls_port(self):
        r = self.check({"www.example.com": ["10.0.0.5"]})
        self.assertEqual(r.targets, ["www.example.com:443 10.0.0.5", "www.example.com:8443 10.0.0.5"])
        self.assertEqual(r.mapping, [("www.example.com", "10.0.0.5", "443 8443")])
        self.assertEqual(r.review, [])

    def test_ipv6_addresses_inside_and_single_addresses_count(self):
        r = self.check({"v6.example.com": ["2001:db8:1::10", "2001:db8:2::5"],
                        "one.example.com": ["192.0.2.7"]})
        self.assertEqual(r.targets, ["one.example.com:443 192.0.2.7", "v6.example.com:443 2001:db8:1::10"])
        self.assertEqual(r.mapping, [("one.example.com", "192.0.2.7", "443"),
                                     ("v6.example.com", "2001:db8:1::10", "443"),
                                     ("v6.example.com", "2001:db8:2::5", "")])

    def test_name_is_pinned_to_the_first_address_in_resolver_order_with_a_tls_service(self):
        # 10.0.0.9 has no TLS service; 10.0.0.6 comes before 10.0.0.5 in the resolver's answer.
        r = self.check({"lb.example.com": ["10.0.0.9", "10.0.0.6", "10.0.0.5", "2001:db8:1::1"]})
        self.assertEqual(r.targets, ["lb.example.com:443 10.0.0.6"])
        self.assertEqual(r.mapping, [("lb.example.com", "10.0.0.9", ""), ("lb.example.com", "10.0.0.6", "443"),
                                     ("lb.example.com", "10.0.0.5", ""), ("lb.example.com", "2001:db8:1::1", "")])

    def test_name_with_no_tls_service_at_its_addresses_goes_to_review(self):
        r = self.check({"mail.example.com": ["10.0.0.20", "2001:db8:1::20"]})
        self.assertEqual(r.targets, [])
        self.assertEqual(r.mapping, [])
        self.assertEqual(r.review, [("mail.example.com", ["10.0.0.20", "2001:db8:1::20"],
                                     "no TLS service found at its addresses")])

    def test_name_with_only_some_addresses_inside_goes_to_review(self):
        r = self.check({"mixed.example.com": ["10.0.0.5", "2001:db8:9::1"]})
        self.assertEqual(r.targets, [])
        self.assertEqual(r.mapping, [])
        self.assertEqual(r.review, [("mixed.example.com", ["10.0.0.5", "2001:db8:9::1"],
                                     "only some addresses inside SCAN_RANGES")])

    def test_name_with_every_address_outside_goes_to_review(self):
        r = self.check({"cdn.example.com": ["203.0.113.9", "2001:db8:9::1"],
                        "v6out.example.com": ["2001:db8:3::5"]})
        self.assertEqual(r.targets, [])
        self.assertEqual(r.review, [("cdn.example.com", ["203.0.113.9", "2001:db8:9::1"], "outside SCAN_RANGES"),
                                    ("v6out.example.com", ["2001:db8:3::5"], "outside SCAN_RANGES")])

    def test_name_that_does_not_resolve_goes_to_review(self):
        r = self.check({}, names=["gone.example.com"])
        self.assertEqual(r.targets, [])
        self.assertEqual(r.review, [("gone.example.com", [], "does not resolve")])

    def test_ipv6_addresses_are_written_in_short_form(self):
        r = self.check({"long.example.com": ["2001:0db8:0001:0000:0000:0000:0000:0010"]})
        self.assertEqual(r.targets, ["long.example.com:443 2001:db8:1::10"])
        self.assertEqual(r.mapping, [("long.example.com", "2001:db8:1::10", "443")])

    def test_ipv4_range_does_not_match_ipv6_and_back(self):
        nets, _ = parse_ranges("10.0.0.0/8")
        r = check_names(["x.example.com"], nets, parse_found(["10.0.0.1:443"]),
                        resolve=resolver({"x.example.com": ["::ffff:10.0.0.1"]}))
        self.assertEqual(r.targets, [])

    def test_found_targets_read_ipv4_and_bracketed_ipv6_and_skip_other_lines(self):
        found = parse_found(["10.0.0.5:443", "10.0.0.5:8443", "[2001:DB8::1]:443", "www.example.com:443",
                             "", "10.0.0.5:443"])
        self.assertEqual(found, {ipaddress.ip_address("10.0.0.5"): [443, 8443],
                                 ipaddress.ip_address("2001:db8::1"): [443]})


class Ranges(unittest.TestCase):
    def test_cidr_and_single_addresses_v4_and_v6(self):
        nets, warnings = parse_ranges("10.0.0.0/24 192.0.2.7 2001:db8::/32 2001:db8::5")
        self.assertEqual([str(n) for n in nets], ["10.0.0.0/24", "192.0.2.7/32", "2001:db8::/32", "2001:db8::5/128"])
        self.assertEqual(warnings, [])

    def test_other_nmap_forms_get_a_warning_and_match_nothing(self):
        nets, warnings = parse_ranges("10.0.0.1-20 scanme.example.com 10.0.0.0/24")
        self.assertEqual([str(n) for n in nets], ["10.0.0.0/24"])
        self.assertEqual(len(warnings), 2)
        self.assertIn("10.0.0.1-20", warnings[0])
        self.assertIn("scanme.example.com", warnings[1])

    def test_cidr_with_host_bits_set_is_accepted_as_nmap_does(self):
        nets, warnings = parse_ranges("10.0.0.5/24")
        self.assertEqual([str(n) for n in nets], ["10.0.0.0/24"])
        self.assertEqual(warnings, [])


class Names(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def write(self, name, text):
        p = os.path.join(self.tmp, name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_domains_and_certificate_log_names_lowercased_unwildcarded_deduplicated(self):
        ct = self.write("ct-hostnames-example.com.txt",
                        "*.example.com\nWWW.Example.com\n\napi.example.com\nwww.example.com.\n")
        ct2 = self.write("ct-hostnames-example.org.txt", "example.org\n")
        self.assertEqual(read_names("Example.com example.org", [ct, ct2]),
                         ["example.com", "example.org", "www.example.com", "api.example.com"])

    def test_invalid_names_are_skipped(self):
        ct = self.write("ct-hostnames-example.com.txt",
                        "admin@example.com\nfoo bar.example.com\n10.0.0.5\n-bad.example.com\n"
                        "a.*.example.com\nok.example.com\n2001:db8::1\n")
        self.assertEqual(read_names("", [ct]), ["ok.example.com"])


def read(path):
    with open(path) as f:
        return f.read()


class Command(unittest.TestCase):
    """python3 -m pqcinv hostnames, as step 2 runs it."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_writes_targets_name_address_map_and_review_file(self):
        ct = os.path.join(self.tmp, "ct-hostnames-example.com.txt")
        with open(ct, "w") as f:
            f.write("*.example.com\nwww.example.com\ncdn.example.com\nmixed.example.com\ngone.example.com\n")
        table = {"example.com": ["10.0.0.4"], "www.example.com": ["10.0.0.5", "2001:db8:1::5"],
                 "cdn.example.com": ["203.0.113.9"], "mixed.example.com": ["10.0.0.6", "203.0.113.10"]}
        table["mail.example.com"] = ["10.0.0.20"]
        with open(ct, "a") as f:
            f.write("mail.example.com\n")
        out = {k: os.path.join(self.tmp, k) for k in ("targets", "map", "review", "found")}
        with open(out["found"], "w") as f:
            f.write("".join(t + "\n" for t in FOUND))
        with mock.patch.object(hostnames, "resolve", resolver(table)):
            rc = main(["hostnames", "--ranges", RANGES, "--domains", "example.com", "--found", out["found"],
                       "--targets", out["targets"], "--map", out["map"], "--review", out["review"], ct])
        self.assertEqual(rc, 0)
        self.assertEqual(read(out["targets"]), "example.com:443 10.0.0.4\nwww.example.com:443 10.0.0.5\n"
                                               "www.example.com:8443 10.0.0.5\n")
        self.assertEqual(read(out["map"]), "name,address,scanned_ports\nexample.com,10.0.0.4,443\n"
                                           "www.example.com,10.0.0.5,443 8443\nwww.example.com,2001:db8:1::5,\n")
        self.assertEqual(read(out["review"]),
                         "name,addresses,reason\ncdn.example.com,203.0.113.9,outside SCAN_RANGES\n"
                         "mixed.example.com,10.0.0.6 203.0.113.10,only some addresses inside SCAN_RANGES\n"
                         "gone.example.com,,does not resolve\n"
                         "mail.example.com,10.0.0.20,no TLS service found at its addresses\n")


class ScanNetwork(unittest.TestCase):
    """scan-network.sh adds the names to the TLS targets, with a fake nmap and pq-check.sh. Uses the
    real resolver with names that always behave the same: localhost and a name under .invalid."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        net = os.path.join(self.tmp, "collectors", "02-network")
        os.makedirs(net)
        shutil.copy(os.path.join(ROOT, "collectors", "common.sh"), os.path.join(self.tmp, "collectors"))
        shutil.copy(os.path.join(ROOT, "collectors", "02-network", "scan-network.sh"), net)
        # pq-check.sh stand-in: write the targets it was given.
        self.script(os.path.join(net, "pq-check.sh"),
                    '#!/bin/sh\necho target\ncat "$1" > "%s"\n' % os.path.join(self.tmp, "checked.txt"))
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        self.nmap_finds(443, 8443)
        self.results = os.path.join(self.tmp, "results")
        self.ct_dir = os.path.join(self.results, "03-identity")
        os.makedirs(self.ct_dir)
        self.extra = os.path.join(self.tmp, "extra.txt")
        with open(self.extra, "w") as f:
            f.write("# mine\nsaas.example.net:443\n")

    def nmap_finds(self, *ports, others=()):
        """A fake nmap that finds a TLS service on 127.0.0.1 on each of PORTS (none on ::1), and on port
        443 at each of the addresses OTHERS."""
        def host(addr, ports):
            return ('<host><address addr="%s" addrtype="ipv4"/><ports>' % addr
                    + "".join('<port protocol="tcp" portid="%d"><state state="open"/>'
                              '<service name="https" tunnel="ssl"/></port>' % p for p in ports)
                    + "</ports></host>")
        xml = ('<?xml version="1.0"?><nmaprun>' + host("127.0.0.1", ports)
               + "".join(host(a, [443]) for a in others) + "</nmaprun>")
        self.script(os.path.join(self.bin, "nmap"),
                    '#!/bin/sh\nwhile [ "$1" != -oX ]; do shift; done\n'
                    "printf '%%s\\n' '%s' > \"$2\"\n" % xml)

    @staticmethod
    def script(path, body):
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, 0o755)

    def run_scan(self, extra_config=""):
        config = os.path.join(self.tmp, "config.env")
        with open(config, "w") as f:
            f.write('SCAN_I_HAVE_PERMISSION=yes\nRESULTS_DIR="%s"\nSCAN_RANGES="127.0.0.0/8 ::1"\n'
                    'SCAN_PORTS=443\nTESTSSL=no-such-testssl\nDOMAINS="localhost"\nEXTRA_TLS_TARGETS="%s"\n%s'
                    % (self.results, self.extra, extra_config))
        env = {"PATH": self.bin + ":/usr/bin:/bin", "HOME": self.tmp, "PQCINV_CONFIG": config,
               "PYTHONPATH": ROOT}
        r = subprocess.run([BASH, os.path.join(self.tmp, "collectors", "02-network", "scan-network.sh")],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def out(self, name):
        return os.path.join(self.results, "02-network", name)

    def test_names_inside_scan_ranges_are_added_and_others_listed_for_review(self):
        with open(os.path.join(self.ct_dir, "ct-hostnames-localhost.txt"), "w") as f:
            f.write("*.localhost\nnothing-here.invalid\n")
        r = self.run_scan()
        # Pinned to the address nmap found TLS on, on every TLS port found there.
        self.assertEqual(read(os.path.join(self.tmp, "checked.txt")), PINNED)
        self.assertIn("localhost,127.0.0.1,443 8443\n", read(self.out("hostname-addresses.csv")))
        self.assertIn("nothing-here.invalid,,does not resolve", read(self.out("hostnames-review.csv")))
        self.assertIn("last run of step 3", r.stderr)

    def test_without_a_step_3_run_the_names_under_domains_are_still_checked(self):
        r = self.run_scan()
        self.assertEqual(read(os.path.join(self.tmp, "checked.txt")), PINNED)
        self.assertIn("Run step 3", r.stderr)

    def test_a_name_with_no_tls_service_at_its_addresses_is_not_scanned(self):
        self.nmap_finds()
        self.run_scan()
        self.assertEqual(read(os.path.join(self.tmp, "checked.txt")), "saas.example.net:443\n")
        self.assertIn("no TLS service found at its addresses", read(self.out("hostnames-review.csv")))

    def test_targets_are_deduplicated_keeping_the_pinned_line(self):
        with open(self.extra, "w") as f:
            f.write("localhost:443\nsaas.example.net:443\n127.0.0.1:443\nsaas.example.net:443\n")
        self.run_scan()
        self.assertEqual(read(os.path.join(self.tmp, "checked.txt")), PINNED)

    def test_testssl_connects_to_the_pinned_address_and_names_its_file_for_the_name(self):
        calls = os.path.join(self.tmp, "testssl-calls.txt")
        testssl = os.path.join(self.bin, "fake-testssl")
        self.script(testssl, '#!/bin/sh\necho "$*" >> "%s"\n' % calls)
        with open(self.extra, "w") as f:
            f.write("v6.example.net:443 ::1\n")   # a pinned line written by hand, IPv6
        self.run_scan('TESTSSL="%s"\n' % testssl)
        lines = read(calls).splitlines()
        by_target = {line.split()[-1]: line for line in lines}
        self.assertEqual(sorted(by_target), ["127.0.0.1:443", "127.0.0.1:8443", "localhost:443", "localhost:8443",
                                             "v6.example.net:443"])
        self.assertIn(" --ip=127.0.0.1 ", by_target["localhost:443"])
        self.assertIn("/localhost_443.json ", by_target["localhost:443"])
        self.assertIn(" -6 --ip=[::1] ", by_target["v6.example.net:443"])
        self.assertNotIn("--ip", by_target["127.0.0.1:443"])

    def test_only_certificate_log_names_of_the_current_domains_are_read(self):
        with open(os.path.join(self.ct_dir, "ct-hostnames-localhost.txt"), "w") as f:
            f.write("nothing-here.invalid\n")
        with open(os.path.join(self.ct_dir, "ct-hostnames-old.example.org.txt"), "w") as f:
            f.write("left-over.invalid\n")
        self.run_scan()
        review = read(self.out("hostnames-review.csv"))
        self.assertIn("nothing-here.invalid", review)
        self.assertNotIn("left-over.invalid", review)

    def test_cdn_origins_inside_scan_ranges_are_scanned_and_every_line_is_listed(self):
        origins = os.path.join(self.tmp, "origins.txt")
        with open(origins, "w") as f:
            f.write("# site origin:port\nwww.example.com 127.0.0.2:443\nshop.example.com 192.0.2.1:443\n"
                    "api.example.com 127.0.0.2:8443\n")
        self.nmap_finds(443, 8443, others=["127.0.0.2"])
        r = self.run_scan('CDN_ORIGINS="%s"\n' % origins)
        self.assertEqual(read(os.path.join(self.tmp, "checked.txt")),
                         "127.0.0.1:443\n127.0.0.1:8443\n127.0.0.2:443\n127.0.0.2:443 127.0.0.2 www.example.com\n"
                         "localhost:443 127.0.0.1\nlocalhost:8443 127.0.0.1\nsaas.example.net:443\n")
        self.assertEqual(read(self.out("cdn-origins.csv")),
                         "site,origin,port,scanned,reason\nwww.example.com,127.0.0.2,443,yes,\n"
                         "shop.example.com,192.0.2.1,443,no,outside SCAN_RANGES\n"
                         "api.example.com,127.0.0.2,8443,no,no TLS service found on port 8443\n")
        self.assertTrue(read(self.out("cdn.csv")).startswith("name,cdn,matched_by,addresses\n"))
        self.assertIn("1 of 3 CDN origins", r.stderr)

    def test_cdn_origins_are_scanned_with_scan_hostnames_no(self):
        origins = os.path.join(self.tmp, "origins.txt")
        with open(origins, "w") as f:
            f.write("www.example.com 127.0.0.2:443\n")
        self.nmap_finds(443, 8443, others=["127.0.0.2"])
        self.run_scan('SCAN_HOSTNAMES=no\nCDN_ORIGINS="%s"\n' % origins)
        self.assertEqual(read(os.path.join(self.tmp, "checked.txt")),
                         "127.0.0.1:443\n127.0.0.1:8443\n127.0.0.2:443\n127.0.0.2:443 127.0.0.2 www.example.com\n"
                         "saas.example.net:443\n")

    def test_scan_hostnames_no_turns_it_off(self):
        os.makedirs(os.path.dirname(self.out("x")), exist_ok=True)
        with open(self.out("hostname-addresses.csv"), "w") as f:
            f.write("name,address,scanned_ports\nold.example.com,127.0.0.9,443\n")
        self.run_scan("SCAN_HOSTNAMES=no\n")
        self.assertEqual(read(os.path.join(self.tmp, "checked.txt")),
                         "127.0.0.1:443\n127.0.0.1:8443\nsaas.example.net:443\n")
        self.assertFalse(os.path.exists(self.out("hostname-addresses.csv")))


PQ_HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq\n"
PINNED = ("127.0.0.1:443\n127.0.0.1:8443\nlocalhost:443 127.0.0.1\nlocalhost:8443 127.0.0.1\n"
          "saas.example.net:443\n")
REFUSED = "refused every post-quantum group OpenSSL 3.6.3 could offer (6)"

# nmap on 10.0.0.5, whose PTR name is www.example.com: TLS 1.3 on 443 and 8443, SSH on 22.
NMAP_TLS = ('<script id="ssl-enum-ciphers"><table key="TLSv1.3"><table key="ciphers"><table>'
            '<elem key="kex_info">ecdh_x25519</elem><elem key="name">TLS_AKE_WITH_AES_128_GCM_SHA256</elem>'
            '</table></table></table></script>')
NMAP_XML = ('<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>'
            '<hostnames><hostname name="www.example.com" type="PTR"/></hostnames><ports>'
            '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/>'
            '<script id="ssh2-enum-algos"><table key="kex_algorithms"><elem>curve25519-sha256</elem></table>'
            '</script></port>'
            '<port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/>'
            + NMAP_TLS + '</port>'
            '<port protocol="tcp" portid="8443"><state state="open"/><service name="https" tunnel="ssl"/>'
            + NMAP_TLS + '</port></ports></host></nmaprun>')


class Report(unittest.TestCase):
    """The report lines up an endpoint scanned by name with the addresses the name resolved to."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        res = os.path.join(cls.tmp, "results", "02-network")
        os.makedirs(res)
        with open(os.path.join(res, "pq-check.csv"), "w") as f:
            f.write(PQ_HEADER +
                    "www.example.com:443,yes,X25519MLKEM768,,,X25519MLKEM768,\n"
                    "10.0.0.5:443,no,X25519,%s,,,\n" % REFUSED +
                    "[2001:db8::5]:443,yes,X25519MLKEM768,,,X25519MLKEM768,\n"
                    "10.0.0.9:443,no,X25519,%s,,,\n" % REFUSED +
                    # Not ports the names were scanned on (a name listed in EXTRA_TLS_TARGETS, say).
                    "www.example.com:9443,yes,X25519MLKEM768,,,X25519MLKEM768,\n"
                    "10.0.0.5:8443,no,X25519,%s,,,\n" % REFUSED)
        with open(os.path.join(res, "hostname-addresses.csv"), "w") as f:
            f.write("name,address,scanned_ports\nwww.example.com,10.0.0.5,443\nwww.example.com,2001:db8::5,\n"
                    "api.example.com,10.0.0.5,443\n")
        with open(os.path.join(res, "nmap-1.xml"), "w") as f:
            f.write(NMAP_XML)
        with open(os.path.join(res, "hostnames-review.csv"), "w") as f:
            f.write("name,addresses,reason\ncdn.example.com,203.0.113.9,outside SCAN_RANGES\n")
        cls.out = os.path.join(cls.tmp, "inventory")
        assert main(["build", os.path.join(cls.tmp, "results"), "--out", cls.out]) == 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def assets(self):
        """assets.csv rows by asset, and by (asset, port, service)."""
        with open(os.path.join(self.out, "assets.csv")) as f:
            rows = list(csv.DictReader(f))
        out = {r["asset"]: r for r in rows if r["port"] == "443"}
        out.update({(r["asset"], r["port"], r["service"]): r for r in rows})
        return out

    def test_files_are_recognized(self):
        res = os.path.join(self.tmp, "results", "02-network")
        self.assertEqual(detect(os.path.join(res, "hostname-addresses.csv"))[0], "hostname-addresses")
        self.assertIsNone(detect(os.path.join(res, "hostnames-review.csv")))

    def test_name_shows_its_addresses_and_address_shows_its_names(self):
        a = self.assets()
        self.assertEqual(a["www.example.com"]["also_known_as"], "10.0.0.5, 2001:db8::5")
        self.assertEqual(a["10.0.0.5"]["also_known_as"], "api.example.com, www.example.com")
        self.assertEqual(a["2001:db8::5"]["also_known_as"], "www.example.com")
        self.assertEqual(a["10.0.0.9"]["also_known_as"], "")

    def test_only_tls_rows_on_the_ports_a_name_was_scanned_on_are_lined_up(self):
        a = self.assets()
        for key in (("10.0.0.5", "22", "ssh"), ("10.0.0.5", "8443", "tls"), ("www.example.com", "9443", "tls")):
            self.assertEqual(a[key]["also_known_as"], "", key)
            self.assertNotIn("by name", a[key]["notes"], key)
            self.assertNotIn("resolved to", a[key]["notes"], key)

    def test_rows_of_other_services_are_not_lined_up_even_on_a_scanned_port(self):
        from pqcinv.merge import rollup, split_names
        raw = [Finding("www.example.com", "address", "10.0.0.5", "resolver", attrs={"scanned_ports": [443]}),
               Finding("www.example.com", "key_exchange", "X25519", "zeek", 443, "quic"),
               Finding("10.0.0.5", "key_exchange", "X25519", "zeek", 443, "quic"),
               Finding("www.example.com", "signature", "ECDSA P-256", "dns", None, "dnssec")]
        rest, names = split_names(raw)
        rows = rollup(classify(rest), names)
        self.assertEqual(len(rows), 3)
        for r in rows:
            self.assertEqual((r["also_known_as"], r["resolved_to"]), ("", []), r)

    def test_the_name_row_says_which_address_was_scanned(self):
        self.assertIn("Scanned by name at 10.0.0.5", self.assets()["www.example.com"]["notes"])

    def test_nmap_findings_stay_with_the_address_not_its_ptr_name(self):
        a = self.assets()
        self.assertNotIn("nmap", a["www.example.com"]["sources"])
        self.assertIn("nmap", a["10.0.0.5"]["sources"])
        with open(os.path.join(self.out, "findings.jsonl")) as f:
            nmap = [json.loads(line) for line in f if '"nmap"' in line]
        self.assertTrue(nmap)
        self.assertEqual({x["asset"] for x in nmap}, {"10.0.0.5"})
        self.assertEqual({x["attrs"].get("ptr_name") for x in nmap}, {"www.example.com"})

    def test_names_are_not_counted_as_endpoints_or_findings(self):
        self.assertNotIn("api.example.com", self.assets())   # resolved, but not scanned
        with open(os.path.join(self.out, "inventory.csv")) as f:
            self.assertNotIn("address", {r["category"] for r in csv.DictReader(f)})
        with open(os.path.join(self.out, "findings.jsonl")) as f:
            self.assertNotIn('"address"', f.read())

    def test_report_lines_up_names_and_addresses(self):
        with open(os.path.join(self.out, "report.md")) as f:
            md = f.read()
        self.assertIn("## Names and the addresses they resolved to", md)
        self.assertIn("| Name | Port | Scanned at | Resolved to | Post-quantum (name) | Post-quantum (addresses) |", md)
        self.assertIn("| www.example.com | 443 | 10.0.0.5 | 10.0.0.5, 2001:db8::5 | yes | "
                      "10.0.0.5: no; 2001:db8::5: yes |", md)
        self.assertNotIn("| www.example.com | 9443 |", md.split("## Names and")[1].split("##")[0])
        # The address without post-quantum key exchange points to its name in its notes.
        self.assertIn("www.example.com resolved to this address", md)

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator rfc3987")
    def test_cbom_stays_valid_and_has_no_name_address_rows(self):
        with open(os.path.join(self.out, "cbom.json")) as f:
            bom = json.load(f)
        self.assertEqual([e.message for e in validator("1.6").iter_errors(bom)], [])
        self.assertNotIn("api.example.com", json.dumps(bom))


if __name__ == "__main__":
    unittest.main()
