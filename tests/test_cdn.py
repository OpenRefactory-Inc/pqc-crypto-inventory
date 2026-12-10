"""Sites behind a CDN (issue #17).

A name is recognized as behind a CDN from data (pqcinv/data/cdn.json): the names in its CNAME chain
against each CDN's CNAME suffixes, and its addresses against each CDN's published address ranges.
"""
import csv
import datetime
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from pqcinv import cdn, hostnames
from pqcinv.classify import classify
from pqcinv.cli import main
from pqcinv.hostnames import check_names, parse_found, parse_ranges
from pqcinv.model import Finding
from test_cbom import HAVE_JSONSCHEMA, validator

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RANGES = "10.0.0.0/24 2001:db8:1::/64"
FOUND = ["10.0.0.5:443", "10.0.0.6:443", "10.0.0.6:8443", "[2001:db8:1::5]:443"]


def resolver(table):
    return lambda name: list(table.get(name, []))


def chains(table):
    """A CNAME chain lookup that answers from TABLE (name -> the names in its chain)."""
    return lambda name: list(table.get(name, []))


def read(path):
    with open(path) as f:
        return f.read()


class Recognize(unittest.TestCase):
    table = cdn.load()

    def test_cdn_found_by_cname(self):
        self.assertEqual(cdn.match(["www.example.com", "d111111abcdef8.CloudFront.net."], ["203.0.113.9"], self.table),
                         ("CloudFront", "cname"))
        self.assertEqual(cdn.match(["shop.example.com", "shop.example.com.edgekey.net", "e1.a.akamaiedge.net"], [],
                                   self.table), ("Akamai", "cname"))

    def test_suffix_matches_whole_labels_only(self):
        self.assertIsNone(cdn.match(["notcloudfront.net", "evilfastly.net"], [], self.table))

    def test_cdn_found_by_address_range(self):
        # 104.16.0.0/13 and 2606:4700::/32 are on Cloudflare's published lists.
        self.assertEqual(cdn.match(["www.example.com"], ["104.16.1.1"], self.table), ("Cloudflare", "address"))
        self.assertEqual(cdn.match(["www.example.com"], ["2606:4700::6810:1"], self.table), ("Cloudflare", "address"))
        # 151.101.0.0/16 is on Fastly's.
        self.assertEqual(cdn.match(["www.example.com"], ["151.101.1.57"], self.table), ("Fastly", "address"))

    def test_cname_wins_over_address(self):
        self.assertEqual(cdn.match(["x.global.fastly.net"], ["104.16.1.1"], self.table), ("Fastly", "cname"))

    def test_not_a_cdn(self):
        self.assertIsNone(cdn.match(["www.example.com"], ["203.0.113.9", "2001:db8::1"], self.table))

    def test_every_cdn_has_cname_suffixes_and_ranges_say_where_they_came_from(self):
        for c in self.table:
            self.assertTrue(c["cname_suffixes"], c["name"])
            if c["ranges"]:
                self.assertTrue(c["ranges_source"] and c["ranges_copied"], c["name"])
            else:
                self.assertTrue(c.get("ranges_note"), c["name"])



class Review(unittest.TestCase):
    """A name outside SCAN_RANGES behind a known CDN is listed as "behind <CDN>"."""

    def check(self, addrs, cnames, names=None):
        nets, _ = parse_ranges(RANGES)
        return check_names(names or sorted(addrs), nets, parse_found(FOUND), resolve=resolver(addrs),
                           cdn_of=cdn.detector(cdn.load(), chain=chains(cnames)))

    def test_name_outside_behind_a_cdn_gets_the_cdn_as_its_reason(self):
        r = self.check({"www.example.com": ["203.0.113.9"], "shop.example.com": ["104.16.1.1", "2606:4700::1"],
                        "other.example.com": ["198.51.100.7"]},
                       {"www.example.com": ["d111111abcdef8.cloudfront.net"]})
        self.assertEqual(r.review, [("other.example.com", ["198.51.100.7"], "outside SCAN_RANGES"),
                                    ("shop.example.com", ["104.16.1.1", "2606:4700::1"], "behind Cloudflare"),
                                    ("www.example.com", ["203.0.113.9"], "behind CloudFront")])
        self.assertEqual(r.cdn, [("shop.example.com", "Cloudflare", "address", ["104.16.1.1", "2606:4700::1"]),
                                 ("www.example.com", "CloudFront", "cname", ["203.0.113.9"])])

    def test_name_partly_inside_behind_a_cdn_is_still_behind_the_cdn(self):
        r = self.check({"mixed.example.com": ["10.0.0.5", "151.101.1.57"]}, {})
        self.assertEqual(r.review, [("mixed.example.com", ["10.0.0.5", "151.101.1.57"], "behind Fastly")])

    def test_names_inside_scan_ranges_are_not_cdn_names(self):
        r = self.check({"www.example.com": ["10.0.0.5"]}, {})
        self.assertEqual((r.targets, r.cdn), (["www.example.com:443 10.0.0.5"], []))

    def test_without_a_detector_reasons_are_as_before(self):
        nets, _ = parse_ranges(RANGES)
        r = check_names(["shop.example.com"], nets, parse_found(FOUND), resolve=resolver({"shop.example.com": ["104.16.1.1"]}))
        self.assertEqual(r.review, [("shop.example.com", ["104.16.1.1"], "outside SCAN_RANGES")])


class ExtraTargets(unittest.TestCase):
    """EXTRA_TLS_TARGETS names behind a CDN are marked as edges. A line pinned to an address is decided by
    that address alone: the scan reached it, whatever the name's public DNS says."""

    def check(self, lines):
        addrs = {"www.example.com": ["203.0.113.9"], "cf.example.com": ["104.16.1.1"]}
        cnames = {"www.example.com": ["d111111abcdef8.cloudfront.net"]}
        return hostnames.check_extra(lines, resolve=resolver(addrs),
                                     cdn_of=cdn.detector(cdn.load(), chain=chains(cnames)))

    def test_unpinned_names_are_decided_from_their_cname_chain_and_addresses(self):
        self.assertEqual(self.check(["www.example.com:443", "cf.example.com:443"]),
                         [("www.example.com", "CloudFront", "cname", ["203.0.113.9"]),
                          ("cf.example.com", "Cloudflare", "address", ["104.16.1.1"])])

    def test_a_name_pinned_to_an_origin_address_is_not_an_edge(self):
        self.assertEqual(self.check(["www.example.com:443 10.0.0.5", "cf.example.com:443 198.51.100.7"]), [])

    def test_a_name_pinned_to_a_cdn_address_is_an_edge_by_that_address(self):
        self.assertEqual(self.check(["www.example.com:443 151.101.1.57"]),
                         [("www.example.com", "Fastly", "address", ["151.101.1.57"])])


ORIGINS = """# site origin:port
www.example.com origin.example.com:8443
shop.example.com 10.0.0.5:443
v6.example.com [2001:DB8:1::5]:443
api.example.com 198.51.100.7:443
old.example.com gone.example.com:443
m.example.com origin.example.com:9443
part.example.com split.example.com
not a line
"""
ORIGIN_ADDRS = {"origin.example.com": ["10.0.0.9", "10.0.0.6"], "split.example.com": ["10.0.0.6", "198.51.100.8"]}


class Origins(unittest.TestCase):
    """CDN_ORIGINS: an origin inside SCAN_RANGES is scanned as its own target, as names are (#14)."""

    def check(self):
        nets, _ = parse_ranges(RANGES)
        return hostnames.check_origins(ORIGINS.splitlines(), nets, parse_found(FOUND), resolve=resolver(ORIGIN_ADDRS))

    def test_origins_inside_are_targets_names_pinned_to_an_address_with_tls_on_that_port(self):
        # Each sends the site's name, as the CDN does (#24).
        self.assertEqual(self.check().targets, ["origin.example.com:8443 10.0.0.6 www.example.com",
                                                "10.0.0.5:443 10.0.0.5 shop.example.com",
                                                "[2001:db8:1::5]:443 2001:db8:1::5 v6.example.com"])

    def test_every_origin_line_is_listed_with_whether_it_is_scanned_and_why_not(self):
        self.assertEqual(self.check().rows, [
            ("www.example.com", "origin.example.com", 8443, "yes", ""),
            ("shop.example.com", "10.0.0.5", 443, "yes", ""),
            ("v6.example.com", "2001:db8:1::5", 443, "yes", ""),
            ("api.example.com", "198.51.100.7", 443, "no", "outside SCAN_RANGES"),
            ("old.example.com", "gone.example.com", 443, "no", "does not resolve"),
            ("m.example.com", "origin.example.com", 9443, "no", "no TLS service found on port 9443 at its addresses"),
            ("part.example.com", "split.example.com", 443, "no", "only some addresses inside SCAN_RANGES")])

    def test_a_scanned_origin_name_records_its_addresses(self):
        self.assertEqual(self.check().mapping, [("origin.example.com", "10.0.0.9", ""),
                                                ("origin.example.com", "10.0.0.6", "8443")])

    def test_an_address_origin_without_tls_on_its_port_is_not_scanned(self):
        nets, _ = parse_ranges(RANGES)
        got = hostnames.check_origins(["shop.example.com 10.0.0.5:8443", "v6.example.com [2001:db8:1::5]:8443"],
                                      nets, parse_found(FOUND))
        self.assertEqual(got.targets, [])
        self.assertEqual(got.rows, [("shop.example.com", "10.0.0.5", 8443, "no", "no TLS service found on port 8443"),
                                    ("v6.example.com", "2001:db8:1::5", 8443, "no",
                                     "no TLS service found on port 8443")])

    def test_lines_that_are_not_site_and_origin_get_a_warning(self):
        w = self.check().warnings
        self.assertEqual(len(w), 1)
        self.assertIn("not a line", w[0])


class Command(unittest.TestCase):
    """python3 -m pqcinv hostnames writes cdn.csv for reviewed names and EXTRA_TLS_TARGETS names, and
    adds the origins in CDN_ORIGINS."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def path(self, name, text=None):
        p = os.path.join(self.tmp, name)
        if text is not None:
            with open(p, "w") as f:
                f.write(text)
        return p

    def test_writes_cdn_csv_review_reasons_and_origin_targets(self):
        addrs = dict(ORIGIN_ADDRS, **{"www.example.com": ["203.0.113.9"], "shop.example.com": ["104.16.1.1"],
                                     "saas.example.net": ["151.101.1.57"], "plain.example.net": ["198.51.100.1"]})
        cnames = {"www.example.com": ["d111111abcdef8.cloudfront.net"]}
        extra = self.path("extra.txt", "# mine\nsaas.example.net:443\nplain.example.net:443\n"
                                       "pinned.example.net:443 2606:4700::1\n10.0.0.9:443\n")
        with mock.patch.object(hostnames, "resolve", resolver(addrs)), mock.patch.object(cdn, "chain", chains(cnames)):
            rc = main(["hostnames", "--ranges", RANGES, "--domains", "www.example.com shop.example.com",
                       "--found", self.path("found", "".join(t + "\n" for t in FOUND)),
                       "--targets", self.path("targets"), "--review", self.path("review"),
                       "--extra", extra, "--cdn", self.path("cdn.csv"),
                       "--origins", self.path("origins.txt", ORIGINS), "--origins-out", self.path("cdn-origins.csv")])
        self.assertEqual(rc, 0)
        self.assertEqual(read(self.path("review")), "name,addresses,reason\nwww.example.com,203.0.113.9,behind CloudFront\n"
                                                    "shop.example.com,104.16.1.1,behind Cloudflare\n")
        self.assertEqual(read(self.path("cdn.csv")), "name,cdn,matched_by,addresses\n"
                                                     "www.example.com,CloudFront,cname,203.0.113.9\n"
                                                     "shop.example.com,Cloudflare,address,104.16.1.1\n"
                                                     "saas.example.net,Fastly,address,151.101.1.57\n"
                                                     "pinned.example.net,Cloudflare,address,2606:4700::1\n")
        self.assertEqual(read(self.path("targets")), "origin.example.com:8443 10.0.0.6 www.example.com\n"
                                                     "10.0.0.5:443 10.0.0.5 shop.example.com\n"
                                                     "[2001:db8:1::5]:443 2001:db8:1::5 v6.example.com\n")
        rows = list(csv.DictReader(open(self.path("cdn-origins.csv"))))
        self.assertEqual(list(rows[0]), ["site", "origin", "port", "scanned", "reason"])
        self.assertEqual([(r["site"], r["scanned"]) for r in rows][:2], [("www.example.com", "yes"), ("shop.example.com", "yes")])

    def test_cdn_ranges_command_shows_the_table_without_fetching(self):
        out = io.StringIO()
        with mock.patch.object(cdn, "fetch", side_effect=AssertionError("fetched")), redirect_stdout(out):
            self.assertEqual(main(["cdn-ranges"]), 0)
        self.assertIn("CloudFront: CNAME *.cloudfront.net; 252 address ranges copied 2026-12-09", out.getvalue())
        self.assertIn("Akamai publishes no simple list", out.getvalue())

    def test_cdn_ranges_command_shows_an_entry_without_cname_suffixes(self):
        table = self.path("cdn.json", json.dumps({"cdns": [{"name": "Edgy", "ranges": ["192.0.2.0/24"],
                                                             "ranges_copied": "2027-01-02"}]}))
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["cdn-ranges", "--table", table]), 0)
        self.assertEqual(out.getvalue(), "Edgy: no CNAME suffixes; 1 address ranges copied 2027-01-02\n")


PQ_HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq\n"
PQ_YES = ",yes,X25519MLKEM768,,,X25519MLKEM768,\n"
PQ_NO = ",no,X25519,refused every post-quantum group OpenSSL 3.6.3 could offer (6),,,\n"


def cloudfront(*dists):
    return json.dumps({"pqcinv": "aws-cloudfront", "region": "global", "distributions": list(dists)})


DIST_WWW = {"Id": "E1", "DomainName": "d111111abcdef8.cloudfront.net", "Aliases": ["WWW.example.com"],
            "MinimumProtocolVersion": "TLSv1.2_2021", "DefaultCertificate": False,
            "Origins": [{"DomainName": "origin.example.com", "OriginProtocolPolicy": "match-viewer",
                         "OriginSslProtocols": ["TLSv1", "TLSv1.1", "TLSv1.2"], "HTTPPort": 80, "HTTPSPort": 443},
                        {"DomainName": "bucket.s3.us-east-1.amazonaws.com", "S3": True}]}
DIST_STATIC = {"Id": "E2", "DomainName": "d222222abcdef8.cloudfront.net", "Aliases": ["static.example.com"],
               "MinimumProtocolVersion": "TLSv1.2_2021",
               "Origins": [{"DomainName": "10.0.0.8", "OriginProtocolPolicy": "http-only",
                            "OriginSslProtocols": ["TLSv1.2"], "HTTPPort": 8080, "HTTPSPort": 443}]}
DIST_GOOD = {"Id": "E3", "DomainName": "d333333abcdef8.cloudfront.net", "Aliases": ["good.example.com"],
             "MinimumProtocolVersion": "TLSv1.2_2021",
             "Origins": [{"DomainName": "good-origin.example.com", "OriginProtocolPolicy": "https-only",
                          "OriginSslProtocols": ["TLSv1.2"], "HTTPPort": 80, "HTTPSPort": 8443}]}


class CloudFrontOrigins(unittest.TestCase):
    """Step 6 records each distribution's origins and the TLS setting CloudFront uses to reach them."""

    def parse(self, *dists):
        from pqcinv.parsers import aws
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "aws-cloudfront-default.json")
            with open(path, "w") as f:
                f.write(cloudfront(*dists))
            return classify(aws.parse(path))

    def test_the_lowest_protocol_allowed_to_each_origin_is_a_finding_for_the_distribution_names(self):
        got = [(f.asset, f.algorithm, f.risk, f.observed) for f in self.parse(DIST_WWW, DIST_STATIC, DIST_GOOD)
               if f.service == "cloudfront-origin"]
        self.assertEqual(got, [("www.example.com -> origin.example.com:443", "TLS 1.0", "weak-now", "configured"),
                               ("static.example.com -> 10.0.0.8:8080", "HTTP only", "weak-now", "configured"),
                               ("good.example.com -> good-origin.example.com:8443", "TLS 1.2", "ok", "configured")])

    def test_each_origin_setting_is_its_own_finding_after_merging(self):
        from pqcinv.merge import merge
        from pqcinv.model import Finding
        dist = dict(DIST_GOOD, Origins=[
            {"DomainName": "a.example.com", "OriginProtocolPolicy": "https-only", "OriginSslProtocols": ["TLSv1.2"],
             "HTTPSPort": 443},
            {"DomainName": "b.example.com", "OriginProtocolPolicy": "https-only", "OriginSslProtocols": ["TLSv1.2"],
             "HTTPSPort": 443}])
        host_config = Finding("good.example.com", "protocol", "TLS 1.2", "nginx-config", None, "tls",
                              observed="configured")
        got = merge(classify(self.parse(dist) + [host_config]))
        origin = sorted(f.asset for f in got if f.service == "cloudfront-origin")
        self.assertEqual(origin, ["good.example.com -> a.example.com:443", "good.example.com -> b.example.com:443"])
        self.assertEqual([f.sources for f in got if f.service == "tls"], [["nginx-config"]])

    def test_http_only_to_the_origin_is_unencrypted(self):
        f = [f for f in self.parse(DIST_STATIC) if f.service == "cloudfront-origin"][0]
        self.assertEqual(f.category, "protocol")
        self.assertIn("unencrypted", f.reason)
        self.assertIn("10.0.0.8", f.detail)

    def test_old_tls_to_the_origin_names_the_cdn_connection(self):
        f = [f for f in self.parse(DIST_WWW) if f.service == "cloudfront-origin"][0]
        self.assertIn("CloudFront", f.reason)
        self.assertIn("origin.example.com", f.detail)

    def match_viewer(self, viewer=None):
        dist = dict(DIST_GOOD, Origins=[{"DomainName": "good-origin.example.com", "OriginProtocolPolicy": "match-viewer",
                                         "OriginSslProtocols": ["TLSv1.2"], "HTTPPort": 80, "HTTPSPort": 8443}])
        if viewer is not None:
            dist["ViewerProtocolPolicies"] = viewer
        fs = self.parse(dist)
        return ([f for f in fs if f.service == "cloudfront-origin"][0],
                [f.attrs["to_origin"] for f in fs if f.category == "origin"][0])

    def test_match_viewer_with_visitors_allowed_http_sends_http_to_the_origin(self):
        f, setting = self.match_viewer(["redirect-to-https", "allow-all"])
        self.assertEqual((f.algorithm, f.risk), ("HTTP when visitors use HTTP", "weak-now"))
        self.assertIn("HTTP to the origin when visitors use HTTP", f.reason)
        self.assertEqual(setting, "HTTP when visitors use HTTP (match-viewer)")

    def test_match_viewer_with_visitors_held_to_https_is_rated_on_its_tls_versions(self):
        f, setting = self.match_viewer(["redirect-to-https", "https-only"])
        self.assertEqual((f.algorithm, f.risk), ("TLS 1.2", "ok"))
        self.assertEqual(setting, "TLS 1.2 allowed (match-viewer)")

    def test_match_viewer_without_the_viewer_policy_recorded_is_for_review(self):
        f, _ = self.match_viewer()
        self.assertEqual((f.algorithm, f.risk), ("TLS 1.2", "review"))
        self.assertIn("viewer protocol policy", f.reason)

    def test_an_https_origin_without_recorded_tls_versions_is_for_review(self):
        dist = dict(DIST_GOOD, Origins=[{"DomainName": "good-origin.example.com", "OriginProtocolPolicy": "https-only",
                                         "HTTPPort": 80, "HTTPSPort": 8443}])
        fs = self.parse(dist)
        f = [f for f in fs if f.service == "cloudfront-origin"][0]
        self.assertEqual(f.risk, "review")
        self.assertIn("TLS versions", f.reason)
        self.assertNotIn("Current protocol version", f.reason)
        self.assertEqual([x.attrs["to_origin"] for x in fs if x.category == "origin"], ["TLS versions not recorded"])

    def test_s3_origins_are_listed_without_a_tls_setting(self):
        origins = [f for f in self.parse(DIST_WWW) if f.category == "origin"]
        self.assertEqual([(f.asset, f.algorithm, f.attrs["to_origin"]) for f in origins],
                         [("www.example.com", "origin.example.com:443", "TLS 1.0 allowed (match-viewer)"),
                          ("www.example.com", "bucket.s3.us-east-1.amazonaws.com", "S3 bucket")])

    def test_vpc_origins_are_listed_without_a_tls_setting(self):
        vpc = dict(DIST_GOOD, Origins=[{"DomainName": "internal-lb.example.com", "VPC": True}])
        fs = self.parse(vpc)
        self.assertEqual([f for f in fs if f.service == "cloudfront-origin"], [])
        self.assertEqual([(f.algorithm, f.attrs["to_origin"]) for f in fs if f.category == "origin"],
                         [("internal-lb.example.com", "VPC origin")])

    def test_distribution_names_are_behind_cloudfront(self):
        cdns = [(f.asset, f.algorithm, f.attrs["matched_by"]) for f in self.parse(DIST_WWW) if f.category == "cdn"]
        self.assertEqual(cdns, [("www.example.com", "CloudFront", "aws")])

    def test_older_files_without_origins_still_parse(self):
        old = {"Id": "E9", "DomainName": "d999.cloudfront.net", "Aliases": ["old.example.com"],
               "MinimumProtocolVersion": "TLSv1.2_2021"}
        got = [(f.category, f.algorithm) for f in self.parse(old)]
        self.assertEqual(got, [("policy", "TLSv1.2_2021"), ("cdn", "CloudFront")])


class OriginSources(unittest.TestCase):
    """An origin both in CDN_ORIGINS (cdn-origins.csv) and in AWS CloudFront data is one entry: whether it
    was scanned, and why not, come from cdn-origins.csv, whichever file is read first."""

    listed = Finding("www.example.com", "origin", "origin.example.com:443", "cdn-origins",
                     attrs={"origin": "origin.example.com", "port": 443, "to_origin": "", "scanned": "no",
                            "reason": "outside SCAN_RANGES"})
    aws = Finding("www.example.com", "origin", "origin.example.com:443", "aws",
                  attrs={"origin": "origin.example.com", "port": 443, "to_origin": "TLS 1.2 allowed", "scanned": "no",
                         "reason": "found by step 6 after step 2 ran"})

    def entry(self, findings):
        from pqcinv.merge import split_cdn
        _, cdns = split_cdn(findings)
        [o] = cdns["origins"]["www.example.com"]
        return o["to_origin"], o["scanned"], o["reason"]

    def test_cdn_origins_entry_wins_when_read_first(self):
        self.assertEqual(self.entry([self.listed, self.aws]), ("TLS 1.2 allowed", "no", "outside SCAN_RANGES"))

    def test_cdn_origins_entry_wins_when_read_last(self):
        self.assertEqual(self.entry([self.aws, self.listed]), ("TLS 1.2 allowed", "no", "outside SCAN_RANGES"))


class Pipeline(unittest.TestCase):
    """The build marks CDN edges, keeps them out of the headline and lines sites up with their origins."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        res = os.path.join(cls.tmp, "results")
        os.makedirs(os.path.join(res, "02-network"))
        os.makedirs(os.path.join(res, "06-cloud"))
        files = {
            "02-network/pq-check.csv": PQ_HEADER + "www.example.com:443" + PQ_YES + "shop.example.com:443" + PQ_NO
            + "10.0.0.5:443" + PQ_YES + "10.0.0.7:443" + PQ_NO + "static.example.com:443" + PQ_YES,
            "02-network/cdn.csv": "name,cdn,matched_by,addresses\nwww.example.com,CloudFront,cname,203.0.113.9\n"
                                  "shop.example.com,Cloudflare,address,104.16.1.1\nnopq.example.com,Fastly,cname,\n",
            "02-network/cdn-origins.csv": "site,origin,port,scanned,reason\nwww.example.com,10.0.0.5,443,yes,\n"
                                          "shop.example.com,198.51.100.7,443,no,outside SCAN_RANGES\n",
            "06-cloud/aws-cloudfront-default.json": cloudfront(DIST_WWW, DIST_STATIC),
        }
        for name, text in files.items():
            with open(os.path.join(res, name), "w") as f:
                f.write(text)
        cls.out = os.path.join(cls.tmp, "inventory")
        assert main(["build", res, "--out", cls.out]) == 0
        with open(os.path.join(cls.out, "assets.csv")) as f:
            cls.assets = {(r["asset"], r["port"], r["service"]): r for r in csv.DictReader(f)}
        with open(os.path.join(cls.out, "report.md")) as f:
            cls.md = f.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_files_are_recognized(self):
        from pqcinv.parsers import detect
        res = os.path.join(self.tmp, "results", "02-network")
        self.assertEqual(detect(os.path.join(res, "cdn.csv"))[0], "cdn")
        self.assertEqual(detect(os.path.join(res, "cdn-origins.csv"))[0], "cdn")

    def test_edge_rows_say_which_cdn_answered_and_that_only_the_visitor_side_was_checked(self):
        www = self.assets[("www.example.com", "443", "tls")]
        self.assertEqual((www["cdn"], www["pq_key_exchange"]), ("CloudFront", "yes"))
        self.assertIn("Only the connection from visitors to CloudFront was checked; the connection from "
                      "CloudFront to your server was not.", www["notes"])
        self.assertEqual(self.assets[("shop.example.com", "443", "tls")]["cdn"], "Cloudflare")
        self.assertEqual(self.assets[("10.0.0.7", "443", "tls")]["cdn"], "")
        self.assertEqual(self.assets[("10.0.0.5", "443", "tls")]["cdn"], "")

    def test_edge_findings_say_which_cdn_answered(self):
        with open(os.path.join(self.out, "findings.jsonl")) as f:
            fs = [json.loads(line) for line in f]
        www = [x for x in fs if x["asset"] == "www.example.com" and x["category"] == "key_exchange"]
        self.assertTrue(www)
        for x in www:
            self.assertEqual(x["attrs"]["cdn"], "CloudFront")
            self.assertIn("Answered by the CloudFront edge", x["detail"])
        self.assertEqual([x["attrs"].get("cdn") for x in fs if x["asset"] == "10.0.0.5" and x["attrs"].get("cdn")], [])
        self.assertFalse({"cdn", "origin"} & {x["category"] for x in fs})

    def test_headline_leaves_cdn_edges_out_and_counts_them_separately(self):
        self.assertIn("**1 of 2 endpoints** do not support post-quantum key exchange.", self.md)
        self.assertIn("**2 more accept post-quantum key exchange only at a CDN edge**", self.md)
        self.assertIn("1 CDN edge does not", self.md)
        no_pq = self.md.split("## Endpoints without post-quantum key exchange")[1].split("\n## ")[0]
        self.assertNotIn("shop.example.com", no_pq)
        self.assertIn("| www.example.com | 443 | key_exchange | X25519MLKEM768 | openssl | At the CloudFront edge. |",
                      self.md)

    def test_sites_behind_a_cdn_are_lined_up_with_their_origins(self):
        sec = self.md.split("## Sites behind a CDN")[1].split("\n## ")[0]
        self.assertIn("| Site | CDN | Edge post-quantum | Origin | CDN to origin | Origin post-quantum |", sec)
        self.assertIn("| www.example.com | CloudFront | yes | 10.0.0.5:443 |  | yes |", sec)
        self.assertIn("| www.example.com | CloudFront | yes | origin.example.com:443 | TLS 1.0 allowed (match-viewer) | "
                      "not scanned: found by step 6 after step 2 ran |", sec)
        self.assertIn("| www.example.com | CloudFront | yes | bucket.s3.us-east-1.amazonaws.com | S3 bucket | "
                      "not scanned: S3 bucket |", sec)
        self.assertIn("| shop.example.com | Cloudflare | no | 198.51.100.7:443 |  | not scanned: outside SCAN_RANGES |",
                      sec)
        self.assertIn("| nopq.example.com | Fastly | not scanned | unknown |  | origin unknown: add it to CDN_ORIGINS |",
                      sec)
        self.assertIn("| static.example.com | CloudFront | yes | 10.0.0.8:8080 | HTTP only | "
                      "not scanned: HTTP only: no TLS connection to check |", sec)

    def test_cdn_to_origin_setting_is_its_own_finding(self):
        with open(os.path.join(self.out, "inventory.csv")) as f:
            rows = [(r["asset"], r["service"], r["algorithm"], r["risk"]) for r in csv.DictReader(f)]
        self.assertIn(("static.example.com -> 10.0.0.8:8080", "cloudfront-origin", "HTTP only", "weak-now"), rows)
        self.assertIn(("www.example.com -> origin.example.com:443", "cloudfront-origin", "TLS 1.0", "weak-now"), rows)

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator rfc3987")
    def test_cbom_stays_valid(self):
        from pqcinv.cbom import to_cbom
        from pqcinv.model import read_jsonl
        with open(os.path.join(self.out, "cbom.json")) as f:
            bom = json.load(f)
        self.assertEqual([e.message for e in validator("1.6").iter_errors(bom)], [])
        bom17 = to_cbom(read_jsonl(os.path.join(self.out, "findings.jsonl")), spec="1.7")
        self.assertEqual([e.message for e in validator("1.7").iter_errors(bom17)], [])
        text = json.dumps(bom)
        self.assertNotIn("cloudfront-origin", text)
        self.assertNotIn("HTTP only", text)
        svc = [s for s in bom["services"] if s["name"] == "www.example.com:443"][0]
        self.assertIn({"name": "pqcinv:cdn", "value": "CloudFront"}, svc["properties"])


class OnlyEdges(unittest.TestCase):
    """With nothing but CDN edges, there is no endpoint count above, so the edge line says no "more"."""

    def test_edge_line_without_an_endpoint_line_says_no_more(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = os.path.join(tmp, "results", "02-network")
            os.makedirs(res)
            with open(os.path.join(res, "pq-check.csv"), "w") as f:
                f.write(PQ_HEADER + "www.example.com:443" + PQ_YES)
            with open(os.path.join(res, "cdn.csv"), "w") as f:
                f.write("name,cdn,matched_by,addresses\nwww.example.com,CloudFront,cname,203.0.113.9\n")
            out = os.path.join(tmp, "inventory")
            self.assertEqual(main(["build", os.path.dirname(res), "--out", out]), 0)
            md = read(os.path.join(out, "report.md"))
        self.assertNotIn("endpoints** do not support", md)
        self.assertIn("**1 accepts post-quantum key exchange only at a CDN edge**", md)
        self.assertNotIn("not counted above", md)


class AliasScannedAtYourServer(unittest.TestCase):
    """A CloudFront alias that step 2 resolved inside SCAN_RANGES and scanned there is not a CDN edge: the
    DNS step 2 saw wins over the AWS data, and the row says so."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        res = os.path.join(cls.tmp, "results")
        os.makedirs(os.path.join(res, "02-network"))
        os.makedirs(os.path.join(res, "06-cloud"))
        files = {
            "02-network/pq-check.csv": PQ_HEADER + "www.example.com:443" + PQ_YES + "static.example.com:443" + PQ_YES,
            "02-network/hostname-addresses.csv": "name,address,scanned_ports\nwww.example.com,10.0.0.5,443\n",
            "06-cloud/aws-cloudfront-default.json": cloudfront(DIST_WWW, DIST_STATIC),
        }
        for name, text in files.items():
            with open(os.path.join(res, name), "w") as f:
                f.write(text)
        cls.out = os.path.join(cls.tmp, "inventory")
        assert main(["build", res, "--out", cls.out]) == 0
        with open(os.path.join(cls.out, "assets.csv")) as f:
            cls.assets = {(r["asset"], r["port"], r["service"]): r for r in csv.DictReader(f)}
        with open(os.path.join(cls.out, "findings.jsonl")) as f:
            cls.findings = [json.loads(line) for line in f]
        with open(os.path.join(cls.out, "report.md")) as f:
            cls.md = f.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_the_alias_scanned_at_your_server_is_not_marked_as_an_edge(self):
        www = self.assets[("www.example.com", "443", "tls")]
        self.assertEqual(www["cdn"], "")
        self.assertNotIn("Only the connection from visitors", www["notes"])
        self.assertIn("CloudFront alias, but it resolved to your own server", www["notes"])
        kex = [x for x in self.findings if x["asset"] == "www.example.com" and x["category"] == "key_exchange"]
        self.assertTrue(kex)
        self.assertEqual([x["attrs"].get("cdn") for x in kex if x["attrs"].get("cdn")], [])

    def test_an_alias_nothing_contradicts_is_still_an_edge(self):
        self.assertEqual(self.assets[("static.example.com", "443", "tls")]["cdn"], "CloudFront")

    def test_the_sites_table_says_the_alias_was_scanned_at_your_server(self):
        sec = self.md.split("## Sites behind a CDN")[1].split("\n## ")[0]
        self.assertIn("| www.example.com | CloudFront | not the edge: resolved to your server | origin.example.com:443 |",
                      sec)

    def test_the_headline_counts_the_alias_as_an_endpoint(self):
        self.assertIn("**0 of 1 endpoints** do not support post-quantum key exchange.", self.md)
        self.assertIn("**1 more accepts post-quantum key exchange only at a CDN edge**", self.md)


class Refresh(unittest.TestCase):
    """The maintainer refresh of the copied ranges reads each CDN's published list. Never run in a scan."""

    def test_refresh_rewrites_ranges_and_date_from_the_published_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cdn.json")
            shutil.copy(cdn.TABLE, path)
            pages = {"https://www.cloudflare.com/ips-v4": "198.51.100.0/24\n",
                     "https://www.cloudflare.com/ips-v6": "2001:db8:cf::/48",
                     "https://api.fastly.com/public-ip-list": json.dumps({"addresses": ["192.0.2.0/25"],
                                                                         "ipv6_addresses": []}),
                     "https://ip-ranges.amazonaws.com/ip-ranges.json": json.dumps({
                         "prefixes": [{"ip_prefix": "203.0.113.0/24", "service": "CLOUDFRONT"},
                                      {"ip_prefix": "192.0.2.128/25", "service": "EC2"}],
                         "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:cf0::/48", "service": "CLOUDFRONT"}]})}
            counts = cdn.refresh(path, fetch=pages.__getitem__, today=datetime.date(2027, 1, 2))
            self.assertEqual(counts, {"CloudFront": 2, "Cloudflare": 2, "Fastly": 1})
            table = {c["name"]: c for c in cdn.load(path)}
            self.assertEqual(table["CloudFront"]["ranges"], ["203.0.113.0/24", "2001:db8:cf0::/48"])
            self.assertEqual(table["Cloudflare"]["ranges_copied"], "2027-01-02")
            self.assertEqual(table["Akamai"]["ranges"], [])
            self.assertEqual(cdn.match(["x.example.com"], ["203.0.113.5"], cdn.load(path)), ("CloudFront", "address"))


if __name__ == "__main__":
    unittest.main()
