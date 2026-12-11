"""github-keys.sh with a personal account, and when GitHub refuses a request (issue #37).

A stand-in gh answers from a table of API paths; any other path gets GitHub's 404, which gh prints
on stdout as it does, and exits 1.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "collectors", "03-identity", "github-keys.sh")
BASH = shutil.which("bash") or "/bin/bash"
# The script runs with a PATH of the stand-ins and /usr/bin:/bin, so the real jq, which Homebrew puts in
# /opt/homebrew/bin, is linked in with the stand-ins (issue #45).
JQ = shutil.which("jq")

FAKE_GH = r'''#!%s
import json, os, subprocess, sys
args = sys.argv[1:]
assert args[0] == "api", args
path = args[1].split("?")[0]
q = args[args.index("-q") + 1] if "-q" in args else None
answers = json.load(open(os.environ["FAKE_GH_TABLE"]))
if path not in answers:
    print(json.dumps({"message": "Not Found", "status": "404"}))
    print("gh: Not Found (HTTP 404)", file=sys.stderr)
    sys.exit(1)
body = json.dumps(answers[path])
if q:
    sys.stdout.write(subprocess.run(["jq", "-r", q], input=body, capture_output=True, text=True).stdout)
else:
    print(body)
''' % sys.executable

ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


@unittest.skipUnless(JQ, "needs jq")
class GithubKeys(unittest.TestCase):
    def run_script(self, org, table):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        bin_ = os.path.join(tmp, "bin")
        os.mkdir(bin_)
        os.symlink(JQ, os.path.join(bin_, "jq"))
        with open(os.path.join(bin_, "gh"), "w") as f:
            f.write(FAKE_GH)
        os.chmod(os.path.join(bin_, "gh"), 0o755)
        with open(os.path.join(tmp, "table.json"), "w") as f:
            json.dump(table, f)
        config = os.path.join(tmp, "config.env")
        with open(config, "w") as f:
            f.write('RESULTS_DIR="%s/results"\nGITHUB_ORG="%s"\n' % (tmp, org))
        env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": tmp, "PQCINV_CONFIG": config,
               "FAKE_GH_TABLE": os.path.join(tmp, "table.json")}
        r = subprocess.run([BASH, SCRIPT], env=env, capture_output=True, text=True, timeout=60)
        out = os.path.join(tmp, "results", "03-identity", "github-keys-%s.json" % org)
        keys = None
        if os.path.exists(out):
            with open(out) as f:
                keys = json.load(f)["keys"]
        return r, keys

    def test_a_personal_account_lists_its_own_keys_and_its_repos_deploy_keys(self):
        r, keys = self.run_script("alice", {
            "users/alice": {"login": "alice", "type": "User"},
            "users/alice/keys": [{"key": ED}],
            "users/alice/ssh_signing_keys": [{"key": ED, "title": "signing"}],
            "users/alice/repos": [{"full_name": "alice/site"}],
            "repos/alice/site/keys": [{"key": ED, "title": "deploy"}],
        })
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted((k["owner"], k["kind"]) for k in keys),
                         [("alice", "auth"), ("alice", "signing"), ("alice/site", "deploy")])

    def test_a_refused_request_says_what_github_said_and_does_not_crash(self):
        r, keys = self.run_script("acme", {"users/acme": {"login": "acme", "type": "Organization"}})
        self.assertNotIn("jq:", r.stderr)
        self.assertIn("Could not list the members of acme", r.stderr)
        self.assertIn("Not Found", r.stderr)
        self.assertEqual(keys, [])


if __name__ == "__main__":
    unittest.main()
