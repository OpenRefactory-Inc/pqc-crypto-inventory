"""Settings in config.env reach the scripts scan-network.sh runs (issue #36).

scan-network.sh reads config.env, then runs pq-check.sh and cert-chain.sh as their own processes,
which read OPENSSL and PQ_CHECK_TIMEOUT from the environment only.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NET = os.path.join(ROOT, "collectors", "02-network")
BASH = shutil.which("bash") or "/bin/bash"


class ConfigReachesScripts(unittest.TestCase):
    def test_openssl_and_the_time_limit_from_config_env_reach_pq_check_and_cert_chain(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        net = os.path.join(tmp, "collectors", "02-network")
        os.makedirs(net)
        shutil.copy(os.path.join(ROOT, "collectors", "common.sh"), os.path.join(tmp, "collectors"))
        shutil.copy(os.path.join(NET, "scan-network.sh"), net)
        seen = os.path.join(tmp, "seen")
        for name in ("pq-check.sh", "cert-chain.sh"):
            with open(os.path.join(net, name), "w") as f:
                f.write('#!/bin/sh\necho "%s OPENSSL=$OPENSSL PQ_CHECK_TIMEOUT=$PQ_CHECK_TIMEOUT" >> "%s"\n'
                        % (name, seen))
            os.chmod(os.path.join(net, name), 0o755)
        bin_ = os.path.join(tmp, "bin")
        os.mkdir(bin_)
        with open(os.path.join(bin_, "nmap"), "w") as f:
            f.write('#!/bin/sh\nwhile [ "$1" != -oX ]; do shift; done\n'
                    'printf \'<?xml version="1.0"?>\\n<nmaprun></nmaprun>\\n\' > "$2"\n')
        os.chmod(os.path.join(bin_, "nmap"), 0o755)
        config = os.path.join(tmp, "config.env")
        with open(config, "w") as f:
            f.write('SCAN_I_HAVE_PERMISSION=yes\nRESULTS_DIR="%s/results"\nSCAN_RANGES=127.0.0.1\nSCAN_PORTS=443\n'
                    'TESTSSL=no-such-testssl\nOPENSSL=/opt/openssl-3.5/bin/openssl\nPQ_CHECK_TIMEOUT=7\n' % tmp)
        env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": tmp, "PQCINV_CONFIG": config, "PYTHONPATH": ROOT}
        r = subprocess.run([BASH, os.path.join(net, "scan-network.sh")], env=env, capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(seen) as f:
            self.assertEqual(f.read().splitlines(),
                             ["pq-check.sh OPENSSL=/opt/openssl-3.5/bin/openssl PQ_CHECK_TIMEOUT=7",
                              "cert-chain.sh OPENSSL=/opt/openssl-3.5/bin/openssl PQ_CHECK_TIMEOUT=7"])


if __name__ == "__main__":
    unittest.main()
