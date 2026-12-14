#!/usr/bin/env python3
"""Credential-free V4.2 network regression; no live OCI or network probes."""
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "cpu-utilization-v4.2.sh"

class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.log = self.root / "calls"
        self.env = dict(os.environ, PATH=str(self.root)+":"+os.environ["PATH"],
                        TEST_CALLS=str(self.log), TERM="xterm", LC_ALL="C")
        self.stub("curl", '#!/bin/sh\nprintf "curl\\n" >> "$TEST_CALLS"\nexit 7\n')
        self.stub("ip", '''#!/bin/sh
printf "ip %s\\n" "$*" >> "$TEST_CALLS"
case "$*" in
  "-o -4 addr show"|"-o -4 addr show scope global")
    printf '2: ens3 inet 192.0.2.10/24 scope global ens3\\n' ;;
  "-o -6 addr show") printf '2: ens3 inet6 2001:db8::10/64 scope global\\n' ;;
  "-o -4 route show table all") printf 'default via 192.0.2.1 dev ens3\\n' ;;
  "-o -6 route show table all") printf 'default via 2001:db8::1 dev ens3\\n' ;;
  "-o -4 rule show"|"-o -6 rule show") printf '0: from all lookup local\\n' ;;
  *) exit 99 ;;
esac
''')
        self.stub("ss", '#!/bin/sh\nprintf "ss %s\\n" "$*" >> "$TEST_CALLS"\nprintf "tcp LISTEN 0 128 192.0.2.10:443 0.0.0.0:*\\n"\n')

    def stub(self, name, source):
        f = self.root / name
        f.write_text(source)
        f.chmod(0o700)

    def run_script(self, *args):
        p = subprocess.run(["bash", str(SCRIPT), *args], env=self.env,
                           text=True, capture_output=True, timeout=45)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_syntax_and_version(self):
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True)
        self.assertIn("4.2.0", self.run_script("--version"))

    def test_network_only_and_no_metadata(self):
        out = self.run_script("--network-details", "-a", "-n")
        for expected in ("192.0.2.10/24", "2001:db8::10/64",
                         "default via 192.0.2.1", "default via 2001:db8::1",
                         "MAC ", "DNS resolver configuration", "Local listening TCP/UDP",
                         "192.0.2.10:443", "RX bytes", "TX bytes", "packets", "errors", "dropped"):
            self.assertIn(expected, out)
        calls = self.log.read_text().splitlines()
        self.assertNotIn("curl", calls)
        self.assertEqual(set(calls), {
            "ip -o -4 addr show", "ip -o -6 addr show",
            "ip -o -4 route show table all", "ip -o -6 route show table all",
            "ip -o -4 rule show", "ip -o -6 rule show",
            "ip -o -4 addr show scope global", "ss -H -lntu"})

    def test_identifiers_hidden_by_default(self):
        out = self.run_script("--details", "-a", "-n")
        self.assertIn("hidden; start with --network-info", out)
        self.assertNotIn("192.0.2.10", out)
        self.assertNotIn("2001:db8::10", out)
        self.assertNotIn("MAC ", out.replace("IP/CIDR, MAC, routes", ""))
        self.assertFalse(any(x.startswith(("ip ", "ss ")) for x in self.log.read_text().splitlines()))

    def test_redirected_live_frame_preserves_existing_metrics(self):
        out = self.run_script("--network-info", "-a", "-n", "-i", "0.05", "-c", "1")
        self.assertIn("Disk /", out.splitlines()[1])
        for expected in ("FILESYSTEM USAGE", "DISK I/O", "NETWORK CONFIGURATION",
                         "192.0.2.10/24", "LIVE INTERFACE COUNTERS", "Receive total:", "Transmit total:"):
            self.assertIn(expected, out)
        self.assertEqual(self.log.read_text().splitlines().count("ip -o -4 addr show"), 1)

    def test_failed_commands_explicitly_unavailable(self):
        self.stub("ip", '#!/bin/sh\nexit 1\n')
        self.stub("ss", '#!/bin/sh\nexit 1\n')
        out = self.run_script("--network-details", "-a", "-n")
        self.assertIn("unavailable (command failed)", out)
        self.assertIn("LIVE INTERFACE COUNTERS", out)

if __name__ == "__main__":
    unittest.main()
