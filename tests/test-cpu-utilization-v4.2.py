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
    printf '2: ens3 inet 192.0.2.10/24 scope global ens3\\\\    valid_lft forever preferred_lft forever\\n' ;;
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
        self.assertIn("4.2.1", self.run_script("--version"))

    def test_network_only_and_no_metadata(self):
        out = self.run_script("--network-details", "-a", "-n", "-i", "0.05")
        for expected in ("192.0.2.10/24", "2001:db8::10/64",
                         "default via 192.0.2.1", "default via 2001:db8::1",
                         "MAC ", "DNS resolver configuration", "Local listening TCP/UDP",
                         "192.0.2.10:443", "RX bytes", "TX bytes", "packets", "errors", "dropped"):
            self.assertIn(expected, out)
        self.assertNotIn("valid_lft", out)
        self.assertRegex(out, r"RX [0-9]+ B/s \| TX [0-9]+ B/s")
        self.assertIn("binary units", out)
        self.assertIn("No IMDS queried", out)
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
        out = self.run_script("--network-details", "-a", "-n", "-i", "0.05")
        self.assertIn("unavailable (command failed)", out)
        self.assertIn("LIVE INTERFACE COUNTERS", out)


    def run_helpers(self, body, *args):
        # Extract declarations and functions, not the executable entry point.
        source = SCRIPT.read_text()
        start = source.index("PREV_RX=-1")
        end = source.index("# ---- V4.1 live I/O", start)
        human_start = source.index("human() {")
        human_end = source.index("\npct_of()", human_start)
        net_start = source.index("network_clean() {")
        net_end = source.index("\nrender_network()", net_start)
        helpers = source[human_start:human_end] + source[start:end] + source[net_start:net_end]
        p = subprocess.run(["bash", "-u", "-c", helpers + "\n" + body, "fixture", *args],
                           env=self.env, text=True, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_counter_deltas_resets_and_hotplug(self):
        def row(name, rx, tx, packets=1234567):
            return f"{name}: {rx} {packets} 2 3 0 0 0 0 {tx} 4000 5 6 0 0 0 0"
        frames = [
            [row("ens3", 1000, 2000), row("lo", 50, 50)],
            [row("ens3", 3048, 6096), row("lo", 9000, 9000), row("ens4", 4000, 5000)],
            [row("ens3", 10, 20), row("ens4", 5000, 6000)],
            [row("ens3", 110, 220)],
            [row("ens3", 210, 420), row("ens4", 900000, 900000)],
            [row("ens3", 310, 620), row("ens4", 901000, 902000)],
        ]
        body = 'set -e\n'
        for i, frame in enumerate(frames, 1):
            body += f"sample_net_from {i*1000} <<'DATA'\n" + "\n".join(frame) + "\nDATA\n"
            body += 'printf "sample %s %s %s\\n" "$RX_RATE" "$TX_RATE" "$NET_VALID"\n'
            body += 'network_rows\nprintf "%s\\n" "${NETWORK_LINES[@]}"\n'
        out = self.run_helpers(body)
        self.assertEqual(re.findall(r"^sample (.*)$", out, re.M),
                         ["0 0 0", "2048 4096 1", "1000 1000 1",
                          "100 200 1", "100 200 1", "1100 2200 2"])
        self.assertIn("RX 2048 B/s | TX 4096 B/s", out)
        self.assertIn("RX 2.0K/s | TX 4.0K/s", out)
        self.assertIn("packets 1,234,567", out)
        self.assertIn("ens4 | RX n/a B/s | TX n/a B/s", out)
        self.assertIn("ens3 | RX n/a B/s | TX n/a B/s", out)
        self.assertIn("errors 2 | dropped 3", out)

    def test_resolver_files_and_bandwidth(self):
        stub = self.root / "stub-resolv"
        upstream = self.root / "upstream-resolv"
        stub.write_text("nameserver 127.0.0.53\n# ignored\n")
        upstream.write_text("nameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch example.invalid\n")
        body = '''
NETWORK_INFO=1
NETWORK_ONLY=0
OCI_BANDWIDTH=12.5
init_network_config
resolver_section "Stub fixture" "$1"
resolver_section "Upstream fixture" "$2"
resolver_section "Missing fixture" "$3"
printf '%s\\n' "${NETWORK_CONFIG[@]}"
'''
        out = self.run_helpers(body, str(stub), str(upstream), str(self.root/"missing"))
        self.assertIn("OCI configured shape bandwidth (not NIC speed): 12.5 Gbps", out)
        self.assertIn("Stub fixture\n  nameserver 127.0.0.53", out)
        self.assertIn("Upstream fixture\n  nameserver 192.0.2.53\n  nameserver 2001:db8::53", out)
        self.assertIn("Missing fixture\n  unavailable", out)
        self.assertNotIn("# ignored", out)

if __name__ == "__main__":
    unittest.main()
