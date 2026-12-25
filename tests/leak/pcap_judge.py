#!/usr/bin/env python3
"""Judges tcpdump text captured by pcap.sh. Usage: pcap_judge.py INT.txt EXT.txt MCP_IP ARTI_IP
Exit 0 only if every check holds. Read-only."""
import re, sys
int_f, ext_f, mcp, arti = sys.argv[1:5]
int_lines = open(int_f).read().splitlines()
ext_lines = open(ext_f).read().splitlines()
ip = re.compile(r"ethertype IPv4 .*?: (\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+):")
mac = re.compile(r"^\S+ ([0-9a-f:]{17}) > ([0-9a-f:]{17}),")
mcp_mac, peers, dns, other = None, set(), False, []
for l in int_lines:
    m = ip.search(l)
    if not m:
        continue
    src, sp, dst, dp = m.groups()
    if mcp not in (src, dst):
        continue
    if src == mcp and mcp_mac is None:
        mcp_mac = mac.match(l).group(1)
    peers.add(dst if src == mcp else src)
    if "53" in (sp, dp):
        dns = True
# Any non-IPv4, non-ARP frame from the mcp MAC (for example IPv6) is a failure.
if mcp_mac:
    for l in int_lines:
        m = mac.match(l)
        if m and m.group(1) == mcp_mac and "ethertype IPv4" not in l and "ethertype ARP" not in l:
            other.append(l[:100])
ok = True
def check(good, text):
    global ok
    print(("ok   " if good else "FAIL ") + text)
    ok = ok and good
check(peers == {arti}, f"mcp talks only to arti on tor-int (peers: {sorted(peers) or 'none'})")
check(not dns, "no DNS from mcp")
check(not other, "no non-IPv4, non-ARP frames from mcp")
check(mcp_mac is not None, "found the mcp MAC in the capture")
leaked = [l for l in ext_lines if mcp in l or (mcp_mac and mcp_mac in l)]
check(not leaked, "nothing from mcp on the egress bridge")
sys.exit(0 if ok else 1)
