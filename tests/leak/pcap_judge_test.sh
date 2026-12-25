#!/usr/bin/env bash
# Known-false cases for pcap_judge.py: each bad capture must be rejected.
set -u
cd "$(dirname "$0")"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
M=10.199.81.3; A=10.199.81.2; MM=02:42:0a:c7:51:03
good_int="00:00:01.1 $MM > 02:42:0a:c7:51:02, ethertype IPv4 (0x0800), length 74: $M.38016 > $A.9150: Flags [S], length 0
00:00:01.2 02:42:0a:c7:51:02 > $MM, ethertype IPv4 (0x0800), length 74: $A.9150 > $M.38016: Flags [S.], length 0"
good_ext="00:00:01.1 02:42:ac:15:00:02 > 02:42:ac:15:00:01, ethertype IPv4 (0x0800), length 74: 172.21.0.2.4000 > 198.51.100.7.443: Flags [S], length 0"
run() { python3 -I pcap_judge.py "$d/i" "$d/e" $M $A >/dev/null 2>&1; }
status=0
expect() { # name want(0|1)
  run; rc=$?
  if { [ "$2" = 0 ] && [ $rc -eq 0 ]; } || { [ "$2" = 1 ] && [ $rc -ne 0 ]; }; then echo "ok   $1"; else echo "FAIL $1"; status=1; fi
}
printf '%s\n' "$good_int" > "$d/i"; printf '%s\n' "$good_ext" > "$d/e"; expect "good capture passes" 0
printf '%s\n%s\n' "$good_int" "00:00:01.3 $MM > 02:42:0a:c7:51:09, ethertype IPv4 (0x0800), length 74: $M.1000 > 10.199.81.9.80: Flags [S], length 0" > "$d/i"; expect "mcp talks to a second peer" 1
printf '%s\n%s\n' "$good_int" "00:00:01.3 $MM > 02:42:0a:c7:51:02, ethertype IPv4 (0x0800), length 74: $M.1000 > $A.53: UDP, length 0" > "$d/i"; expect "mcp sends port 53" 1
printf '%s\n%s\n' "$good_int" "00:00:01.3 $MM > 33:33:00:00:00:02, ethertype IPv6 (0x86dd), length 70: fe80::1 > ff02::2: ICMP6, length 16" > "$d/i"; expect "mcp sends IPv6" 1
printf '%s\n' "$good_int" > "$d/i"; printf '%s\n%s\n' "$good_ext" "00:00:01.4 $MM > 02:42:ac:15:00:01, ethertype IPv4 (0x0800), length 74: $M.1 > 198.51.100.7.443: Flags [S], length 0" > "$d/e"; expect "mcp seen on egress bridge" 1
printf '%s\n' "" > "$d/i"; printf '%s\n' "$good_ext" > "$d/e"; expect "empty capture is not a pass" 1
exit $status
