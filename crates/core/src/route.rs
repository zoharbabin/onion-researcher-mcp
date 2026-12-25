//! Route table check for the startup self-check.
//!
//! The server must sit on a network with no way out except the proxy. On Linux
//! that shows as no route that leaves the local subnet in `/proc/net/route`.
//! The caller reads the file. This module only judges the text.

const RTF_GATEWAY: u32 = 0x2;

/// Private IPv4 ranges (RFC 1918) as `(network, prefix length)`. The compose
/// network and Docker's own bridge pools live here.
const PRIVATE: [(u32, u32); 3] = [(0x0A00_0000, 8), (0xAC10_0000, 12), (0xC0A8_0000, 16)];

/// True when any entry could carry traffic off the local subnet. It counts when
/// it has any of these: destination 0.0.0.0 with any mask (default and
/// split-default routes), a non-zero gateway, the gateway flag, or an on-link
/// destination that is not inside a private range (a wide route such as
/// 128.0.0.0/1, or a host route to a public address, needs no gateway to leave).
/// A mask with holes counts too. Text that does not look like a route table
/// counts as "has a way out" (fail closed): an unreadable table must not pass.
/// `/proc/net/route` lists IPv4 only. The compose network disables IPv6.
pub fn has_exit_route(table: &str) -> bool {
    let mut lines = table.lines();
    let header_ok = lines.next().is_some_and(|h| {
        let cols: Vec<&str> = h.split_whitespace().collect();
        cols.get(1) == Some(&"Destination")
            && cols.get(2) == Some(&"Gateway")
            && cols.get(3) == Some(&"Flags")
            && cols.get(7) == Some(&"Mask")
    });
    if !header_ok {
        return true;
    }
    for line in lines.filter(|l| !l.trim().is_empty()) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let (Some(dest), Some(gw), Some(flags), Some(mask)) =
            (cols.get(1), cols.get(2), cols.get(3), cols.get(7))
        else {
            return true;
        };
        let Ok(flags) = u32::from_str_radix(flags, 16) else {
            return true;
        };
        if *dest == "00000000" || *gw != "00000000" || flags & RTF_GATEWAY != 0 {
            return true;
        }
        if !is_private_subnet(dest, mask) {
            return true;
        }
    }
    false
}

/// The kernel prints each address as one `u32` in host order. On a little-endian
/// host `0A C7 00 00` (10.199.0.0) reads `0000C70A`, so a byte swap gives the
/// address as a number. A big-endian host gives other values, which then fail
/// the checks below: closed, not open.
fn is_private_subnet(dest: &str, mask: &str) -> bool {
    let (Ok(dest), Ok(mask)) = (u32::from_str_radix(dest, 16), u32::from_str_radix(mask, 16))
    else {
        return false;
    };
    let (dest, mask) = (dest.swap_bytes(), mask.swap_bytes());
    // Ones then zeros, and no host bits set in the destination.
    if mask.leading_ones() + mask.trailing_zeros() != 32 || dest & mask != dest {
        return false;
    }
    // `len` is at most 16, so the shifts are defined.
    PRIVATE
        .iter()
        .any(|&(net, len)| mask.count_ones() >= len && dest >> (32 - len) == net >> (32 - len))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT";

    #[test]
    fn only_a_local_subnet_passes() {
        let t = format!("{HEADER}\neth0\t0000C70A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n");
        assert!(!has_exit_route(&t));
    }

    #[test]
    fn empty_table_passes() {
        assert!(!has_exit_route(&format!("{HEADER}\n")));
    }

    #[test]
    fn default_route_fails() {
        let t = format!(
            "{HEADER}\neth0\t00000000\t0100C70A\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t0000C70A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
        );
        assert!(has_exit_route(&t));
    }

    #[test]
    fn split_default_and_gateway_routes_fail() {
        let rows = [
            "eth0\t00000000\t0100C70A\t0003\t0\t0\t0\t00000080\t0\t0\t0",
            "eth0\t00000080\t0100C70A\t0003\t0\t0\t0\t00000080\t0\t0\t0",
            "eth0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0",
            "eth0\t0000C80A\t0100C70A\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0",
            "eth0\t0000C80A\t00000000\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0",
        ];
        for row in rows {
            assert!(has_exit_route(&format!("{HEADER}\n{row}\n")), "row {row:?}");
        }
    }

    /// A row as `/proc/net/route` prints it, with no gateway. Destination and
    /// mask are little-endian: 10.199.0.0 is `0000C70A`, /29 is `F8FFFFFF`.
    fn on_link(iface: &str, dest: &str, mask: &str) -> String {
        format!("{iface}\t{dest}\t00000000\t0001\t0\t0\t0\t{mask}\t0\t0\t0\n")
    }

    /// Known-false: on-link routes with no gateway that still leave the local subnet.
    #[test]
    fn wide_and_public_on_link_routes_fail() {
        let rows = [
            ("128.0.0.0/1", "00000080", "00000080"),
            ("1.0.0.0/8", "00000001", "000000FF"),
            ("8.8.8.8/32", "08080808", "FFFFFFFF"),
            ("11.0.0.0/8, next to 10/8", "0000000B", "000000FF"),
            ("10.0.0.0/7, covers 11/8", "0000000A", "000000FE"),
            ("172.16.0.0/11, covers 172.32/16", "000010AC", "0000E0FF"),
            ("172.32.0.0/16, next to 172.16/12", "000020AC", "0000FFFF"),
            ("192.168.0.0/15, covers 192.169/16", "0000A8C0", "0000FEFF"),
            ("10.199.0.0 with the /8 mask", "0000C70A", "000000FF"),
            ("mask with a hole", "0000C70A", "F7FFFFFF"),
        ];
        let local = on_link("eth0", "0000C70A", "F8FFFFFF");
        for (what, dest, mask) in rows {
            let alone = format!("{HEADER}\n{}", on_link("eth0", dest, mask));
            assert!(has_exit_route(&alone), "{what}");
            let with_local = format!("{HEADER}\n{local}{}", on_link("eth0", dest, mask));
            assert!(
                has_exit_route(&with_local),
                "{what}, next to the local subnet"
            );
        }
    }

    /// The tables of a container on the compose networks, or on a Docker bridge
    /// with no route out.
    #[test]
    fn private_local_subnets_pass() {
        let rows = [
            ("compose tor-int", "0000C70A", "F8FFFFFF"),
            ("test suite net.yaml", "004DC70A", "F8FFFFFF"),
            ("docker bridge pool", "000011AC", "0000FFFF"),
            ("docker bridge, 192.168.16.0/20", "0010A8C0", "00F0FFFF"),
            ("172.31.255.248/29", "F8FF1FAC", "F8FFFFFF"),
        ];
        for (what, dest, mask) in rows {
            let t = format!("{HEADER}\n{}", on_link("eth0", dest, mask));
            assert!(!has_exit_route(&t), "{what}");
        }
        let two = format!(
            "{HEADER}\n{}{}",
            on_link("eth0", "0000C70A", "F8FFFFFF"),
            on_link("eth1", "000011AC", "0000FFFF")
        );
        assert!(!has_exit_route(&two), "two internal networks");
    }

    #[test]
    fn bad_numbers_fail_closed() {
        for (dest, mask) in [
            ("ZZZZZZZZ", "F8FFFFFF"),
            ("0000C70A", "nothex"),
            ("0000C70A", "0"),
        ] {
            let t = format!("{HEADER}\n{}", on_link("eth0", dest, mask));
            assert!(has_exit_route(&t), "{dest} {mask}");
        }
    }

    #[test]
    fn unreadable_or_odd_text_fails_closed() {
        for t in [
            "",
            "garbage",
            "Iface Destination Gateway Flags",
            &format!("{HEADER}\neth0 only-two-cols\n"),
            &format!("{HEADER}\neth0\t0000C70A\t00000000\tZZZZ\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"),
        ] {
            assert!(has_exit_route(t), "input {t:?}");
        }
    }
}
