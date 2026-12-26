// Each flow gives the protocol, packets per second and packet size in bytes.
type Flows = &'static [(&'static str, i64, i64)];
pub(super) const ROWS: &[(&str, Flows, &str)] = &[
    (
        "half of the packets",
        &[("udp", 50_000, 500), ("gre", 50_000, 500)],
        "udp_flood",
    ),
    (
        "less than half",
        &[("udp", 49_000, 500), ("gre", 51_000, 500)],
        "unknown",
    ),
    (
        "less than half, ICMP",
        &[("icmp", 49_000, 84), ("gre", 51_000, 84)],
        "unknown",
    ),
    (
        "SYN beside QUIC",
        &[("syn", 80_000, 60), ("udp", 30_000, 1250)],
        "syn_flood",
    ),
    (
        "larger SYN beside QUIC",
        &[("syn", 200_000, 60), ("udp", 60_000, 1200)],
        "syn_flood",
    ),
    (
        "UDP beside a TCP download",
        &[("udp", 80_000, 64), ("ack", 30_000, 1300)],
        "udp_flood",
    ),
    (
        "ICMP beside a TCP download",
        &[("icmp", 60_000, 84), ("ack", 30_000, 1300)],
        "icmp_flood",
    ),
    (
        "GRE beside a little TCP",
        &[("gre", 1_000_000, 512), ("ack", 300, 60)],
        "unknown",
    ),
    (
        "ESP beside ACKs",
        &[("esp", 100_000, 1400), ("ack", 110_000, 60)],
        "unknown",
    ),
    (
        "GRE beside small UDP",
        &[("gre", 100_000, 1400), ("udp", 110_000, 80)],
        "unknown",
    ),
    (
        "large UDP beside ACKs",
        &[("udp", 45_000, 1400), ("ack", 60_000, 60)],
        "unknown",
    ),
    (
        "small SYN share",
        &[("syn", 1_000, 60), ("ack", 99_000, 60)],
        "ack_flood",
    ),
    (
        "exactly 60% SYN",
        &[("syn", 60_000, 60), ("ack", 40_000, 60)],
        "ack_flood",
    ),
    (
        "just over 60% SYN",
        &[("syn", 60_001, 60), ("ack", 39_999, 60)],
        "syn_flood",
    ),
    (
        "SYN ties UDP",
        &[
            ("syn", 70_000, 100),
            ("ack", 30_000, 100),
            ("udp", 70_000, 100),
        ],
        "ack_flood",
    ),
    (
        "SYN below ICMP",
        &[
            ("syn", 70_000, 100),
            ("ack", 30_000, 100),
            ("icmp", 80_000, 100),
        ],
        "ack_flood",
    ),
    (
        "TCP at half, SYN below half",
        &[
            ("syn", 70_000, 100),
            ("ack", 30_000, 100),
            ("gre", 100_000, 100),
        ],
        "syn_flood",
    ),
    (
        "TCP below half",
        &[
            ("syn", 70_000, 100),
            ("ack", 30_000, 100),
            ("gre", 100_001, 100),
        ],
        "unknown",
    ),
    (
        "SYN below half, TCP bits below half",
        &[
            ("syn", 70_000, 100),
            ("ack", 30_000, 100),
            ("gre", 100_000, 1000),
        ],
        "unknown",
    ),
    (
        "SYN alone at half",
        &[("syn", 100_000, 100), ("gre", 100_000, 1000)],
        "syn_flood",
    ),
    // SYN has 27% of all packets: its counter decides, not the vector name.
    (
        "large UDP beside ACKs and SYN",
        &[
            ("syn", 40_000, 60),
            ("ack", 60_000, 60),
            ("udp", 45_000, 1400),
        ],
        "unknown",
    ),
    (
        "ACK beside a little UDP",
        &[("ack", 100_000, 60), ("udp", 10_000, 1250)],
        "ack_flood",
    ),
    // Unclear: an ACK flood, or the ACKs beside a UDP flood.
    (
        "ACK beside large UDP",
        &[("ack", 100_000, 60), ("udp", 60_000, 1250)],
        "unknown",
    ),
];
