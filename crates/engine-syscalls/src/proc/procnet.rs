//! /proc/net/{snmp,snmp6,netstat,sockstat,sockstat6,unix,arp,psched}, /proc/zoneinfo and the
//! attributes of /sys/class/net/<interface>, and the inode numbers in /proc/net/{tcp,udp,...}:
//! only the process that has a socket knows its number, so it is asked (procask.rs).
//! shortcut: Windows does not count per container, so most counters are 0.
use crate::netlink::Iface;
use crate::vfs::FileKind;
use crate::{Process, procask, procfs};

/// Kinds of sockets in a process's list.
const TCP: u8 = 1;
const UDP: u8 = 2;
const UNIX: u8 = 3;

/// Address and port as in a row of the host's tables. An IPv4 address of an IPv6 socket is in
/// the IPv4 table.
type End = (Vec<u8>, [u8; 2]);

fn end(a: &[u8]) -> Option<End> {
    let ip = match (a.first()?, a.get(8..24)) {
        (2, _) => a.get(4..8)?,
        (_, Some(ip)) if ip[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255] => &ip[12..],
        (_, ip) => ip?,
    };
    Some((ip.to_vec(), [a[2], a[3]]))
}

/// The sockets of process `p`, each {kind, inode, length and bytes of two fields}. For inet the
/// fields are Windows' sockaddrs of both ends, for unix {type, listens, connected} and the name.
pub(crate) fn mine(p: &Process) -> Vec<u8> {
    let files: Vec<_> = {
        let t = p.fds.lock().unwrap();
        t.fds.iter().flatten().map(|e| e.file.clone()).collect()
    };
    let mut out = Vec::new();
    let mut put = |kind: u8, ino: u64, a: &[u8], b: &[u8]| {
        out.push(kind);
        out.extend(ino.to_le_bytes());
        for f in [a, b] {
            out.push(f.len() as u8);
            out.extend(f);
        }
    };
    for f in files {
        match &f.kind {
            FileKind::Socket(s) if s.ty <= 2 && !s.is_echo() => {
                let name = |peer| s.raw_name(peer).unwrap_or_default();
                put(s.ty as u8, s.ino(), &name(false), &name(true));
            }
            FileKind::Unix(u) => {
                let (listens, up, name) = u.listed();
                put(UNIX, u.ino(), &[u.ty as u8, listens as u8, up as u8], &name);
            }
            _ => {}
        }
    }
    out
}

struct Socket {
    kind: u8,
    ino: u64,
    a: Vec<u8>,
    b: Vec<u8>,
}

/// Reads what `mine` wrote, up to where it was cut.
fn parse(mut b: &[u8]) -> Vec<Socket> {
    let mut next = || {
        let (kind, rest) = b.split_first()?;
        let (ino, rest) = rest.split_first_chunk::<8>()?;
        let (n, rest) = rest.split_first()?;
        let (one, rest) = rest.split_at_checked(*n as usize)?;
        let (n, rest) = rest.split_first()?;
        let (two, rest) = rest.split_at_checked(*n as usize)?;
        b = rest;
        Some(Socket {
            kind: *kind,
            ino: u64::from_le_bytes(*ino),
            a: one.to_vec(),
            b: two.to_vec(),
        })
    };
    std::iter::from_fn(&mut next).collect()
}

/// The sockets of the processes that were asked.
#[derive(Default)]
pub(crate) struct Inodes {
    known: Vec<(u32, Vec<Socket>)>,
    /// Ask nobody: the number does not matter, or somebody did not answer, which takes long.
    quiet: bool,
}

impl Inodes {
    fn sockets(&mut self, pid: u32) -> &[Socket] {
        let at = self.known.iter().position(|k| k.0 == pid);
        let at = at.unwrap_or_else(|| {
            let me = crate::inotify::process();
            let list = match me {
                _ if self.quiet => Vec::new(),
                Some(p) if p.pid == pid => mine(&p),
                Some(p) => procask::sockets(&p.hostname, pid).unwrap_or_else(|_| {
                    self.quiet = true;
                    Vec::new()
                }),
                None => Vec::new(),
            };
            self.known.push((pid, parse(&list)));
            self.known.len() - 1
        });
        &self.known[at].1
    }

    /// The inode number for a row of the host's table; 0 = not known.
    pub(crate) fn of(&mut self, pid: u32, tcp: bool, v6: bool, row: &[u8]) -> u64 {
        // where `procfs::table` finds the ends
        let ends: &[(usize, usize)] = match (tcp, v6) {
            (true, false) => &[(4, 8), (12, 16)],
            (true, true) => &[(0, 20), (24, 44)],
            (false, false) => &[(0, 4)],
            (false, true) => &[(0, 20)],
        };
        let len = if v6 { 16 } else { 4 };
        let at = |&(ip, port): &(usize, usize)| -> End {
            (row[ip..ip + len].to_vec(), [row[port], row[port + 1]])
        };
        let (here, there) = (at(&ends[0]), ends.get(1).map(at));
        let zero = |e: &End| e.0.iter().all(|&b| b == 0);
        let fits = |s: &&Socket| {
            // a socket for both families is `::` for itself, and may be 0.0.0.0 in the table
            let local = end(&s.a).is_some_and(|e| e == here || zero(&e) && e.1 == here.1);
            let peer = match (&there, end(&s.b)) {
                (None, _) => true,
                (Some(t), None) => zero(t),
                (Some(t), Some(e)) => *t == e,
            };
            s.kind == if tcp { TCP } else { UDP } && local && peer
        };
        self.sockets(pid).iter().find(fits).map_or(0, |s| s.ino)
    }
}

/// /proc/net/unix
/// shortcut: without connections that nobody has accepted yet.
fn unix() -> String {
    let mut s = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    let (mut all, mut seen) = (Inodes::default(), std::collections::BTreeSet::new());
    for i in crate::proctab::list().iter().filter(|i| !i.zombie()) {
        for u in all.sockets(i.pid).iter().filter(|u| u.kind == UNIX) {
            // a forked process has the same
            if let &[ty, listens, up] = &u.a[..]
                && seen.insert(u.ino)
            {
                s += &unix_row(ty, listens != 0, up != 0, u.ino, &u.b);
            }
        }
    }
    s
}

fn unix_row(ty: u8, listens: bool, up: bool, ino: u64, name: &[u8]) -> String {
    let (refs, state) = if up { (3, 3) } else { (2, 1) };
    let flags = (listens as u32) << 16; // __SO_ACCEPTCON
    let mut s = format!(
        "{:016}: {refs:08X} 00000000 {flags:08X} {ty:04X} {state:02X} {ino:5}",
        0
    );
    if !name.is_empty() {
        let name: Vec<u8> = name
            .iter()
            .map(|&b| if b == 0 { b'@' } else { b })
            .collect();
        s += &format!(" {}", String::from_utf8_lossy(&name));
    }
    s + "\n"
}

/// How many sockets a table lists, and how many of them are in state `st`.
fn count(tcp: bool, v6: bool, st: &str) -> (usize, usize) {
    let mut quiet = Inodes {
        quiet: true,
        ..Default::default()
    };
    let t = procfs::table(tcp, v6, &mut quiet);
    let states = t.lines().skip(1).map(|l| l.split_whitespace().nth(3));
    (
        states.clone().count(),
        states.filter(|s| *s == Some(st)).count(),
    )
}

const IP: &str = "Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams \
InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds \
ReasmOKs ReasmFails FragOKs FragFails FragCreates OutTransmits";
const ICMP: &str = "InMsgs InErrors InCsumErrors InDestUnreachs InTimeExcds InParmProbs \
InSrcQuenchs InRedirects InEchos InEchoReps InTimestamps InTimestampReps InAddrMasks \
InAddrMaskReps OutMsgs OutErrors OutRateLimitGlobal OutRateLimitHost OutDestUnreachs OutTimeExcds \
OutParmProbs OutSrcQuenchs OutRedirects OutEchos OutEchoReps OutTimestamps OutTimestampReps \
OutAddrMasks OutAddrMaskReps";
const TCP_NAMES: &str = "RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens \
AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors";
const UDP_NAMES: &str = "InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors \
InCsumErrors IgnoredMulti MemErrors";
const TCP_EXT: &str = "\
SyncookiesSent SyncookiesRecv SyncookiesFailed EmbryonicRsts PruneCalled RcvPruned OfoPruned \
OutOfWindowIcmps LockDroppedIcmps ArpFilter TW TWRecycled TWKilled PAWSActive PAWSEstab \
BeyondWindow TSEcrRejected PAWSOldAck PAWSTimewait DelayedACKs DelayedACKLocked DelayedACKLost \
ListenOverflows ListenDrops TCPHPHits TCPPureAcks TCPHPAcks TCPRenoRecovery TCPSackRecovery \
TCPSACKReneging TCPSACKReorder TCPRenoReorder TCPTSReorder TCPFullUndo TCPPartialUndo \
TCPDSACKUndo TCPLossUndo TCPLostRetransmit TCPRenoFailures TCPSackFailures TCPLossFailures \
TCPFastRetrans TCPSlowStartRetrans TCPTimeouts TCPLossProbes TCPLossProbeRecovery \
TCPRenoRecoveryFail TCPSackRecoveryFail TCPRcvCollapsed TCPBacklogCoalesce TCPDSACKOldSent \
TCPDSACKOfoSent TCPDSACKRecv TCPDSACKOfoRecv TCPAbortOnData TCPAbortOnClose TCPAbortOnMemory \
TCPAbortOnTimeout TCPAbortOnLinger TCPAbortFailed TCPMemoryPressures TCPMemoryPressuresChrono \
TCPSACKDiscard TCPDSACKIgnoredOld TCPDSACKIgnoredNoUndo TCPSpuriousRTOs TCPMD5NotFound \
TCPMD5Unexpected TCPMD5Failure TCPSackShifted TCPSackMerged TCPSackShiftFallback TCPBacklogDrop \
PFMemallocDrop TCPMinTTLDrop TCPDeferAcceptDrop IPReversePathFilter TCPTimeWaitOverflow \
TCPReqQFullDoCookies TCPReqQFullDrop TCPRetransFail TCPRcvCoalesce TCPOFOQueue TCPOFODrop \
TCPOFOMerge TCPChallengeACK TCPSYNChallenge TCPFastOpenActive TCPFastOpenActiveFail \
TCPFastOpenPassive TCPFastOpenPassiveFail TCPFastOpenListenOverflow TCPFastOpenCookieReqd \
TCPFastOpenBlackhole TCPSpuriousRtxHostQueues BusyPollRxPackets TCPAutoCorking \
TCPFromZeroWindowAdv TCPToZeroWindowAdv TCPWantZeroWindowAdv TCPSynRetrans TCPOrigDataSent \
TCPHystartTrainDetect TCPHystartTrainCwnd TCPHystartDelayDetect TCPHystartDelayCwnd \
TCPACKSkippedSynRecv TCPACKSkippedPAWS TCPACKSkippedSeq TCPACKSkippedFinWait2 \
TCPACKSkippedTimeWait TCPACKSkippedChallenge TCPWinProbe TCPKeepAlive TCPMTUPFail \
TCPMTUPSuccess TCPDelivered TCPDeliveredCE TCPAckCompressed TCPZeroWindowDrop TCPRcvQDrop \
TCPWqueueTooBig TCPFastOpenPassiveAltKey TcpTimeoutRehash TcpDuplicateDataRehash \
TCPDSACKRecvSegs TCPDSACKIgnoredDubious TCPMigrateReqSuccess TCPMigrateReqFailure TCPPLBRehash";
const IP_EXT: &str = "InNoRoutes InTruncatedPkts InMcastPkts OutMcastPkts InBcastPkts OutBcastPkts \
InOctets OutOctets InMcastOctets OutMcastOctets InBcastOctets OutBcastOctets InCsumErrors \
InNoECTPkts InECT1Pkts InECT0Pkts InCEPkts ReasmOverlaps";
/// Of Linux 6.6, the prefix of each group first.
const SNMP6: [(&str, &str); 4] = [
    (
        "Ip6",
        "InReceives InHdrErrors InTooBigErrors InNoRoutes InAddrErrors InUnknownProtos \
         InTruncatedPkts InDiscards InDelivers OutForwDatagrams OutRequests OutDiscards \
         OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates \
         InMcastPkts OutMcastPkts InOctets OutOctets InMcastOctets OutMcastOctets InBcastOctets \
         OutBcastOctets InNoECTPkts InECT1Pkts InECT0Pkts InCEPkts OutTransmits",
    ),
    (
        "Icmp6",
        "InMsgs InErrors OutMsgs OutErrors InCsumErrors OutRateLimitHost InDestUnreachs \
         InPktTooBigs InTimeExcds InParmProblems InEchos InEchoReplies InGroupMembQueries \
         InGroupMembResponses InGroupMembReductions InRouterSolicits InRouterAdvertisements \
         InNeighborSolicits InNeighborAdvertisements InRedirects InMLDv2Reports OutDestUnreachs \
         OutPktTooBigs OutTimeExcds OutParmProblems OutEchos OutEchoReplies OutGroupMembQueries \
         OutGroupMembResponses OutGroupMembReductions OutRouterSolicits OutRouterAdvertisements \
         OutNeighborSolicits OutNeighborAdvertisements OutRedirects OutMLDv2Reports",
    ),
    (
        "Udp6",
        "InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors \
         IgnoredMulti MemErrors",
    ),
    (
        "UdpLite6",
        "InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors \
         MemErrors",
    ),
];

/// The two lines of a group: names, and their values, which are 0 but for `known`.
fn group(name: &str, fields: &str, known: &[(&str, i64)]) -> String {
    let value = |f: &str| known.iter().find(|k| k.0 == f).map_or(0, |k| k.1);
    let values: Vec<String> = fields.split(' ').map(|f| value(f).to_string()).collect();
    format!("{name}: {fields}\n{name}: {}\n", values.join(" "))
}

/// A file of /proc/net.
pub(crate) fn file(name: &[u8]) -> Option<String> {
    let established = || count(true, false, "01").1 + count(true, true, "01").1;
    Some(match name {
        b"unix" => unix(),
        b"snmp" => {
            let ip = [("Forwarding", 1), ("DefaultTTL", 64)];
            let tcp = [
                ("RtoAlgorithm", 1),
                ("RtoMin", 200),
                ("RtoMax", 120_000),
                ("MaxConn", -1),
                ("CurrEstab", established() as i64),
            ];
            [
                group("Ip", IP, &ip),
                group("Icmp", ICMP, &[]),
                group("Tcp", TCP_NAMES, &tcp),
                group("Udp", UDP_NAMES, &[]),
                group("UdpLite", UDP_NAMES, &[]),
            ]
            .concat()
        }
        b"snmp6" => {
            let lines = |(group, names): (&str, &str)| -> String {
                let line = |n| format!("{:<32}\t0\n", format!("{group}{n}"));
                names.split(' ').map(line).collect()
            };
            SNMP6.map(lines).concat()
        }
        b"netstat" => [group("TcpExt", TCP_EXT, &[]), group("IpExt", IP_EXT, &[])].concat(),
        // shortcut: `used` has no unix sockets, for which every process would be asked
        b"sockstat" => {
            let ((tcp, tw), udp) = (count(true, false, "06"), count(false, false, "").0);
            let six = count(true, true, "").0 + count(false, true, "").0;
            format!(
                "sockets: used {}\nTCP: inuse {} orphan 0 tw {tw} alloc {tcp} mem 0\n\
                 UDP: inuse {udp} mem 0\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n",
                tcp + udp + six,
                tcp - tw
            )
        }
        b"sockstat6" => format!(
            "TCP6: inuse {}\nUDP6: inuse {}\nUDPLITE6: inuse 0\nRAW6: inuse 0\n\
             FRAG6: inuse 0 memory 0\n",
            count(true, true, "").0,
            count(false, true, "").0
        ),
        b"arp" => {
            "IP address       HW type     Flags       HW address            Mask     Device\n"
                .into()
        }
        b"psched" => "000003e8 00000040 000f4240 3b9aca00\n".into(),
        _ => return None,
    })
}

/// /proc/zoneinfo: all memory as one zone.
pub(crate) fn zoneinfo() -> String {
    const STATS: &str = "nr_inactive_anon nr_active_anon nr_inactive_file nr_active_file \
        nr_unevictable nr_slab_reclaimable nr_slab_unreclaimable nr_isolated_anon \
        nr_isolated_file workingset_nodes workingset_refault_anon workingset_refault_file \
        workingset_activate_anon workingset_activate_file workingset_restore_anon \
        workingset_restore_file workingset_nodereclaim nr_anon_pages nr_mapped nr_file_pages \
        nr_dirty nr_writeback nr_writeback_temp nr_shmem nr_shmem_hugepages nr_shmem_pmdmapped \
        nr_file_hugepages nr_file_pmdmapped nr_anon_transparent_hugepages nr_vmscan_write \
        nr_vmscan_immediate_reclaim nr_dirtied nr_written nr_throttled_written \
        nr_kernel_misc_reclaimable nr_foll_pin_acquired nr_foll_pin_released nr_kernel_stack \
        nr_page_table_pages nr_sec_page_table_pages nr_swapcached";
    const ZONE: &str = "nr_zone_inactive_anon nr_zone_active_anon nr_zone_inactive_file \
        nr_zone_active_file nr_zone_unevictable nr_zone_write_pending nr_mlock nr_bounce \
        nr_zspages nr_free_cma numa_hit numa_miss numa_foreign numa_interleave numa_local \
        numa_other";
    let (total, _, free, ..) = crate::vfs::host_mem();
    let (total, free) = (total >> 12, free >> 12);
    let zeros = |names: &str| -> String {
        let line = |n| format!("      {n:<12} 0\n");
        names.split_whitespace().map(line).collect()
    };
    let mut s = format!(
        "Node 0, zone   Normal\n  per-node stats\n{}  pages free     {free}\n",
        zeros(STATS)
    );
    let min = 67584 / 4; // vm/min_free_kbytes
    for (name, v) in [
        ("boost", 0),
        ("min", min),
        ("low", min * 5 / 4),
        ("high", min * 3 / 2),
        ("promo", min * 7 / 4),
        ("spanned", total),
        ("present", total),
        ("managed", total),
        ("cma", 0),
    ] {
        s += &format!("        {name:<8} {v}\n");
    }
    s += "        protection: (0, 0, 0, 0, 0)\n";
    s += &format!("      nr_free_pages {free}\n{}  pagesets\n", zeros(ZONE));
    for cpu in 0..std::thread::available_parallelism().map_or(1, |n| n.get()) {
        s += &format!(
            "    cpu: {cpu}\n              count: 0\n              high:  0\n              \
             batch: 63\n  vm stats threshold: 48\n"
        );
    }
    s + "  node_unreclaimable:  0\n  start_pfn:           4096\n"
}

/// Files of /sys/class/net/<interface>, but for those that `procfs::sysfs` has.
/// shortcut: a file that cannot be read on Linux (`speed` of lo) is not there.
pub(crate) fn attributes(i: &Iface) -> Vec<(String, String)> {
    const COUNTERS: &str = "collisions multicast rx_bytes rx_compressed rx_crc_errors rx_dropped \
        rx_errors rx_fifo_errors rx_frame_errors rx_length_errors rx_missed_errors rx_nohandler \
        rx_over_errors rx_packets tx_aborted_errors tx_bytes tx_carrier_errors tx_compressed \
        tx_dropped tx_errors tx_fifo_errors tx_heartbeat_errors tx_packets tx_window_errors";
    const ZERO: &str = "carrier_changes carrier_down_count carrier_up_count dormant \
        gro_flush_timeout link_mode napi_defer_hard_irqs netdev_group proto_down testing threaded \
        dev_port";
    let mut v: Vec<(String, String)> = Vec::new();
    let mut add = |k: &str, t: &str| v.push((k.to_string(), format!("{t}\n")));
    for k in COUNTERS.split_whitespace() {
        add(&format!("statistics/{k}"), "0");
    }
    for k in ZERO.split_whitespace() {
        add(k, "0");
    }
    let of = |lo, other| if i.loopback { lo } else { other };
    add("addr_assign_type", of("0", "3"));
    add("addr_len", "6");
    add("broadcast", of("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"));
    add("dev_id", "0x0");
    add("iflink", &i.index.to_string());
    add("name_assign_type", of("2", "4"));
    add("tx_queue_len", of("1000", "0"));
    add(
        "uevent",
        &format!("INTERFACE={}\nIFINDEX={}", i.name, i.index),
    );
    if !i.loopback {
        add("duplex", "full");
        add("speed", "10000");
    }
    v.push(("ifalias".into(), String::new()));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_have_as_many_values_as_names() {
        for f in ["snmp", "netstat"] {
            let t = file(f.as_bytes()).unwrap();
            let lines: Vec<Vec<&str>> = t.lines().map(|l| l.split(' ').collect()).collect();
            for l in lines.chunks(2) {
                assert_eq!((l[0][0], l[0].len()), (l[1][0], l[1].len()));
                assert!(l[1][1..].iter().all(|v| v.parse::<i64>().is_ok()));
            }
        }
        let six = file(b"snmp6").unwrap();
        assert!(six.starts_with("Ip6InReceives                   \t0\n"));
        assert!(file(b"sockstat").unwrap().starts_with("sockets: used "));
        assert!(zoneinfo().contains("\n        low      21120\n"));
    }

    #[test]
    fn a_row_finds_its_socket() {
        let v6 = |ip: [u8; 16], port: u8| [&[23, 0, 0, port, 0, 0, 0, 0][..], &ip].concat();
        let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1];
        let list = [
            (UDP, 1, vec![2, 0, 0, 80, 127, 0, 0, 1], vec![]),
            (TCP, 2, vec![2, 0, 0, 80, 127, 0, 0, 1], vec![]),
            (TCP, 3, v6(mapped, 80), v6(mapped, 99)),
            (TCP, 4, v6([0; 16], 81), vec![]),
        ];
        let list = list.map(|(kind, ino, a, b)| Socket { kind, ino, a, b });
        let mut all = Inodes {
            known: vec![(7, list.into())],
            quiet: true,
        };
        let row = |lo: [u8; 4], port: u8, peer: [u8; 4], pp: u8| {
            let mut r = vec![2, 0, 0, 0];
            for (ip, port) in [(lo, port), (peer, pp)] {
                r.extend(ip);
                r.extend([0, port, 0, 0]);
            }
            r.resize(24, 0);
            r
        };
        let (me, no) = ([127, 0, 0, 1], [0; 4]);
        assert_eq!(all.of(7, false, false, &row(me, 80, no, 0)[4..]), 1);
        assert_eq!(all.of(7, true, false, &row(me, 80, no, 0)), 2);
        assert_eq!(all.of(7, true, false, &row(me, 80, me, 99)), 3);
        assert_eq!(all.of(7, true, false, &row(no, 81, no, 0)), 4);
        assert_eq!(all.of(8, true, false, &row(no, 81, no, 0)), 0);
    }

    #[test]
    fn unix_rows_and_what_a_process_sends() {
        let row = unix_row(1, true, false, 12345, b"\0a\0b");
        let want = "0000000000000000: 00000002 00000000 00010000 0001 01 12345 @a@b\n";
        assert_eq!(row, want);
        let mut b = vec![UNIX, 9, 0, 0, 0, 0, 0, 0, 0, 3, 1, 0, 1, 2, b'/', b'x'];
        b.extend([TCP, 9, 0]); // cut
        let got = parse(&b);
        assert_eq!((got.len(), got[0].ino, &got[0].b[..]), (1, 9, &b"/x"[..]));
    }
}
