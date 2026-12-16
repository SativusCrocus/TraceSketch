use crate::schema::{
    sha256_hex, ArtifactKind, ExternalJa4PlusIndicator, ImpersonationMismatch, NetworkDnaReport,
    TcpSynTuple,
};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{LegacyPcapReader, PcapBlockOwned, PcapNGReader};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

pub const LICENSE_BOUNDARY_NOTE: &str =
    "Native BSD 3-Clause JA4 + Public-Domain Akamai H2 + Clean-Room RFC 793 TCP SYN only. \
     FoxIO JA4+ generators (JA4S/JA4H/JA4T) are NOT bundled; external JA4+ feeds are import-only.";

#[derive(Default)]
struct FlowState {
    syn: Option<TcpSynTuple>,
    ja4s: BTreeSet<String>,
    user_agents: Vec<String>,
}

/// Parse PCAP, PCAPNG, or HAR network captures with per-flow 4-tuple L4/L7 correlation.
pub fn analyze_network_dna(
    data: &[u8],
    kind: ArtifactKind,
    external_feed: &[ExternalJa4PlusIndicator],
) -> NetworkDnaReport {
    let mut report = NetworkDnaReport {
        capture_format: match kind {
            ArtifactKind::Pcap => "PCAP".to_string(),
            ArtifactKind::PcapNg => "PCAPNG".to_string(),
            ArtifactKind::Har => "HAR".to_string(),
            _ => "UNKNOWN_NET".to_string(),
        },
        license_boundary_note: LICENSE_BOUNDARY_NOTE.to_string(),
        ..Default::default()
    };

    let mut ja4_set = BTreeSet::new();
    let mut h2_set = BTreeSet::new();
    let mut host_set = BTreeSet::new();
    let mut tcp_syns: Vec<TcpSynTuple> = Vec::new();
    let mut flows: BTreeMap<String, FlowState> = BTreeMap::new();

    match kind {
        ArtifactKind::Pcap => {
            if let Ok(mut reader) = LegacyPcapReader::new(65536, Cursor::new(data)) {
                let mut linktype: u32 = 1;
                loop {
                    match reader.next() {
                        Ok((offset, block)) => {
                            match block {
                                PcapBlockOwned::LegacyHeader(hdr) => {
                                    linktype = hdr.network.0 as u32;
                                }
                                PcapBlockOwned::Legacy(pkt) => {
                                    report.packets_or_entries_parsed += 1;
                                    inspect_packet_frame(
                                        pkt.data,
                                        linktype,
                                        &mut tcp_syns,
                                        &mut flows,
                                        &mut ja4_set,
                                        &mut h2_set,
                                        &mut host_set,
                                    );
                                }
                                _ => {}
                            }
                            reader.consume(offset);
                        }
                        Err(pcap_parser::PcapError::Eof) => break,
                        Err(pcap_parser::PcapError::Incomplete(_)) => {
                            if reader.refill().is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        ArtifactKind::PcapNg => {
            if let Ok(mut reader) = PcapNGReader::new(65536, Cursor::new(data)) {
                let mut if_linktypes: Vec<u32> = Vec::new();
                loop {
                    match reader.next() {
                        Ok((offset, block)) => {
                            match block {
                                PcapBlockOwned::NG(pcap_parser::Block::InterfaceDescription(idb)) => {
                                    if_linktypes.push(idb.linktype.0 as u32);
                                }
                                PcapBlockOwned::NG(pcap_parser::Block::EnhancedPacket(epb)) => {
                                    report.packets_or_entries_parsed += 1;
                                    let lt = if_linktypes.get(epb.if_id as usize).copied().unwrap_or(1);
                                    inspect_packet_frame(
                                        epb.data,
                                        lt,
                                        &mut tcp_syns,
                                        &mut flows,
                                        &mut ja4_set,
                                        &mut h2_set,
                                        &mut host_set,
                                    );
                                }
                                PcapBlockOwned::NG(pcap_parser::Block::SimplePacket(spb)) => {
                                    report.packets_or_entries_parsed += 1;
                                    let lt = if_linktypes.first().copied().unwrap_or(1);
                                    inspect_packet_frame(
                                        spb.data,
                                        lt,
                                        &mut tcp_syns,
                                        &mut flows,
                                        &mut ja4_set,
                                        &mut h2_set,
                                        &mut host_set,
                                    );
                                }
                                _ => {}
                            }
                            reader.consume(offset);
                        }
                        Err(pcap_parser::PcapError::Eof) => break,
                        Err(pcap_parser::PcapError::Incomplete(_)) => {
                            if reader.refill().is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        ArtifactKind::Har => {
            inspect_har_json(
                data,
                &mut report.packets_or_entries_parsed,
                &mut host_set,
                &mut h2_set,
                &mut ja4_set,
            );
        }
        _ => {}
    }

    // Per-flow L4/L7 impersonation mismatch correlation (eliminates cross-host false positives)
    let mut mismatches = Vec::new();
    for (flow_key, st) in &flows {
        let Some(syn) = &st.syn else {
            continue;
        };
        for ua in &st.user_agents {
            let ua_lower = ua.to_ascii_lowercase();
            if syn.inferred_os == "Linux"
                && (ua_lower.contains("windows nt") || ua_lower.contains("macintosh"))
            {
                mismatches.push(ImpersonationMismatch {
                    flow_key: flow_key.clone(),
                    tcp_syn_os: syn.inferred_os.clone(),
                    claimed_l7_stack: ua.clone(),
                    detail: format!(
                        "Flow {flow_key}: L4 TCP SYN ({}, TTL={}) indicates Linux stack while L7 User-Agent claims desktop browser (uTLS/curl_cffi impersonation)",
                        syn.tuple, syn.ttl
                    ),
                });
            }
        }
        for ja4 in &st.ja4s {
            let looks_chrome_utls = ja4.starts_with("t13d1516h2_")
                || ja4.starts_with("t13d1517h2_")
                || ja4.starts_with("t13d1515h2_")
                || (ja4.starts_with("t13d")
                    && ja4.contains("h2_")
                    && syn.inferred_os == "Linux"
                    && syn.window == 64240);
            if looks_chrome_utls && syn.inferred_os == "Linux" {
                mismatches.push(ImpersonationMismatch {
                    flow_key: flow_key.clone(),
                    tcp_syn_os: syn.inferred_os.clone(),
                    claimed_l7_stack: format!("TLS JA4 {ja4}"),
                    detail: format!(
                        "Flow {flow_key}: L4 TCP SYN ({}, TTL={}) indicates Linux kernel stack paired with browser-like TLS ClientHello JA4 ({ja4})",
                        syn.tuple, syn.ttl
                    ),
                });
            }
        }
    }

    // Read-only matching against user-supplied external JA4+ feed
    let mut ext_matches = BTreeSet::new();
    for ind in external_feed {
        if ja4_set.contains(&ind.fingerprint)
            || h2_set.contains(&ind.fingerprint)
            || host_set.contains(&ind.fingerprint)
            || tcp_syns.iter().any(|s| s.tuple == ind.fingerprint)
        {
            ext_matches.insert(format!(
                "[external:{}] {} -> {}",
                ind.indicator_type, ind.fingerprint, ind.label
            ));
        }
    }

    report.unique_flows = flows.len();
    report.ja4_fingerprints = ja4_set.into_iter().collect();
    report.akamai_h2_fingerprints = h2_set.into_iter().collect();
    report.tcp_syn_tuples = tcp_syns;
    report.impersonation_mismatches = mismatches;
    report.external_ja4_plus_matches = ext_matches.into_iter().collect();
    report.observed_hosts = host_set.into_iter().take(64).collect();
    report
}

fn inspect_packet_frame(
    frame: &[u8],
    linktype: u32,
    tcp_syns: &mut Vec<TcpSynTuple>,
    flows: &mut BTreeMap<String, FlowState>,
    ja4_set: &mut BTreeSet<String>,
    h2_set: &mut BTreeSet<String>,
    host_set: &mut BTreeSet<String>,
) {
    // Support Ethernet (1), Raw IP (101/12), Linux SLL (113, 16-byte hdr), Linux SLL2 (276, 20-byte hdr)
    let parsed = match linktype {
        113 if frame.len() > 16 => SlicedPacket::from_ip(&frame[16..]),
        276 if frame.len() > 20 => SlicedPacket::from_ip(&frame[20..]),
        101 | 12 => SlicedPacket::from_ip(frame),
        _ => SlicedPacket::from_ethernet(frame).or_else(|_| SlicedPacket::from_ip(frame)),
    };
    let Ok(pkt) = parsed else {
        return;
    };

    let (src_ip, dst_ip, ttl) = match &pkt.net {
        Some(NetSlice::Ipv4(v4)) => {
            let h = v4.header();
            let s = h.source();
            let d = h.destination();
            (
                format!("{}.{}.{}.{}", s[0], s[1], s[2], s[3]),
                format!("{}.{}.{}.{}", d[0], d[1], d[2], d[3]),
                h.ttl(),
            )
        }
        Some(NetSlice::Ipv6(v6)) => {
            let h = v6.header();
            (
                format!("{:?}", h.source_addr()),
                format!("{:?}", h.destination_addr()),
                h.hop_limit(),
            )
        }
        _ => return,
    };

    if let Some(TransportSlice::Tcp(tcp)) = &pkt.transport {
        let flow_key = format!(
            "{}:{}->{}:{}",
            src_ip,
            tcp.source_port(),
            dst_ip,
            tcp.destination_port()
        );
        let entry = flows.entry(flow_key.clone()).or_default();

        if tcp.syn() && !tcp.ack() {
            let tuple = parse_rfc793_tcp_syn(&flow_key, tcp.window_size(), tcp.options(), ttl);
            entry.syn = Some(tuple.clone());
            tcp_syns.push(tuple);
        }

        let payload = tcp.payload();
        if !payload.is_empty() {
            if let Some((ja4, sni)) = compute_bsd_ja4_from_tls(payload, false) {
                ja4_set.insert(ja4.clone());
                entry.ja4s.insert(ja4);
                if let Some(host) = sni {
                    host_set.insert(host);
                }
            }
            if let Some(h2) = compute_akamai_h2(payload) {
                h2_set.insert(h2);
            }
            if let Ok(s) = std::str::from_utf8(payload) {
                if s.starts_with("GET ") || s.starts_with("POST ") || s.starts_with("HEAD ") {
                    for line in s.lines() {
                        if let Some(rest) = line
                            .strip_prefix("User-Agent:")
                            .or_else(|| line.strip_prefix("user-agent:"))
                        {
                            entry.user_agents.push(rest.trim().to_string());
                        }
                        if let Some(rest) = line
                            .strip_prefix("Host:")
                            .or_else(|| line.strip_prefix("host:"))
                        {
                            host_set.insert(rest.trim().to_string());
                        }
                    }
                }
            }
        }
    }
}

/// Clean-room RFC 793 TCP SYN tuple parser (`win_opts_mss_wscale`).
pub fn parse_rfc793_tcp_syn(flow_key: &str, window: u16, options: &[u8], ttl: u8) -> TcpSynTuple {
    let mut opt_codes = Vec::new();
    let mut mss: Option<u16> = None;
    let mut wscale: Option<u8> = None;

    let mut i = 0usize;
    while i < options.len() {
        let kind = options[i];
        match kind {
            0 => {
                opt_codes.push("E");
                break;
            }
            1 => {
                opt_codes.push("N");
                i += 1;
            }
            2 => {
                opt_codes.push("M");
                if i + 4 <= options.len() && options[i + 1] == 4 {
                    mss = Some(u16::from_be_bytes([options[i + 2], options[i + 3]]));
                    i += 4;
                } else {
                    break;
                }
            }
            3 => {
                opt_codes.push("W");
                if i + 3 <= options.len() && options[i + 1] == 3 {
                    wscale = Some(options[i + 2]);
                    i += 3;
                } else {
                    break;
                }
            }
            4 => {
                opt_codes.push("S");
                if i + 2 <= options.len() && options[i + 1] == 2 {
                    i += 2;
                } else {
                    break;
                }
            }
            8 => {
                opt_codes.push("T");
                if i + 10 <= options.len() && options[i + 1] == 10 {
                    i += 10;
                } else {
                    break;
                }
            }
            _ => {
                if i + 1 >= options.len() {
                    break;
                }
                let len = options[i + 1] as usize;
                if len < 2 || i + len > options.len() {
                    break;
                }
                i += len;
            }
        }
    }

    let options_order = opt_codes.join(",");
    let mss_str = mss.map(|v| v.to_string()).unwrap_or_else(|| "0".to_string());
    let ws_str = wscale.map(|v| v.to_string()).unwrap_or_else(|| "0".to_string());
    let tuple = format!("{window}_{options_order}_{mss_str}_{ws_str}");

    let inferred_os = if (ttl > 0 && ttl <= 64)
        && (window == 64240 || window == 29200 || options_order.starts_with("M,S,T,N,W"))
    {
        "Linux".to_string()
    } else if ttl > 64 && ttl <= 128 && (window == 64240 || window == 65535 || window == 8192) {
        "Windows".to_string()
    } else if (ttl > 0 && ttl <= 64) && window == 65535 && options_order.starts_with("M,N,W") {
        "macOS/BSD".to_string()
    } else if ttl > 0 && ttl <= 64 {
        "Linux".to_string()
    } else {
        "Unknown".to_string()
    };

    TcpSynTuple {
        flow_key: flow_key.to_string(),
        tuple,
        window,
        options_order,
        mss,
        wscale,
        ttl,
        inferred_os,
    }
}

/// BSD 3-Clause JA4 TLS ClientHello fingerprint generator.
pub fn compute_bsd_ja4_from_tls(payload: &[u8], is_quic: bool) -> Option<(String, Option<String>)> {
    if payload.len() < 44 || payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if 5 + rec_len > payload.len() || payload[5] != 0x01 {
        return None;
    }

    let mut off = 9usize;
    let legacy_ver = u16::from_be_bytes([payload[off], payload[off + 1]]);
    off += 2 + 32;
    if off >= payload.len() {
        return None;
    }
    let sid_len = payload[off] as usize;
    off += 1 + sid_len;
    if off + 2 > payload.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    off += 2;
    if off + cs_len > payload.len() {
        return None;
    }

    let mut ciphers: Vec<u16> = Vec::new();
    for chunk in payload[off..off + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_tls_grease(cs) {
            ciphers.push(cs);
        }
    }
    off += cs_len;
    if off >= payload.len() {
        return None;
    }
    let comp_len = payload[off] as usize;
    off += 1 + comp_len;

    let mut exts: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut sni_host: Option<String> = None;
    let mut alpn_first: Option<String> = None;
    let mut max_supported_ver: u16 = legacy_ver;

    if off + 2 <= payload.len() {
        let ext_total = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
        off += 2;
        let ext_end = (off + ext_total).min(payload.len());
        while off + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([payload[off], payload[off + 1]]);
            let ext_len = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
            off += 4;
            if off + ext_len > ext_end {
                break;
            }
            let edata = &payload[off..off + ext_len];
            if !is_tls_grease(ext_type) {
                exts.push(ext_type);
            }
            match ext_type {
                0x0000 => {
                    if edata.len() >= 5 && edata[2] == 0x00 {
                        let name_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if 5 + name_len <= edata.len() {
                            if let Ok(h) = std::str::from_utf8(&edata[5..5 + name_len]) {
                                sni_host = Some(h.to_string());
                            }
                        }
                    }
                }
                0x000d => {
                    if edata.len() >= 2 {
                        let slen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        for ch in edata[2..(2 + slen).min(edata.len())].chunks_exact(2) {
                            sig_algs.push(u16::from_be_bytes([ch[0], ch[1]]));
                        }
                    }
                }
                0x0010 => {
                    if edata.len() >= 3 {
                        let plen = edata[2] as usize;
                        if 3 + plen <= edata.len() {
                            if let Ok(p) = std::str::from_utf8(&edata[3..3 + plen]) {
                                alpn_first = Some(p.to_string());
                            }
                        }
                    }
                }
                0x002b => {
                    if !edata.is_empty() {
                        let vlen = edata[0] as usize;
                        for ch in edata[1..(1 + vlen).min(edata.len())].chunks_exact(2) {
                            let v = u16::from_be_bytes([ch[0], ch[1]]);
                            if !is_tls_grease(v) && v > max_supported_ver {
                                max_supported_ver = v;
                            }
                        }
                    }
                }
                _ => {}
            }
            off += ext_len;
        }
    }

    let proto = if is_quic { 'q' } else { 't' };
    let ver_str = match max_supported_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let sni_flag = if sni_host.is_some() { 'd' } else { 'i' };
    let cipher_cnt = ciphers.len().min(99);
    let ext_cnt = exts.len().min(99);
    let alpn_code = match &alpn_first {
        Some(a) if a.len() >= 2 => {
            let b = a.as_bytes();
            format!("{}{}", b[0] as char, b[b.len() - 1] as char)
        }
        Some(a) if a.len() == 1 => format!("{}{}", a, a),
        _ => "00".to_string(),
    };

    let mut sorted_ciphers = ciphers;
    sorted_ciphers.sort_unstable();
    let ja4_b = if sorted_ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        let joined = sorted_ciphers
            .iter()
            .map(|c| format!("{:04x}", c))
            .collect::<Vec<_>>()
            .join(",");
        sha256_hex(joined.as_bytes())[..12].to_string()
    };

    let mut filtered_exts: Vec<u16> = exts
        .into_iter()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    filtered_exts.sort_unstable();
    let ja4_c = if filtered_exts.is_empty() && sig_algs.is_empty() {
        "000000000000".to_string()
    } else {
        let ext_str = filtered_exts
            .iter()
            .map(|e| format!("{:04x}", e))
            .collect::<Vec<_>>()
            .join(",");
        let full = if sig_algs.is_empty() {
            ext_str
        } else {
            let sig_str = sig_algs
                .iter()
                .map(|s| format!("{:04x}", s))
                .collect::<Vec<_>>()
                .join(",");
            format!("{ext_str}_{sig_str}")
        };
        sha256_hex(full.as_bytes())[..12].to_string()
    };

    let ja4 = format!("{proto}{ver_str}{sni_flag}{cipher_cnt:02}{ext_cnt:02}{alpn_code}_{ja4_b}_{ja4_c}");
    Some((ja4, sni_host))
}

fn is_tls_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff))
}

/// Public-domain Akamai HTTP/2 fingerprint (`S|WU|P|PS`).
pub fn compute_akamai_h2(payload: &[u8]) -> Option<String> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if !payload.starts_with(H2_PREFACE) {
        return None;
    }
    let mut off = H2_PREFACE.len();
    let mut settings_parts = Vec::new();
    let mut window_update: u32 = 0;
    let mut priority_parts = Vec::new();
    let mut pseudo_order = String::from("m,a,s,p");

    while off + 9 <= payload.len() {
        let len = ((payload[off] as usize) << 16)
            | ((payload[off + 1] as usize) << 8)
            | (payload[off + 2] as usize);
        let ftype = payload[off + 3];
        let stream_id = u32::from_be_bytes([
            payload[off + 5] & 0x7f,
            payload[off + 6],
            payload[off + 7],
            payload[off + 8],
        ]);
        off += 9;
        if off + len > payload.len() {
            break;
        }
        let body = &payload[off..off + len];
        match ftype {
            0x04 => {
                for ch in body.chunks_exact(6) {
                    let id = u16::from_be_bytes([ch[0], ch[1]]);
                    let val = u32::from_be_bytes([ch[2], ch[3], ch[4], ch[5]]);
                    settings_parts.push(format!("{id}:{val}"));
                }
            }
            0x08 if body.len() >= 4 => {
                window_update = u32::from_be_bytes([body[0] & 0x7f, body[1], body[2], body[3]]);
            }
            0x02 if body.len() >= 5 => {
                let excl = (body[0] >> 7) & 1;
                let dep = u32::from_be_bytes([body[0] & 0x7f, body[1], body[2], body[3]]);
                let weight = (body[4] as u16) + 1;
                priority_parts.push(format!("{stream_id}:{excl}:{dep}:{weight}"));
            }
            0x01 if !body.is_empty() => {
                let mut ps = Vec::new();
                for &b in body.iter().take(16) {
                    if b == 0x82 || b == 0x83 {
                        ps.push("m");
                    } else if b == 0x84 || b == 0x85 {
                        ps.push("p");
                    } else if b == 0x86 || b == 0x87 {
                        ps.push("s");
                    } else if b == 0x41 || b == 0x01 {
                        ps.push("a");
                    }
                }
                if ps.len() >= 2 {
                    pseudo_order = ps.join(",");
                }
            }
            _ => {}
        }
        off += len;
    }

    let s_str = settings_parts.join(",");
    let wu_str = if window_update > 0 {
        window_update.to_string()
    } else {
        "00".to_string()
    };
    let p_str = if priority_parts.is_empty() {
        "0".to_string()
    } else {
        priority_parts.join(",")
    };
    Some(format!("{s_str}|{wu_str}|{p_str}|{pseudo_order}"))
}

fn inspect_har_json(
    data: &[u8],
    count: &mut usize,
    hosts: &mut BTreeSet<String>,
    h2_set: &mut BTreeSet<String>,
    ja4_set: &mut BTreeSet<String>,
) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let Some(entries) = val
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
    else {
        return;
    };
    for entry in entries {
        *count += 1;
        if let Some(req) = entry.get("request") {
            if let Some(url) = req.get("url").and_then(|u| u.as_str()) {
                if let Some(host) = extract_host_from_url(url) {
                    hosts.insert(host);
                }
            }
            if let Some(headers) = req.get("headers").and_then(|h| h.as_array()) {
                for h in headers {
                    let name = h.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let value = h.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    if name.eq_ignore_ascii_case("x-ja4") && !value.is_empty() {
                        ja4_set.insert(value.to_string());
                    } else if name.eq_ignore_ascii_case("x-akamai-h2") && !value.is_empty() {
                        h2_set.insert(value.to_string());
                    }
                }
            }
        }
    }
}

fn extract_host_from_url(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host_port = after_scheme.split('/').next()?;
    let host = host_port.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}
