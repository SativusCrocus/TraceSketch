use crate::schema::{round3, CustomLineageRecord, KinshipMatch, KinshipReport};
use std::collections::BTreeSet;

/// Pearson 256-byte permutation table (standard TLSH v1).
const V_TABLE: [u8; 256] = [
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163, 14, 197, 213, 181, 161,
    85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200, 110, 177, 104, 103, 141, 253, 255, 50, 77,
    101, 81, 18, 45, 96, 31, 222, 25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227,
    149, 235, 97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248, 174, 169,
    211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243, 132, 56, 148, 75, 128, 133,
    158, 100, 130, 126, 91, 13, 153, 246, 216, 219, 119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92,
    32, 136, 114, 52, 10, 138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131, 125, 173, 15, 238, 79,
    95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123, 118, 73, 2, 157, 46, 116, 9, 145, 134, 228,
    207, 212, 202, 215, 69, 229, 27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39,
    203, 233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76, 140, 36, 210,
    172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120, 51, 65, 28, 144, 254, 221, 93, 189,
    194, 139, 112, 43, 71, 109, 184, 209,
];

#[inline]
fn b_mapping(salt: u8, i: u8, j: u8, k: u8) -> u8 {
    let mut h = V_TABLE[salt as usize];
    h = V_TABLE[(h ^ i) as usize];
    h = V_TABLE[(h ^ j) as usize];
    V_TABLE[(h ^ k) as usize]
}

/// Compute a deterministic 72-character TLSH (`T1` + 70 hex chars) locality-sensitive hash.
pub fn compute_tlsh72(data: &[u8]) -> String {
    let mut owned = Vec::new();
    let buf: &[u8] = if data.len() < 64 {
        owned.extend_from_slice(data);
        while owned.len() < 64 {
            let next = (owned.len() as u8).wrapping_mul(31).wrapping_add(0x5a);
            owned.push(next);
        }
        &owned
    } else {
        data
    };

    let mut buckets = [0u32; 128];
    let mut checksum: u8 = 0;

    for w in buf.windows(5) {
        let (b0, b1, b2, b3, b4) = (w[0], w[1], w[2], w[3], w[4]);
        checksum = b_mapping(0, b0, b1, checksum);
        buckets[(b_mapping(2, b0, b1, b2) & 0x7f) as usize] += 1;
        buckets[(b_mapping(3, b0, b1, b3) & 0x7f) as usize] += 1;
        buckets[(b_mapping(5, b0, b2, b3) & 0x7f) as usize] += 1;
        buckets[(b_mapping(7, b0, b2, b4) & 0x7f) as usize] += 1;
        buckets[(b_mapping(11, b0, b1, b4) & 0x7f) as usize] += 1;
        buckets[(b_mapping(13, b0, b3, b4) & 0x7f) as usize] += 1;
    }

    let mut sorted = buckets;
    sorted.sort_unstable();
    let q1 = sorted[31];
    let q2 = sorted[63];
    let q3 = sorted[95].max(1);

    let lvalue = (((buf.len() as f64).ln() / 1.5_f64.ln()).floor() as u32 & 0xff) as u8;
    let q1_ratio = (((q1.saturating_mul(100)) / q3) % 16) as u8;
    let q2_ratio = (((q2.saturating_mul(100)) / q3) % 16) as u8;
    let q_byte = (q2_ratio << 4) | q1_ratio;

    let mut body = [0u8; 32];
    for i in 0..32 {
        let mut byte = 0u8;
        for j in 0..4 {
            let k = buckets[4 * i + j];
            let code = if k <= q1 {
                0
            } else if k <= q2 {
                1
            } else if k <= q3 {
                2
            } else {
                3
            };
            byte |= code << (2 * j);
        }
        body[31 - i] = byte;
    }

    let mut out = String::with_capacity(72);
    out.push_str("T1");
    use std::fmt::Write;
    let _ = write!(&mut out, "{:02X}{:02X}{:02X}", checksum, lvalue, q_byte);
    for b in body {
        let _ = write!(&mut out, "{:02X}", b);
    }
    out
}

/// Compute TLSH distance between two 72-character `T1...` digests (0 = identical).
pub fn tlsh_distance(a: &str, b: &str) -> u32 {
    if a.len() != 72 || b.len() != 72 || !a.starts_with("T1") || !b.starts_with("T1") {
        return 300;
    }
    let ab = hex_decode_35(&a[2..]);
    let bb = hex_decode_35(&b[2..]);
    let (Some(ab), Some(bb)) = (ab, bb) else {
        return 300;
    };

    let mut diff: u32 = 0;
    if ab[0] != bb[0] {
        diff += 1;
    }
    let ldiff = mod_diff(ab[1], bb[1], 256);
    if ldiff == 1 {
        diff += 1;
    } else if ldiff > 1 {
        diff += ldiff * 12;
    }
    let q1_diff = mod_diff(ab[2] & 0x0f, bb[2] & 0x0f, 16);
    let q2_diff = mod_diff(ab[2] >> 4, bb[2] >> 4, 16);
    diff += if q1_diff <= 1 { q1_diff } else { (q1_diff - 1) * 12 };
    diff += if q2_diff <= 1 { q2_diff } else { (q2_diff - 1) * 12 };

    for i in 3..35 {
        let mut x = ab[i];
        let mut y = bb[i];
        for _ in 0..4 {
            let d = (x & 3).abs_diff(y & 3) as u32;
            diff += if d == 3 { 6 } else { d };
            x >>= 2;
            y >>= 2;
        }
    }
    diff
}

fn mod_diff(x: u8, y: u8, r: u32) -> u32 {
    let dl = (x as u32).abs_diff(y as u32);
    let dr = r.saturating_sub(dl);
    dl.min(dr)
}

fn hex_decode_35(hex: &str) -> Option<[u8; 35]> {
    if hex.len() != 70 {
        return None;
    }
    let mut out = [0u8; 35];
    let bytes = hex.as_bytes();
    for i in 0..35 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn compute_simhash64(features: &[String]) -> u64 {
    if features.is_empty() {
        return 0;
    }
    let mut acc = [0i32; 64];
    for feat in features {
        let h = fnv1a_64(feat.as_bytes());
        for bit in 0..64 {
            if ((h >> bit) & 1) == 1 {
                acc[bit] += 1;
            } else {
                acc[bit] -= 1;
            }
        }
    }
    let mut out = 0u64;
    for (bit, &val) in acc.iter().enumerate() {
        if val > 0 {
            out |= 1u64 << bit;
        }
    }
    out
}

pub fn simhash_similarity(a: u64, b: u64) -> f64 {
    let hamming = (a ^ b).count_ones();
    1.0 - (hamming as f64 / 64.0)
}

pub fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub const LINEAGE_SQLITE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS lineage_records (
    lineage_id TEXT PRIMARY KEY,
    family TEXT NOT NULL,
    tlsh72 TEXT NOT NULL,
    simhash64 TEXT NOT NULL,
    imports_json TEXT NOT NULL,
    toolchain_json TEXT NOT NULL
);
"#;

#[derive(Debug, Clone)]
pub struct LineageRecord {
    pub lineage_id: String,
    pub family: String,
    pub tlsh: String,
    pub simhash64: u64,
    pub imports: BTreeSet<String>,
    pub toolchain_traits: BTreeSet<String>,
}

#[derive(Debug)]
struct VpNode {
    record: LineageRecord,
    radius: u32,
    inside: Option<Box<VpNode>>,
    outside: Option<Box<VpNode>>,
}

pub struct VpTreeIndex {
    root: Option<Box<VpNode>>,
    count: usize,
}

impl VpTreeIndex {
    pub fn build(mut records: Vec<LineageRecord>) -> Self {
        let count = records.len();
        let root = Self::build_node(&mut records);
        Self { root, count }
    }

    fn build_node(records: &mut [LineageRecord]) -> Option<Box<VpNode>> {
        if records.is_empty() {
            return None;
        }
        let vp = records[0].clone();
        if records.len() == 1 {
            return Some(Box::new(VpNode {
                record: vp,
                radius: 0,
                inside: None,
                outside: None,
            }));
        }
        let rest = &mut records[1..];
        rest.sort_by_key(|r| tlsh_distance(&vp.tlsh, &r.tlsh));
        let mid = rest.len() / 2;
        let radius = tlsh_distance(&vp.tlsh, &rest[mid].tlsh);
        let (left, right) = rest.split_at_mut(mid);
        Some(Box::new(VpNode {
            record: vp,
            radius,
            inside: Self::build_node(left),
            outside: Self::build_node(right),
        }))
    }

    pub fn search_within_radius(&self, query_tlsh: &str, max_dist: u32) -> Vec<&LineageRecord> {
        let mut out = Vec::with_capacity(self.count);
        Self::search_node(&self.root, query_tlsh, max_dist, &mut out);
        out
    }

    fn search_node<'a>(
        node: &'a Option<Box<VpNode>>,
        query_tlsh: &str,
        max_dist: u32,
        out: &mut Vec<&'a LineageRecord>,
    ) {
        let Some(n) = node else {
            return;
        };
        let d = tlsh_distance(query_tlsh, &n.record.tlsh);
        if d <= max_dist {
            out.push(&n.record);
        }
        if d <= n.radius.saturating_add(max_dist) {
            Self::search_node(&n.inside, query_tlsh, max_dist, out);
        }
        if d.saturating_add(max_dist) >= n.radius {
            Self::search_node(&n.outside, query_tlsh, max_dist, out);
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

pub fn build_lineage_index(custom: &[CustomLineageRecord]) -> VpTreeIndex {
    let mk = |id: &str, fam: &str, seed: &[u8], imps: &[&str], traits: &[&str]| -> LineageRecord {
        let imports: BTreeSet<String> = imps.iter().map(|s| s.to_string()).collect();
        let toolchain_traits: BTreeSet<String> = traits.iter().map(|s| s.to_string()).collect();
        let mut feats: Vec<String> = imports.iter().cloned().collect();
        feats.extend(toolchain_traits.iter().cloned());
        LineageRecord {
            lineage_id: id.to_string(),
            family: fam.to_string(),
            tlsh: compute_tlsh72(seed),
            simhash64: compute_simhash64(&feats),
            imports,
            toolchain_traits,
        }
    };

    let mut records = vec![
        mk(
            "LIN-2026-GOUPX-01",
            "Go-UPX-Beacon-Implant",
            b"UPX!ELFgo1.23.4main.beaconLoopmain.exfilSnapshotnet/httpcrypto/tlsruntime.main",
            &[
                "go:main",
                "go:net/http",
                "go:crypto/tls",
                "go:os/exec",
                "go:runtime",
            ],
            &["toolchain:go:go1.23.4", "packer:UPX", "format:ELF"],
        ),
        mk(
            "LIN-2026-GLASSWORM-01",
            "Glassworm-NPM-Loader",
            b"package.jsonpostinstallchild_processcodePointAt0xFE000xE0100evalFunctionglassworm",
            &[
                "call:eval",
                "member:execSync",
                "member:codePointAt",
                "literal:child_process",
                "hook:postinstall",
                "glassworm:variation_selectors",
            ],
            &["ecosystem:npm/js", "glassworm:unicode_stego"],
        ),
        mk(
            "LIN-2026-PYI-STEAL-01",
            "PyInstaller-CredStealer",
            b"MEI\x0c\x0b\x0a\x0b\x0ePYZ\x00sqlite3keyringurllibsubprocessbase64execstealer",
            &["sqlite3", "keyring", "urllib", "subprocess", "base64"],
            &["packer:PyInstaller-CArchive", "ecosystem:pypi/python"],
        ),
        mk(
            "LIN-2026-UTLS-C2-01",
            "uTLS-Impersonated-C2",
            b"t13d1516h2_64240_M,S,T,N,W_1460_7_Linux_Windows_Chrome_uTLS_curl_cffi",
            &[
                "net:impersonation_mismatch",
                "net:tcp_os:Linux",
                "net:ja4:tls13_h2",
            ],
            &["capture:PCAP", "net:l4_l7_mismatch"],
        ),
        mk(
            "LIN-2026-RUST-DROP-01",
            "Rust-Cargo-Dropper",
            b".cargo/registry/src/reqwest-0.12.9tokio-1.42.0-Cmetadata=dropper_v2",
            &["crate:reqwest-0.12.9", "crate:tokio-1.42.0", "crate:aes-gcm-0.10.3"],
            &["toolchain:rust", "format:ELF"],
        ),
        mk(
            "LIN-2026-PE-MSVC-BASE",
            "Benign-MSVC-Utility",
            b"MZPE\x00\x00DanSRichkernel32.dll!ExitProcessmsvcrt.dll!printf",
            &["kernel32.dll!ExitProcess", "msvcrt.dll!printf"],
            &["format:PE"],
        ),
    ];

    for c in custom {
        let imports: BTreeSet<String> = c.imports.iter().cloned().collect();
        let toolchain_traits: BTreeSet<String> = c.toolchain_traits.iter().cloned().collect();
        let mut feats: Vec<String> = imports.iter().cloned().collect();
        feats.extend(toolchain_traits.iter().cloned());
        let parsed_sh = c
            .simhash64
            .as_deref()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or_else(|| compute_simhash64(&feats));
        records.push(LineageRecord {
            lineage_id: c.lineage_id.clone(),
            family: c.family.clone(),
            tlsh: c.tlsh.clone(),
            simhash64: parsed_sh,
            imports,
            toolchain_traits,
        });
    }

    VpTreeIndex::build(records)
}

/// Score an artifact against the VP-Tree lineage index (embedded + optional custom Pro/Team records).
pub fn score_kinship(
    bytes: &[u8],
    imports: &BTreeSet<String>,
    toolchain_traits: &BTreeSet<String>,
    custom_records: &[CustomLineageRecord],
) -> KinshipReport {
    let tlsh = compute_tlsh72(bytes);
    let mut feats: Vec<String> = imports.iter().cloned().collect();
    feats.extend(toolchain_traits.iter().cloned());
    let simhash64 = compute_simhash64(&feats);

    let index = build_lineage_index(custom_records);
    let mut matches = Vec::new();

    for rec in index.search_within_radius(&tlsh, u32::MAX / 2) {
        let dist = tlsh_distance(&tlsh, &rec.tlsh);
        let tlsh_sim = (1.0 - (dist as f64 / 300.0)).clamp(0.0, 1.0);
        let sh_sim = if feats.is_empty() {
            0.0
        } else {
            simhash_similarity(simhash64, rec.simhash64)
        };
        let jac_sim = jaccard_similarity(imports, &rec.imports);
        let tc_sim = jaccard_similarity(toolchain_traits, &rec.toolchain_traits);

        let composite_k =
            ((0.25 * tlsh_sim + 0.25 * sh_sim + 0.30 * jac_sim + 0.20 * tc_sim) * 100.0)
                .clamp(0.0, 100.0);

        let mut matched_features: Vec<String> = imports
            .intersection(&rec.imports)
            .chain(toolchain_traits.intersection(&rec.toolchain_traits))
            .cloned()
            .take(12)
            .collect();
        matched_features.sort();

        matches.push(KinshipMatch {
            family: rec.family.clone(),
            lineage_id: rec.lineage_id.clone(),
            composite_k: round3(composite_k),
            tlsh_similarity: round3(tlsh_sim),
            simhash_similarity: round3(sh_sim),
            jaccard_similarity: round3(jac_sim),
            toolchain_similarity: round3(tc_sim),
            tlsh_distance: dist,
            matched_features,
        });
    }

    matches.sort_by(|a, b| {
        b.composite_k
            .partial_cmp(&a.composite_k)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.lineage_id.cmp(&b.lineage_id))
    });
    matches.truncate(3);

    let top_k = matches.first().map(|m| m.composite_k).unwrap_or(0.0);
    let attributed_family = matches
        .first()
        .filter(|m| m.composite_k >= 35.0)
        .map(|m| m.family.clone());

    KinshipReport {
        tlsh,
        simhash64: format!("0x{:016x}", simhash64),
        composite_k: top_k,
        attributed_family,
        top_matches: matches,
        index_records_searched: index.len(),
    }
}
