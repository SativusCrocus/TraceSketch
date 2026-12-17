use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: &str = "tracesketch.v1";

/// Bintropy-calibrated Shannon entropy thresholds (256-byte blocks).
pub const BINTROPY_MEAN_THRESHOLD: f64 = 6.677;
pub const BINTROPY_MAX_BLOCK_THRESHOLD: f64 = 7.199;

/// Fail-closed visibility guard threshold.
pub const FAIL_CLOSED_COVERAGE_THRESHOLD: f64 = 0.40;

/// Hard memory-safety caps for untrusted inputs inside 32-bit WASM linear memory.
pub const MAX_UNPACKED_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
pub const MAX_ARCHIVE_FILES: usize = 256;
pub const MAX_ARCHIVE_FILE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB per entry

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalyzeOptions {
    /// Optional artifact filename (sanitized before inclusion in report/SVG).
    #[serde(default)]
    pub filename: Option<String>,
    /// Optional external JA4+ indicator feed (imported only; TraceSketch NEVER generates FoxIO JA4+ natively).
    #[serde(default)]
    pub external_ja4_plus_feed: Vec<ExternalJa4PlusIndicator>,
    /// Optional custom lineage records (Pro/Team private VP-Tree snapshots) merged with embedded baseline.
    #[serde(default)]
    pub custom_lineage_records: Vec<CustomLineageRecord>,
    /// Whether to strip PII (usernames, emails, private paths) from report & SVG (default true).
    #[serde(default = "default_true")]
    pub sanitize_pii: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalJa4PlusIndicator {
    pub indicator_type: String,
    pub fingerprint: String,
    pub label: String,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomLineageRecord {
    pub lineage_id: String,
    pub family: String,
    pub tlsh: String,
    #[serde(default)]
    pub simhash64: Option<String>,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub toolchain_traits: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArtifactKind {
    Pe,
    Elf,
    MachO,
    NpmPackage,
    PyPiPackage,
    CargoCrate,
    JavaScript,
    Python,
    Pcap,
    PcapNg,
    Har,
    UnknownBinary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictTier {
    NotAnalysed,
    OpaquePacked,
    HighRisk,
    Suspicious,
    BenignBaseline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSketchBundle {
    pub report: TraceSketchReport,
    pub card_svg: String,
    pub card_svg_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSketchReport {
    pub schema_version: String,
    pub artifact_name: String,
    pub artifact_sha256: String,
    pub artifact_size_bytes: usize,
    pub artifact_kind: ArtifactKind,
    pub verdict_tier: VerdictTier,
    pub analysis_coverage_ratio: f64,
    pub attribution_suppressed: bool,
    pub fail_closed_reason: Option<String>,
    pub risk_signals: Vec<String>,
    pub entropy_unpack: EntropyUnpackReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_dna: Option<BinaryDnaReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_dna: Option<PackageDnaReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_dna: Option<NetworkDnaReport>,
    pub kinship: KinshipReport,
    pub card_svg_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EntropyUnpackReport {
    pub mean_entropy: f64,
    pub max_block_256b: f64,
    pub bintropy_flagged: bool,
    pub section_max_entropy: BTreeMap<String, f64>,
    pub block_sparkline: Vec<f64>,
    pub packer_detected: Option<String>,
    pub upx_method: Option<String>,
    pub upx_header_repaired: bool,
    pub unpacked_in_memory: bool,
    pub unpacked_size_bytes: Option<usize>,
    pub pyinstaller_carchive_detected: bool,
    pub pyinstaller_trailer_fallback: bool,
    pub carved_pyc_modules: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeRichItem {
    pub prod_id: u16,
    pub build_number: u16,
    pub count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeRichHeader {
    pub xor_key: String,
    pub checksum_valid: bool,
    pub rich_hash_sha256: String,
    pub proditems: Vec<PeRichItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BinaryHardening {
    pub pie_or_aslr: Option<bool>,
    pub nx_or_dep: Option<bool>,
    pub cfg_or_relro: Option<String>,
    pub code_signed: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BinaryDnaReport {
    pub format: String,
    pub architecture: String,
    pub section_count: usize,
    pub import_table_sha256: Option<String>,
    pub imports: Vec<String>,
    pub hardening: BinaryHardening,
    pub pe_timestamp: Option<u32>,
    pub pe_pdb_path: Option<String>,
    pub pe_rich_header: Option<PeRichHeader>,
    pub elf_build_id: Option<String>,
    pub elf_comment: Option<String>,
    pub elf_interpreter: Option<String>,
    pub macho_uuid: Option<String>,
    pub macho_build_version: Option<String>,
    pub go_pclntab_detected: bool,
    pub go_version_hint: Option<String>,
    pub go_recovered_packages: Vec<String>,
    pub go_recovered_functions: Vec<String>,
    pub rust_detected: bool,
    pub rust_crate_leaks: Vec<String>,
    pub rust_metadata_hashes: Vec<String>,
    pub extracted_iocs: Vec<String>,
    pub toolchain_traits: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GlasswormFinding {
    pub variation_selector_count: usize,
    pub supplementary_selector_count: usize,
    pub bidi_override_count: usize,
    pub zero_width_count: usize,
    pub first_offset: Option<usize>,
    pub hidden_payload_hint_bytes: usize,
    pub decoded_payload_preview: Option<String>,
    pub affected_files: Vec<String>,
    pub flagged: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackageDnaReport {
    pub ecosystem: String,
    pub package_name: Option<String>,
    pub files_inspected: usize,
    pub js_cfg_topology_hashes: BTreeMap<String, String>,
    pub js_ast_sinks: Vec<String>,
    pub python_ast_imports: Vec<String>,
    pub python_ast_sinks: Vec<String>,
    pub python_bytecode_modules: Vec<String>,
    pub python_bytecode_versions: Vec<String>,
    pub lifecycle_hooks: BTreeMap<String, String>,
    pub suspicious_hooks: Vec<String>,
    pub dependencies: Vec<String>,
    pub glassworm: GlasswormFinding,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TcpSynTuple {
    pub flow_key: String,
    pub tuple: String,
    pub window: u16,
    pub options_order: String,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub ttl: u8,
    pub inferred_os: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImpersonationMismatch {
    pub flow_key: String,
    pub tcp_syn_os: String,
    pub claimed_l7_stack: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkDnaReport {
    pub capture_format: String,
    pub packets_or_entries_parsed: usize,
    pub unique_flows: usize,
    pub ja4_fingerprints: Vec<String>,
    pub akamai_h2_fingerprints: Vec<String>,
    pub tcp_syn_tuples: Vec<TcpSynTuple>,
    pub impersonation_mismatches: Vec<ImpersonationMismatch>,
    pub external_ja4_plus_matches: Vec<String>,
    pub observed_hosts: Vec<String>,
    pub license_boundary_note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KinshipMatch {
    pub family: String,
    pub lineage_id: String,
    pub composite_k: f64,
    pub tlsh_similarity: f64,
    pub simhash_similarity: f64,
    pub jaccard_similarity: f64,
    pub toolchain_similarity: f64,
    pub tlsh_distance: u32,
    pub matched_features: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KinshipReport {
    pub tlsh: String,
    pub simhash64: String,
    pub composite_k: f64,
    pub attributed_family: Option<String>,
    pub top_matches: Vec<KinshipMatch>,
    pub index_records_searched: usize,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Sanitize PII such as local usernames in paths (`/Users/alice/`, `/home/bob/`, `C:\Users\carol\`)
/// and email addresses before embedding in reports or SVG cards.
pub fn sanitize_pii_string(input: &str) -> String {
    let mut s = input.to_string();
    for prefix in ["/Users/", "/home/", "C:\\Users\\", "c:\\users\\"] {
        while let Some(pos) = s.find(prefix) {
            let rest_start = pos + prefix.len();
            let rest = &s[rest_start..];
            let sep_idx = rest
                .find(|c| c == '/' || c == '\\' || c == ' ' || c == '"' || c == '\'')
                .unwrap_or(rest.len());
            let username = &rest[..sep_idx];
            if username.is_empty() || username == "<user>" {
                break;
            }
            let replacement = format!("{prefix}<user>");
            s.replace_range(pos..rest_start + sep_idx, &replacement);
        }
    }
    let tokens: Vec<String> = s
        .split(' ')
        .map(|tok| {
            if let Some(at) = tok.find('@') {
                if at > 0 && tok[at + 1..].contains('.') && !tok.starts_with("http") {
                    return "<redacted-email>".to_string();
                }
            }
            tok.to_string()
        })
        .collect();
    tokens.join(" ")
}

pub fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}
