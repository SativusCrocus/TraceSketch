pub mod binary_dna;
pub mod card_svg;
pub mod entropy_unpack;
pub mod kinship;
pub mod network_dna;
pub mod package_dna;
pub mod schema;

use crate::binary_dna::{analyze_binary_dna, extract_section_slices};
use crate::card_svg::render_phenotype_card_svg;
use crate::entropy_unpack::analyze_entropy_and_unpack;
use crate::kinship::score_kinship;
use crate::network_dna::analyze_network_dna;
use crate::package_dna::{analyze_package_dna, is_gzip, is_zip};
use crate::schema::{
    round3, sanitize_pii_string, sha256_hex, AnalyzeOptions, ArtifactKind, TraceSketchBundle,
    TraceSketchReport, VerdictTier, FAIL_CLOSED_COVERAGE_THRESHOLD, SCHEMA_VERSION,
};
use std::collections::BTreeSet;

/// Primary single-crossing entry point: analyzes raw artifact bytes in memory with zero OS syscalls
/// and returns both the deterministic `tracesketch.v1` report and the `1200x630` SVG card.
pub fn analyze_artifact(bytes: &[u8], opts: &AnalyzeOptions) -> TraceSketchBundle {
    let raw_name = opts
        .filename
        .clone()
        .unwrap_or_else(|| "unnamed_artifact.bin".to_string());
    let artifact_name = if opts.sanitize_pii {
        sanitize_pii_string(&raw_name)
    } else {
        raw_name
    };

    let artifact_sha256 = sha256_hex(bytes);
    let artifact_kind = detect_artifact_kind(bytes, &artifact_name);

    let section_slices = if matches!(
        artifact_kind,
        ArtifactKind::Pe | ArtifactKind::Elf | ArtifactKind::MachO
    ) {
        extract_section_slices(bytes)
    } else {
        Vec::new()
    };

    let unpack_outcome = analyze_entropy_and_unpack(bytes, &section_slices);

    let mut binary_dna_report = None;
    let mut package_dna_report = None;
    let mut network_dna_report = None;

    let mut imports_for_kinship = BTreeSet::new();
    let mut traits_for_kinship = BTreeSet::new();
    let mut risk_signals: Vec<String> = Vec::new();

    if let Some(packer) = &unpack_outcome.report.packer_detected {
        traits_for_kinship.insert(format!("packer:{packer}"));
    }

    match artifact_kind {
        ArtifactKind::Pe | ArtifactKind::Elf | ArtifactKind::MachO | ArtifactKind::UnknownBinary => {
            let analysis_target: &[u8] = unpack_outcome
                .unpacked_payload
                .as_deref()
                .unwrap_or(bytes);
            let mut bin_rep = analyze_binary_dna(analysis_target, opts.sanitize_pii);
            if bin_rep.format == "RAW_BINARY" && artifact_kind != ArtifactKind::UnknownBinary {
                let outer_rep = analyze_binary_dna(bytes, opts.sanitize_pii);
                if outer_rep.format != "RAW_BINARY" {
                    bin_rep.format = outer_rep.format;
                    bin_rep.architecture = outer_rep.architecture;
                    bin_rep.section_count = outer_rep.section_count;
                    bin_rep.hardening = outer_rep.hardening;
                    if bin_rep.elf_build_id.is_none() {
                        bin_rep.elf_build_id = outer_rep.elf_build_id;
                    }
                    if bin_rep.pe_rich_header.is_none() {
                        bin_rep.pe_rich_header = outer_rep.pe_rich_header;
                    }
                    if bin_rep.macho_uuid.is_none() {
                        bin_rep.macho_uuid = outer_rep.macho_uuid;
                    }
                }
            }
            for imp in &bin_rep.imports {
                imports_for_kinship.insert(imp.clone());
            }
            for t in &bin_rep.toolchain_traits {
                traits_for_kinship.insert(t.clone());
            }
            traits_for_kinship.insert(format!("format:{}", bin_rep.format));

            if unpack_outcome.report.upx_header_repaired {
                risk_signals.push("UPX header tampering repaired in-memory".to_string());
            }
            if bin_rep.go_pclntab_detected
                && unpack_outcome.report.packer_detected.as_deref() == Some("UPX")
            {
                risk_signals.push("UPX-packed Go binary (.gopclntab recovered)".to_string());
            }
            if !bin_rep.extracted_iocs.is_empty() {
                risk_signals.push(format!(
                    "Embedded binary IOCs ({} found)",
                    bin_rep.extracted_iocs.len()
                ));
            }
            if !unpack_outcome.carved_pyc_blobs.is_empty() {
                let pkg_rep = analyze_package_dna(
                    &[],
                    ArtifactKind::PyPiPackage,
                    &artifact_name,
                    &unpack_outcome.carved_pyc_blobs,
                );
                for imp in &pkg_rep.python_ast_imports {
                    imports_for_kinship.insert(imp.clone());
                }
                traits_for_kinship.insert("ecosystem:pypi/python".to_string());
                risk_signals.push(format!(
                    "PyInstaller CArchive ({} .pyc modules carved)",
                    unpack_outcome.carved_pyc_blobs.len()
                ));
                package_dna_report = Some(pkg_rep);
            }
            binary_dna_report = Some(bin_rep);
        }
        ArtifactKind::NpmPackage
        | ArtifactKind::PyPiPackage
        | ArtifactKind::CargoCrate
        | ArtifactKind::JavaScript
        | ArtifactKind::Python => {
            let pkg_rep = analyze_package_dna(
                bytes,
                artifact_kind,
                &artifact_name,
                &unpack_outcome.carved_pyc_blobs,
            );
            for s in &pkg_rep.js_ast_sinks {
                imports_for_kinship.insert(s.clone());
            }
            for i in &pkg_rep.python_ast_imports {
                imports_for_kinship.insert(i.clone());
            }
            for d in &pkg_rep.dependencies {
                imports_for_kinship.insert(format!("dep:{d}"));
            }
            for h in pkg_rep.lifecycle_hooks.keys() {
                imports_for_kinship.insert(format!("hook:{h}"));
            }
            traits_for_kinship.insert(format!("ecosystem:{}", pkg_rep.ecosystem));

            if corroborated_unicode(&pkg_rep) {
                imports_for_kinship.insert("glassworm:variation_selectors".to_string());
                traits_for_kinship.insert("glassworm:unicode_stego".to_string());
                risk_signals.push(format!(
                    "Unicode markers with execution indicators ({} VS, {} BiDi)",
                    pkg_rep.glassworm.variation_selector_count
                        + pkg_rep.glassworm.supplementary_selector_count,
                    pkg_rep.glassworm.bidi_override_count
                ));
            }
            if !pkg_rep.suspicious_hooks.is_empty() {
                risk_signals.push(format!(
                    "Suspicious install hook ({})",
                    pkg_rep.suspicious_hooks[0]
                ));
            }
            if !pkg_rep.js_ast_sinks.is_empty() {
                risk_signals.push(format!(
                    "JS AST dangerous sinks: {}",
                    pkg_rep.js_ast_sinks.join(", ")
                ));
            }
            package_dna_report = Some(pkg_rep);
        }
        ArtifactKind::Pcap | ArtifactKind::PcapNg | ArtifactKind::Har => {
            let net_rep =
                analyze_network_dna(bytes, artifact_kind, &opts.external_ja4_plus_feed);
            traits_for_kinship.insert(format!("capture:{}", net_rep.capture_format));
            for syn in &net_rep.tcp_syn_tuples {
                imports_for_kinship.insert(format!("net:tcp_os:{}", syn.inferred_os));
            }
            for ja4 in &net_rep.ja4_fingerprints {
                if ja4.starts_with("t13") && ja4.contains("h2_") {
                    imports_for_kinship.insert("net:ja4:tls13_h2".to_string());
                }
            }
            if !net_rep.impersonation_mismatches.is_empty() {
                imports_for_kinship.insert("net:impersonation_mismatch".to_string());
                traits_for_kinship.insert("net:l4_l7_mismatch".to_string());
                risk_signals.push(format!(
                    "L4/L7 impersonation mismatch ({} flow(s))",
                    net_rep.impersonation_mismatches.len()
                ));
            }
            if !net_rep.external_ja4_plus_matches.is_empty() {
                risk_signals.push(format!(
                    "External JA4+ feed match ({})",
                    net_rep.external_ja4_plus_matches.len()
                ));
            }
            network_dna_report = Some(net_rep);
        }
    }

    let analysis_coverage_ratio = round3(compute_coverage_ratio(
        artifact_kind,
        &unpack_outcome.report,
        binary_dna_report.as_ref(),
        package_dna_report.as_ref(),
        network_dna_report.as_ref(),
    ));

    let unavailable = bytes.is_empty()
        || package_dna_report.as_ref().is_some_and(|p| p.files_inspected == 0 && p.python_bytecode_modules.is_empty())
        || network_dna_report.as_ref().is_some_and(|n| n.packets_or_entries_parsed == 0)
        || binary_dna_report.as_ref().is_some_and(|b| b.format == "RAW_BINARY"
            && unpack_outcome.report.packer_detected.is_none()
            && !unpack_outcome.report.pyinstaller_carchive_detected
            && b.go_recovered_functions.is_empty() && b.rust_crate_leaks.is_empty());
    let analysis_coverage_ratio = if unavailable { 0.0 } else { analysis_coverage_ratio };
    let kinship_bytes = unpack_outcome.unpacked_payload.as_deref().unwrap_or(bytes);
    let mut kinship = score_kinship(
        kinship_bytes,
        &imports_for_kinship,
        &traits_for_kinship,
        &opts.custom_lineage_records,
    );

    let mut attribution_suppressed = false;
    let mut fail_closed_reason = None;
    let verdict_tier = if unavailable {
        let reason = if bytes.is_empty() { "Empty file" } else { "No readable content in a supported format" };
        attribution_suppressed = true;
        fail_closed_reason = Some(reason.to_string());
        kinship = Default::default();
        risk_signals = vec![format!("Not analysed: {reason}")];
        VerdictTier::NotAnalysed
    } else if analysis_coverage_ratio < FAIL_CLOSED_COVERAGE_THRESHOLD {
        attribution_suppressed = true;
        let reason = format!(
            "analysis_coverage_ratio ({:.2}) < {:.2}: opaque/packed payload ({}) — family attribution suppressed",
            analysis_coverage_ratio,
            FAIL_CLOSED_COVERAGE_THRESHOLD,
            unpack_outcome
                .report
                .packer_detected
                .as_deref()
                .unwrap_or("high-entropy protector")
        );
        fail_closed_reason = Some(reason);
        risk_signals.insert(0, "FAIL-CLOSED: OPAQUE_PACKED (coverage < 0.40)".to_string());
        kinship.attributed_family = None;
        kinship.top_matches.clear();
        kinship.composite_k = 0.0;
        VerdictTier::OpaquePacked
    } else {
        classify_verdict_tier(
            &risk_signals,
            &kinship,
            package_dna_report.as_ref(),
            network_dna_report.as_ref(),
        )
    };

    if risk_signals.is_empty() {
        risk_signals.push("No high-risk phenotype anomalies detected".to_string());
    }

    let mut report = TraceSketchReport {
        schema_version: SCHEMA_VERSION.to_string(),
        artifact_name,
        artifact_sha256,
        artifact_size_bytes: bytes.len(),
        artifact_kind,
        verdict_tier,
        analysis_coverage_ratio,
        attribution_suppressed,
        fail_closed_reason,
        risk_signals,
        entropy_unpack: unpack_outcome.report,
        binary_dna: binary_dna_report,
        package_dna: package_dna_report,
        network_dna: network_dna_report,
        kinship,
        card_svg_sha256: String::new(),
    };

    let (card_svg, card_svg_sha256) = render_phenotype_card_svg(&report, opts.sanitize_pii);
    report.card_svg_sha256 = card_svg_sha256.clone();

    TraceSketchBundle {
        report,
        card_svg,
        card_svg_sha256,
    }
}

/// Convert one or more `tracesketch.v1` reports into a SARIF 2.1.0 JSON document for CI/CD gates.
pub fn reports_to_sarif_json(reports: &[TraceSketchReport]) -> String {
    let mut results = Vec::new();
    for rep in reports {
        let (rule_id, level) = match rep.verdict_tier {
            VerdictTier::NotAnalysed => ("TRACESKETCH_NOT_ANALYSED", "warning"),
            VerdictTier::HighRisk => ("TRACESKETCH_HIGH_RISK", "error"),
            VerdictTier::OpaquePacked => ("TRACESKETCH_OPAQUE_PACKED", "warning"),
            VerdictTier::Suspicious => ("TRACESKETCH_SUSPICIOUS", "warning"),
            VerdictTier::BenignBaseline => continue,
        };
        let msg = format!(
            "{} | coverage={:.0}% | K={:.1} | signals: {}",
            rep.verdict_tier_label(),
            rep.analysis_coverage_ratio * 100.0,
            rep.kinship.composite_k,
            rep.risk_signals.join("; ")
        );
        results.push(serde_json::json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": msg },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": rep.artifact_name }
                }
            }],
            "fingerprints": {
                "artifactSha256": rep.artifact_sha256,
                "tlsh72": rep.kinship.tlsh,
                "simhash64": rep.kinship.simhash64
            }
        }));
    }

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TraceSketch",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://tracesketch.dev",
                    "rules": [
                        { "id": "TRACESKETCH_HIGH_RISK", "shortDescription": { "text": "High-risk Digital DNA phenotype or supply-chain steganography detected" } },
                        { "id": "TRACESKETCH_NOT_ANALYSED", "shortDescription": { "text": "No usable analysis" } },
                        { "id": "TRACESKETCH_OPAQUE_PACKED", "shortDescription": { "text": "Fail-closed guard: analysis coverage < 40% (opaque/VM-packed artifact)" } },
                        { "id": "TRACESKETCH_SUSPICIOUS", "shortDescription": { "text": "Suspicious binary, package, or network phenotype markers" } }
                    ]
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

impl TraceSketchReport {
    pub fn verdict_tier_label(&self) -> &'static str {
        match self.verdict_tier {
            VerdictTier::NotAnalysed => "NOT_ANALYSED",
            VerdictTier::OpaquePacked => "OPAQUE_PACKED",
            VerdictTier::HighRisk => "HIGH_RISK",
            VerdictTier::Suspicious => "SUSPICIOUS",
            VerdictTier::BenignBaseline => "BENIGN_BASELINE",
        }
    }
}

pub fn detect_artifact_kind(data: &[u8], filename: &str) -> ArtifactKind {
    let lower = filename.to_ascii_lowercase();

    if data.len() >= 4 {
        let magic = &data[0..4];
        if matches!(
            magic,
            [0xd4, 0xc3, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0xc3, 0xd4]
                | [0x4d, 0x3c, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0x3c, 0x4d]
        ) {
            return ArtifactKind::Pcap;
        }
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            return ArtifactKind::PcapNg;
        }
    }

    if data.len() >= 4 {
        if &data[0..4] == b"\x7fELF" {
            return ArtifactKind::Elf;
        }
        if &data[0..2] == b"MZ" {
            return ArtifactKind::Pe;
        }
        if matches!(
            &data[0..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        ) {
            return ArtifactKind::MachO;
        }
    }

    if lower.ends_with(".har")
        || (data.first() == Some(&b'{')
            && std::str::from_utf8(data)
                .map(|s| s.contains("\"log\"") && s.contains("\"entries\""))
                .unwrap_or(false))
    {
        return ArtifactKind::Har;
    }

    if is_gzip(data) {
        if lower.ends_with(".crate") {
            return ArtifactKind::CargoCrate;
        }
        if lower.ends_with(".whl") || lower.contains("pypi") {
            return ArtifactKind::PyPiPackage;
        }
        return ArtifactKind::NpmPackage;
    }
    if is_zip(data) {
        if lower.ends_with(".whl") || lower.ends_with(".egg") {
            return ArtifactKind::PyPiPackage;
        }
        return ArtifactKind::NpmPackage;
    }

    if lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with("package.json")
    {
        return ArtifactKind::JavaScript;
    }
    if lower.ends_with(".py") || lower.ends_with("pyproject.toml") {
        return ArtifactKind::Python;
    }

    ArtifactKind::UnknownBinary
}

fn compute_coverage_ratio(
    kind: ArtifactKind,
    ent: &crate::schema::EntropyUnpackReport,
    bin: Option<&crate::schema::BinaryDnaReport>,
    pkg: Option<&crate::schema::PackageDnaReport>,
    net: Option<&crate::schema::NetworkDnaReport>,
) -> f64 {
    if matches!(
        kind,
        ArtifactKind::Pe | ArtifactKind::Elf | ArtifactKind::MachO | ArtifactKind::UnknownBinary
    ) {
        let has_vm_protector = ent
            .packer_detected
            .as_deref()
            .map(|p| {
                p.contains("VMProtect")
                    || p.contains("Themida")
                    || p.contains("Enigma")
                    || p.contains("ASPack")
            })
            .unwrap_or(false);

        if has_vm_protector && !ent.unpacked_in_memory {
            return 0.14;
        }

        if ent.bintropy_flagged && !ent.unpacked_in_memory && !ent.pyinstaller_carchive_detected {
            let recovered_symbols = bin
                .map(|b| b.imports.len() + b.go_recovered_functions.len() + b.rust_crate_leaks.len())
                .unwrap_or(0);
            if recovered_symbols < 3 {
                return 0.22;
            }
            return 0.35;
        }

        if ent.unpacked_in_memory || ent.pyinstaller_carchive_detected {
            return 0.92;
        }

        if let Some(b) = bin {
            if b.format != "RAW_BINARY" {
                return 0.94;
            }
        }
        return 0.65;
    }

    if let Some(p) = pkg {
        return if p.files_inspected > 0 || !p.python_bytecode_modules.is_empty() {
            0.96
        } else {
            0.30
        };
    }

    if let Some(n) = net {
        return if n.packets_or_entries_parsed > 0 {
            0.95
        } else {
            0.25
        };
    }

    0.50
}

// Unicode metadata alone must affect neither lineage nor severity.
fn corroborated_unicode(pkg: &schema::PackageDnaReport) -> bool {
    pkg.glassworm.flagged
        && pkg.glassworm.supplementary_selector_count > 0
        && pkg.js_ast_sinks.iter().any(|sink| matches!(sink.as_str(),
            "call:eval" | "call:Function" | "new:Function" | "call:exec" | "call:execSync" | "call:spawn"))
}

fn classify_verdict_tier(
    risk_signals: &[String],
    kinship: &crate::schema::KinshipReport,
    pkg: Option<&crate::schema::PackageDnaReport>,
    net: Option<&crate::schema::NetworkDnaReport>,
) -> VerdictTier {
    let has_glassworm = pkg.is_some_and(corroborated_unicode);
    let has_impersonation = net
        .map(|n| !n.impersonation_mismatches.is_empty())
        .unwrap_or(false);
    let has_suspicious_hooks = pkg.map(|p| !p.suspicious_hooks.is_empty()).unwrap_or(false);

    let known_threat_family = kinship
        .attributed_family
        .as_deref()
        .map(|f| !f.starts_with("Benign"))
        .unwrap_or(false);

    if has_glassworm
        || has_impersonation
        || (known_threat_family && kinship.composite_k >= 55.0)
        || (has_suspicious_hooks && risk_signals.len() >= 2)
    {
        VerdictTier::HighRisk
    } else if !risk_signals.is_empty() || (known_threat_family && kinship.composite_k >= 35.0) {
        VerdictTier::Suspicious
    } else {
        VerdictTier::BenignBaseline
    }
}
