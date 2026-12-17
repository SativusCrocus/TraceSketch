use crate::schema::{sanitize_pii_string, sha256_hex, TraceSketchReport, VerdictTier};

/// Escape XML special characters so arbitrary artifact metadata can never inject SVG/XML tags.
fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Strip control characters
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Defense-in-depth sanitizer ensuring zero `<script>`, `<foreignObject>`, or inline event handlers.
pub fn enforce_script_free_svg(svg: &str) -> String {
    let mut clean = svg.to_string();
    for forbidden in [
        "<script",
        "</script>",
        "<foreignObject",
        "</foreignObject>",
        "javascript:",
        "onload=",
        "onerror=",
        "onclick=",
    ] {
        if clean.to_ascii_lowercase().contains(forbidden) {
            clean = clean.replace(forbidden, "");
        }
    }
    clean
}

/// Render a deterministic, script-free, PII-sanitized `1200x630` SVG Composite Phenotype & Lineage Card.
/// Returns `(svg_string, canonical_sha256_hex)`.
pub fn render_phenotype_card_svg(report: &TraceSketchReport, sanitize_pii: bool) -> (String, String) {
    let safe_name = if sanitize_pii {
        sanitize_pii_string(&report.artifact_name)
    } else {
        report.artifact_name.clone()
    };
    let title = xml_escape(&truncate_str(&safe_name, 46));
    let sha_short = xml_escape(&report.artifact_sha256[..report.artifact_sha256.len().min(24)]);
    let kind_label = xml_escape(&format!("{:?}", report.artifact_kind).to_uppercase());

    let (verdict_text, verdict_bg, verdict_fg) = match report.verdict_tier {
        VerdictTier::NotAnalysed => ("NOT_ANALYSED", "##334155", "##f1f5f9"),
        VerdictTier::OpaquePacked => ("OPAQUE_PACKED (FAIL-CLOSED)", "##7c2d12", "##fdba74"),
        VerdictTier::HighRisk => ("HIGH_RISK", "##7f1d1d", "##fca5a5"),
        VerdictTier::Suspicious => ("SUSPICIOUS", "##713f12", "##fde047"),
        VerdictTier::BenignBaseline => ("BENIGN_BASELINE", "##14532d", "##86efac"),
    };

    let cov_pct = (report.analysis_coverage_ratio * 100.0).clamp(0.0, 100.0);
    let cov_bar_w = ((cov_pct / 100.0) * 320.0).round() as u32;
    let cov_color = if report.analysis_coverage_ratio < 0.40 {
        "##f97316"
    } else if report.analysis_coverage_ratio < 0.70 {
        "##eab308"
    } else {
        "##22c55e"
    };

    // Build entropy sparkline bars (up to 32 bars across width 320px, height 72px)
    let mut spark_bars = String::new();
    let pts = &report.entropy_unpack.block_sparkline;
    if !pts.is_empty() {
        let bar_w = (320.0 / pts.len() as f64).max(4.0);
        for (i, &val) in pts.iter().enumerate() {
            let h = ((val / 8.0) * 68.0).clamp(2.0, 68.0);
            let x = 60.0 + (i as f64) * bar_w;
            let y = 370.0 - h;
            let fill = if val > 7.199 {
                "##ef4444"
            } else if val > 6.677 {
                "##f59e0b"
            } else {
                "##38bdf8"
            };
            use std::fmt::Write;
            let _ = write!(
                &mut spark_bars,
                r###"<rect x="{x:.1}" y="{y:.1}" width="{:.1}" height="{h:.1}" rx="1.5" fill="{fill}" />"###,
                (bar_w - 2.0).max(2.0)
            );
        }
    }

    // Collect concise DNA phenotype markers (max 6 lines)
    let mut markers: Vec<String> = Vec::new();
    if let Some(bin) = &report.binary_dna {
        markers.push(format!("Format: {} ({}, {} sections)", bin.format, bin.architecture, bin.section_count));
        if let Some(rich) = &bin.pe_rich_header {
            markers.push(format!(
                "PE Rich: {} (valid={}, {} items)",
                rich.xor_key,
                rich.checksum_valid,
                rich.proditems.len()
            ));
        }
        if let Some(bid) = &bin.elf_build_id {
            markers.push(format!("ELF Build-ID: {}", truncate_str(bid, 24)));
        }
        if let Some(uuid) = &bin.macho_uuid {
            markers.push(format!("Mach-O UUID: {}", uuid));
        }
        if bin.go_pclntab_detected {
            markers.push(format!(
                "Go .gopclntab: {} ({} pkgs, {} funcs)",
                bin.go_version_hint.as_deref().unwrap_or("detected"),
                bin.go_recovered_packages.len(),
                bin.go_recovered_functions.len()
            ));
        }
        if bin.rust_detected {
            markers.push(format!(
                "Rust Leaks: {} crates, {} meta hashes",
                bin.rust_crate_leaks.len(),
                bin.rust_metadata_hashes.len()
            ));
        }
    }
    if let Some(pkg) = &report.package_dna {
        markers.push(format!(
            "Package: {} ({} files, {} JS CFG hashes)",
            pkg.ecosystem,
            pkg.files_inspected,
            pkg.js_cfg_topology_hashes.len()
        ));
        if pkg.glassworm.flagged {
            markers.push(format!(
                "Unicode clues: {} VS + {} SuppVS + {} BiDi",
                pkg.glassworm.variation_selector_count,
                pkg.glassworm.supplementary_selector_count,
                pkg.glassworm.bidi_override_count
            ));
        }
        if !pkg.suspicious_hooks.is_empty() {
            markers.push(format!("Lifecycle Hooks: {} suspicious", pkg.suspicious_hooks.len()));
        }
    }
    if let Some(net) = &report.network_dna {
        markers.push(format!(
            "Network: {} ({} pkts/entries, {} JA4, {} H2)",
            net.capture_format,
            net.packets_or_entries_parsed,
            net.ja4_fingerprints.len(),
            net.akamai_h2_fingerprints.len()
        ));
        if let Some(ja4) = net.ja4_fingerprints.first() {
            markers.push(format!("BSD JA4: {}", truncate_str(ja4, 34)));
        }
        if let Some(syn) = net.tcp_syn_tuples.first() {
            markers.push(format!("TCP SYN: {} ({})", syn.tuple, syn.inferred_os));
        }
        if !net.impersonation_mismatches.is_empty() {
            markers.push(format!(
                "L4/L7 Impersonation: {} mismatch(es)",
                net.impersonation_mismatches.len()
            ));
        }
    }
    if report.entropy_unpack.upx_header_repaired {
        markers.push("UPX Header Repaired & Unpacked In-Memory".to_string());
    }
    if report.entropy_unpack.pyinstaller_carchive_detected {
        markers.push(format!(
            "PyInstaller CArchive: {} carved .pyc",
            report.entropy_unpack.carved_pyc_modules.len()
        ));
    }
    if markers.is_empty() {
        markers.push("No structured metadata recovered".to_string());
    }
    markers.truncate(6);

    let mut markers_svg = String::new();
    for (idx, m) in markers.iter().enumerate() {
        let clean = if sanitize_pii {
            sanitize_pii_string(m)
        } else {
            m.clone()
        };
        let escaped = xml_escape(&truncate_str(&clean, 54));
        let y = 248 + (idx as u32) * 32;
        use std::fmt::Write;
        let _ = write!(
            &mut markers_svg,
            r###"<text x="436" y="{y}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="14" fill="#cbd5e1">&#x25B8; {escaped}</text>"###
        );
    }

    // Kinship panel content
    let kinship_panel = if report.attribution_suppressed {
        let reason = xml_escape(&truncate_str(
            report
                .fail_closed_reason
                .as_deref()
                .unwrap_or("Coverage < 0.40; attribution suppressed"),
            44,
        ));
        format!(
            r###"<text x="856" y="254" font-family="ui-sans-serif, system-ui, sans-serif" font-size="18" font-weight="700" fill="#fdba74">ATTRIBUTION SUPPRESSED</text>
<text x="856" y="282" font-family="ui-monospace, monospace" font-size="13" fill="#fed7aa">Fail-Closed Visibility Guard</text>
<text x="856" y="308" font-family="ui-monospace, monospace" font-size="12" fill="#94a3b8">{reason}</text>
<text x="856" y="348" font-family="ui-monospace, monospace" font-size="13" fill="#64748b">Composite K: N/A</text>"###
        )
    } else {
        let fam = xml_escape(
            report
                .kinship
                .attributed_family
                .as_deref()
                .unwrap_or("Unattributed / Novel"),
        );
        let k_score = report.kinship.composite_k;
        let k_bar = ((k_score / 100.0) * 276.0).round() as u32;
        let tlsh_short = xml_escape(&truncate_str(&report.kinship.tlsh, 26));
        let simhash = xml_escape(&report.kinship.simhash64);
        format!(
            r###"<text x="856" y="250" font-family="ui-sans-serif, system-ui, sans-serif" font-size="14" fill="#94a3b8">TOP LINEAGE MATCH</text>
<text x="856" y="278" font-family="ui-sans-serif, system-ui, sans-serif" font-size="19" font-weight="700" fill="#f8fafc">{fam}</text>
<text x="856" y="314" font-family="ui-monospace, monospace" font-size="15" font-weight="700" fill="#38bdf8">Kinship K = {k_score:.1} / 100</text>
<rect x="856" y="326" width="276" height="10" rx="5" fill="#1e293b" />
<rect x="856" y="326" width="{k_bar}" height="10" rx="5" fill="#38bdf8" />
<text x="856" y="362" font-family="ui-monospace, monospace" font-size="11" fill="#94a3b8">TLSH: {tlsh_short}...</text>
<text x="856" y="382" font-family="ui-monospace, monospace" font-size="11" fill="#94a3b8">SimHash64: {simhash}</text>"###
        )
    };

    // Risk signals strip (up to 3 pills)
    let mut signals_svg = String::new();
    for (idx, sig) in report.risk_signals.iter().take(3).enumerate() {
        let escaped = xml_escape(&truncate_str(sig, 36));
        let x = 60 + (idx as u32) * 368;
        use std::fmt::Write;
        let _ = write!(
            &mut signals_svg,
            r###"<rect x="{x}" y="476" width="352" height="36" rx="8" fill="#1e293b" stroke="#334155" stroke-width="1" />
<text x="{}" y="499" font-family="ui-monospace, monospace" font-size="12" fill="#e2e8f0">{escaped}</text>"###,
            x + 14
        );
    }

    let raw_svg = format!(
        r###"<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="TraceSketch Composite Phenotype and Lineage Card">
<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0%" stop-color="#090d16" />
    <stop offset="100%" stop-color="#0f172a" />
  </linearGradient>
</defs>
<rect width="1200" height="630" fill="url(#bg)" />
<rect x="28" y="28" width="1144" height="574" rx="18" fill="#0b1220" stroke="#1e293b" stroke-width="2" />

<!-- Header -->
<text x="60" y="76" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13" font-weight="700" letter-spacing="2" fill="#38bdf8">TRACESKETCH // DIGITAL DNA PHENOTYPE &amp; LINEAGE CARD (tracesketch.v1)</text>
<text x="60" y="116" font-family="ui-sans-serif, system-ui, sans-serif" font-size="28" font-weight="700" fill="#f8fafc">{title}</text>
<text x="60" y="144" font-family="ui-monospace, monospace" font-size="13" fill="#94a3b8">SHA-256: {sha_short}...  |  KIND: {kind_label}  |  SIZE: {size} B</text>

<!-- Verdict Badge -->
<rect x="810" y="64" width="330" height="44" rx="10" fill="{verdict_bg}" />
<text x="975" y="92" text-anchor="middle" font-family="ui-sans-serif, system-ui, sans-serif" font-size="15" font-weight="700" fill="{verdict_fg}">{verdict_text}</text>

<!-- Coverage Bar -->
<text x="810" y="132" font-family="ui-monospace, monospace" font-size="12" fill="#94a3b8">ANALYSIS COVERAGE: {cov_pct:.1}% (Guard &lt; 40%)</text>
<rect x="810" y="142" width="320" height="10" rx="5" fill="#1e293b" />
<rect x="810" y="142" width="{cov_bar_w}" height="10" rx="5" fill="{cov_color}" />

<!-- Left Panel: Entropy & Unpacking -->
<rect x="48" y="176" width="352" height="260" rx="12" fill="#0f172a" stroke="#1e293b" stroke-width="1.5" />
<text x="64" y="206" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13" font-weight="700" letter-spacing="1" fill="#38bdf8">ENTROPY &amp; UNPACK GATE</text>
<text x="64" y="234" font-family="ui-monospace, monospace" font-size="13" fill="#e2e8f0">Mean: {mean_e:.3}  |  Max 256B: {max_e:.3}</text>
<text x="64" y="256" font-family="ui-monospace, monospace" font-size="12" fill="#94a3b8">Packer: {packer}  |  Unpacked: {unpacked}</text>
<rect x="60" y="294" width="324" height="80" rx="6" fill="#090d16" />
{spark_bars}
<text x="64" y="402" font-family="ui-monospace, monospace" font-size="11" fill="#64748b">Bintropy thresholds: mean &gt; 6.677 or max256 &gt; 7.199</text>

<!-- Center Panel: Composite DNA Markers -->
<rect x="420" y="176" width="400" height="260" rx="12" fill="#0f172a" stroke="#1e293b" stroke-width="1.5" />
<text x="436" y="206" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13" font-weight="700" letter-spacing="1" fill="#38bdf8">EXTRACTED DIGITAL DNA</text>
{markers_svg}

<!-- Right Panel: Kinship & Lineage -->
<rect x="840" y="176" width="312" height="260" rx="12" fill="#0f172a" stroke="#1e293b" stroke-width="1.5" />
<text x="856" y="206" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13" font-weight="700" letter-spacing="1" fill="#38bdf8">KINSHIP &amp; LINEAGE (VP-TREE)</text>
{kinship_panel}

<!-- Risk Signals Strip -->
<text x="60" y="464" font-family="ui-sans-serif, system-ui, sans-serif" font-size="12" font-weight="700" letter-spacing="1" fill="#94a3b8">KEY PHENOTYPE SIGNALS</text>
{signals_svg}

<!-- Footer -->
<text x="60" y="574" font-family="ui-monospace, monospace" font-size="12" fill="#64748b">ZERO-UPLOAD LOCAL-FIRST WASM ENGINE  |  PII-SANITIZED  |  SCRIPT-FREE SVG</text>
<text x="1140" y="574" text-anchor="end" font-family="ui-monospace, monospace" font-size="12" fill="#64748b">BSD-3 JA4 + AKAMAI H2 + RFC793 SYN</text>
</svg>"###,
        size = report.artifact_size_bytes,
        mean_e = report.entropy_unpack.mean_entropy,
        max_e = report.entropy_unpack.max_block_256b,
        packer = xml_escape(report.entropy_unpack.packer_detected.as_deref().unwrap_or("None")),
        unpacked = if report.entropy_unpack.unpacked_in_memory { "YES" } else { "NO" },
    );

    let clean_svg = enforce_script_free_svg(&raw_svg);
    let digest = sha256_hex(clean_svg.as_bytes());
    (clean_svg, digest)
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('~');
        out
    }
}
