use clap::{Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;
use tracesketch_core::reports_to_sarif_json;
use tracesketch_core::schema::{
    sha256_hex, AnalyzeOptions, CustomLineageRecord, ExternalJa4PlusIndicator, TraceSketchReport,
    VerdictTier,
};

#[derive(Parser, Debug)]
#[command(
    name = "tracesketch",
    version,
    about = "Zero-upload, local-first Digital DNA Phenotyping engine (tracesketch.v1)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum FailOnTier {
    High,
    Suspicious,
    Opaque,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan one or more files or directories locally (PE/ELF/Mach-O, npm/PyPI/Cargo, PCAP/PCAPNG/HAR)
    Scan {
        /// Paths to files or directories to analyze locally
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Write deterministic tracesketch.v1 JSON report to file
        #[arg(long)]
        json: Option<PathBuf>,
        /// Write deterministic 1200x630 SVG Composite Phenotype & Lineage Card (for single file) or directory
        #[arg(long)]
        svg: Option<PathBuf>,
        /// Write SARIF 2.1.0 report for GitHub Code Scanning / CI pipelines
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Optional external JA4+ indicator feed JSON (import-only; never generated natively)
        #[arg(long)]
        ja4_feed: Option<PathBuf>,
        /// Optional custom Pro/Team VP-Tree lineage JSON records
        #[arg(long)]
        lineage_index: Option<PathBuf>,
        /// Exit with non-zero code (3) if any artifact reaches this verdict tier
        #[arg(long, value_enum)]
        fail_on: Option<FailOnTier>,
        /// Pretty-print JSON output to stdout
        #[arg(long)]
        pretty: bool,
        /// Disable PII sanitization (default: PII sanitized)
        #[arg(long)]
        no_sanitize_pii: bool,
    },
    /// Verify canonical SHA-256 digest and script-free invariant of an emitted SVG card
    VerifySvg {
        /// Path to TraceSketch SVG card
        file: PathBuf,
    },
}

fn collect_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_file() {
            out.push(p.clone());
        } else if p.is_dir() {
            walk_dir(p, &mut out);
        } else {
            eprintln!("tracesketch: path not found: '{}'", p.display());
            process::exit(2);
        }
    }
    out.sort();
    out
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            } else if p.is_dir() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !matches!(name, ".git" | "node_modules" | "target") {
                    walk_dir(&p, out);
                }
            }
        }
    }
}

fn should_fail(tier: VerdictTier, policy: FailOnTier) -> bool {
    match policy {
        FailOnTier::High => tier == VerdictTier::HighRisk,
        FailOnTier::Opaque => matches!(tier, VerdictTier::HighRisk | VerdictTier::OpaquePacked),
        FailOnTier::Suspicious => matches!(
            tier,
            VerdictTier::HighRisk | VerdictTier::OpaquePacked | VerdictTier::Suspicious
        ),
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            paths,
            json,
            svg,
            sarif,
            ja4_feed,
            lineage_index,
            fail_on,
            pretty,
            no_sanitize_pii,
        } => {
            let files = collect_files(&paths);
            if files.is_empty() {
                eprintln!("tracesketch: no files found to scan");
                process::exit(2);
            }

            let external_ja4_plus_feed: Vec<ExternalJa4PlusIndicator> =
                if let Some(feed_path) = ja4_feed {
                    match fs::read_to_string(&feed_path)
                        .and_then(|s| serde_json::from_str(&s).map_err(std::io::Error::other))
                    {
                        Ok(list) => list,
                        Err(e) => {
                            eprintln!(
                                "tracesketch: failed to load external JA4+ feed '{}': {}",
                                feed_path.display(),
                                e
                            );
                            process::exit(2);
                        }
                    }
                } else {
                    Vec::new()
                };

            let custom_lineage_records: Vec<CustomLineageRecord> =
                if let Some(idx_path) = lineage_index {
                    match fs::read_to_string(&idx_path)
                        .and_then(|s| serde_json::from_str(&s).map_err(std::io::Error::other))
                    {
                        Ok(list) => list,
                        Err(e) => {
                            eprintln!(
                                "tracesketch: failed to load custom lineage index '{}': {}",
                                idx_path.display(),
                                e
                            );
                            process::exit(2);
                        }
                    }
                } else {
                    Vec::new()
                };

            let t0 = Instant::now();
            let mut reports: Vec<TraceSketchReport> = Vec::with_capacity(files.len());
            let mut last_svg = String::new();
            let mut policy_triggered = false;

            for file in &files {
                let bytes = match fs::read(file) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("tracesketch: NOT_ANALYSED: failed to read '{}': {}", file.display(), e);
                        process::exit(2);
                    }
                };
                let filename = file
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "artifact.bin".to_string());

                let opts = AnalyzeOptions {
                    filename: Some(filename),
                    external_ja4_plus_feed: external_ja4_plus_feed.clone(),
                    custom_lineage_records: custom_lineage_records.clone(),
                    sanitize_pii: !no_sanitize_pii,
                };

                let bundle = tracesketch_core::analyze_artifact(&bytes, &opts);
                if let Some(pol) = fail_on {
                    if should_fail(bundle.report.verdict_tier, pol) {
                        policy_triggered = true;
                    }
                }
                if let Some(svg_target) = &svg {
                    if files.len() > 1 && svg_target.is_dir() {
                        let out_svg = svg_target.join(format!(
                            "{}.tracesketch.svg",
                            file.file_name().unwrap_or_default().to_string_lossy()
                        ));
                        let _ = fs::write(out_svg, &bundle.card_svg);
                    }
                }
                last_svg = bundle.card_svg;
                reports.push(bundle.report);
            }

            if let Some(svg_target) = &svg {
                if files.len() == 1 || !svg_target.is_dir() {
                    if let Err(e) = fs::write(svg_target, &last_svg) {
                        eprintln!(
                            "tracesketch: failed to write SVG '{}': {}",
                            svg_target.display(),
                            e
                        );
                        process::exit(2);
                    }
                }
            }

            if let Some(sarif_path) = sarif {
                let sarif_text = reports_to_sarif_json(&reports);
                if let Err(e) = fs::write(&sarif_path, sarif_text) {
                    eprintln!(
                        "tracesketch: failed to write SARIF '{}': {}",
                        sarif_path.display(),
                        e
                    );
                    process::exit(2);
                }
            }

            let out_json = if reports.len() == 1 {
                if pretty {
                    serde_json::to_string_pretty(&reports[0]).expect("serialize")
                } else {
                    serde_json::to_string(&reports[0]).expect("serialize")
                }
            } else if pretty {
                serde_json::to_string_pretty(&reports).expect("serialize")
            } else {
                serde_json::to_string(&reports).expect("serialize")
            };

            if let Some(json_path) = json {
                if let Err(e) = fs::write(&json_path, &out_json) {
                    eprintln!(
                        "tracesketch: failed to write JSON '{}': {}",
                        json_path.display(),
                        e
                    );
                    process::exit(2);
                }
            }

            println!("{out_json}");
            eprintln!(
                "tracesketch: scanned {} file(s) locally in {:.2} ms",
                reports.len(),
                t0.elapsed().as_secs_f64() * 1000.0
            );

            if reports.iter().any(|r| r.verdict_tier == VerdictTier::NotAnalysed) {
                eprintln!("tracesketch: incomplete scan; at least one file was not analysed");
                process::exit(2);
            }
            if policy_triggered {
                process::exit(3);
            }
        }
        Commands::VerifySvg { file } => {
            let content = match fs::read_to_string(&file) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("tracesketch: NOT_ANALYSED: failed to read '{}': {}", file.display(), e);
                    process::exit(2);
                }
            };
            let lower = content.to_ascii_lowercase();
            let has_forbidden = lower.contains("<script")
                || lower.contains("<foreignobject")
                || lower.contains("javascript:")
                || lower.contains("onload=");
            let digest = sha256_hex(content.as_bytes());
            println!(
                "{{\"file\":\"{}\",\"script_free\":{},\"canonical_sha256\":\"{}\"}}",
                file.display(),
                !has_forbidden,
                digest
            );
            if has_forbidden {
                process::exit(1);
            }
        }
    }
}
