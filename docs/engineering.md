## Workspace Layout
- `crates/tracesketch-core/` — Pure-Rust, zero-OS-syscall engine:
  - `entropy_unpack.rs`: Bintropy 256B Shannon entropy gate (`mean > 6.677` or `max_block_256b > 7.199`), pure-Rust UPX header repair (`p_filesize` past 3rd `UPX!`) & **NRV2B / NRV2D / NRV2E** decompressors, bomb-bounded zlib, static PyInstaller `CArchive` + structural trailer fallback + `PYZ` `.pyc` carver.
  - `binary_dna.rs`: `goblin` PE/ELF/Mach-O parser (PE Rich Headers `rol32` XOR checksum + `PRODITEM`, `TimeDateStamp`, normalized `import_table_sha256`, PDB path, ASLR/DEP/CFG/Authenticode; ELF `.note.gnu.build-id`, `PT_INTERP`, PIE/NX/RELRO; Mach-O `LC_BUILD_VERSION`, `LC_UUID`, `MH_PIE`, `LC_CODE_SIGNATURE`; stripped Go `.gopclntab`; Rust `.cargo/registry/src/` & `-Cmetadata` leaks; PII-sanitized IOC extraction).
  - `package_dna.rs`: `oxc_parser` JS/TS AST CFG topology hashing, ZIP Central Directory (EOCD) & TAR PAX archive extraction, Python AST & `.pyc` magic version inspector (3.8–3.14), lifecycle install-hook scanner, and single-pass UTF-8 2026 Glassworm detector + **steganographic payload decoder** (`U+FE00`–`U+FE0F`, `U+E0100`–`U+E01EF`, BiDi overrides).
  - `network_dna.rs`: Zero-copy `pcap-parser` + `etherparse` + HAR parser supporting Ethernet, Raw IP, Linux SLL (`113`), and SLL2 (`276`), extracting BSD `JA4`, Akamai H2, RFC 793 TCP SYN, and per-flow 4-tuple L4/L7 impersonation mismatches (`uTLS`/`curl_cffi` vs host TCP SYN).
  - `kinship.rs`: 72-char `TLSH`, 64-bit structural `SimHash`, import/crate Jaccard, toolchain provenance, custom private VP-Tree lineage merging, and explainable `matched_features` (`K` 0–100).
  - `card_svg.rs` & `lib.rs`: Deterministic, script-free, PII-sanitized `1200x630` SVG Composite Phenotype & Lineage Card + canonical SHA-256 digest + **SARIF 2.1.0** exporter.
- `crates/tracesketch-cli/` — Native CI/CD CLI supporting multi-file & recursive directory batch scans, `--sarif <out.sarif>`, `--fail-on <high|suspicious|opaque>` (exit code `3`), `--lineage-index <records.json>`, `--ja4-feed <feed.json>`, and `verify-svg <card.svg>`.
- `crates/tracesketch-wasm/` — Single-crossing 32-bit WASM target (`web/wasm/tracesketch_wasm.wasm`).
- `web/` — Local-First Analyst Workbench: multi-file batch dropzone + session history sidebar, 5 tabs (**Phenotype Card**, **Deep DNA Inspector** with Glassworm decoded payload viewer, **Kinship & Lineage**, **Side-by-Side Diff**, **Raw JSON**), slide-down local `JA4+` & custom lineage feeds drawer, Canvas PNG / SVG / JSON / SARIF 2.1.0 exports, live telemetry bar.
- `worker/` — Cloudflare Worker serving strict `connect-src 'none'` CSP on `/worker.js`, HSTS & `Permissions-Policy`, Stripe Checkout `/api/checkout`, and Web Crypto HMAC-SHA256 verified Stripe Webhook `/api/webhook`.
- `tests/wasm_integration.mjs` & `.github/workflows/ci.yml` — Node.js WASM integration tests and CI pipeline.

## Quick Start
```bash
# Run all 11 Rust integration tests
cargo test --workspace

# Batch-scan a directory, emit SARIF 2.1.0, and gate CI on HIGH_RISK
cargo run --release -p tracesketch-cli -- scan ./artifacts --sarif report.sarif --fail-on high

# Build 32-bit release WASM and run Node.js single-crossing integration tests
cargo build --release -p tracesketch-wasm --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/tracesketch_wasm.wasm web/wasm/tracesketch_wasm.wasm
node tests/wasm_integration.mjs
```
