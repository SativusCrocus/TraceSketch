# TraceSketch

**Local file triage for binaries, packages and network captures.** Inspect a file, see what informed the verdict and compare it with a second sample. The browser runs the analysis on your device.

[Open TraceSketch](https://tracesketch.vercel.app) · [Watch the walkthrough](https://tracesketch.vercel.app/tour.mp4) · [Engine reference](docs/engineering.md) · [Integration tests](tests/wasm_integration.mjs)

[![TraceSketch workbench with sample library and local analysis pipeline](docs/desk.jpg)](https://tracesketch.vercel.app/tour.mp4)

## Try a comparison

1. Choose **Try a sample**. The synthetic JavaScript fixture contains hidden Unicode. Open **Deep DNA Inspector** to examine the evidence.
2. Choose **Packed binary**. When coverage falls below 40%, the engine returns `OPAQUE_PACKED` and withholds family attribution.
3. Open **Side-by-Side Diff**. Compare coverage and signals, then select a session entry to export its PNG, SVG, JSON or SARIF report.

A similarity score suggests a connection to investigate. Low risk does not establish that a file is safe to run.

## Inside the browser

![Animated flow from local bytes through a worker and Rust to a reviewable report](web/flow.svg)

The page loads the engine from the same origin and transfers the input buffer to a dedicated worker. The worker copies bytes into WebAssembly memory and calls the Rust analyser. It sends the structured report and SVG back to the page. The Vercel configuration blocks network connections from the worker.

| Input | Evidence to review |
| --- | --- |
| PE, ELF, Mach-O | Imports, build metadata and packing indicators |
| JavaScript and Python packages | Install hooks, control flow and hidden characters |
| PCAP and HAR | Available connection and protocol fingerprints |

## Run locally

Serve the bundled browser build from the repository root with Python 3.

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

Open [localhost:8080](http://localhost:8080). This basic server does not apply Vercel response headers.

### Verify and automate

```sh
node tests/wasm_integration.mjs
cargo test --workspace --locked
cargo run --release -p tracesketch-cli -- scan ./artifacts --sarif report.sarif --fail-on high
```

The CLI uses the same Rust core and supports directory scans. See the [build instructions](docs/engineering.md) to regenerate the browser module.

## Privacy and deployment

The browser accepts up to 32 MiB per file. Large batches can still exhaust memory. Keep sanitisation enabled and review exports for sensitive names, paths and identifiers. Close the tab to discard in-memory feeds and results. Downloads remain on disk.

Vercel publishes only `web/`. The optional Cloudflare billing backend in `worker/` is separate and inactive in this deployment. No account or payment credentials are required for local analysis.
