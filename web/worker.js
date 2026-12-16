/**
 * TraceSketch Zero-Upload Web Worker
 * Served with HTTP header: Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none';
 *
 * Single-Crossing 32-Bit WASM Protocol:
 * 1. Main thread transfers raw ArrayBuffer (zero-copy postMessage transfer) to this Worker.
 * 2. Worker copies Uint8Array ONCE into 32-bit WASM linear memory via ts_alloc.
 * 3. Worker invokes analyze_artifact(ptr, len, optsPtr, optsLen) once.
 * 4. Worker reads single UTF-8 JSON+SVG result from ts_result_ptr/ts_result_len and frees input buffers.
 */

let wasmExports = null;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

async function initWasm(wasmBytes) {
  if (wasmExports) return wasmExports;
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  wasmExports = instance.exports;
  return wasmExports;
}

self.onmessage = async (event) => {
  const msg = event.data;
  try {
    if (msg.type === "INIT") {
      await initWasm(msg.wasmBytes);
      self.postMessage({ type: "READY" });
      return;
    }

    if (msg.type === "ANALYZE") {
      if (!wasmExports) {
        throw new Error("WASM engine not initialized");
      }
      const t0 = performance.now();
      const artifactBytes = new Uint8Array(msg.buffer);
      const optsBytes = textEncoder.encode(JSON.stringify(msg.options || {}));

      const dataPtr = wasmExports.ts_alloc(artifactBytes.length);
      const optsPtr = wasmExports.ts_alloc(optsBytes.length);

      try {
        const mem = new Uint8Array(wasmExports.memory.buffer);
        mem.set(artifactBytes, dataPtr);
        mem.set(optsBytes, optsPtr);

        const ok = wasmExports.analyze_artifact(
          dataPtr,
          artifactBytes.length,
          optsPtr,
          optsBytes.length
        );
        if (ok !== 1) {
          throw new Error("analyze_artifact returned failure code");
        }

        const resPtr = wasmExports.ts_result_ptr();
        const resLen = wasmExports.ts_result_len();
        const resView = new Uint8Array(wasmExports.memory.buffer, resPtr, resLen);
        const payloadText = textDecoder.decode(resView);
        const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;

        self.postMessage({
          type: "RESULT",
          payloadText,
          elapsedMs,
        });
      } finally {
        wasmExports.ts_free(dataPtr, artifactBytes.length);
        wasmExports.ts_free(optsPtr, optsBytes.length);
      }
    }
  } catch (err) {
    self.postMessage({
      type: "ERROR",
      message: err instanceof Error ? err.message : String(err),
    });
  }
};
