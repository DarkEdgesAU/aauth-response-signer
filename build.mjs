// Tests the module on the host and builds it for Envoy, in a container, so no machine needs its own Rust toolchain or linker.
//   node build.mjs        (needs Docker; writes target/response_signer.wasm)
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdirSync } from 'node:fs';
const dir = fileURLToPath(new URL('.', import.meta.url));
mkdirSync(`${dir}target`, { recursive: true });
const script = 'rustup target add wasm32-wasip1 >/dev/null 2>&1 && cargo test --locked && cargo build --release --locked --target wasm32-wasip1 && cp /tmp/t/wasm32-wasip1/release/response_signer.wasm /w/target/';
execFileSync('docker', ['run', '--rm', '-v', `${dir.replace(/\\/g, '/')}:/w`, '-w', '/w', '-e', 'CARGO_TARGET_DIR=/tmp/t', 'rust:1-slim', 'sh', '-c', script], { stdio: 'inherit', env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
