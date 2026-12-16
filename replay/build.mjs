// Builds the replay page into replay/dist: the library compiled for the browser, the recorded messages and the static files.
//   node replay/build.mjs            in a Rust container (needs Docker)
//   node replay/build.mjs --native   with the Rust on this machine (what CI does)
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
const here = fileURLToPath(new URL('.', import.meta.url));
const root = join(here, '..');
const dist = join(here, 'dist');
mkdirSync(dist, { recursive: true });
const target = 'wasm32-unknown-unknown';
const built = `${target}/release/aauth_replay.wasm`;
const cargo = `rustup target add ${target} >/dev/null 2>&1 && cargo build --release --manifest-path replay/wasm/Cargo.toml --locked --target ${target}`;
if (process.argv.includes('--native')) {
  execFileSync('sh', ['-c', cargo], { cwd: root, stdio: 'inherit' });
  cpSync(join(here, 'wasm', 'target', built), join(dist, 'replay.wasm'));
} else {
  execFileSync('docker', ['run', '--rm', '-v', `${root.replace(/\\/g, '/')}:/w`, '-w', '/w', '-e', 'CARGO_TARGET_DIR=/tmp/t', 'rust:1-slim', 'sh', '-c', `${cargo} && cp /tmp/t/${built} /w/replay/dist/replay.wasm`], { stdio: 'inherit', env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
}
cpSync(join(here, 'site'), dist, { recursive: true });
cpSync(join(here, 'fixtures.json'), join(dist, 'fixtures.json'));
console.log(`built ${dist}`);
