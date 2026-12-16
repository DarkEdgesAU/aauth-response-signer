// Runs the shared AAuth response-signing test cases against the gateway's verifier, in the same container the module is built in.
//   node conformance.mjs <folder>
// <folder> is interop/aauth-response-signing from a checkout of the suite (it holds expected.json, keys.json and fixtures/). Needs Docker.
// The folder is mounted read-only and only its JSON is read; nothing from the suite is executed.
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const given = process.argv[2];
if (!given || !existsSync(resolve(given, 'expected.json'))) { console.error('Usage: node conformance.mjs <folder with expected.json, keys.json and fixtures/>'); process.exit(2); }
const slash = (path) => path.replace(/\\/g, '/');
const dir = slash(fileURLToPath(new URL('.', import.meta.url)));
try {
  execFileSync('docker', ['run', '--rm', '-v', `${dir}:/w:ro`, '-v', `${slash(resolve(given))}:/suite:ro`, '-w', '/w', '-e', 'CARGO_TARGET_DIR=/tmp/t', '-e', 'AAUTH_FIXTURES=/suite', 'rust:1-slim', 'cargo', 'test', '--locked', '--quiet', '--test', 'conformance', '--', '--nocapture'], { stdio: 'inherit', env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
} catch (error) { process.exit(error.status ?? 1); }
