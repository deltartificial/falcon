// zig build wasm into wasm/fn_dsa.wasm. FALCON_ZIG: the zig binary; FALCON_ZIG_JOBS: zig's -j.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url));
const prefix = fileURLToPath(new URL('.', import.meta.url));
const zig = process.env.FALCON_ZIG || 'zig';
const jobs = process.env.FALCON_ZIG_JOBS;
const args = ['build', 'wasm', '--prefix', prefix, ...(jobs ? [`-j${jobs}`] : [])];
const result = spawnSync(zig, args, { cwd: root, stdio: 'inherit' });
if (result.error) throw result.error;
process.exit(result.status ?? 1);
