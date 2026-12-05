// The harness of docs/BENCH.md shared by the Node runs: native.mjs (an N-API addon over the C
// ABI) and wasm.mjs (the WebAssembly package of bindings/node). Each passes an adapter:
// keygen(logn, seed), keys(logn, seed) -> { sign(randomness, message), verify(signature, message) },
// and, when it has one, verifyBatch(keys, signatures, messages, threads) -> results.
const KEYGEN_BATCH = 1;
const SIGN_BATCH = 16;
const VERIFY_BATCH = 128;
const BATCH_ITEMS = 512;
const MESSAGE = new TextEncoder().encode('message');

function fail(language, what) {
  process.stderr.write(`bench-${language}: ${what}\n`);
  process.exit(1);
}

function parse(language, argv) {
  const config = { logns: [9, 10], iterations: 30, warmup: 3, threads: 0 };
  if (argv.length % 2) fail(language, 'missing argument value');
  for (let i = 0; i < argv.length; i += 2) {
    const [name, value] = [argv[i], argv[i + 1]];
    if (name === '--params') {
      const choices = { 512: [9], 1024: [10], all: [9, 10] };
      if (!(value in choices)) fail(language, '--params is 512, 1024 or all');
      config.logns = choices[value];
    } else if (['--iterations', '--warmup', '--threads'].includes(name)) {
      const number = Number.parseInt(value, 10);
      if (!(number >= 0)) fail(language, `bad ${name}`);
      config[name.slice(2)] = number;
    } else {
      fail(language, `unknown argument ${name}`);
    }
  }
  if (config.iterations < 1) fail(language, '--iterations is at least 1');
  return config;
}

function counterBytes(size, counter) {
  const bytes = new Uint8Array(size);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(counter), true);
  return bytes;
}

function fnv1a(bytes) {
  let state = 0x811c9dc5;
  for (const byte of bytes) state = Math.imul(state ^ byte, 0x01000193) >>> 0;
  return state;
}

function now() {
  return process.hrtime.bigint();
}

function emit(language, config, op, logn, batch, threads, samples, check) {
  samples.sort((a, b) => a - b);
  const count = samples.length;
  const middle = count % 2 ? samples[count >> 1] : (samples[(count >> 1) - 1] + samples[count >> 1]) / 2;
  const median = middle / batch;
  let line = `{"lang":"${language}","op":"${op}","logn":${logn},"iterations":${config.iterations},"batch":${batch},` +
    `"threads":${threads},"median_ns":${median.toFixed(1)},"min_ns":${(samples[0] / batch).toFixed(1)},` +
    `"ops_per_s":${(1e9 / median).toFixed(1)}`;
  if (check !== undefined) line += `,"check":"${check.toString(16).padStart(8, '0')}"`;
  process.stdout.write(line + '}\n');
}

function sample(config, body) {
  const samples = [];
  for (let i = 0; i < config.warmup + config.iterations; i++) {
    const elapsed = body();
    if (i >= config.warmup) samples.push(elapsed);
  }
  return samples;
}

function run(language, adapter, config, logn) {
  const seed = Uint8Array.from({ length: 32 }, (_, index) => index);
  const keys = adapter.keys(logn, seed);
  const reference = keys.sign(counterBytes(40, 0), MESSAGE);
  if (!keys.verify(reference, MESSAGE)) fail(language, 'reference signature');

  let counter = 0;
  emit(language, config, 'keygen', logn, KEYGEN_BATCH, 1, sample(config, () => {
    const start = now();
    for (let i = 0; i < KEYGEN_BATCH; i++) adapter.keygen(logn, counterBytes(32, counter++));
    return Number(now() - start);
  }));

  counter = 0;
  emit(language, config, 'sign', logn, SIGN_BATCH, 1, sample(config, () => {
    let signature;
    const start = now();
    for (let i = 0; i < SIGN_BATCH; i++) signature = keys.sign(counterBytes(40, counter++), MESSAGE);
    const elapsed = Number(now() - start);
    if (!keys.verify(signature, MESSAGE)) fail(language, 'sign');
    return elapsed;
  }), fnv1a(reference));

  emit(language, config, 'verify', logn, VERIFY_BATCH, 1, sample(config, () => {
    const start = now();
    for (let i = 0; i < VERIFY_BATCH; i++) {
      if (!keys.verify(reference, MESSAGE)) fail(language, 'verify');
    }
    return Number(now() - start);
  }));

  if (!adapter.verifyBatch) return;
  const messages = Array.from({ length: BATCH_ITEMS }, (_, index) => counterBytes(8, index));
  const signatures = messages.map((message, index) => keys.sign(counterBytes(40, index), message));
  emit(language, config, 'batch-verify', logn, BATCH_ITEMS, config.threads, sample(config, () => {
    const start = now();
    const results = adapter.verifyBatch(keys, signatures, messages, config.threads);
    const elapsed = Number(now() - start);
    if (!results.every((valid) => valid)) fail(language, 'batch-verify');
    return elapsed;
  }));
}

export function main(language, adapter) {
  const config = parse(language, process.argv.slice(2));
  for (const logn of config.logns) run(language, adapter, config, logn);
}
