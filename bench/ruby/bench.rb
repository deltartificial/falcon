# The Ruby harness of docs/BENCH.md: the fiddle binding of bindings/ruby. Key generation returns the
# encoded keys (keygen_encoded); batch verification verifies a Batch prepared once.
$LOAD_PATH.unshift(File.expand_path("../../bindings/ruby/lib", __dir__))
require "fndsa"

KEYGEN_BATCH = 1
SIGN_BATCH = 16
VERIFY_BATCH = 128
BATCH_ITEMS = 512
MESSAGE = "message".b

def fail(what)
  warn "bench-ruby: #{what}"
  exit 1
end

def parse(arguments)
  config = { logns: [9, 10], iterations: 30, warmup: 3, threads: 0 }
  fail("missing argument value") if arguments.size.odd?
  arguments.each_slice(2) do |name, value|
    case name
    when "--params"
      config[:logns] = { "512" => [9], "1024" => [10], "all" => [9, 10] }.fetch(value) do
        fail("--params is 512, 1024 or all")
      end
    when "--iterations", "--warmup", "--threads"
      config[name[2..].to_sym] = Integer(value)
    else
      fail("unknown argument #{name}")
    end
  end
  fail("--iterations is at least 1") if config[:iterations] < 1
  config
end

def counter_bytes(size, counter)
  [counter].pack("Q<") + ("\0" * (size - 8))
end

def fnv1a(bytes)
  bytes.each_byte.reduce(0x811c9dc5) { |state, byte| ((state ^ byte) * 0x01000193) & 0xffffffff }
end

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
end

def emit(config, op, logn, batch, threads, samples, check = nil)
  samples.sort!
  count = samples.size
  middle = count.odd? ? samples[count / 2].to_f : (samples[count / 2 - 1] + samples[count / 2]) / 2.0
  median = middle / batch
  line = format('{"lang":"ruby","op":"%s","logn":%d,"iterations":%d,"batch":%d,"threads":%d,' \
                '"median_ns":%.1f,"min_ns":%.1f,"ops_per_s":%.1f',
                op, logn, config[:iterations], batch, threads, median, samples[0].to_f / batch, 1e9 / median)
  line += format(',"check":"%08x"', check) if check
  puts "#{line}}"
  $stdout.flush
end

def sample(config)
  samples = []
  (config[:warmup] + config[:iterations]).times do |index|
    elapsed = yield
    samples << elapsed if index >= config[:warmup]
  end
  samples
end

def run(config, logn)
  degree = 1 << logn
  signing_key, verifying_key = Falcon.keygen((0...32).to_a.pack("C*"), degree: degree)
  reference = signing_key.sign(MESSAGE, randomness: counter_bytes(40, 0))
  fail("reference signature") unless verifying_key.verify(reference, MESSAGE)

  counter = 0
  emit(config, "keygen", logn, KEYGEN_BATCH, 1, sample(config) do
    start = now
    KEYGEN_BATCH.times do
      Falcon.keygen_encoded(counter_bytes(32, counter), degree: degree)
      counter += 1
    end
    now - start
  end)

  counter = 0
  emit(config, "sign", logn, SIGN_BATCH, 1, sample(config) do
    signature = nil
    start = now
    SIGN_BATCH.times do
      signature = signing_key.sign(MESSAGE, randomness: counter_bytes(40, counter))
      counter += 1
    end
    elapsed = now - start
    fail("sign") unless verifying_key.verify(signature, MESSAGE)
    elapsed
  end, fnv1a(reference))

  emit(config, "verify", logn, VERIFY_BATCH, 1, sample(config) do
    start = now
    VERIFY_BATCH.times { fail("verify") unless verifying_key.verify(reference, MESSAGE) }
    now - start
  end)

  items = Array.new(BATCH_ITEMS) do |index|
    message = counter_bytes(8, index)
    Falcon::BatchItem.new(verifying_key, signing_key.sign(message, randomness: counter_bytes(40, index)), message)
  end
  batch = Falcon::Batch.new(items)
  emit(config, "batch-verify", logn, BATCH_ITEMS, config[:threads], sample(config) do
    start = now
    results = batch.verify(workers: config[:threads])
    elapsed = now - start
    fail("batch-verify") unless results.all?
    elapsed
  end)
end

config = parse(ARGV)
config[:logns].each { |logn| run(config, logn) }
