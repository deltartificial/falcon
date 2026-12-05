require "fndsa"

# The calls of bindings/bench.c: decoded keys, "message", empty context, raw, best of 5 rounds.
ROUNDS = 5
SIGN_ITERATIONS = 2000
VERIFY_ITERATIONS = 10_000

def microseconds
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  yield
  (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1e6
end

Falcon::DEGREES.each do |degree|
  signing_key, verifying_key = Falcon.keygen("\0" * Falcon::SEED_SIZE, degree: degree)
  randomness = "\0" * Falcon::RANDOMNESS_SIZE
  signature = nil
  sign = verify = Float::INFINITY
  ROUNDS.times do
    time = microseconds do
      SIGN_ITERATIONS.times do |index|
        randomness.setbyte(0, index & 0xFF)
        randomness.setbyte(1, index >> 8)
        signature = signing_key.sign("message", randomness: randomness)
      end
    end
    sign = [sign, time / SIGN_ITERATIONS].min
    time = microseconds do
      VERIFY_ITERATIONS.times { verifying_key.verify(signature, "message") || raise("rejected") }
    end
    verify = [verify, time / VERIFY_ITERATIONS].min
  end
  printf("Falcon-%-5d sign %7.2f us   verify %6.2f us\n", degree, sign, verify)
end
