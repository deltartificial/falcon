require "minitest/autorun"
require "securerandom"
require "fndsa"
require_relative "keccak"

class RoundTripTest < Minitest::Test
  def test_round_trip
    Falcon::DEGREES.each do |degree|
      sk, vk = Falcon.keygen(degree: degree)
      assert_equal [degree, degree], [sk.degree, vk.degree]
      assert_equal Falcon.verifying_key_size(degree), vk.bytes.bytesize
      assert_equal vk, sk.verifying_key
      signature = Falcon::SigningKey.new(sk.bytes).sign("message", context: "context")
      assert_equal Falcon.signature_size(degree), signature.bytesize
      assert vk.verify(signature, "message", context: "context")
      digest = Keccak.sha3_256("message")
      sha3 = Falcon::HashId::SHA3_256
      assert vk.verify(sk.sign(digest, hash_id: sha3), digest, hash_id: sha3)
      mu = "\0" * 64
      external = Falcon::HashId::EXTERNAL_MU
      assert vk.verify(sk.sign(mu, hash_id: external), mu, hash_id: external)
    end
  end

  def test_keygen_encoded
    seed = (0...32).to_a.pack("C*")
    Falcon::DEGREES.each do |degree|
      signing_key, verifying_key = Falcon.keygen_encoded(seed, degree: degree)
      sk, vk = Falcon.keygen(seed, degree: degree)
      assert_equal [sk.bytes, vk.bytes], [signing_key, verifying_key]
    end
    assert_raises(ArgumentError) { Falcon.keygen_encoded("\0" * 31) }
  end

  def test_deterministic
    seed = (0...32).to_a.pack("C*")
    randomness = (0...40).to_a.pack("C*")
    first = Falcon.keygen(seed)[0]
    second = Falcon.keygen(seed)[0]
    assert_equal first.bytes, second.bytes
    assert_equal first.sign("m", randomness: randomness), second.sign("m", randomness: randomness)
  end
end

class NegativeTest < Minitest::Test
  def setup
    @sk, @vk = Falcon.keygen
    @signature = @sk.sign("message")
  end

  def assert_status(status)
    error = assert_raises(Falcon::Error) { yield }
    assert_equal status, error.status
  end

  def test_rejected_signatures
    altered = @signature.dup
    middle = altered.bytesize / 2
    altered.setbyte(middle, altered.getbyte(middle) ^ 0x10)
    _, other = Falcon.keygen
    refute @vk.verify(@signature, "other")
    refute @vk.verify(@signature, "message", context: "x")
    refute other.verify(@signature, "message")
    refute @vk.verify(altered, "message")
    refute @vk.verify(@signature.byteslice(1..-1), "message")
    refute @vk.verify("", "message")
  end

  def test_bad_arguments
    long_context = "\0" * 256
    assert_status(Falcon::Status::CONTEXT_TOO_LONG) { @vk.verify(@signature, "message", context: long_context) }
    assert_status(Falcon::Status::INVALID_ARGUMENT) { @vk.verify(@signature, "message", hash_id: 0x42) }
    mu = Falcon::HashId::EXTERNAL_MU
    assert_status(Falcon::Status::INVALID_MESSAGE) { @vk.verify(@signature, "message", hash_id: mu) }
    assert_status(Falcon::Status::CONTEXT_TOO_LONG) { @sk.sign("message", context: long_context) }
    assert_status(Falcon::Status::INVALID_MESSAGE) { @sk.sign("short", hash_id: mu) }
    assert_status(Falcon::Status::INVALID_VERIFYING_KEY) { Falcon::VerifyingKey.new(@vk.bytes.byteslice(1..-1)) }
    assert_status(Falcon::Status::INVALID_VERIFYING_KEY) { Falcon::VerifyingKey.new("\0" * Falcon.verifying_key_size(512)) }
    assert_status(Falcon::Status::INVALID_SIGNING_KEY) { Falcon::SigningKey.new(@sk.bytes.byteslice(1..-1)) }
    bad = @sk.bytes
    bad.setbyte(0, bad.getbyte(0) ^ 0xFF)
    assert_status(Falcon::Status::INVALID_SIGNING_KEY) { Falcon::SigningKey.new(bad) }
    assert_raises(ArgumentError) { @sk.sign("message", randomness: "\0" * 39) }
    assert_raises(ArgumentError) { Falcon.keygen("\0" * 31) }
    assert_raises(ArgumentError) { Falcon.keygen(degree: 256) }
    assert_raises(TypeError) { @vk.verify(@signature, :message) }
    assert_raises(TypeError) { Falcon::SigningKey.new(nil) }
    assert_raises(RangeError) { @vk.verify(@signature, "message", hash_id: 1 << 32) }
    assert_raises(RangeError) { @sk.sign("message", hash_id: 1 << 32) }
  end

  def test_one_shot_verify
    assert Falcon.verify(@vk.bytes, @signature, "message")
    refute Falcon.verify(@vk.bytes, @signature, "other")
    refute Falcon.verify(@vk.bytes, "", "message")
    assert_status(Falcon::Status::INVALID_VERIFYING_KEY) { Falcon.verify(@vk.bytes.byteslice(1..-1), @signature, "message") }
    assert_status(Falcon::Status::INVALID_ARGUMENT) { Falcon.verify(@vk.bytes, @signature, "message", hash_id: 0x42) }
    assert_raises(TypeError) { Falcon.verify(nil, @signature, "message") }
  end

  def test_cleared
    key = Falcon::SigningKey.new(@sk.bytes)
    key.sign("message")
    size = @sk.bytes.bytesize
    encoded = Fiddle::Pointer.new(key.instance_variable_get(:@encoded).to_i)
    assert_equal @sk.bytes, encoded.to_s(size)
    key.clear
    assert_equal "\0" * size, encoded.to_s(size)
    assert_status(Falcon::Status::NOT_DECODED) { key.sign("message") }
    assert_equal "\0" * @sk.bytes.bytesize, key.bytes
  end
end

class BatchTest < Minitest::Test
  def one_by_one(item)
    item.key.verify(item.signature, item.message, context: item.context, hash_id: item.hash_id)
  rescue Falcon::Error
    false
  end

  def test_batch_equals_one_by_one
    items = []
    Falcon::DEGREES.each do |degree|
      sk, vk = Falcon.keygen(degree: degree)
      _, other = Falcon.keygen(degree: degree)
      4.times do |index|
        context = "\0" * index
        message = SecureRandom.random_bytes(10 + index)
        signature = sk.sign(message, context: context)
        altered = signature.dup
        altered.setbyte(altered.bytesize / 2, altered.getbyte(altered.bytesize / 2) ^ 0x10)
        items += [
          Falcon::BatchItem.new(vk, signature, message, context),
          Falcon::BatchItem.new(vk, altered, message, context),
          Falcon::BatchItem.new(other, signature, message, context),
          Falcon::BatchItem.new(vk, signature, message, "wrong"),
          Falcon::BatchItem.new(vk, signature.byteslice(1..-1), message, context),
          Falcon::BatchItem.new(vk, signature, message, context, Falcon::HashId::EXTERNAL_MU),
          Falcon::BatchItem.new(vk, signature, message, "\0" * 256)
        ]
      end
    end
    items = (items * 5).first(300)
    expected = items.map { |item| one_by_one(item) }
    assert_includes expected, true
    assert_includes expected, false
    [0, 1, 2, 7, 64].each do |workers|
      [0, 1, 9, 100, items.size].each do |count|
        assert_equal expected.first(count), Falcon.verify_batch(items.first(count), workers: workers), [workers, count]
      end
    end
    batch = Falcon::Batch.new(items.map(&:to_a))
    assert_equal items.size, batch.size
    [0, 1, 3].each { |workers| assert_equal expected, batch.verify(workers: workers) }
    assert_equal [], Falcon::Batch.new([]).verify
    assert_raises(TypeError) { Falcon.verify_batch([[items[0].key, :signature, "message"]]) }
    assert_raises(TypeError) { Falcon.verify_batch([[items[0].key.bytes, items[0].signature, "message"]]) }
  end

  def test_hash_id_and_workers_out_of_range
    sk, vk = Falcon.keygen
    signature = sk.sign("message")
    raw = Falcon::HashId::RAW
    assert_equal [true], Falcon.verify_batch([[vk, signature, "message", "", raw]], workers: 1 << 32)
    [1 << 32, -(1 << 32), (1 << 64) + raw, -1].each do |hash_id|
      assert_equal [false], Falcon.verify_batch([[vk, signature, "message", "", hash_id]]), hash_id
    end
    assert_raises(TypeError) { Falcon.verify_batch([[vk, signature, "message", "", 0.0]]) }
  end
end
