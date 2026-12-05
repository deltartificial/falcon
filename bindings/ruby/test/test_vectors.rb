require "minitest/autorun"
require "fndsa"
require_relative "keccak"

class VectorTest < Minitest::Test
  VECTORS = File.expand_path("../../../vectors", __dir__)
  VECTORS_PER_DEGREE = 10
  BULK_SIGNATURES = 64

  def rows(name, degree)
    File.read(File.join(VECTORS, name)).split("\n").map(&:split).select { |row| row[0] == logn(degree).to_s }
  end

  def binary(name)
    File.binread(File.join(VECTORS, name))
  end

  def logn(degree)
    degree == 512 ? 9 : 10
  end

  def u32(value)
    [value].pack("V")
  end

  def hex(bytes)
    bytes.unpack1("H*")
  end

  def from_hex(text)
    [text].pack("H*")
  end

  def known_answer_stream(degree, index)
    Keccak.shake256(logn(degree).chr + u32(index), 32 + 40)
  end

  def known_answer_message(index)
    return [Falcon::HashId::RAW, "message"] if index.even?

    [Falcon::HashId::SHA3_256, Keccak.sha3_256("message")]
  end

  # Item of a file of known answers for logn 2 to 10, where the two supported degrees come last.
  def tail(data, degree, index, size)
    finish = data.bytesize
    finish -= VECTORS_PER_DEGREE * Falcon.send(size, 1024) if degree == 512
    start = finish - (VECTORS_PER_DEGREE - index) * Falcon.send(size, degree)
    data.byteslice(start, Falcon.send(size, degree))
  end

  def extra_signature(key, index)
    logn = logn(key.degree)
    context_length = index * 28
    message_length = 1 + index * 100 + logn
    stream = Keccak.shake256("extra" + logn.chr + index.chr, 40 + context_length + message_length)
    randomness = stream.byteslice(0, 40)
    context = stream.byteslice(40, context_length)
    message = stream.byteslice(40 + context_length, message_length)
    if index % 3 == 1
      key.sign(Keccak.sha3_256(message), context: context, hash_id: Falcon::HashId::SHA3_256, randomness: randomness)
    else
      key.sign(message, context: context, randomness: randomness)
    end
  end

  def test_keygen
    Falcon::DEGREES.each do |degree|
      rows("keygen.txt", degree).each do |_, index, signing_key, verifying_key|
        sk, vk = Falcon.keygen(known_answer_stream(degree, index.to_i).byteslice(0, 32), degree: degree)
        assert_equal signing_key, hex(sk.bytes)
        assert_equal verifying_key, hex(vk.bytes)
      end
    end
  end

  def test_verify
    Falcon::DEGREES.each do |degree|
      rows("verify.txt", degree).each do |_, index, verifying_key, signature|
        hash_id, message = known_answer_message(index.to_i)
        key = Falcon::VerifyingKey.new(from_hex(verifying_key))
        assert key.verify(from_hex(signature), message, context: "domain", hash_id: hash_id)
        assert Falcon.verify(from_hex(verifying_key), from_hex(signature), message, context: "domain", hash_id: hash_id)
        refute key.verify(from_hex(signature), "other", context: "domain", hash_id: hash_id)
      end
    end
  end

  def test_known_answers
    signing_keys = binary("signing_keys.bin")
    signatures = binary("kat_signatures.bin")
    extras = binary("extra_signatures.bin")
    Falcon::DEGREES.each do |degree|
      rows("kat.txt", degree).each do |_, index, digest|
        index = index.to_i
        stream = known_answer_stream(degree, index)
        sk, vk = Falcon.keygen(stream.byteslice(0, 32), degree: degree)
        assert_equal tail(signing_keys, degree, index, :signing_key_size), sk.bytes
        hash_id, message = known_answer_message(index)
        signature = sk.sign(message, context: "domain", hash_id: hash_id, randomness: stream.byteslice(32, 40))
        assert_equal tail(signatures, degree, index, :signature_size), signature
        assert_equal digest, hex(Keccak.sha3_256(sk.bytes + vk.bytes + signature))
        assert_equal tail(extras, degree, index, :signature_size), extra_signature(sk, index)
      end
    end
  end

  def test_bulk
    Falcon::DEGREES.each do |degree|
      sk, = Falcon.keygen(known_answer_stream(degree, 0).byteslice(0, 32), degree: degree)
      signatures = (0...BULK_SIGNATURES).map do |counter|
        randomness = Keccak.shake256("bulk" + logn(degree).chr + u32(counter), 40)
        sk.sign("bulk message " + u32(counter), randomness: randomness)
      end
      assert_equal rows("bulk.txt", degree)[0][1], hex(Keccak.sha3_256(signatures.join))
    end
  end
end
