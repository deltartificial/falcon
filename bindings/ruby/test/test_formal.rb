require "minitest/autorun"
require "fndsa"

# The conformance vectors of the Lean model (vectors/formal, see vectors/README.md): every verdict
# of the Falcon-512 and Falcon-1024 files. An error (Falcon::Error) is a rejection.
class FormalTest < Minitest::Test
  FORMAL = File.expand_path("../../../vectors/formal", __dir__)

  def field(text)
    text == "-" ? "".b : [text].pack("H*")
  end

  def verdict(key, signature, context, hash_id, message)
    Falcon.verify(key, signature, message, context: context, hash_id: hash_id)
  rescue Falcon::Error
    false
  end

  def test_formal_vectors
    [9, 10].each do |logn|
      accepted = 0
      lines = File.read(File.join(FORMAL, "logn#{logn}.txt")).split("\n")
      lines.each do |line|
        name, expected, _plain, _evm, _reason, code, key, signature, context, message = line.split(" ")
        result = verdict(field(key), field(signature), field(context), code.to_i(16), field(message))
        assert_equal expected == "accept", result, "logn #{logn} #{name}"
        accepted += 1 if result
      end
      assert accepted.positive? && accepted < lines.size
    end
  end
end
