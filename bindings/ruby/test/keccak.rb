# SHA3-256 and SHAKE256 (FIPS 202) for the tests: Ruby 2.6 links an OpenSSL without them.
module Keccak
  MASK = (1 << 64) - 1
  ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
  ].freeze
  ROTATIONS = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14
  ].freeze

  module_function

  def rotate(value, count)
    count.zero? ? value : ((value << count) | (value >> (64 - count))) & MASK
  end

  def permute(lanes)
    ROUND_CONSTANTS.each do |constant|
      parity = Array.new(5) { |x| lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] }
      5.times do |x|
        d = parity[(x + 4) % 5] ^ rotate(parity[(x + 1) % 5], 1)
        x.step(24, 5) { |index| lanes[index] ^= d }
      end
      moved = Array.new(25)
      25.times do |index|
        x = index % 5
        y = index / 5
        moved[y + 5 * ((2 * x + 3 * y) % 5)] = rotate(lanes[index], ROTATIONS[index])
      end
      25.times do |index|
        x = index % 5
        row = index - x
        lanes[index] = moved[index] ^ (~moved[row + (x + 1) % 5] & moved[row + (x + 2) % 5] & MASK)
      end
      lanes[0] ^= constant
    end
  end

  def sponge(rate, suffix, data, length)
    lanes = Array.new(25, 0)
    padded = data.b + suffix.chr + "\0" * (rate - 1 - data.bytesize % rate)
    padded.setbyte(padded.bytesize - 1, padded.getbyte(padded.bytesize - 1) | 0x80)
    (0...padded.bytesize).step(rate) do |offset|
      padded.byteslice(offset, rate).unpack("Q<*").each_with_index { |word, index| lanes[index] ^= word }
      permute(lanes)
    end
    output = "".b
    loop do
      output << lanes.first(rate / 8).pack("Q<*")
      return output.byteslice(0, length) if output.bytesize >= length

      permute(lanes)
    end
  end

  def sha3_256(data)
    sponge(136, 0x06, data, 32)
  end

  def shake256(data, length)
    sponge(136, 0x1F, data, length)
  end
end
