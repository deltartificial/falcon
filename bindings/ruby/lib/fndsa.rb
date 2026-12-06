require "fiddle"
require "securerandom"
require "fndsa/version"

# FN-DSA (Falcon, FIPS 206 draft) signatures over the C ABI of the Zig library, through fiddle.
#
# The library is +FALCON_LIBRARY+ when set, else the one bundled in the gem, else the +zig-out+
# build of the repository.
module Falcon
  SEED_SIZE = 32
  RANDOMNESS_SIZE = 40
  CONTEXT_SIZE_MAX = 255
  EXTERNAL_MU_SIZE = 64
  DEGREES = [512, 1024].freeze

  DECODED_SIGNING_KEY_SIZE = 122_880
  DECODED_VERIFYING_KEY_SIZE = 4096
  KEYGEN_SCRATCH_SIZE = 49_152
  private_constant :DECODED_SIGNING_KEY_SIZE, :DECODED_VERIFYING_KEY_SIZE, :KEYGEN_SCRATCH_SIZE

  # How the message is given: raw, pre-hashed with the hash named, or a 64-byte external mu.
  module HashId
    RAW = 0x00
    SHA256 = 0x01
    SHA384 = 0x02
    SHA512 = 0x03
    SHA512_256 = 0x06
    SHA3_256 = 0x08
    SHA3_384 = 0x09
    SHA3_512 = 0x0A
    SHAKE128 = 0x0B
    SHAKE256 = 0x0C
    EXTERNAL_MU = 0xFE
  end

  # Status codes of the C ABI.
  module Status
    OK = 0
    INVALID_ARGUMENT = -1
    BUFFER_LENGTH = -2
    ALIGNMENT = -3
    NOT_DECODED = -4
    INVALID_SIGNING_KEY = -5
    INVALID_VERIFYING_KEY = -6
    INVALID_SIGNATURE = -7
    CONTEXT_TOO_LONG = -8
    INVALID_MESSAGE = -9
    SIGNING_FAILED = -10
    FAULT_DETECTED = -11
  end

  # A status of the C ABI other than OK.
  class Error < StandardError
    attr_reader :status

    def initialize(status)
      @status = status
      name = Status.constants.find { |constant| Status.const_get(constant) == status }
      super(name ? name.to_s.downcase.tr("_", " ") : "unknown status #{status}")
    end
  end

  # The shared library and its functions.
  module Native
    module_function

    def path
      return ENV["FALCON_LIBRARY"] if ENV["FALCON_LIBRARY"]

      windows = Gem.win_platform?
      name = if windows then "fn_dsa.dll"
             elsif RUBY_PLATFORM.include?("darwin") then "libfn_dsa.dylib"
             else "libfn_dsa.so"
             end
      bundled = File.join(__dir__, name)
      return bundled if File.exist?(bundled)

      File.expand_path("../../../zig-out/#{windows ? 'bin' : 'lib'}/#{name}", __dir__)
    end

    pointer = Fiddle::TYPE_VOIDP
    size = Fiddle::TYPE_SIZE_T
    u32 = -Fiddle::TYPE_INT
    status = Fiddle::TYPE_INT
    library = Fiddle.dlopen(path)
    {
      falcon_signing_key_size: [[u32], size],
      falcon_verifying_key_size: [[u32], size],
      falcon_signature_size: [[u32], size],
      falcon_keygen: [[u32, pointer, pointer, size, pointer, size, pointer, size], status],
      falcon_signing_key_decode: [[pointer, size, pointer, size], status],
      falcon_signing_key_clear: [[pointer, size], status],
      falcon_signing_key_to_verifying_key: [[pointer, pointer, size], status],
      falcon_sign: [[pointer, pointer, pointer, size, u32, pointer, size, pointer, size], status],
      falcon_verify: [[pointer, size, pointer, size, pointer, size, u32, pointer, size], status],
      falcon_verifying_key_decode: [[pointer, size, pointer, size], status],
      falcon_verify_decoded: [[pointer, pointer, size, pointer, size, u32, pointer, size], status],
      falcon_verify_batch: [[pointer, size, pointer, -Fiddle::TYPE_INT], status]
    }.each do |name, (arguments, result)|
      function = Fiddle::Function.new(library[name.to_s], arguments, result)
      define_singleton_method(name, &function.method(:call))
    end

    def check(status)
      raise Error, status unless status == Status::OK
    end

    # Memory from malloc (aligned for any type), zeroed and freed when collected.
    def storage(size)
      memory = Fiddle::Pointer.malloc(size, Fiddle::RUBY_FREE)
      memory[0, size] = "\0" * size
      memory
    end

    def bytes(value, name)
      raise TypeError, "#{name} must be a String, not #{value.class}" unless value.is_a?(String)

      value.b
    end

    # A copy of a String argument, or nil (a NULL pointer) when it is empty.
    def optional_bytes(value, name)
      raise TypeError, "#{name} must be a String, not #{value.class}" unless value.is_a?(String)

      value.empty? ? nil : value.b
    end

    def logn(degree)
      raise ArgumentError, "degree must be 512 or 1024, not #{degree.inspect}" unless DEGREES.include?(degree)

      degree == 512 ? 9 : 10
    end

    def degree_of(length, size)
      DEGREES.find { |degree| send(size, logn(degree)) == length }
    end
  end
  private_constant :Native

  def self.signing_key_size(degree)
    Native.falcon_signing_key_size(Native.logn(degree))
  end

  def self.verifying_key_size(degree)
    Native.falcon_verifying_key_size(Native.logn(degree))
  end

  def self.signature_size(degree)
    Native.falcon_signature_size(Native.logn(degree))
  end

  # A decoded verifying key; verification releases the GVL and is thread-safe.
  class VerifyingKey
    attr_reader :degree

    def initialize(encoded)
      @encoded = Native.bytes(encoded, "encoded").freeze
      @degree = Native.degree_of(@encoded.bytesize, :falcon_verifying_key_size)
      raise Error, Status::INVALID_VERIFYING_KEY unless @degree

      @decoded = Native.storage(DECODED_VERIFYING_KEY_SIZE)
      Native.check(Native.falcon_verifying_key_decode(@decoded, DECODED_VERIFYING_KEY_SIZE, @encoded, @encoded.bytesize))
    end

    def bytes
      @encoded
    end
    alias to_s bytes

    def ==(other)
      other.is_a?(VerifyingKey) && bytes == other.bytes
    end
    alias eql? ==

    def hash
      @encoded.hash
    end

    def inspect
      "#<Falcon::VerifyingKey #{degree} #{@encoded[0, 8].unpack1('H*')}...>"
    end

    # True when the signature is valid. Raises Falcon::Error for a bad argument (context over
    # 255 bytes, unknown hash id, external mu not 64 bytes).
    def verify(signature, message, context: "", hash_id: HashId::RAW)
      signature = Native.optional_bytes(signature, "signature")
      message = Native.optional_bytes(message, "message")
      context = Native.optional_bytes(context, "context")
      status = Native.falcon_verify_decoded(@decoded, signature, signature ? signature.bytesize : 0,
                                            context, context ? context.bytesize : 0, hash_id,
                                            message, message ? message.bytesize : 0)
      return false if status == Status::INVALID_SIGNATURE

      Native.check(status)
      true
    end

    # The decoded storage, for verify_batch.
    def decoded_address
      @decoded.to_i
    end
  end

  # A decoded signing key (120 KiB). One signature at a time per key; #clear (or collection)
  # wipes it.
  class SigningKey
    attr_reader :degree

    # Key pair [signing_key, verifying_key] from a 32-byte seed (SecureRandom when nil).
    def self.generate(seed = nil, degree: 512)
      encoded, verifying = generate_encoded(seed, degree: degree)
      begin
        [new(encoded), VerifyingKey.new(verifying)]
      ensure
        encoded.replace("\0" * encoded.bytesize)
      end
    end

    # The encoded keys [signing_key, verifying_key] of generate(seed, degree:), not decoded. The
    # caller wipes the signing key (String#replace) when done with it.
    def self.generate_encoded(seed = nil, degree: 512)
      logn = Native.logn(degree)
      seed = seed.nil? ? SecureRandom.random_bytes(SEED_SIZE) : Native.bytes(seed, "seed")
      raise ArgumentError, "seed must be #{SEED_SIZE} bytes" unless seed.bytesize == SEED_SIZE

      signing_size = Falcon.signing_key_size(degree)
      verifying_size = Falcon.verifying_key_size(degree)
      signing = Native.storage(signing_size)
      verifying = "\0".b * verifying_size
      scratch = Fiddle::Pointer.malloc(KEYGEN_SCRATCH_SIZE, Fiddle::RUBY_FREE)
      begin
        Native.check(Native.falcon_keygen(logn, seed, signing, signing_size, verifying, verifying_size,
                                          scratch, KEYGEN_SCRATCH_SIZE))
        [signing.to_s(signing_size), verifying]
      ensure
        signing[0, signing_size] = "\0" * signing_size
      end
    end

    def self.wiper(decoded, encoded)
      proc do
        Native.falcon_signing_key_clear(decoded, DECODED_SIGNING_KEY_SIZE)
        encoded.replace("\0" * encoded.bytesize)
      end
    end
    private_class_method :wiper

    def initialize(encoded)
      @encoded = Native.bytes(encoded, "encoded")
      @degree = Native.degree_of(@encoded.bytesize, :falcon_signing_key_size)
      raise Error, Status::INVALID_SIGNING_KEY unless @degree

      @signature_size = Falcon.signature_size(@degree)
      @lock = Mutex.new
      @decoded = Native.storage(DECODED_SIGNING_KEY_SIZE)
      ObjectSpace.define_finalizer(self, self.class.send(:wiper, @decoded, @encoded))
      Native.check(Native.falcon_signing_key_decode(@decoded, DECODED_SIGNING_KEY_SIZE, @encoded, @encoded.bytesize))
    end

    def bytes
      @encoded.dup
    end
    alias to_s bytes

    def inspect
      "#<Falcon::SigningKey #{degree}>"
    end

    # Wipe the key; signing afterwards raises Falcon::Error (NOT_DECODED).
    def clear
      @lock.synchronize do
        Native.falcon_signing_key_clear(@decoded, DECODED_SIGNING_KEY_SIZE)
        @encoded.replace("\0" * @encoded.bytesize)
      end
      nil
    end

    def verifying_key
      size = Falcon.verifying_key_size(degree)
      encoded = Native.storage(size)
      @lock.synchronize { Native.check(Native.falcon_signing_key_to_verifying_key(@decoded, encoded, size)) }
      VerifyingKey.new(encoded.to_s(size))
    end

    # Sign the message (raw, pre-hashed or external mu as hash_id says) under the context.
    # randomness: 40 bytes, fresh for each signature; SecureRandom when nil.
    def sign(message, context: "", hash_id: HashId::RAW, randomness: nil)
      message = Native.optional_bytes(message, "message")
      context = Native.optional_bytes(context, "context")
      randomness = randomness.nil? ? SecureRandom.random_bytes(RANDOMNESS_SIZE) : Native.bytes(randomness, "randomness")
      raise ArgumentError, "randomness must be #{RANDOMNESS_SIZE} bytes" unless randomness.bytesize == RANDOMNESS_SIZE

      signature = "\0".b * @signature_size
      @lock.synchronize do
        Native.check(Native.falcon_sign(@decoded, randomness, context, context ? context.bytesize : 0, hash_id,
                                        message, message ? message.bytesize : 0, signature, @signature_size))
      end
      signature
    end
  end

  # Key pair [signing_key, verifying_key], as SigningKey.generate.
  def self.keygen(seed = nil, degree: 512)
    SigningKey.generate(seed, degree: degree)
  end

  # Encoded key pair [signing_key, verifying_key], as SigningKey.generate_encoded.
  def self.keygen_encoded(seed = nil, degree: 512)
    SigningKey.generate_encoded(seed, degree: degree)
  end

  # Decode an encoded verifying key and verify, as VerifyingKey#verify.
  def self.verify(verifying_key, signature, message, context: "", hash_id: HashId::RAW)
    VerifyingKey.new(verifying_key).verify(signature, message, context: context, hash_id: hash_id)
  end

  BatchItem = Struct.new(:key, :signature, :message, :context, :hash_id) do
    def initialize(key, signature, message, context = "", hash_id = HashId::RAW)
      super
    end
  end

  BATCH_ITEM_LAYOUT = "Q9Lx4"
  private_constant :BATCH_ITEM_LAYOUT

  # Items prepared once for verification: their signatures, contexts and messages copied into one
  # native buffer and the C array of items built, so that each #verify is one native call. The batch
  # holds its keys; later changes to the items do not affect it.
  class Batch
    attr_reader :size

    def initialize(items)
      items = items.map { |item| item.is_a?(BatchItem) ? item : BatchItem.new(*item) }
      @size = items.size
      @keys = items.map(&:key)
      @keys.each do |key|
        raise TypeError, "key must be a Falcon::VerifyingKey, not #{key.class}" unless key.is_a?(VerifyingKey)
      end
      fields = items.flat_map do |item|
        [Native.bytes(item.signature, "signature"), Native.bytes(item.context, "context"),
         Native.bytes(item.message, "message")]
      end
      data = fields.join
      @arena = Fiddle::Pointer.malloc([data.bytesize, 1].max, Fiddle::RUBY_FREE)
      @arena[0, data.bytesize] = data unless data.empty?
      address = @arena.to_i
      words = []
      items.each_with_index do |item, index|
        words.push(0, 0, @keys[index].decoded_address)
        3.times do |field|
          length = fields[3 * index + field].bytesize
          words.push(address, length)
          address += length
        end
        words.push(item.hash_id)
      end
      @table = words.pack(BATCH_ITEM_LAYOUT * @size).freeze
    end

    # For each item, whether item.key.verify would return true (false for any error), verified on
    # up to `workers` threads (0: one per CPU, capped at 64) with the GVL released.
    def verify(workers: 0)
      return [] if @size.zero?

      results = "\0".b * @size
      Native.check(Native.falcon_verify_batch(@table, @size, results, [workers, 0].max))
      results.unpack("C*").map { |result| result == 1 }
    end
  end

  # For each item, whether item.key.verify would return true (false for any error), verified on
  # up to `workers` threads (0: one per CPU, capped at 64) with the GVL released.
  # Batch.new(items).verify(workers:) is the same; keep the Batch to verify the same items again.
  def self.verify_batch(items, workers: 0)
    Batch.new(items).verify(workers: workers)
  end
end
