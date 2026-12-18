module ActiveStorageEncryptionService
  # Immutable AS02 wire format and layout. Only ChunkDecryptor authenticates
  # a received header. No unwrapped key material belongs here.
  class Header
    include Sensitive

    FORMAT = "AS02".b.freeze
    KEY_ID = 0
    SIZE = 76
    TAG_SIZE = 16
    MIN_CHUNK_SIZE = 4 * 1024
    MAX_CHUNK_SIZE = 16 * 1024 * 1024
    DEFAULT_CHUNK_SIZE = 1024 * 1024

    attr_reader :chunk_size, :plaintext_size, :wrapped_key, :tag, :aad

    def self.build(wrapped_key, chunk_size, plaintext_size)
      unless plaintext_size.is_a?(Integer) && plaintext_size.between?(0, 2**64 - 1)
        raise ArgumentError, "upload IO must have a known 64-bit byte size"
      end
      unless chunk_size.is_a?(Integer) && chunk_size.between?(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
        raise ArgumentError, "chunk size must be an integer between #{MIN_CHUNK_SIZE} and #{MAX_CHUNK_SIZE} bytes"
      end

      metadata = [chunk_size, plaintext_size].pack("NQ>")
      tag = yield FORMAT + metadata
      new(FORMAT + [KEY_ID].pack("N") + wrapped_key + metadata + tag)
    end

    def initialize(bytes)
      raise ActiveStorage::IntegrityError unless bytes&.bytesize == SIZE

      @bytes = bytes.b.freeze
      format, key_id, wrapped, metadata, tag = @bytes.unpack("a4Na40a12a16")
      @chunk_size, @plaintext_size = metadata.unpack("NQ>")
      raise ActiveStorage::IntegrityError unless format == FORMAT && key_id == KEY_ID
      raise ActiveStorage::IntegrityError unless chunk_size.between?(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)

      @wrapped_key = wrapped.freeze
      @tag = tag.freeze
      # Keep the mutable key envelope and storage location out of AAD.
      @aad = (FORMAT + metadata).freeze
      freeze
    end

    def to_bytes
      @bytes
    end

    def chunk_count
      (plaintext_size + chunk_size - 1) / chunk_size
    end

    def plaintext_chunk_size(index)
      raise IndexError, "chunk out of bounds" unless index.is_a?(Integer) && index.between?(0, chunk_count - 1)

      [chunk_size, plaintext_size - index * chunk_size].min
    end

    def encrypted_chunk_size(index)
      plaintext_chunk_size(index) + TAG_SIZE
    end

    def ciphertext_offset(index)
      SIZE + [index * chunk_size, plaintext_size].min + index * TAG_SIZE
    end

    def encrypted_size
      ciphertext_offset(chunk_count)
    end
  end
end
