module ActiveStorageEncryptionService
  class EncryptingIO
    include Sensitive

    def initialize(io, kek, chunk_size: Header::DEFAULT_CHUNK_SIZE)
      @io = io
      @encryptor = ChunkEncryptor.new(kek, io.size, chunk_size: chunk_size)
      @header = @encryptor.header
      reset
    end

    def size
      @header.encrypted_size
    end

    def rewind
      @io.rewind
      @encryptor.rewind
      reset
      0
    end

    def read(length = nil, buffer = nil)
      raise ArgumentError, "negative length" if length && length.negative?

      buffer ||= "".b
      buffer.clear.force_encoding(Encoding::BINARY)

      while length.nil? || buffer.bytesize < length
        if @offset == @pending.bytesize
          chunk_size = @encryptor.next_chunk_size
          break unless chunk_size

          @pending = next_chunk(chunk_size)
          @offset = 0
        end

        count = @pending.bytesize - @offset
        count = [count, length - buffer.bytesize].min if length
        buffer << @pending.byteslice(@offset, count)
        @offset += count
      end

      buffer unless buffer.empty? && length && length.positive?
    end

    # Active Storage supplies a plaintext checksum, while the primary
    # service needs a checksum of the exact bytes it will store.
    def compute_checksum(expected)
      @plaintext_digest = OpenSSL::Digest::MD5.new
      digest = OpenSSL::Digest::MD5.new
      buffer = "".b
      digest << buffer while read(@header.chunk_size, buffer)
      raise ActiveStorage::IntegrityError unless @plaintext_digest.base64digest == expected

      @plaintext_digest = nil
      rewind
      digest.base64digest
    end

    private

    def reset
      check_eof! if @header.plaintext_size.zero?
      @pending = @header.to_bytes
      @offset = 0
    end

    def check_eof!
      extra = @io.read(1)
      raise ActiveStorage::IntegrityError unless extra.nil? || extra.empty?
    end

    def next_chunk(length)
      plaintext = "".b
      while plaintext.bytesize < length
        part = @io.read(length - plaintext.bytesize)
        raise ActiveStorage::IntegrityError if part.nil? || part.empty?

        plaintext << part
      end
      @plaintext_digest << plaintext if @plaintext_digest
      encrypted = @encryptor.encrypt(plaintext)
      check_eof! unless @encryptor.next_chunk_size
      encrypted
    end
  end
end
