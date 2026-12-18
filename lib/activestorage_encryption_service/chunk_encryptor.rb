module ActiveStorageEncryptionService
  # One writer per upload. The caller cannot supply a DEK or select a nonce.
  class ChunkEncryptor
    include Sensitive

    attr_reader :header

    def initialize(kek, plaintext_size, chunk_size: Header::DEFAULT_CHUNK_SIZE)
      @dek = SecureRandom.random_bytes(32).freeze
      wrapper = OpenSSL::Cipher.new("id-aes256-wrap")
      wrapper.encrypt
      wrapper.key = kek
      wrapped_key = wrapper.update(@dek) + wrapper.final

      @header = Header.build(wrapped_key, chunk_size, plaintext_size) do |aad|
        seal("".b, 0, aad)
      end
      @index = 0
      @fingerprints = []
      @lock = Mutex.new
    end

    def next_chunk_size
      header.plaintext_chunk_size(@index) if @index < header.chunk_count
    end

    def rewind
      @lock.synchronize { @index = 0 }
    end

    def encrypt(plaintext)
      @lock.synchronize do
        # Snapshot the input so we hash and encrypt exactly the same bytes.
        bytes = plaintext.b.freeze
        raise ActiveStorage::IntegrityError unless bytes.bytesize == next_chunk_size

        # On checksum passes and retries, a counter may only reproduce its
        # original ciphertext. Never clear these fingerprints on rewind.
        fingerprint = OpenSSL::Digest::SHA256.digest(bytes)
        @fingerprints[@index] ||= fingerprint
        raise ActiveStorage::IntegrityError unless @fingerprints[@index] == fingerprint

        encrypted = seal(bytes, @index + 1, header.aad)
        @index += 1
        encrypted
      end
    end

    private

    def initialize_copy(_other)
      raise TypeError, "cannot copy a chunk encryptor"
    end

    def seal(plaintext, counter, aad)
      aes = OpenSSL::Cipher.new("aes-256-gcm")
      aes.encrypt
      aes.key = @dek
      aes.iv = [0, counter].pack("NQ>")
      aes.auth_data = aad
      data = plaintext.empty? ? "".b : aes.update(plaintext)
      data << aes.final << aes.auth_tag(Header::TAG_SIZE)
    end
  end
end
