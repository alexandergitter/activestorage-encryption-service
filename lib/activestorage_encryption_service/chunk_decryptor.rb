module ActiveStorageEncryptionService
  class ChunkDecryptor
    include Sensitive

    attr_reader :header

    def initialize(kek, header_bytes)
      @header = Header.new(header_bytes)
      wrapper = OpenSSL::Cipher.new("id-aes256-wrap")
      wrapper.decrypt
      wrapper.key = kek
      @dek = (wrapper.update(header.wrapped_key) + wrapper.final).freeze
      open_record(header.tag, 0)
    rescue OpenSSL::Cipher::CipherError
      raise ActiveStorage::IntegrityError
    end

    def decrypt(data, index)
      raise ActiveStorage::IntegrityError unless data.bytesize == header.encrypted_chunk_size(index)

      open_record(data, index + 1)
    end

    private

    def open_record(data, counter)
      aes = OpenSSL::Cipher.new("aes-256-gcm")
      aes.decrypt
      aes.key = @dek
      aes.iv = [0, counter].pack("NQ>")
      aes.auth_tag = data.byteslice(-Header::TAG_SIZE, Header::TAG_SIZE)
      aes.auth_data = header.aad
      ciphertext = data.byteslice(0, data.bytesize - Header::TAG_SIZE)
      # Do not expose output from update until final verifies the tag.
      plaintext = ciphertext.empty? ? "".b : aes.update(ciphertext)
      plaintext << aes.final
    rescue OpenSSL::Cipher::CipherError
      raise ActiveStorage::IntegrityError
    end
  end
end
