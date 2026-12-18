require "active_storage/service"
require "activestorage-encryption-service"

module ActiveStorage
  class Service::EncryptionService < Service
    include ActiveStorageEncryptionService::Sensitive

    attr_reader :primary
    delegate :delete, :delete_prefixed, :exist?, :url, to: :@primary

    def self.build(primary:, encryption_key:, name:, configurator:, **config)
      new(primary: configurator.build(primary), encryption_key: encryption_key).tap do |service_instance|
        service_instance.name = name
      end
    end

    def initialize(primary:, encryption_key:)
      unless encryption_key.is_a?(String) && encryption_key.match?(/\A[0-9a-fA-F]{64}\z/)
        raise ArgumentError, "encryption_key must be a 64-character hexadecimal string"
      end

      @primary = primary
      @kek = [encryption_key].pack("H*").freeze
    end

    def upload(key, io, checksum: nil, **options)
      encrypted = ActiveStorageEncryptionService::EncryptingIO.new(io, @kek)
      checksum = encrypted.compute_checksum(checksum) if checksum
      @primary.upload key, encrypted, checksum: checksum, **options
    end

    def download(key, &block)
      unless block
        data = "".b
        download(key) { |chunk| data << chunk }
        return data
      end

      stream = ActiveStorageEncryptionService::DecryptingStream.new(@kek)
      @primary.download(key) { |bytes| stream.feed(bytes, &block) }
      stream.finish!
    end

    def download_chunk(key, range)
      bytes = @primary.download_chunk(key, 0...ActiveStorageEncryptionService::Header::SIZE)
      decryptor = ActiveStorageEncryptionService::ChunkDecryptor.new(@kek, bytes)
      header = decryptor.header
      start, stop = range_bounds(range, header.plaintext_size)
      return "".b if start >= stop

      first = start / header.chunk_size
      last = (stop - 1) / header.chunk_size
      offsets = header.ciphertext_offset(first)...header.ciphertext_offset(last + 1)
      data = @primary.download_chunk(key, offsets)
      raise ActiveStorage::IntegrityError unless data&.bytesize == offsets.size

      result = "".b
      (first..last).each do |index|
        offset = header.ciphertext_offset(index) - offsets.begin
        record = data.byteslice(offset, header.encrypted_chunk_size(index))
        chunk = decryptor.decrypt(record, index)
        skip = index == first ? start % header.chunk_size : 0
        result << chunk.byteslice(skip, stop - start - result.bytesize)
      end
      result
    end

    private

    # Normalize to a half-open interval before rounding to chunk boundaries.
    def range_bounds(range, size)
      start = range.begin || 0
      stop = range.end || size
      start += size if start.negative?
      stop += size if stop.negative?
      stop += 1 if range.end && !range.exclude_end?
      [[start, 0].max, [stop, size].min]
    end
  end
end
