module ActiveStorageEncryptionService
  # The primary service can split a header, chunk or tag across any
  # number of yields. Buffer only the current authenticated record.
  class DecryptingStream
    include Sensitive

    def initialize(kek)
      @kek = kek
      @buffer = "".b
      @index = 0
    end

    def feed(bytes)
      offset = 0
      while offset < bytes.bytesize
        length = record_size
        count = [length - @buffer.bytesize, bytes.bytesize - offset].min
        @buffer << bytes.byteslice(offset, count)
        offset += count
        next unless @buffer.bytesize == length

        if @decryptor
          yield @decryptor.decrypt(@buffer, @index)
          @index += 1
        else
          @decryptor = ChunkDecryptor.new(@kek, @buffer)
          @kek = nil
        end
        @buffer.clear
      end
    end

    def finish!
      raise ActiveStorage::IntegrityError unless @decryptor && @index == @decryptor.header.chunk_count && @buffer.empty?
    end

    private

    def record_size
      return Header::SIZE unless @decryptor
      raise ActiveStorage::IntegrityError if @index == @decryptor.header.chunk_count

      @decryptor.header.encrypted_chunk_size(@index)
    end
  end
end
