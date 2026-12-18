require "test_helper"

class EncryptingIOTest < Minitest::Test
  def setup
    @source = StringIO.new("hello world".b)
    @io = ActiveStorageEncryptionService::EncryptingIO.new(@source, "k" * 32)
  end

  def test_arbitrary_read_lengths_and_rewind
    assert_equal 76 + 11 + 16, @io.size
    expected = @io.read
    @io.rewind
    assert_equal "AS02", @io.read(4)
    assert_equal expected.byteslice(4, 75), @io.read(75)
    @io.rewind
    assert_equal expected, @io.read
    @io.rewind
    assert_equal expected, @io.read(1000)
  end

  def test_matches_independently_encrypted_image
    expected = File.binread(FIXTURES_DIR.join("image.jpg.enc"))
    kek = (0...32).to_a.pack("C*")
    dek = (64...96).to_a.pack("C*")
    File.open(FIXTURES_DIR.join("image.jpg"), "rb") do |image|
      io = SecureRandom.stub(:random_bytes, dek) do
        ActiveStorageEncryptionService::EncryptingIO.new(image, kek, chunk_size: 4096)
      end
      assert_equal expected, io.read

      random = Random.new(42)
      3.times do
        io.rewind
        data = "".b
        while (part = io.read(random.rand(1..5000)))
          data << part
        end
        assert_equal expected, data
      end
    end
  end

  def test_buffer_and_eof
    buffer = String.new("old buffer content")
    assert_same buffer, @io.read(0, buffer)
    assert_empty buffer
    assert_same buffer, @io.read(nil, buffer)
    assert_equal @io.size, buffer.bytesize
    assert_equal Encoding::BINARY, buffer.encoding
    assert_nil @io.read(1, buffer)
    assert_empty buffer
    assert_equal "", @io.read
    assert_equal "", @io.read(0)
    assert_raises(ArgumentError) { @io.read(-1) }
  end

  def test_checksum_rewinds_the_stream
    checksum = OpenSSL::Digest::MD5.base64digest(@source.string)
    encrypted_checksum = @io.compute_checksum(checksum)
    encrypted = @io.read
    assert_equal @io.size, encrypted.bytesize
    assert_equal OpenSSL::Digest::MD5.base64digest(encrypted), encrypted_checksum
  end

  def test_rejects_modified_plaintext_after_rewind
    @io.read
    @io.rewind
    @source.string.setbyte(0, 0)
    assert_raises(ActiveStorage::IntegrityError) { @io.read }
  end

  def test_rejects_truncated_input
    @source.truncate(3)
    assert_raises(ActiveStorage::IntegrityError) { @io.read }
  end

  def test_rejects_input_larger_than_declared_size
    @source.string << "!"
    assert_raises(ActiveStorage::IntegrityError) { @io.read }
  end

  def test_short_source_reads
    expected = @io.read
    @io.rewind
    def @source.read(length)
      super([length, 2].min)
    end
    assert_equal expected, @io.read
  end
end
