require "test_helper"

class ChunkCipherTest < Minitest::Test
  include ActiveStorageEncryptionService

  def setup
    @kek = (0...32).to_a.pack("C*")
  end

  def test_format_against_an_independent_vector
    # Generated with Python cryptography's aes_key_wrap and AESGCM.
    dek = (32...64).to_a.pack("C*")
    header = [
      "4153303200000000" \
      "04f8a3c3c302d3b0b7e94b14dcf85ad1da69cd74056ed7907d3cb49fb27799a4104db058f2901adb" \
      "00100000000000000000000b" \
      "6c3e1e2d68458db0133ffd0b5a3d0667"
    ].pack("H*")
    chunk = ["638e04d316fa38c932aaf15b4a4da22bda4806b1675dd30311338b"].pack("H*")

    writer = SecureRandom.stub(:random_bytes, dek) { ChunkEncryptor.new(@kek, 11) }
    assert_equal header, writer.header.to_bytes
    assert_equal chunk, writer.encrypt("hello world")

    reader = ChunkDecryptor.new(@kek, header)
    assert_equal 11, reader.header.plaintext_size
    assert_equal 1_048_576, reader.header.chunk_size
    assert_equal "hello world", reader.decrypt(chunk, 0)
  end

  def test_rejects_every_modified_header_byte
    header = ChunkEncryptor.new(@kek, 11).header.to_bytes
    header.bytesize.times do |i|
      bad_header = header.dup
      bad_header.setbyte(i, header.getbyte(i) ^ 1)
      assert_raises(ActiveStorage::IntegrityError, "offset #{i}") { ChunkDecryptor.new(@kek, bad_header) }
    end
  end

  def test_wrong_key_and_truncated_header
    header = ChunkEncryptor.new(@kek, 11).header.to_bytes
    assert_raises(ActiveStorage::IntegrityError) { ChunkDecryptor.new("x" * 32, header) }
    assert_raises(ActiveStorage::IntegrityError) { ChunkDecryptor.new(@kek, header.byteslice(0, 75)) }
  end

  def test_readers_have_no_encryption_capability
    writer = ChunkEncryptor.new(@kek, 4)
    reader = ChunkDecryptor.new(@kek, writer.header.to_bytes)
    refute_respond_to reader, :encrypt
    refute_respond_to reader.header, :encrypt
    refute_respond_to writer, :decrypt
    assert_raises(ArgumentError) { writer.encrypt("data", 0) }
    assert_raises(TypeError) { writer.dup }
    assert_raises(TypeError) { writer.clone }
  end

  def test_rewind_can_only_replay_the_same_plaintext_at_each_position
    writer = ChunkEncryptor.new(@kek, 8192, chunk_size: 4096)
    first = writer.encrypt("a" * 4096)
    second = writer.encrypt("b" * 4096)
    assert_raises(ActiveStorage::IntegrityError) { writer.encrypt("") }

    writer.rewind
    assert_equal first, writer.encrypt("a" * 4096)
    assert_raises(ActiveStorage::IntegrityError) { writer.encrypt("c" * 4096) }
    assert_equal second, writer.encrypt("b" * 4096)

    reader = ChunkDecryptor.new(@kek, writer.header.to_bytes)
    assert_equal "b" * 4096, reader.decrypt(second, 1)
    assert_equal "a" * 4096, reader.decrypt(first, 0)
    assert_raises(IndexError) { reader.decrypt(first, -1) }
    assert_raises(IndexError) { reader.decrypt(second, 2) }
  end

  def test_header_is_immutable_and_independent_of_the_input_buffer
    bytes = ChunkEncryptor.new(@kek, 42).header.to_bytes.dup
    header = ChunkDecryptor.new(@kek, bytes).header
    bytes.clear
    assert_equal 76, header.to_bytes.bytesize
    assert_predicate header, :frozen?
    [header.to_bytes, header.aad, header.wrapped_key, header.tag].each do |field|
      assert_predicate field, :frozen?
    end
  end

  def test_round_trip_at_both_chunk_size_limits
    [4096, 16_777_216].each do |size|
      writer = ChunkEncryptor.new(@kek, size + 1, chunk_size: size)
      reader = ChunkDecryptor.new(@kek, writer.header.to_bytes)
      assert_equal size, reader.header.chunk_size

      chunk = "a".b * size
      assert_equal chunk, reader.decrypt(writer.encrypt(chunk), 0)
      assert_equal "b", reader.decrypt(writer.encrypt("b"), 1)
    end
  end

  def test_encryption_rejects_chunk_sizes_just_outside_the_limits
    [4095, 16_777_217].each do |size|
      assert_raises(ArgumentError, "chunk size #{size}") do
        ChunkEncryptor.new(@kek, 1, chunk_size: size)
      end
    end
  end

  def test_decryption_rejects_authenticated_chunk_sizes_just_outside_the_limits
    assert_equal 4096, ChunkDecryptor.new(@kek, authenticated_header(4096)).header.chunk_size

    [4095, 16_777_217].each do |size|
      header = authenticated_header(size)
      assert_raises(ActiveStorage::IntegrityError, "chunk size #{size}") do
        ChunkDecryptor.new(@kek, header)
      end
    end
  end

  def test_rejects_unrepresentable_sizes_before_packing
    [nil, -1, 2**64].each do |size|
      assert_raises(ArgumentError) { ChunkEncryptor.new(@kek, size) }
    end
    [0, -1, 2**32].each do |size|
      assert_raises(ArgumentError) { ChunkEncryptor.new(@kek, 1, chunk_size: size) }
    end
  end

  private

  # Construct an empty AS02 object independently of the writer's size checks.
  # Editing an existing header would invalidate its tag and mask a missing check.
  def authenticated_header(chunk_size)
    dek = SecureRandom.random_bytes(32)
    wrapper = OpenSSL::Cipher.new("id-aes256-wrap")
    wrapper.encrypt
    wrapper.key = @kek
    wrapped_key = wrapper.update(dek) + wrapper.final

    metadata = [chunk_size, 0].pack("NQ>")
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.key = dek
    cipher.iv = "\x00".b * 12
    cipher.auth_data = "AS02".b + metadata
    cipher.final
    "AS02".b + [0].pack("N") + wrapped_key + metadata + cipher.auth_tag(16)
  end
end
