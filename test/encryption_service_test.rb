require "test_helper"
require "active_support/all"
require "active_storage"
require "active_storage/service/disk_service"
require "tmpdir"
require "tempfile"

class EncryptionServiceTest < Minitest::Test
  KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  CHUNK = 1024 * 1024
  RECORD = CHUNK + 16
  HEADER = 76

  def setup
    @primary = MockService.new
    @service = ActiveStorage::Service::EncryptionService.new(primary: @primary, encryption_key: KEY)
  end

  def test_invalid_key_configurations
    [nil, "a" * 63, "a" * 65, "z" * 64].each do |key|
      assert_raises(ArgumentError) do
        ActiveStorage::Service::EncryptionService.new(primary: @primary, encryption_key: key)
      end
    end
  end

  def test_upload_and_portability
    image = File.binread(FIXTURES_DIR.join("image.jpg"))
    checksum = OpenSSL::Digest::MD5.base64digest(image)
    @service.upload("image", StringIO.new(image), checksum: checksum, content_type: "image/jpeg")
    stored = @primary.uploads.fetch("image")
    assert_equal image.bytesize + HEADER + 16, stored[:data].bytesize
    refute_includes stored[:data], image
    assert_equal OpenSSL::Digest::MD5.base64digest(stored[:data]), stored[:checksum]
    assert_equal "image/jpeg", stored[:options][:content_type]

    @primary.uploads["other"] = stored
    @primary.block_size = 1
    assert_equal image, @service.download("other")
    assert_equal image.byteslice(200..), @service.download_chunk("other", 200..)
  end

  def test_failed_plaintext_checksum_does_not_upload
    assert_raises(ActiveStorage::IntegrityError) do
      @service.upload("bad", StringIO.new("data"), checksum: "incorrect")
    end
    assert_empty @primary.uploads
  end

  def test_source_changes_after_checksum_pass
    io = StringIO.new("a".b * CHUNK + "tail")
    checksum = OpenSSL::Digest::MD5.base64digest(io.string)
    def io.rewind
      string.setbyte(-1, 0)
      super
    end

    assert_raises(ActiveStorage::IntegrityError) { @service.upload("file", io, checksum: checksum) }
  end

  def test_download_independently_encrypted_image
    image = load_encrypted_image
    assert_equal image, @service.download("image")

    chunks = []
    @service.download("image") { |chunk| chunks << chunk }
    assert_equal [4096, 4096, 4096, 1842], chunks.map(&:bytesize)
    assert_equal image, chunks.join
  end

  def test_unaligned_range_in_independently_encrypted_image
    image = load_encrypted_image
    range = 5_123...10_678
    assert_equal image.byteslice(range), @service.download_chunk("image", range)

    # Only the two middle records overlap the requested bytes.
    record = 4096 + 16
    assert_equal [0...HEADER, (HEADER + record)...(HEADER + 3 * record)], @primary.ranges
  end

  def test_corrupted_final_tag_stops_stream_before_the_bad_chunk
    image = load_encrypted_image
    data = @primary.uploads["image"][:data]
    data.setbyte(-1, data.getbyte(-1) ^ 1)

    received = "".b
    assert_raises(ActiveStorage::IntegrityError) do
      @service.download("image") { |chunk| received << chunk }
    end
    assert_equal image.byteslice(0, 3 * 4096), received
    assert_raises(ActiveStorage::IntegrityError) { @service.download("image") }
  end

  def test_range_authenticates_the_whole_overlapping_chunk_only
    image = load_encrypted_image
    data = @primary.uploads["image"][:data]
    data.setbyte(HEADER, data.getbyte(HEADER) ^ 1)
    assert_raises(ActiveStorage::IntegrityError) { @service.download_chunk("image", 3000...3005) }
    assert_equal image.byteslice(4096, 5), @service.download_chunk("image", 4096...4101)
  end

  def test_random_ranges_and_backend_read_boundaries
    image = load_encrypted_image
    random = Random.new(42)
    @primary.define_singleton_method(:block_size) { random.rand(1..5000) }
    assert_equal image, @service.download("image")

    30.times do
      start = random.rand(image.bytesize)
      stop = random.rand(start...image.bytesize)
      range = Range.new(start, stop, random.rand(2).zero?)
      assert_equal image.byteslice(range), @service.download_chunk("image", range), range.inspect
    end
  end

  def test_rejects_an_oversized_backend_range_response
    load_encrypted_image
    def @primary.download_chunk(key, range)
      data = super
      range.begin.zero? ? data : data + "extra"
    end
    assert_raises(ActiveStorage::IntegrityError) { @service.download_chunk("image", 0..10) }
  end

  def test_fresh_dek_on_overwrite_and_rejection_of_foreign_chunk
    previous = upload("same content")
    current = upload("same content")
    refute_equal previous.byteslice(8, 40), current.byteslice(8, 40)
    refute_equal previous.byteslice(HEADER..), current.byteslice(HEADER..)
    current[HEADER..] = previous.byteslice(HEADER..)
    assert_raises(ActiveStorage::IntegrityError) { @service.download("file") }
  end

  def test_empty_object_still_requires_an_authenticated_header
    data = upload("")
    assert_equal HEADER, data.bytesize
    assert_equal "", @service.download("file")
    assert_equal "", @service.download_chunk("file", 0..)
    data.setbyte(75, data.getbyte(75) ^ 1)
    assert_raises(ActiveStorage::IntegrityError) { @service.download("file") }
    assert_raises(ActiveStorage::IntegrityError) { @service.download_chunk("file", 0..) }
  end

  def test_full_and_partial_chunks_across_backend_boundaries
    source = "a".b * CHUNK + "b".b * CHUNK + "tail"
    data = upload(source)
    assert_equal HEADER + source.bytesize + 3 * 16, data.bytesize
    @primary.block_size = CHUNK + 80
    chunks = []
    @service.download("file") { |chunk| chunks << chunk }
    assert_equal [CHUNK, CHUNK, 4], chunks.map(&:bytesize)
    assert_equal source, chunks.join
    assert_equal source, @service.download("file")
  end

  def test_exact_chunk_boundaries_and_one_byte_tail
    [[CHUNK], [CHUNK, CHUNK], [CHUNK, 1]].each do |sizes|
      source = "x".b * sizes.sum
      assert_equal HEADER + source.bytesize + sizes.length * 16, upload(source).bytesize
      chunks = []
      @service.download("file") { |chunk| chunks << chunk }
      assert_equal sizes, chunks.map(&:bytesize)
      assert_equal source, chunks.join
    end
  end

  def test_plaintext_ranges
    source = SecureRandom.random_bytes(CHUNK * 2 + 19)
    upload(source)
    [0..0, 0...CHUNK, CHUNK..CHUNK, (CHUNK - 1)..CHUNK, 55...(CHUNK * 2 + 1),
     (..4), (...4), (CHUNK..), (-7..-2), (0..source.size + 10), (2...2), (8..2)].each do |range|
      assert_equal source.byteslice(range), @service.download_chunk("file", range), range.inspect
    end
    assert_equal "", @service.download_chunk("file", (source.size + 1)..)
  end

  def test_reads_only_the_requested_records
    source = "a" * CHUNK + "b" * CHUNK + "tail"
    data = upload(source)
    assert_equal "b", @service.download_chunk("file", CHUNK..CHUNK)
    assert_equal [0...HEADER, (HEADER + RECORD)...(HEADER + 2 * RECORD)], @primary.ranges

    @primary.ranges.clear
    assert_equal "bt", @service.download_chunk("file", (2 * CHUNK - 1)..(2 * CHUNK))
    assert_equal [0...HEADER, (HEADER + RECORD)...data.bytesize], @primary.ranges
  end

  def test_random_access_beyond_32_bit_offsets
    # Python cryptography vector for a 20 GiB + 3 byte object. DEK bytes
    # 96..127, counter 20_481, final plaintext "xyz". No giant file needed.
    header = [
      "4153303200000000" \
      "a3cad1a446c250d517e8bec3eaddab1a55cdfb5e8695e97707a1429d35faa0f85c9b21e014f34c3b" \
      "001000000000000500000003" \
      "a0eb0607f78b6e459ae3899b989e923a"
    ].pack("H*")
    tail = ["9ce0ab3d7c580cd99371674b19cb72f23f10cd"].pack("H*")
    ranges = []
    @primary.define_singleton_method(:download_chunk) do |_key, range|
      ranges << range
      range.begin.zero? ? header : tail
    end

    offset = HEADER + 20 * 1024 * RECORD
    assert_equal "yz", @service.download_chunk("large", (20.gigabytes + 1)..)
    assert_equal [0...HEADER, offset...(offset + 19)], ranges
  end

  def test_modified_bytes_are_never_yielded
    [HEADER, HEADER + 5].each do |offset|
      data = upload("hello")
      data.setbyte(offset, data.getbyte(offset) ^ 1)
      assert_raises(ActiveStorage::IntegrityError) { @service.download("file") { flunk "yielded bad chunk" } }
      assert_raises(ActiveStorage::IntegrityError) { @service.download_chunk("file", 2..3) }
    end
  end

  def test_reordered_or_duplicated_chunk_fails
    data = upload("a" * CHUNK + "b" * CHUNK)
    assert_equal HEADER + 2 * RECORD, data.bytesize
    data[HEADER, RECORD] = data.byteslice(HEADER + RECORD, RECORD)
    assert_raises(ActiveStorage::IntegrityError) { @service.download("file") }
    assert_raises(ActiveStorage::IntegrityError) { @service.download_chunk("file", 0..0) }
    assert_equal "b", @service.download_chunk("file", CHUNK..CHUNK)
  end

  def test_truncated_and_extended_streams
    data = upload("a" * CHUNK + "tail")
    data << "extra"
    assert_raises(ActiveStorage::IntegrityError) { @service.download("file") }

    [HEADER + RECORD + 19, HEADER + RECORD, HEADER - 1, 0].each do |size|
      @primary.uploads["file"][:data] = data.byteslice(0, size)
      assert_raises(ActiveStorage::IntegrityError) { @service.download("file") }
      assert_raises(ActiveStorage::IntegrityError) { @service.download_chunk("file", CHUNK..) }
    end
  end

  def test_disk_service_round_trip
    Dir.mktmpdir do |root|
      disk = ActiveStorage::Service::DiskService.new(root: root)
      service = ActiveStorage::Service::EncryptionService.new(primary: disk, encryption_key: KEY)
      source = SecureRandom.random_bytes(CHUNK + 3)
      service.upload("diskfile", StringIO.new(source), checksum: OpenSSL::Digest::MD5.base64digest(source))
      assert_equal source, service.download("diskfile")
      assert_equal source.byteslice((CHUNK - 2)..), service.download_chunk("diskfile", (CHUNK - 2)..)
      service.open("diskfile", checksum: OpenSSL::Digest::MD5.base64digest(source)) do |io|
        assert_equal source, io.read
      end
      assert_raises(ActiveStorage::IntegrityError) do
        service.open("diskfile", checksum: "incorrect") { flunk "yielded unverified file" }
      end
    end
  end

  private

  def load_encrypted_image
    @primary.uploads["image"] = { data: File.binread(FIXTURES_DIR.join("image.jpg.enc")) }
    File.binread(FIXTURES_DIR.join("image.jpg"))
  end

  def upload(source)
    @service.upload("file", StringIO.new(source))
    @primary.uploads.fetch("file")[:data]
  end
end
