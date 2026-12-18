require "test_helper"
require "active_support/json"
require "pp"
require "yaml"

class SerializationTest < Minitest::Test
  include ActiveStorageEncryptionService

  def setup
    kek = "k" * 32
    service = ActiveStorage::Service::EncryptionService.new(primary: MockService.new, encryption_key: kek.unpack1("H*"))
    writer = ChunkEncryptor.new(kek, 4)
    reader = ChunkDecryptor.new(kek, writer.header.to_bytes)
    io = EncryptingIO.new(StringIO.new("data"), kek)
    io.read(77)
    stream = DecryptingStream.new(kek)
    stream.feed(writer.header.to_bytes + "partial")
    @objects = [service, writer.header, writer, reader, io, DecryptingStream.new(kek), stream]
  end

  def test_inspection_and_json_include_only_class_names
    @objects.each do |object|
      name = object.class.name
      assert_equal "#<#{name}>", object.inspect
      assert_equal object.inspect, object.pretty_inspect.strip
      assert_equal({ "class" => name }, object.as_json)
      assert_equal [{ "class" => name }], JSON.parse([object].to_json)
    end
  end

  def test_cannot_dump_key_material_or_buffers
    @objects.each do |object|
      assert_raises(TypeError) { Marshal.dump([object]) }
      assert_raises(TypeError) { YAML.dump([object]) }
    end
  end
end
