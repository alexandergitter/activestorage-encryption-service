$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "activestorage-encryption-service"
require "active_storage/service/encryption_service"

require "minitest/autorun"
require "minitest/mock"
require "stringio"

FIXTURES_DIR = Pathname.new(__dir__).join("fixtures")

class MockService
  attr_reader :uploads, :ranges
  attr_accessor :block_size

  def initialize
    @uploads = {}
    @ranges = []
    @block_size = 1024
  end

  def upload(key, io, checksum: nil, **options)
    @uploads[key] = { data: io.read, checksum: checksum, options: options }
  end

  def download(key)
    io = StringIO.new(@uploads.fetch(key)[:data])
    yield io.read(block_size) until io.eof?
  end

  def download_chunk(key, range)
    @ranges << range
    @uploads.fetch(key)[:data].byteslice(range)
  end
end
