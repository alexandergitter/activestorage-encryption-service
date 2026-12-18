require_relative "lib/activestorage_encryption_service/version"

Gem::Specification.new do |spec|
  spec.name = "activestorage-encryption-service"
  spec.version = ActiveStorageEncryptionService::VERSION
  spec.authors = ["Alexander Gitter"]
  spec.email = ["contact@agitter.de"]

  spec.summary = "An ActiveStorage service that wraps other services and encrypts files before they are uploaded/stored."
  spec.homepage = "https://github.com/alexandergitter/activestorage-encryption-service"
  spec.required_ruby_version = ">= 3.0.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage

  spec.files = Dir.glob(["lib/**/*.rb", "README.md", "Rakefile"], base: __dir__)
  spec.require_paths = ["lib"]

  spec.add_dependency "activestorage", ">= 7.0"

  spec.add_development_dependency "rake"
  spec.add_development_dependency "minitest"
  spec.add_development_dependency "minitest-mock"
end
