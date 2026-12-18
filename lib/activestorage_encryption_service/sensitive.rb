module ActiveStorageEncryptionService
  # These objects can hold keys or plaintext, including through nested IOs.
  module Sensitive
    def inspect
      "#<#{self.class}>"
    end

    def as_json(*)
      { "class" => self.class.name }
    end

    def marshal_dump
      raise TypeError, "cannot serialize #{self.class}"
    end

    def encode_with(_coder)
      raise TypeError, "cannot serialize #{self.class}"
    end
  end
end
