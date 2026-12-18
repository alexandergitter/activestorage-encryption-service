"""Regenerate image.jpg.enc with Python 3 and the cryptography package."""

import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap


FIXTURES = Path(__file__).resolve().parent
CHUNK_SIZE = 4096
# Public, deterministic keys for this test vector only.
KEK = bytes(range(32))
DEK = bytes(range(64, 96))


def main():
    image = (FIXTURES / "image.jpg").read_bytes()
    metadata = struct.pack(">IQ", CHUNK_SIZE, len(image))
    aad = b"AS02" + metadata
    envelope = struct.pack(">4sI", b"AS02", 0) + aes_key_wrap(KEK, DEK)
    cipher = AESGCM(DEK)

    # Counter zero authenticates the header. AESGCM appends the tag.
    output = bytearray(envelope + metadata + cipher.encrypt(bytes(12), b"", aad))
    for counter, offset in enumerate(range(0, len(image), CHUNK_SIZE), start=1):
        chunk = image[offset : offset + CHUNK_SIZE]
        output.extend(cipher.encrypt(counter.to_bytes(12, "big"), chunk, aad))

    (FIXTURES / "image.jpg.enc").write_bytes(output)


if __name__ == "__main__":
    main()
