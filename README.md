# ActiveStorageEncryptionService

Wrap an Active Storage service to encrypt and authenticate uploads while keeping
byte-range downloads efficient. Ruby's OpenSSL library must support
`aes-256-gcm` and `id-aes256-wrap`.

**Experimental.** This code has not undergone an independent security audit.

## Configuration

Add this repository to your Gemfile. Generate a random 256-bit key once with
`ruby -rsecurerandom -e 'puts SecureRandom.hex(32)'` and store it in Rails
credentials. Keep a secure backup. Losing or replacing this key makes existing
objects unreadable.

In `config/storage.yml`, reference an existing primary service such as `local`:

```yaml
encrypted:
  service: Encryption
  primary: local
  encryption_key: "<%= Rails.application.credentials.storage_encryption_key %>"
```

Use the encryption service for uploads and downloads. A URL issued by the
primary service serves ciphertext. Use a Rails proxy route for plaintext.

Uploads require binary IO positioned at the start with a known byte size.
When Active Storage supplies a checksum, the wrapper reads the source twice
and requires a rewindable IO. It verifies the plaintext checksum and sends
the primary service a checksum of the encrypted bytes. Keep the source
unchanged throughout the upload.

## How it works

Each upload gets a fresh random 32-byte data encryption key (DEK), even when
overwriting an existing object. The configured key wraps the DEK using
[AES-256 Key Wrap](https://www.rfc-editor.org/rfc/rfc3394). Each object starts
with a 76-byte header containing the wrapped DEK, followed by zero or more
encrypted chunks.

```text
+--------------------------------+--------------------+
| Envelope and metadata (60 B)   | Header tag (16 B)  |  76-byte header
+--------------------------------+--------------------+
| First encrypted chunk          | Chunk tag (16 B)   |
+--------------------------------+--------------------+
| ...                            | ...                |
+--------------------------------+--------------------+
| Last encrypted chunk           | Chunk tag (16 B)   |
+--------------------------------+--------------------+
```

All integers in the header are unsigned and big-endian.

| Offset | Bytes | AS02 header field |
| ---: | ---: | --- |
| 0 | 4 | Format identifier `AS02` |
| 4 | 4 | Key encryption key ID, currently always zero |
| 8 | 40 | Wrapped DEK |
| 48 | 4 | Plaintext chunk size, 1 MiB by default |
| 52 | 8 | Plaintext file size in bytes |
| 60 | 16 | Header authentication tag |

To generate the header authentication tag, the service uses AES-256-GCM
with the DEK, an empty plaintext and a nonce of 12 zero bytes. An empty
file consists of the authenticated header alone.

The writer and reader accept chunk sizes from 4 KiB through 16 MiB, inclusive.
The final chunk can be shorter than 4 KiB and has no padding.
The service encrypts each chunk independently with AES-256-GCM using the DEK.
Chunk nonces start at one and increment by one, encoded as 12-byte big-endian
integers. Each ciphertext chunk is followed by a 16-byte tag.

For both the header and the chunks, the additional authenticated data is the
format identifier followed by the chunk size and file size.

## Downloads and integrity

`download_chunk` reads the header and then fetches the complete encrypted
chunks overlapping the requested range in one contiguous read. For example,
the first 100 MiB of a 20 GiB file requires two reads totaling 100 MiB plus
1,676 bytes. Only the header and fetched chunks are verified.

A streaming `download` yields each chunk after its tag verifies. A later
failure can still raise `ActiveStorage::IntegrityError` after earlier chunks
have been delivered. A complete download checks for missing or extra data.

You can copy a whole object to another backend or storage key that uses
the same encryption key. This portability also means the service cannot
detect replacement with another complete valid object or an older version.
The header exposes the plaintext size.
