# nu Protocol Core · Draft

[日本語](SPEC.md) · [Transport](TRANSPORT.md) · [Test vectors](vectors/core.json)

## Encoding

Encode strings as UTF-8. For signatures, serialize compact JSON with fields in the order given below. Match Dart `jsonEncode` string escaping. Preserve Unicode without normalization and retain explicit nulls. Use ISO 8601 UTC timestamps ending in `Z` with three fractional digits, or six when sub-millisecond precision is needed. Unless otherwise noted, binary fields use standard padded Base64.

Use Ed25519 signatures (32-byte public keys, 64-byte signatures). A document or append ID is the Base64 encoding of the SHA-256 digest of the unsigned JSON bytes. Exclude the transfer prefix and signature. Check the trusted sender, intended recipient and conversation root separately from signature verification.

## Public profile · `nu0:`

Sign these fields in order: `type` (`nu.profile/0`), `display_name`, `avatar_hash`, `revision`, `issued_at`, `signing_key`, `encryption_key`. The keys are Ed25519 and X25519 respectively. Use null for a missing avatar hash. Use whole-second precision.

For transfer, prefix the compact JSON with `nu0:`. Omit the type. Map the remaining six fields and the signature to `n`, `a`, `r`, `t`, `s`, `e`, `x`, in that order. Encode `t` as integer Unix seconds. Strip trailing `=` from `s`, `e` and `x`. Reconstruct the signed representation before verifying. A signature alone does not grant approval.

## Document · `nuop0:`

Sign `type` (`nu.op/0`), `from`, `to`, `parent`, `html`, `issued_at` in order, then append `signature`. Both addresses are signing public keys. The parent is the preceding document ID or null for the first revision. The HTML field contains a full HTML document or the append string below. Treat HTML as untrusted input. Signature verification does not authorize script execution.

Recommended: a client should open received HTML in an environment that cannot reach the network, device capabilities or the data of other conversations. Enforce this isolation in the host, not through the content of the HTML.

## Append · `nuappend1:`

Sign `type` (`nu.append/1`), `root`, `stream` (`messages`), `from`, `to`, `seq`, `prev`, `seen`, `body`, `attachments`, `issued_at` in order, then append `signature`. The root is the initial document ID. The addresses must match the enclosing document. The body object has only a `text` field. Blank text requires an attachment. The attachments array contains distinct descriptors. The received JSON must match its reconstructed representation.

Each sender starts at sequence 1. The previous append ID for that sender goes in `prev` (initially null). The referenced append ID from the other sender goes in `seen` (null if absent).

- Deduplicate identical IDs. If one sender has different IDs at the same sequence number, flag a conflict and accept neither automatically.
- Defer entries with missing dependencies. Logical time is one plus the greater logical time of the two references, treating null as zero.
- Sort by ascending logical time, breaking ties lexicographically by raw ID bytes. Never use wall-clock time for ordering.

## Attachment · `nu.blob/1`

Descriptor order: `type` (`nu.blob/1`), `id`, `size`, `key`. Generate an independent random 32-byte ID and a fresh AES-256 key per attachment. Share descriptors only inside encrypted communication. Size counts plaintext bytes. Split the plaintext into consecutive 32,768-byte chunks, with a possibly shorter final chunk.

For zero-based chunk index `i`, form the AES-GCM nonce from four zero bytes followed by the unsigned 64-bit big-endian index. Use the JSON bytes of `["nu.blob/1",id,size,i,chunkCount]` as additional authenticated data. Append the 16-byte tag to the ciphertext. Retry with the same ciphertext. Never reuse a key and nonce pair with different plaintext.

## Encrypted envelope · `nue0:`

Generate an ephemeral X25519 key pair per send. From the shared secret with the recipient’s X25519 public key, derive 32 bytes using HKDF-SHA256 with empty salt and UTF-8 `nu.encrypted/0` as info. Encrypt the UTF-8 transfer string using AES-256-GCM with a fresh 12-byte nonce and empty additional authenticated data.

Transfer fields in order: `type` (`nu.encrypted/0`), `to` (recipient encryption public key), `epk` (ephemeral public key), `nonce`, `ct` (ciphertext), `mac` (16-byte tag). Verify the inner signature and destination after decryption. The envelope alone does not identify the sender.

## Identity comparison and transport

Concatenate UTF-8 `nu.identity/0`, the raw signing public key and the raw encryption public key, in that order. Display the first 16 bytes of the SHA-256 digest in uppercase hexadecimal groups of four digits.

See [peer transport](TRANSPORT.md) for approval, synchronization and encrypted delivery.
