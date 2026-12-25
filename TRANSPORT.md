# Peer transport • draft

All examples below use the [core encoding](SPEC.en.md). A signing key identifies a peer. A separate X25519 key addresses an encrypted envelope. Peers must bind both public keys to a verified profile before exchanging private content. A transport address, display name or valid self-signature alone does not establish trust.

## Friend requests

Send the UTF-8 JSON of each control frame inside a `nue0:` envelope. Both the outer frame and the inner signed JSON have a `type`. The outer frame contains the following string fields in addition to `type` and the Base64 Ed25519 `signature`.

| type | JSON string field | fields inside the signed string, in order |
| --- | --- | --- |
| nu.friend-request/0 | request_json | type, from, to, nonce, issued_at |
| nu.friend-ack/0 | ack_json | type, from, to, request_hash, issued_at |
| nu.stash-token/0 | payload_json | type, from, to, token, issued_at |

1. Use signing public keys for `from` and `to`. Generate a fresh 32-byte random nonce for each new request. Sign the exact bytes of the inner JSON string, before escaping it as an outer string. Save the string and signature for retries.
2. A request may include an outer `introduction` with the signed `nu0:` string. Check its signature and match its signing key to the authenticated sender. A previously unknown requester needs this introduction and local approval. Reject blocked peers. Do not silently accept changes to trusted keys.
3. Match inner and outer types, the authenticated sender and the local recipient. Verify the signature over the original string. Obtain consent before acknowledging. For a duplicate request, reuse the stored acknowledgement, including the timestamp and signature.
4. Reverse the two keys for the acknowledgement. Set `request_hash` to Base64(SHA-256(UTF-8(request_json))). Match it against the exact locally retained outbound request. Receiving an acknowledgement never overrides local approval.
5. For a completed pair, concatenate UTF-8(`nu.relationship/0`), the raw 64-byte request signature and the raw 64-byte acknowledgement signature. The relationship ID is Base64 of the SHA-256 digest. If both directions complete, use the pair whose requester has the lexicographically smaller **Base64 string**. Preserve the original establishment time.

The host stores approval, duplicate responses, current keys and revocation state. Check these on every receive and retry, including on reused channels.

## Relay and authentication

Connect to a mutually agreed WebSocket relay using TLS outside loopback. Include the signing public key in the `x-nu-key` header. All frames are JSON text. The relay sends `challenge` with a Base64 `nonce` (32 fresh bytes). Return `auth` with `key` and `sig`. The latter is the Base64 Ed25519 signature over UTF-8(`nu.signal-auth/0`) concatenated with the **decoded** nonce. Wait for `ready`. Never reuse a challenge.

Send `{"type":"relay","to":"…","payload":"nue0:…"}`. The relay forwards `message` with authenticated `from` and unchanged `payload`. Verify the inner sender when present. Control, sync and WebRTC negotiation payloads decrypt to JSON. A relay can observe addressing, timing and ciphertext sizes. Sync acknowledgements rely on authenticated relay attribution and are not signed proofs of receipt.

## nu.sync/1

Each row describes additional fields on an encrypted JSON frame with `type` equal to `nu.sync/1`. Use a separate session per approved peer. IDs here are **outer document IDs**, including for wrapped appends.

| Fields | Receiver action |
| --- | --- |
| offer, reply | Compare up to 64 IDs against stored documents authored by this peer. Return saved and need. |
| saved, need | Record durable receipts and retry missing local documents addressed to this peer. Ignore unrelated receipts. |
| op | Verify the complete nuop0 string, sender, recipient and any embedded append. Persist idempotently before returning saved with that one ID. |
| photoRequest | Check the referenced append was sent by you to this peer. Republish its encrypted chunks, then reply with photoReady. |
| photoReady | Verify the referenced incoming append and fetch missing chunks. |

On reconnect, send all locally authored IDs for that recipient in batches, including an empty offer if none exist. Only the first batch requests a reply. A peer replying with its own inventory sets `reply` to false throughout. A valid offer signals support for appends. Until then use full documents. A receipt may omit `need`. An append goes into the outer document's `html` field with `parent` set to the append root.

The reference live path accepts up to 24,000 UTF-8 bytes of serialized op and waits two seconds for a matching peer and ID receipt. Larger messages, timeouts and unavailable peers can use the transports below. Retain the same signed operation across retries. A missing receipt is not evidence that a message was lost.

## Direct transfer

- LAN discovery uses mDNS `_nu._tcp` with TXT field `key` containing the signing public key. Use the advertised TCP port. Send one UTF-8 encrypted envelope followed by LF per connection. Read one line, `ok` after successful storage or `error` on failure.
- WebRTC negotiation uses encrypted relay JSON. Use `nu.rtc-offer/0` and `nu.rtc-answer/0` with `sdp`. Use `nu.rtc-candidate/0` with `candidate`, `sdp_mid`, `sdp_mline_index`. Buffer early candidates until the remote description is installed. On the ordered data channel labeled `nu`, send the envelope as a text message. Wait for `ok` or `error` before sending another document.
- Direct and mailbox envelopes decrypt to a transfer string such as `nuop0:…`. Verify the signed document and its recipient even when the transport is authenticated. Do not run arbitrary received HTML in a privileged context.

## Offline mailbox

The recipient generates a per-peer random 32-byte Base64 token. Register it with the relay using `stash-token-add` and `token`. Send the token to the authorized sender inside a signed, encrypted `nu.stash-token/0` frame. Reject older or equal issued_at values for a previously accepted token. Revoke using `stash-token-remove`. Keep these capabilities out of logs.

The sender transmits `stash` with `to`, the encrypted `payload` and `token`. A `stashed` response contains `to` and an opaque `id`. It means queued only. A `stash-error` contains `to` and `reason`. On reconnect the recipient gets `stash-deliver` with `id`, `from`, `payload` and `stored_at` in Unix milliseconds. Check authorization, decrypt, validate and persist before sending `stash-ack` with that mailbox ID. Send `saved` with the document ID separately. Deduplicate by document ID, never by mailbox ID. The reference deployment retains pending items for up to seven days. Retry unconfirmed items after expiry.

## Encrypted attachment storage

Storage is optional. Agree on an HTTPS base URL independently. Use JSON POST under `/nu/photo/` with `Content-Type: application/json` and `x-nu-resource` equal to the lowercase hex of the decoded attachment ID. The reference profile supports 1–128 chunks (up to 4 MiB).

- Generate a separate 32-byte random `writer` encoded in lowercase hex. Compute `reader` as Base64(HMAC-SHA256(attachment key, UTF-8(`nu.photo.read/1:` + Base64 attachment ID))). Compute `readHash` as lowercase hex SHA-256 of the UTF-8 reader string.
- `create` takes count, writer, readHash. A retry with matching metadata may return `present`, the stored zero-based indices. Upload only missing chunks via `put` with writer, index, bytes (Base64 ciphertext with tag).
- `get` takes reader and index, returning bytes. Verify each tag and the declared total length before saving. Call `remove` with reader after saving. The storage service never receives the attachment key. If temporary storage expires, request the original from its sender.
