# nu Protocol

[Manifesto](MANIFESTO.md) · [日本語で読む](MANIFESTO.ja.md) · [Contribute](CONTRIBUTING.md)

**When does rain become a reply?**

In nu, a single HTML page holds both the history of a conversation and the interface for its next response. The protocol defines how independent clients can exchange signed revisions of that page.

## What works today

This repository contains draft wire formats for exchanging signed HTML documents, chat events and encrypted attachments between peers. The standalone Dart reference library has no Flutter, account service or AI dependency.

nu は、署名した文書と追記を相手と交換するためのプロトコルです。独自のクライアントや中継サーバーを実装できます。公式アプリ、運用環境、ブランド素材はこのリポジトリに含みません。

## Explore the protocol

- Core formats and canonical encoding · [English](SPEC.en.md) · [日本語](SPEC.md)
- [Friend approval, sync, direct transfer and offline delivery](TRANSPORT.md)
- [Interoperability vectors](vectors/core.json) and [tests](test/)
- [Two-peer example](example/pair.dart)

## Try it locally

Use Dart 3.10 or newer with a compatible dependency resolution. From the repository root run

```sh
dart pub get
dart analyze
dart test
dart run example/pair.dart
```

Expected output: `Relationship, encrypted sync and receipt OK`

The example generates temporary identities, exchanges a signed request and acknowledgement, negotiates missing content and verifies an encrypted document using in-memory storage. It makes no network requests by default. With a compatible test relay already listening on 127.0.0.1:8976, run `dart run example/pair.dart --loopback` to also test WebSocket authentication, offline storage, reconnection and deduplication.

## Integration boundary

Import `package:nu_protocol/nu_protocol.dart`. Implement `NuSigner` and `NuRecipient` for your own key storage. Supply your own transport, trust decisions and durable storage. The reference codecs are a draft. They do not implement a complete relay, UI, push notifications, WebRTC engine or HTML sandbox. A valid signature identifies a key, not a trusted person. Verify identities, limit resource use, and isolate untrusted HTML. These examples are not an independent security audit.

The example and test keys are ephemeral. The fixed vectors contain synthetic public data and signatures only. Never use the sample identities for real communication.

## License

The specification, reference code, examples and tests in this repository are licensed under [Apache License 2.0](LICENSE).
