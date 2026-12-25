# Contributing to nu Protocol

[Manifesto](MANIFESTO.md) · [Core draft](SPEC.en.md) · [Transport draft](TRANSPORT.md)

How can a shared page remain usable across different clients? You can contribute without installing Flutter or using an AI service. English and Japanese are both welcome.

## Try a first contribution

- **Implement one document round trip.** Load `op` from [the public fixtures](vectors/core.json) in a language of your choice. Parse it, serialize it again, and compare the exact UTF-8 bytes. Check the document ID against `root`. See [the Dart test](test/core_test.dart) for the expected behavior.
- **Read the two drafts side by side.** Compare [English](SPEC.en.md) and [Japanese](SPEC.md). If two readings could produce different bytes, share a small synthetic example and the two possible outcomes.
- **Describe a new way to reply.** What does each person see? What stays private until Send? What should a person using a different client be able to do? A sketch or a few sentences is enough.

## Discuss a change

Search [existing issues](https://github.com/studio-benjamin/nu-protocol/issues) first. For a protocol change, open an issue describing the interaction, the proposed wire representation, and what an older client would receive. Separate changes to the shared format from choices a client can make independently.

Use invented names and synthetic data. Keep private messages, keys, tokens, and sensitive security reports out of public issues and pull requests.

## Send a pull request

Keep the change focused. Explain what you tested and what remains unverified. For changes to wire behavior, include a reproducible fixture and test, update both language versions of the relevant core section, and explain compatibility with existing data.

Run the [README checks](README.md#try-it-locally) for Dart changes. For documentation, check relative links and examples. If the implementation and the draft disagree, describe both behaviors so others can reproduce the difference.

## 日本語で参加するには

日本語での Issue やプルリクエストも歓迎します。たとえば「天気で返事をする」という体験を別のアプリでも成立させるには、何を共有し、何を端末に残すべきでしょうか。まずは各端末の画面と操作を言葉で説明するだけでも議論を始められます。

仕様変更の提案には、既存のアプリで受け取った場合の挙動も添えてください。例には架空のデータを使い、実際の会話や秘密鍵、非公開のセキュリティ情報は投稿しないでください。
