# nu Protocol Core

通信形式の草案とDart参照実装。相手の公開鍵と交換するバイト列があれば、独自のアプリから文書の版、追記、添付を扱える。Flutter、特定の中継サーバー、AIサービスへの依存はない。

- [通信仕様](SPEC.md)
- [他言語で検証するための固定サンプル](vectors/core.json)
- [署名・文書ID・表示順のテスト](test/core_test.dart)
- [分割添付のテスト](test/attachment_test.dart)

```sh
dart pub get
dart analyze
dart test
```

実装の入口は `lib/nu_protocol.dart`。署名には NuSigner、復号には NuRecipient を実装する。鍵の保管と相手の承認はホストの責任。テストデータは架空のプロフィールと一時鍵で作成した。実在する相手の識別には使わない。

この草案はメッセージ形式を対象とする。友達の相互承認、ピアの発見、同期・配送、通知、HTML実行環境は未収録。これだけで既存アプリの接続先に参加できるわけではない。公開ライセンスは未決定。
