# nu Protocol Core 草案

[English](SPEC.en.md) · [テストデータ](vectors/core.json)

## 共通表現

文字列を UTF-8 で符号化する。署名対象は下記の順にフィールドを並べた空白なしの JSON。文字列は Dart の jsonEncode と同じエスケープで、Unicode 正規化をしない。null は省略しない。日時は UTC の ISO 8601 形式で秒の小数部は3桁、マイクロ秒の端数があるとき6桁、末尾は Z。バイナリは特記しない限り標準 Base64（パディングあり）。

署名は Ed25519。公開鍵32バイト、署名64バイト。文書・追記の ID は署名前の JSON バイト列を SHA-256 でハッシュして Base64 化する。接頭辞と署名は ID の計算に含めない。署名の検証とは別に、信頼済みの送信者、宛先、会話の起点を照合する。

## nu0: 公開プロフィール

署名する順序は type（nu.profile/0）、display_name、avatar_hash、revision、issued_at、signing_key、encryption_key。公開鍵はそれぞれ Ed25519 と X25519。avatar_hash は未設定なら null。日時は秒精度。

伝送時は nu0: に続けて n、a、r、t、s、e、x の順に JSON を付ける。type を省き、残る6フィールドと署名を対応させる。t は Unix 秒の整数、s、e、x は末尾の = を取り除く。受信側は署名対象の形式に戻して検証する。署名だけで相手を承認しない。

## nuop0: 文書

type（nu.op/0）、from、to、parent、html、issued_at の順で署名し、末尾に signature を加える。from と to は署名公開鍵。parent は親の文書 ID、初版は null。html は HTML 全文または下記の追記文字列。HTML は信頼されない入力として扱い、署名検証はスクリプト実行の許可を意味しない。

推奨: クライアントは、受け取った HTML を、外部と通信できず、端末の機能や他の会話のデータに触れない環境で開く。この隔離は HTML の内容に依存させず、表示する側で行う。

## nuappend1: 追記

type（nu.append/1）、root、stream（messages）、from、to、seq、prev、seen、body、attachments、issued_at の順で署名し、末尾に signature を加える。root は起点文書の ID。外側の文書と送受信者を一致させる。body は text のみを持つオブジェクト。空白だけの本文には添付が必要。attachments は重複しない添付記述子の配列。受信した JSON は再構成後の表現と一致する必要がある。

seq は送信者ごとに1から始め、prev は同じ送信者の直前の追記 ID（初回 null）。seen は相手側の参照済み追記 ID（なければ null）。同じ ID は重複として扱う。同じ送信者・連番で異なる ID があれば競合とし、どちらも自動採用しない。依存先が未着なら保留する。両参照先の論理時刻の最大値に1を加え、null は0とする。論理時刻の昇順、同値なら ID の生バイト列の辞書順に並べる。壁時計は順序に使わない。

## nu.blob/1 添付

記述子は type（nu.blob/1）、id、size、key の順。添付ごとに独立した乱数32バイトの ID と新しい AES-256 鍵を生成する。記述子は暗号化した通信内だけで共有する。size は平文バイト数。先頭から32768バイトずつに分割する。

片番号 i は0から開始。AES-GCM の nonce はゼロ4バイトに i の符号なし64ビットのビッグエンディアン表現を連結する。追加認証データは ["nu.blob/1",id,size,i,片数] の JSON バイト列。暗号文の末尾に16バイトのタグを連結する。再送は同じ暗号文を使い、異なる平文で鍵と nonce の組を再使用しない。

## nue0: 暗号化封筒

送信ごとに一時 X25519 鍵ペアを生成する。受信者の X25519 公開鍵との共有秘密から HKDF-SHA256 で32バイトを導出する。salt は空、info は nu.encrypted/0 の UTF-8。AES-256-GCM で UTF-8 の伝送文字列を暗号化する。nonce は新しい12バイト、追加認証データは空。

伝送順は type（nu.encrypted/0）、to（受信者の暗号化公開鍵）、epk（一時公開鍵）、nonce、ct（暗号文）、mac（16バイトのタグ）。復号後に内側の署名と宛先を検証する。封筒だけでは送信者を特定できない。

## Transport

[相互承認・同期・暗号化配送の仕様](TRANSPORT.md)を参照。プロフィールの照合用表示は UTF-8 の nu.identity/0、署名公開鍵、暗号化公開鍵の生バイトをこの順に連結し、SHA-256 の先頭16バイトを大文字16進数で4桁ずつ区切る。
