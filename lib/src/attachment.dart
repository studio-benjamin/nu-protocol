import 'dart:convert';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';

final class NuAttachment {
  NuAttachment._(this.id, this.byteLength, this._key);
  final String id;
  final int byteLength;
  final SecretKey _key;
  static final _cipher = AesGcm.with256bits();
  static const chunkSize = 32 * 1024;
  int get count => (byteLength + chunkSize - 1) ~/ chunkSize;

  // 受信側が暗号化された発言からだけ導ける取得・削除用の権限。
  Future<String> readCapability() async {
    final mac = await Hmac.sha256().calculateMac(
      utf8.encode('nu.photo.read/1:$id'),
      secretKey: _key,
    );
    return base64Encode(mac.bytes);
  }

  Future<Map<String, Object>> descriptor() async => {
    'type': 'nu.blob/1',
    'id': id,
    'size': byteLength,
    'key': base64Encode(await _key.extractBytes()),
  };

  factory NuAttachment.read(Map<String, dynamic> fields) {
    final id = fields['id'], size = fields['size'], key = fields['key'];
    if (fields['type'] != 'nu.blob/1' ||
        id is! String ||
        key is! String ||
        size is! int ||
        size <= 0 ||
        size > 0x1fffffffffffff ||
        id.length != 44 ||
        key.length != 44 ||
        base64Decode(id).length != 32 ||
        base64Decode(key).length != 32 ||
        base64Encode(base64Decode(id)) != id ||
        base64Encode(base64Decode(key)) != key) {
      throw const FormatException('添付情報が不正です');
    }
    return NuAttachment._(id, size, SecretKey(base64Decode(key)));
  }

  List<int> _aad(int index) =>
      utf8.encode(jsonEncode(['nu.blob/1', id, byteLength, index, count]));
  int _length(int index) {
    if (index < 0 || index >= count) {
      throw RangeError.index(index, this, 'index', null, count);
    }
    return index == count - 1 ? byteLength - index * chunkSize : chunkSize;
  }

  static Future<({NuAttachment attachment, List<Uint8List> chunks})> seal(
    Uint8List bytes,
  ) async {
    if (bytes.isEmpty) throw const FormatException('空の画像です');
    final key = await _cipher.newSecretKey();
    final randomId = await _cipher.newSecretKey();
    final ref = NuAttachment._(
      base64Encode(await randomId.extractBytes()),
      bytes.length,
      key,
    );
    final chunks = <Uint8List>[];
    for (var i = 0; i < ref.count; i++) {
      final offset = i * chunkSize;
      final box = await _cipher.encrypt(
        Uint8List.sublistView(bytes, offset, offset + ref._length(i)),
        secretKey: key,
        nonce: _nonce(i),
        aad: ref._aad(i),
      );
      chunks.add(Uint8List.fromList([...box.cipherText, ...box.mac.bytes]));
    }
    return (attachment: ref, chunks: chunks);
  }

  // 添付ごとに新しい鍵を生成し、同じ鍵では片番号を再利用しない。
  static Uint8List _nonce(int index) =>
      (ByteData(12)..setUint64(4, index)).buffer.asUint8List();
  Future<Uint8List> open(int index, Uint8List bytes) async {
    final size = _length(index);
    if (bytes.length != size + 16) throw const FormatException('添付の長さが一致しません');
    final box = SecretBox(
      Uint8List.sublistView(bytes, 0, size),
      nonce: _nonce(index),
      mac: Mac(Uint8List.sublistView(bytes, size)),
    );
    return Uint8List.fromList(
      await _cipher.decrypt(box, secretKey: _key, aad: _aad(index)),
    );
  }
}
