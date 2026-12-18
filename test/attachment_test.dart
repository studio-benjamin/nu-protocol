import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:cryptography/cryptography.dart';
import 'package:nu_protocol/nu_protocol.dart';

void main() {
  test('1MiBの画像を逆順に受信しても元の画像を復元できる', () async {
    final bytes = Uint8List.fromList(
      List.generate(1024 * 1024 + 1, (i) => i % 251),
    );
    final result = await NuAttachment.seal(bytes);
    final ref = NuAttachment.read(await result.attachment.descriptor());
    final out = Uint8List(bytes.length);
    for (var i = ref.count - 1; i >= 0; i--) {
      final part = await ref.open(i, result.chunks[i]);
      out.setAll(i * NuAttachment.chunkSize, part);
    }
    expect(out, orderedEquals(bytes));
  });
  test('差し替え・改変・欠損・範囲外の片を拒否', () async {
    final result = await NuAttachment.seal(
      Uint8List(2 * NuAttachment.chunkSize),
    );
    final ref = result.attachment;
    await expectLater(
      ref.open(1, result.chunks.first),
      throwsA(isA<SecretBoxAuthenticationError>()),
    );
    result.chunks.first[0] ^= 1;
    await expectLater(
      ref.open(0, result.chunks.first),
      throwsA(isA<SecretBoxAuthenticationError>()),
    );
    await expectLater(ref.open(0, Uint8List(1)), throwsFormatException);
    await expectLater(ref.open(2, Uint8List(1)), throwsRangeError);
  });
}
