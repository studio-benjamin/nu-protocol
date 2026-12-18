import 'dart:convert';
import 'dart:io';
import 'package:cryptography/cryptography.dart';
import 'package:nu_protocol/nu_protocol.dart';
import 'package:test/test.dart';

class Receiver implements NuRecipient {
  final pair = X25519().newKeyPair();
  @override
  Future<SimpleKeyPair> encryptionKeyPair() => pair;
  @override
  Future<String> getEncryptionPublicKeyBase64() async =>
      base64Encode((await (await pair).extractPublicKey()).bytes);
}

void main() {
  final data = jsonDecode(File('vectors/core.json').readAsStringSync());
  final op = SharedHtmlOp.parse(data['op']);
  test('signed identity binds both public keys', () async {
    final intro = PeerIntroduction.parse(data['intro']);
    expect(await intro.verifySignature(), isTrue);
    expect(intro.signingKeyB64, op.fromSigningKeyB64);
    expect(
      await PeerIntroduction.parse(
        (data['intro'] as String).replaceFirst('Alice', 'Bob'),
      ).verifySignature(),
      isFalse,
    );
  });
  test('document signature, content ID and UTF-8 round trip', () async {
    expect(await op.verifySignature(), isTrue);
    expect(await op.contentId(), data['root']);
    expect(op.toTransferString(), data['op']);
    expect(
      await SharedHtmlOp.parse(
        op.toTransferString().replaceFirst('こんにちは', 'hello'),
      ).verifySignature(),
      isFalse,
    );
  });
  test('append references survive reordering and duplication', () async {
    final entries = <NuAppend>[];
    for (final event in data['events']) {
      final item = await NuAppend.verify(
        event['wire'],
        root: data['root'],
        from: op.fromSigningKeyB64,
        to: op.toSigningKeyB64,
      );
      expect(item.id, event['id']);
      entries.add(item);
    }
    expect(
      NuTimeline.resolve([entries.last]).pending,
      contains(entries.last.id),
    );
    expect(
      NuTimeline.resolve([...entries.reversed, entries.first]).ordered,
      entries,
    );
    await expectLater(
      NuAppend.verify(
        entries.first.wire,
        root: data['root'],
        from: op.toSigningKeyB64,
        to: op.fromSigningKeyB64,
      ),
      throwsFormatException,
    );
  });
  test('only the intended receiver opens the envelope', () async {
    final receiver = Receiver();
    final sender = MessageCrypto(keys: Receiver());
    final wire = await sender.encryptFor(
      await receiver.getEncryptionPublicKeyBase64(),
      data['op'],
    );
    expect(await MessageCrypto(keys: receiver).decrypt(wire), data['op']);
    await expectLater(
      sender.decrypt(wire),
      throwsA(isA<WrongRecipientException>()),
    );
  });
}
