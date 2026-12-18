import 'dart:convert';

import 'package:cryptography/cryptography.dart';

import 'keys.dart';

final class InvalidEncryptedMessageFormatException implements Exception {
  const InvalidEncryptedMessageFormatException();
}

final class WrongRecipientException implements Exception {
  const WrongRecipientException();
}

final class MessageDecryptionException implements Exception {
  const MessageDecryptionException();
}

final class EncryptedEnvelope {
  const EncryptedEnvelope({
    required this.toEncryptionKeyB64,
    required this.ephemeralPublicKeyB64,
    required this.nonceB64,
    required this.cipherTextB64,
    required this.macB64,
  });

  final String toEncryptionKeyB64;
  final String ephemeralPublicKeyB64;
  final String nonceB64;
  final String cipherTextB64;
  final String macB64;

  static const String _prefix = 'nue0:';

  String toTransferString() =>
      '$_prefix${jsonEncode(<String, Object?>{'type': 'nu.encrypted/0', 'to': toEncryptionKeyB64, 'epk': ephemeralPublicKeyB64, 'nonce': nonceB64, 'ct': cipherTextB64, 'mac': macB64})}';

  static bool hasPrefix(String raw) => raw.trim().startsWith(_prefix);

  static EncryptedEnvelope parse(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith(_prefix)) {
      throw const InvalidEncryptedMessageFormatException();
    }
    try {
      final decoded = jsonDecode(trimmed.substring(_prefix.length));
      if (decoded is! Map) {
        throw const InvalidEncryptedMessageFormatException();
      }
      final type = decoded['type'];
      final to = decoded['to'];
      final epk = decoded['epk'];
      final nonce = decoded['nonce'];
      final ct = decoded['ct'];
      final mac = decoded['mac'];
      if (type != 'nu.encrypted/0' ||
          to is! String ||
          epk is! String ||
          nonce is! String ||
          ct is! String ||
          mac is! String) {
        throw const InvalidEncryptedMessageFormatException();
      }
      return EncryptedEnvelope(
        toEncryptionKeyB64: to,
        ephemeralPublicKeyB64: epk,
        nonceB64: nonce,
        cipherTextB64: ct,
        macB64: mac,
      );
    } on InvalidEncryptedMessageFormatException {
      rethrow;
    } catch (_) {
      throw const InvalidEncryptedMessageFormatException();
    }
  }
}

final class MessageCrypto {
  MessageCrypto({required NuRecipient keys}) : _keys = keys;

  final NuRecipient _keys;

  static const String _hkdfInfo = 'nu.encrypted/0';
  static final X25519 _keyExchange = X25519();
  static final AesGcm _aead = AesGcm.with256bits();

  Future<String> encryptFor(
    String recipientEncryptionKeyB64,
    String plaintext,
  ) async {
    final ephemeralKeyPair = await _keyExchange.newKeyPair();
    final ephemeralPublicKey = await ephemeralKeyPair.extractPublicKey();
    final recipientPublicKey = SimplePublicKey(
      base64Decode(recipientEncryptionKeyB64),
      type: KeyPairType.x25519,
    );
    final sharedSecret = await _keyExchange.sharedSecretKey(
      keyPair: ephemeralKeyPair,
      remotePublicKey: recipientPublicKey,
    );
    final derivedKey = await _deriveKey(sharedSecret);
    final secretBox = await _aead.encrypt(
      utf8.encode(plaintext),
      secretKey: derivedKey,
      nonce: _aead.newNonce(),
    );
    final envelope = EncryptedEnvelope(
      toEncryptionKeyB64: recipientEncryptionKeyB64,
      ephemeralPublicKeyB64: base64Encode(ephemeralPublicKey.bytes),
      nonceB64: base64Encode(secretBox.nonce),
      cipherTextB64: base64Encode(secretBox.cipherText),
      macB64: base64Encode(secretBox.mac.bytes),
    );
    return envelope.toTransferString();
  }

  Future<String> decrypt(String raw) async {
    final envelope = EncryptedEnvelope.parse(raw);
    final myEncryptionKeyB64 = await _keys.getEncryptionPublicKeyBase64();
    if (envelope.toEncryptionKeyB64 != myEncryptionKeyB64) {
      throw const WrongRecipientException();
    }
    try {
      final myKeyPair = await _keys.encryptionKeyPair();
      final senderEphemeralKey = SimplePublicKey(
        base64Decode(envelope.ephemeralPublicKeyB64),
        type: KeyPairType.x25519,
      );
      final sharedSecret = await _keyExchange.sharedSecretKey(
        keyPair: myKeyPair,
        remotePublicKey: senderEphemeralKey,
      );
      final derivedKey = await _deriveKey(sharedSecret);
      final secretBox = SecretBox(
        base64Decode(envelope.cipherTextB64),
        nonce: base64Decode(envelope.nonceB64),
        mac: Mac(base64Decode(envelope.macB64)),
      );
      final plainBytes = await _aead.decrypt(secretBox, secretKey: derivedKey);
      return utf8.decode(plainBytes);
    } catch (_) {
      throw const MessageDecryptionException();
    }
  }

  Future<SecretKey> _deriveKey(SecretKey sharedSecret) {
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    return hkdf.deriveKey(
      secretKey: sharedSecret,
      nonce: const <int>[],
      info: utf8.encode(_hkdfInfo),
    );
  }
}
