import 'dart:convert';
import 'package:cryptography/cryptography.dart';

final class InvalidIntroductionFormatException implements Exception {
  const InvalidIntroductionFormatException();
}

final class PeerIntroduction {
  const PeerIntroduction({
    required this.displayName,
    required this.avatarHash,
    required this.revision,
    required this.issuedAt,
    required this.signingKeyB64,
    required this.encryptionKeyB64,
    required this.signatureB64,
  });

  final String displayName;
  final String? avatarHash;
  final int revision;
  final DateTime issuedAt;
  final String signingKeyB64;
  final String encryptionKeyB64;
  final String signatureB64;

  static const String _prefix = 'nu0:';

  String toWire() =>
      'nu0:${jsonEncode({'n': displayName, 'a': avatarHash, 'r': revision, 't': issuedAt.millisecondsSinceEpoch ~/ 1000, 's': signingKeyB64.replaceAll('=', ''), 'e': encryptionKeyB64.replaceAll('=', ''), 'x': signatureB64.replaceAll('=', '')})}';

  static PeerIntroduction parse(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith(_prefix)) {
      throw const InvalidIntroductionFormatException();
    }
    try {
      final decoded = jsonDecode(trimmed.substring(_prefix.length));
      if (decoded is! Map) {
        throw const InvalidIntroductionFormatException();
      }
      final name = decoded['n'];
      final avatarHash = decoded['a'];
      final revision = decoded['r'];
      final issuedAtSeconds = decoded['t'];
      final signingKey = decoded['s'];
      final encryptionKey = decoded['e'];
      final signature = decoded['x'];
      if (name is! String ||
          (avatarHash != null && avatarHash is! String) ||
          revision is! num ||
          issuedAtSeconds is! num ||
          signingKey is! String ||
          encryptionKey is! String ||
          signature is! String) {
        throw const InvalidIntroductionFormatException();
      }
      return PeerIntroduction(
        displayName: name,
        avatarHash: avatarHash as String?,
        revision: revision.toInt(),
        issuedAt: DateTime.fromMillisecondsSinceEpoch(
          issuedAtSeconds.toInt() * 1000,
          isUtc: true,
        ),
        signingKeyB64: _withPadding(signingKey),
        encryptionKeyB64: _withPadding(encryptionKey),
        signatureB64: _withPadding(signature),
      );
    } on InvalidIntroductionFormatException {
      rethrow;
    } catch (_) {
      throw const InvalidIntroductionFormatException();
    }
  }

  Map<String, Object?> get _signedFields => <String, Object?>{
    'type': 'nu.profile/0',
    'display_name': displayName,
    'avatar_hash': avatarHash,
    'revision': revision,
    'issued_at': issuedAt.toIso8601String(),
    'signing_key': signingKeyB64,
    'encryption_key': encryptionKeyB64,
  };

  Future<bool> verifySignature() async {
    try {
      final message = utf8.encode(jsonEncode(_signedFields));
      final publicKey = SimplePublicKey(
        base64Decode(signingKeyB64),
        type: KeyPairType.ed25519,
      );
      final signature = Signature(
        base64Decode(signatureB64),
        publicKey: publicKey,
      );
      return await Ed25519().verify(message, signature: signature);
    } catch (_) {
      return false;
    }
  }

  Future<String> identityFingerprint() => identityFingerprintOf(
    base64Decode(signingKeyB64),
    base64Decode(encryptionKeyB64),
  );

  Map<String, Object?> toJson() => <String, Object?>{
    'display_name': displayName,
    'avatar_hash': avatarHash,
    'revision': revision,
    'issued_at': issuedAt.toIso8601String(),
    'signing_key': signingKeyB64,
    'encryption_key': encryptionKeyB64,
    'signature': signatureB64,
  };

  static PeerIntroduction fromJson(Map<String, Object?> json) =>
      PeerIntroduction(
        displayName: json['display_name'] as String,
        avatarHash: json['avatar_hash'] as String?,
        revision: (json['revision'] as num).toInt(),
        issuedAt: DateTime.parse(json['issued_at'] as String),
        signingKeyB64: json['signing_key'] as String,
        encryptionKeyB64: json['encryption_key'] as String,
        signatureB64: json['signature'] as String,
      );

  static String _withPadding(String value) {
    final remainder = value.length % 4;
    if (remainder == 0) return value;
    return value + '=' * (4 - remainder);
  }
}

Future<String> identityFingerprintOf(
  List<int> signingPub,
  List<int> encryptionPub,
) async {
  final digest = await Sha256().hash([
    ...utf8.encode('nu.identity/0'),
    ...signingPub,
    ...encryptionPub,
  ]);
  final hex = digest.bytes
      .take(16)
      .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
      .join()
      .toUpperCase();
  return List.generate(
    8,
    (index) => hex.substring(index * 4, index * 4 + 4),
  ).join(' · ');
}
