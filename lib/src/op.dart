import 'dart:convert';
import 'package:cryptography/cryptography.dart';

const kSharedHtmlOpPrefix = 'nuop0:';

final class InvalidOpFormatException implements Exception {
  const InvalidOpFormatException();
}

final class SharedHtmlOp {
  const SharedHtmlOp({
    required this.fromSigningKeyB64,
    required this.toSigningKeyB64,
    required this.parentContentId,
    required this.html,
    required this.issuedAt,
    required this.signatureB64,
  });

  final String fromSigningKeyB64;
  final String toSigningKeyB64;

  final String? parentContentId;
  final String html;
  final DateTime issuedAt;
  final String signatureB64;

  Map<String, Object?> get signedFields => <String, Object?>{
    'type': 'nu.op/0',
    'from': fromSigningKeyB64,
    'to': toSigningKeyB64,
    'parent': parentContentId,
    'html': html,
    'issued_at': issuedAt.toIso8601String(),
  };

  Future<String> contentId() async {
    final digest = await Sha256().hash(utf8.encode(jsonEncode(signedFields)));
    return base64Encode(digest.bytes);
  }

  String toTransferString() =>
      '$kSharedHtmlOpPrefix${jsonEncode(<String, Object?>{...signedFields, 'signature': signatureB64})}';

  static SharedHtmlOp parse(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith(kSharedHtmlOpPrefix)) {
      throw const InvalidOpFormatException();
    }
    try {
      final decoded = jsonDecode(trimmed.substring(kSharedHtmlOpPrefix.length));
      if (decoded is! Map) {
        throw const InvalidOpFormatException();
      }
      final type = decoded['type'];
      final from = decoded['from'];
      final to = decoded['to'];
      final parent = decoded['parent'];
      final html = decoded['html'];
      final issuedAt = decoded['issued_at'];
      final signature = decoded['signature'];
      if (type != 'nu.op/0' ||
          from is! String ||
          to is! String ||
          (parent != null && parent is! String) ||
          html is! String ||
          issuedAt is! String ||
          signature is! String) {
        throw const InvalidOpFormatException();
      }
      return SharedHtmlOp(
        fromSigningKeyB64: from,
        toSigningKeyB64: to,
        parentContentId: parent as String?,
        html: html,
        issuedAt: DateTime.parse(issuedAt),
        signatureB64: signature,
      );
    } on InvalidOpFormatException {
      rethrow;
    } catch (_) {
      throw const InvalidOpFormatException();
    }
  }

  Future<bool> verifySignature() async {
    try {
      final message = utf8.encode(jsonEncode(signedFields));
      final publicKey = SimplePublicKey(
        base64Decode(fromSigningKeyB64),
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

  Map<String, Object?> toJson() => <String, Object?>{
    'from': fromSigningKeyB64,
    'to': toSigningKeyB64,
    'parent': parentContentId,
    'html': html,
    'issued_at': issuedAt.toIso8601String(),
    'signature': signatureB64,
  };

  static SharedHtmlOp fromJson(Map<String, Object?> json) => SharedHtmlOp(
    fromSigningKeyB64: json['from'] as String,
    toSigningKeyB64: json['to'] as String,
    parentContentId: json['parent'] as String?,
    html: json['html'] as String,
    issuedAt: DateTime.parse(json['issued_at'] as String),
    signatureB64: json['signature'] as String,
  );
}
