import 'dart:convert';
import 'dart:math';
import 'package:cryptography/cryptography.dart';
import 'keys.dart';
import 'identity.dart';

typedef Frame = Map<String, Object?>;

List<int> decodeFixed(Object? value, [int size = 32]) {
  if (value is! String || value.length != ((size + 2) ~/ 3) * 4) {
    throw const FormatException('Invalid field length');
  }
  final bytes = base64Decode(value);
  if (bytes.length != size || base64Encode(bytes) != value) {
    throw const FormatException('Non-canonical base64');
  }
  return bytes;
}

Future<String> _digest(List<int> bytes) async =>
    base64Encode((await Sha256().hash(bytes)).bytes);

enum Control {
  request('nu.friend-request/0', 'request_json', 'nonce'),
  ack('nu.friend-ack/0', 'ack_json', 'request_hash'),
  token('nu.stash-token/0', 'payload_json', 'token');

  const Control(this.type, this.field, this.argument);
  final String type, field, argument;
}

/// A signature authenticates the sender. Trust and block lists belong to the host.
final class SignedControl {
  final Control kind;
  final String from, to, value, payload, signature;
  final DateTime issuedAt;
  final PeerIntroduction? introduction;
  SignedControl._(
    this.kind,
    this.from,
    this.to,
    this.value,
    this.payload,
    this.signature,
    this.issuedAt,
    this.introduction,
  );

  Frame get wire => {
    'type': kind.type,
    kind.field: payload,
    'signature': signature,
    if (introduction != null) 'introduction': introduction!.toWire(),
  };

  static Future<SignedControl> request(
    NuSigner signer,
    String to, {
    String? introduction,
  }) {
    final random = Random.secure();
    return _sign(
      Control.request,
      signer,
      to,
      base64Encode(List.generate(32, (_) => random.nextInt(256))),
      introduction: introduction,
    );
  }

  /// Persist and replay the first ack for the same request, including its timestamp.
  Future<SignedControl> acknowledge(
    NuSigner signer, {
    required bool approved,
  }) async {
    if (!approved ||
        kind != Control.request ||
        await signer.getPublicKeyBase64() != to) {
      throw StateError('Expected an approved request for this identity');
    }
    return _sign(
      Control.ack,
      signer,
      from,
      await _digest(utf8.encode(payload)),
    );
  }

  static Future<SignedControl> stashToken(
    NuSigner signer,
    String to,
    String token,
  ) => _sign(Control.token, signer, to, token);

  static Future<SignedControl> _sign(
    Control kind,
    NuSigner signer,
    String to,
    String value, {
    String? introduction,
  }) async {
    final from = await signer.getPublicKeyBase64();
    decodeFixed(from);
    decodeFixed(to);
    decodeFixed(value);
    if (from == to) throw const FormatException('Self request');
    final body = jsonEncode({
      'type': kind.type,
      'from': from,
      'to': to,
      kind.argument: value,
      'issued_at': DateTime.now().toUtc().toIso8601String(),
    });
    final signature = await signer.sign(utf8.encode(body));
    return verify(
      {
        'type': kind.type,
        kind.field: body,
        'signature': base64Encode(signature.bytes),
        if (introduction != null) 'introduction': introduction,
      },
      sender: from,
      recipient: to,
    );
  }

  static Future<SignedControl> verify(
    Frame frame, {
    required String sender,
    required String recipient,
  }) async {
    const invalid = FormatException('Invalid control frame');
    final kind = Control.values
        .where((k) => k.type == frame['type'])
        .firstOrNull;
    if (kind == null || sender == recipient) throw invalid;
    final payload = frame[kind.field], signature = frame['signature'];
    if (payload is! String || signature is! String) throw invalid;
    final key = SimplePublicKey(decodeFixed(sender), type: KeyPairType.ed25519);
    decodeFixed(recipient);
    if (!await Ed25519().verify(
      utf8.encode(payload),
      signature: Signature(decodeFixed(signature, 64), publicKey: key),
    ))
      throw invalid;
    final data = jsonDecode(payload);
    if (data is! Map ||
        data['type'] != kind.type ||
        data['from'] != sender ||
        data['to'] != recipient ||
        data['issued_at'] is! String)
      throw invalid;
    final value = data[kind.argument];
    decodeFixed(value);
    PeerIntroduction? intro;
    final raw = frame['introduction'];
    if (raw != null) {
      if (raw is! String || kind != Control.request) throw invalid;
      intro = PeerIntroduction.parse(raw);
      if (intro.signingKeyB64 != sender || !await intro.verifySignature())
        throw invalid;
      decodeFixed(intro.encryptionKeyB64);
    }
    return SignedControl._(
      kind,
      sender,
      recipient,
      value as String,
      payload,
      signature,
      DateTime.parse(data['issued_at']).toUtc(),
      intro,
    );
  }
}

final class Relationship {
  final String id, requester, responder;
  Relationship._(this.id, this.requester, this.responder);

  static Future<Relationship> establish(
    SignedControl request,
    SignedControl ack, {
    required bool approved,
  }) async {
    if (!approved) throw StateError('Local approval required');
    if (request.kind != Control.request ||
        ack.kind != Control.ack ||
        request.from != ack.to ||
        request.to != ack.from ||
        ack.value != await _digest(utf8.encode(request.payload))) {
      throw const FormatException('Unmatched acknowledgement');
    }
    final id = await _digest([
      ...utf8.encode('nu.relationship/0'),
      ...decodeFixed(request.signature, 64),
      ...decodeFixed(ack.signature, 64),
    ]);
    return Relationship._(id, request.from, request.to);
  }

  Relationship canonicalWith(Relationship other) {
    if (requester != other.responder || responder != other.requester)
      throw const FormatException('Expected opposite request');
    return requester.compareTo(other.requester) < 0 ? this : other;
  }
}
