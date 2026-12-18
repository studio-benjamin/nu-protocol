import 'dart:convert';
import 'keys.dart';
import 'append.dart';
import 'handshake.dart';
import 'op.dart';

/// Scope each instance to an approved peer. Retire it on revocation.
final class NuSync {
  final String self, peer;
  static const type = 'nu.sync/1';
  NuSync({required this.self, required this.peer}) {
    decodeFixed(self);
    decodeFixed(peer);
    if (self == peer) throw const FormatException('Not a remote peer');
  }

  static List<String> _ids(Object? input) {
    if (input is! List || input.length > 64)
      throw const FormatException('Bad batch');
    for (final id in input) {
      decodeFixed(id);
    }
    return List<String>.unmodifiable(input);
  }

  /// Pass IDs of locally authored operations for this peer only.
  Iterable<Frame> offers(
    Iterable<String> outgoing, {
    bool responding = false,
  }) sync* {
    final ids = outgoing.toSet().toList();
    for (var i = 0; i == 0 || i < ids.length; i += 64) {
      yield {
        'type': type,
        'offer': _ids(ids.skip(i).take(64).toList()),
        'reply': !responding && i == 0,
      };
    }
  }

  /// Only include IDs durably stored from this peer.
  Frame reconcile(Frame offer, Set<String> stored) {
    if (offer['type'] != type || offer['reply'] is! bool)
      throw const FormatException('Bad offer');
    final ids = _ids(offer['offer']);
    return {
      'type': type,
      'saved': ids.where(stored.contains).toList(),
      'need': ids.where((id) => !stored.contains(id)).toList(),
    };
  }

  ({Set<String> saved, Set<String> need}) receipt(
    Frame frame,
    Set<String> outgoing,
  ) {
    if (frame['type'] != type) throw const FormatException('Bad receipt');
    final saved = _ids(frame['saved']).toSet();
    final need = _ids(frame['need'] ?? []).toSet();
    if (!outgoing.containsAll({...saved, ...need}) ||
        saved.intersection(need).isNotEmpty)
      throw const FormatException('Unrelated or ambiguous receipt');
    return (saved: saved, need: need);
  }

  Frame? live(SharedHtmlOp op) {
    if (op.fromSigningKeyB64 != self || op.toSigningKeyB64 != peer)
      throw const FormatException('Wrong peer');
    final wire = op.toTransferString();
    if (utf8.encode(wire).length > 24000) return null;
    return {'type': type, 'op': wire};
  }

  /// The callback must deduplicate by ID and complete only after durable storage.
  Future<Frame> receive(
    Frame frame,
    Future<void> Function(String, SharedHtmlOp) persist,
  ) async {
    final raw = frame['op'];
    if (frame['type'] != type ||
        raw is! String ||
        utf8.encode(raw).length > 24000)
      throw const FormatException('Bad live frame');
    final op = SharedHtmlOp.parse(raw);
    if (op.fromSigningKeyB64 != peer ||
        op.toSigningKeyB64 != self ||
        !await op.verifySignature())
      throw const FormatException('Invalid operation');
    if (op.html.startsWith(NuAppend.prefix)) {
      final root = op.parentContentId;
      if (root == null) throw const FormatException('Missing root');
      await NuAppend.verify(op.html, root: root, from: peer, to: self);
    }
    final id = await op.contentId();
    await persist(id, op);
    return {
      'type': type,
      'saved': [id],
    };
  }
}

/// The host supplies a trusted WebSocket and authenticates the remote peer.
abstract final class NuDelivery {
  static Future<Frame> authenticate(NuSigner signer, Frame challenge) async {
    if (challenge['type'] != 'challenge')
      throw const FormatException('Expected challenge');
    final nonce = decodeFixed(challenge['nonce']);
    final signature = await signer.sign([
      ...utf8.encode('nu.signal-auth/0'),
      ...nonce,
    ]);
    return {
      'type': 'auth',
      'key': await signer.getPublicKeyBase64(),
      'sig': base64Encode(signature.bytes),
    };
  }

  static Frame send(String recipient, String envelope, {String? token}) {
    decodeFixed(recipient);
    if (!envelope.startsWith('nue0:'))
      throw const FormatException('Expected encrypted payload');
    if (token != null) decodeFixed(token);
    return {
      'type': token == null ? 'relay' : 'stash',
      'to': recipient,
      'payload': envelope,
      if (token != null) 'token': token,
    };
  }

  static Future<Frame> acceptStash(
    Frame delivery,
    String peer,
    Future<void> Function(String envelope) verifyAndStore,
  ) async {
    final id = delivery['id'], payload = delivery['payload'];
    decodeFixed(peer);
    if (delivery['type'] != 'stash-deliver' ||
        delivery['from'] != peer ||
        id is! String ||
        id.isEmpty ||
        payload is! String ||
        !payload.startsWith('nue0:'))
      throw const FormatException('Invalid delivery');
    await verifyAndStore(payload);
    return {'type': 'stash-ack', 'id': id};
  }
}
