// Two temporary peers. The relay is optional and must run on loopback.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:cryptography/cryptography.dart';
import 'package:nu_protocol/nu_protocol.dart';

class Peer implements NuSigner, NuRecipient {
  final signing = Ed25519().newKeyPair();
  final encryption = X25519().newKeyPair();
  @override
  Future<String> getPublicKeyBase64() async =>
      base64Encode((await (await signing).extractPublicKey()).bytes);
  @override
  Future<Signature> sign(List<int> bytes) async =>
      Ed25519().sign(bytes, keyPair: await signing);
  @override
  Future<String> getEncryptionPublicKeyBase64() async =>
      base64Encode((await (await encryption).extractPublicKey()).bytes);
  @override
  Future<SimpleKeyPair> encryptionKeyPair() => encryption;
  Socket? transport;
  HttpClient? client;
  WebSocket? socket;
  StreamIterator<dynamic>? incoming;
  Future<void> connect() async {
    client = HttpClient()
      ..findProxy = ((_) => 'DIRECT')
      ..connectionFactory = (uri, _, _) async {
        final task = await Socket.startConnect(uri.host, uri.port);
        transport = await task.socket;
        return task;
      };
    socket = await WebSocket.connect(
      customClient: client,
      'ws://127.0.0.1:8976',
      headers: {'x-nu-key': await getPublicKeyBase64()},
    );
    incoming = StreamIterator(socket!);
    send(await NuDelivery.authenticate(this, await next('challenge')));
    await next('ready');
  }

  void send(Frame frame) => socket!.add(jsonEncode(frame));
  Future<Frame> next(String type) async {
    if (!await incoming!.moveNext().timeout(const Duration(seconds: 5)))
      throw StateError('Disconnected');
    final frame = jsonDecode(incoming!.current as String) as Frame;
    if (frame['type'] != type)
      throw StateError('Unexpected frame: ${frame['type']}');
    return frame;
  }

  Future<void> close() async {
    try {
      await socket?.close(WebSocketStatus.normalClosure);
    } finally {
      // Local test relays may not echo a close frame.
      transport?.destroy();
      client?.close(force: true);
      await incoming?.cancel();
      incoming = null;
      socket = null;
    }
  }

  Future<Frame> transmit(Peer dest, Frame frame) async {
    final wire = await MessageCrypto(
      keys: this,
    ).encryptFor(await dest.getEncryptionPublicKeyBase64(), jsonEncode(frame));
    var received = wire;
    if (socket != null) {
      send(NuDelivery.send(await dest.getPublicKeyBase64(), wire));
      final event = await dest.next('message');
      if (event['from'] != await getPublicKeyBase64())
        throw StateError('Unknown sender');
      received = event['payload'] as String;
    }
    return jsonDecode(await MessageCrypto(keys: dest).decrypt(received))
        as Frame;
  }
}

Future<void> main(List<String> args) async {
  final a = Peer(), b = Peer();
  final alice = await a.getPublicKeyBase64(),
      bob = await b.getPublicKeyBase64();
  try {
    if (args.contains('--loopback')) {
      await a.connect();
      await b.connect();
    }
    // The test peers know each other's keys. A real client asks the user.
    final request = await SignedControl.request(a, bob);
    final verified = await SignedControl.verify(
      await a.transmit(b, request.wire),
      sender: alice,
      recipient: bob,
    );
    final ack = await verified.acknowledge(b, approved: true);
    final reply = await SignedControl.verify(
      await b.transmit(a, ack.wire),
      sender: bob,
      recipient: alice,
    );
    final first = await Relationship.establish(request, reply, approved: true);
    final second = await Relationship.establish(verified, ack, approved: true);
    if (first.id != second.id) throw StateError('Relationship mismatch');
    final outgoing = NuSync(self: alice, peer: bob),
        incoming = NuSync(self: bob, peer: alice);
    final unsigned = SharedHtmlOp(
      fromSigningKeyB64: alice,
      toSigningKeyB64: bob,
      parentContentId: null,
      html: '<html><body>Hello</body></html>',
      issuedAt: DateTime.now().toUtc(),
      signatureB64: '',
    );
    final signature = await a.sign(
      utf8.encode(jsonEncode(unsigned.signedFields)),
    );
    final op = SharedHtmlOp.fromJson({
      ...unsigned.signedFields,
      'signature': base64Encode(signature.bytes),
    });
    final id = await op.contentId();
    final offer = await a.transmit(b, outgoing.offers([id]).single);
    final need = await b.transmit(a, incoming.reconcile(offer, {}));
    if (!outgoing.receipt(need, {id}).need.contains(id))
      throw StateError('Missing need');
    final stored = <String, SharedHtmlOp>{};
    Future<void> persist(String key, SharedHtmlOp op) async {
      stored[key] = op;
    }

    final saved = await incoming.receive(
      await a.transmit(b, outgoing.live(op)!),
      persist,
    );
    final receipt = outgoing.receipt(await b.transmit(a, saved), {id});
    if (!receipt.saved.contains(id) || stored[id]?.html != op.html)
      throw StateError('Missing operation');
    print('Relationship, encrypted sync and receipt OK');
    if (a.socket != null) {
      final token = base64Encode(
        await (await AesGcm.with256bits().newSecretKey()).extractBytes(),
      );
      b.send({'type': 'stash-token-add', 'token': token});
      await b.next('stash-token-added');
      final grant = await SignedControl.stashToken(b, alice, token);
      final permission = await SignedControl.verify(
        await b.transmit(a, grant.wire),
        sender: bob,
        recipient: alice,
      );
      if (permission.kind != Control.token) throw StateError('Missing grant');
      await b.close();
      final encrypted = await MessageCrypto(keys: a).encryptFor(
        await b.getEncryptionPublicKeyBase64(),
        op.toTransferString(),
      );
      a.send(NuDelivery.send(bob, encrypted, token: permission.value));
      final stashed = await a.next('stashed');
      await b.connect();
      final delivery = await b.next('stash-deliver');
      if (delivery['id'] != stashed['id']) throw StateError('Wrong delivery');
      b.send(
        await NuDelivery.acceptStash(delivery, alice, (wire) async {
          final plain = await MessageCrypto(keys: b).decrypt(wire);
          if (plain != op.toTransferString() ||
              !await SharedHtmlOp.parse(plain).verifySignature())
            throw StateError('Unexpected operation');
          await persist(id, SharedHtmlOp.parse(plain));
        }),
      );
      b.send({'type': 'stash-token-remove', 'token': token});
      await b.next('stash-token-removed');
      if (stored.length != 1) throw StateError('Duplicate operation');
      print('Offline delivery and deduplication OK');
    }
  } finally {
    await a.close();
    await b.close();
  }
}
