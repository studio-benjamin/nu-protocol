import 'dart:convert';
import 'dart:io';
import 'package:cryptography/cryptography.dart';
import 'package:nu_protocol/nu_protocol.dart';
import 'package:test/test.dart';

class Signer implements NuSigner {
  final pair = Ed25519().newKeyPair();
  @override
  Future<String> getPublicKeyBase64() async =>
      base64Encode((await (await pair).extractPublicKey()).bytes);
  @override
  Future<Signature> sign(List<int> bytes) async =>
      Ed25519().sign(bytes, keyPair: await pair);
}

String id(int index) => base64Encode(List.filled(32, index));

void main() {
  final data = jsonDecode(File('vectors/core.json').readAsStringSync());
  final op = SharedHtmlOp.parse(data['op']);
  final send = NuSync(self: op.fromSigningKeyB64, peer: op.toSigningKeyB64);
  final receive = NuSync(self: send.peer, peer: send.self);
  final a = Signer(), b = Signer();
  late SignedControl request, ack;
  setUpAll(() async {
    request = await SignedControl.request(a, await b.getPublicKeyBase64());
    ack = await request.acknowledge(b, approved: true);
  });
  test('introduction round trips without padding', () {
    expect(PeerIntroduction.parse(data['intro']).toWire(), data['intro']);
  });
  test('no consent, no acknowledgement or relationship', () async {
    await expectLater(
      request.acknowledge(b, approved: false),
      throwsStateError,
    );
    await expectLater(
      Relationship.establish(request, ack, approved: false),
      throwsStateError,
    );
    await expectLater(request.acknowledge(a, approved: true), throwsStateError);
  });
  test(
    'only the exact request matches and simultaneous pairs converge',
    () async {
      final other = await SignedControl.request(a, request.to);
      await expectLater(
        Relationship.establish(other, ack, approved: true),
        throwsFormatException,
      );
      final ab = await Relationship.establish(request, ack, approved: true);
      final reverse = await SignedControl.request(b, request.from);
      final ba = await Relationship.establish(
        reverse,
        await reverse.acknowledge(a, approved: true),
        approved: true,
      );
      expect(ab.canonicalWith(ba).id, ba.canonicalWith(ab).id);
      expect(
        ab.canonicalWith(ba).requester,
        ([request.from, request.to]..sort()).first,
      );
    },
  );
  test('verify signed bytes, outer identity, and optional profile', () async {
    Future<SignedControl> check(Frame frame) => SignedControl.verify(
      frame,
      sender: request.from,
      recipient: request.to,
    );
    expect((await check(request.wire)).value, request.value);
    await expectLater(
      check({...request.wire, 'request_json': ' ${request.payload}'}),
      throwsFormatException,
    );
    await expectLater(
      check({...request.wire, 'introduction': data['intro']}),
      throwsFormatException,
    );
    await expectLater(check(ack.wire), throwsFormatException);
    final token = await SignedControl.stashToken(a, request.to, id(3));
    expect((await check(token.wire)).value, id(3));
  });
  test('empty offer, batch boundary, no reply loop', () {
    expect(send.offers([]).single, {
      'type': 'nu.sync/1',
      'offer': [],
      'reply': true,
    });
    final ids = List.generate(65, id);
    final frames = send.offers(ids).toList();
    expect(frames.map((f) => f['reply']), [true, false]);
    expect(
      send.offers(ids, responding: true).any((f) => f['reply'] == true),
      isFalse,
    );
    final receipt = send.receipt(
      receive.reconcile(frames.first, {id(1)}),
      ids.toSet(),
    );
    expect(receipt.saved, {id(1)});
    expect(receipt.need.length, 63);
    expect(
      () => receive.reconcile({...frames.first, 'offer': ids}, {}),
      throwsFormatException,
    );
    expect(
      () => send.receipt({
        'type': 'nu.sync/1',
        'saved': [id(0)],
        'need': [id(0)],
      }, ids.toSet()),
      throwsFormatException,
    );
  });
  test('ack follows successful persistence only', () async {
    final frame = send.live(op)!;
    final stored = <String>{};
    await expectLater(
      receive.receive(frame, (_, _) async => throw StateError('storage')),
      throwsStateError,
    );
    final saved = await receive.receive(frame, (key, _) async {
      stored.add(key);
    });
    expect(send.receipt(saved, {data['root']}).saved, stored);
    expect(stored, {data['root']});
    await expectLater(
      send.receive(frame, (_, _) async => fail('wrong peer')),
      throwsFormatException,
    );
    await expectLater(
      receive.receive({
        ...frame,
        'op': op.toTransferString().replaceFirst('こんにちは', 'changed'),
      }, (_, _) async => fail('bad signature')),
      throwsFormatException,
    );
  });
  test('auth binds the binary challenge to the context', () async {
    final auth = await NuDelivery.authenticate(a, {
      'type': 'challenge',
      'nonce': id(4),
    });
    expect(
      await Ed25519().verify(
        [...utf8.encode('nu.signal-auth/0'), ...base64Decode(id(4))],
        signature: Signature(
          base64Decode(auth['sig'] as String),
          publicKey: await (await a.pair).extractPublicKey(),
        ),
      ),
      isTrue,
    );
  });
  test('mailbox storage and delivery are separate', () async {
    expect(
      () => NuDelivery.send(request.to, op.toTransferString()),
      throwsFormatException,
    );
    final event = {
      'type': 'stash-deliver',
      'from': request.from,
      'id': 'item',
      'payload': 'nue0:fixture',
    };
    await expectLater(
      NuDelivery.acceptStash(
        event,
        request.from,
        (_) async => throw StateError('not stored'),
      ),
      throwsStateError,
    );
    await expectLater(
      NuDelivery.acceptStash(
        event,
        request.to,
        (_) async => fail('wrong peer'),
      ),
      throwsFormatException,
    );
    expect(await NuDelivery.acceptStash(event, request.from, (_) async {}), {
      'type': 'stash-ack',
      'id': 'item',
    });
  });
}
