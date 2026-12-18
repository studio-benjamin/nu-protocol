import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'keys.dart';
import 'attachment.dart';

final class NuAppend {
  NuAppend._(
    this.id,
    this.root,
    this.from,
    this.to,
    this.seq,
    this.prev,
    this.seen,
    this.text,
    this.issuedAt,
    this.wire,
    this.attachments,
  );
  final String id, root, from, to, text, wire;
  final String? prev, seen;
  final int seq;
  final List<NuAttachment> attachments;
  final DateTime issuedAt;
  static const prefix = 'nuappend1:';

  static Future<NuAppend> create({
    required NuSigner keys,
    required String root,
    required String to,
    required String text,
    List<NuAttachment> attachments = const [],
    bool solo = false,
    NuAppend? previous,
    NuAppend? received,
  }) async {
    final from = await keys.getPublicKeyBase64();
    if (previous != null &&
            (previous.root != root ||
                previous.from != from ||
                previous.to != to) ||
        received != null &&
            (received.root != root ||
                received.from != to ||
                received.to != from)) {
      throw const FormatException('別の会話の参照です');
    }
    final fields = _fields(
      root,
      from,
      to,
      (previous?.seq ?? 0) + 1,
      previous?.id,
      received?.id ?? previous?.seen,
      text,
      DateTime.now().toUtc(),
      await Future.wait(attachments.map((item) => item.descriptor())),
    );
    final signature = await keys.sign(utf8.encode(jsonEncode(fields)));
    return verify(
      '$prefix${jsonEncode({...fields, 'signature': base64Encode(signature.bytes)})}',
      solo: solo,
      root: root,
      from: from,
      to: to,
    );
  }

  static Map<String, Object?> _fields(
    String root,
    String from,
    String to,
    int seq,
    String? prev,
    String? seen,
    String text,
    DateTime time,
    List<Map<String, Object>> attachments,
  ) => {
    'type': 'nu.append/1',
    'root': root,
    'stream': 'messages',
    'from': from,
    'to': to,
    'seq': seq,
    'prev': prev,
    'seen': seen,
    'body': {'text': text},
    'attachments': attachments,
    'issued_at': time.toIso8601String(),
  };

  static Future<NuAppend> verify(
    String wire, {
    required String root,
    bool solo = false,
    required String from,
    required String to,
  }) async {
    const invalid = FormatException('追記の形式または署名が無効です');
    if (!wire.startsWith(prefix) || (from == to) != solo) throw invalid;
    final raw = wire.substring(prefix.length);
    final data = jsonDecode(raw);
    if (data is! Map<String, dynamic> || data['body'] is! Map) throw invalid;
    final seq = data['seq'],
        prev = data['prev'],
        seen = data['seen'],
        text = data['body']['text'],
        stamp = data['issued_at'],
        sig = data['signature'];
    final descriptors = data['attachments'];
    if (descriptors is! List) throw invalid;
    final attachments = <NuAttachment>[];
    final ids = <String>{};
    for (final entry in descriptors) {
      if (entry is! Map<String, dynamic>) throw invalid;
      final ref = NuAttachment.read(entry);
      if (!ids.add(ref.id)) throw invalid;
      attachments.add(ref);
    }
    if (seq is! int ||
        seq < 1 ||
        (seq == 1) != (prev == null) ||
        text is! String ||
        (text.trim().isEmpty && attachments.isEmpty) ||
        stamp is! String ||
        sig is! String) {
      throw invalid;
    }
    for (final key in [root, from, to, ?prev, ?seen]) {
      if (key is! String ||
          key.length != 44 ||
          base64Decode(key).length != 32 ||
          base64Encode(base64Decode(key)) != key) {
        throw invalid;
      }
    }
    final time = DateTime.parse(stamp).toUtc();
    final fields = _fields(
      root,
      from,
      to,
      seq,
      prev,
      seen,
      text,
      time,
      await Future.wait(attachments.map((item) => item.descriptor())),
    );
    if (jsonEncode({...fields, 'signature': sig}) != raw) throw invalid;
    final bytes = utf8.encode(jsonEncode(fields));
    final signature = base64Decode(sig);
    if (signature.length != 64 ||
        base64Encode(signature) != sig ||
        !await Ed25519().verify(
          bytes,
          signature: Signature(
            signature,
            publicKey: SimplePublicKey(
              base64Decode(from),
              type: KeyPairType.ed25519,
            ),
          ),
        )) {
      throw invalid;
    }
    final id = base64Encode((await Sha256().hash(bytes)).bytes);
    return NuAppend._(
      id,
      root,
      from,
      to,
      seq,
      prev,
      seen,
      text,
      time,
      wire,
      List.unmodifiable(attachments),
    );
  }
}

final class NuTimeline {
  NuTimeline._(this.ordered, this.pending, this.conflicts);
  final List<NuAppend> ordered;
  final Set<String> pending, conflicts;

  factory NuTimeline.resolve(Iterable<NuAppend> input) {
    final all = {for (final item in input) item.id: item};
    if (all.isEmpty) return NuTimeline._(const [], const {}, const {});
    final first = all.values.first;
    final slots = <(String, int), String>{};
    final conflicts = <String>{};
    final children = <String, List<String>>{};
    final ready = <String>[];
    for (final item in all.values) {
      if (item.root != first.root ||
          !(item.from == first.from && item.to == first.to ||
              item.from == first.to && item.to == first.from)) {
        throw const FormatException('別の会話を統合できません');
      }
      final other = slots.putIfAbsent((item.from, item.seq), () => item.id);
      if (other != item.id) conflicts.addAll([other, item.id]);
      if (item.prev == null && item.seen == null) ready.add(item.id);
      for (final parent in [item.prev, item.seen].whereType<String>()) {
        (children[parent] ??= []).add(item.id);
      }
    }
    final ticks = <String, int>{};
    while (ready.isNotEmpty) {
      final id = ready.removeLast();
      if (conflicts.contains(id) || ticks.containsKey(id)) continue;
      final op = all[id]!;
      final a = op.prev == null ? 0 : ticks[op.prev],
          b = op.seen == null ? 0 : ticks[op.seen];
      if (a == null || b == null) continue;
      final prev = all[op.prev], seen = all[op.seen];
      if (prev != null && (prev.from != op.from || prev.seq + 1 != op.seq) ||
          seen != null && seen.from != op.to ||
          (all[prev?.seen]?.seq ?? 0) > (seen?.seq ?? 0)) {
        conflicts.add(id);
        continue;
      }
      ticks[id] = 1 + (a > b ? a : b);
      ready.addAll(children[id] ?? const []);
    }
    final ordered = ticks.keys.map((id) => all[id]!).toList();
    final ids = {for (final id in ticks.keys) id: base64Decode(id)};
    ordered.sort((a, b) {
      final d = ticks[a.id]!.compareTo(ticks[b.id]!);
      if (d != 0) return d;
      for (var i = 0; i < 32; i++) {
        final v = ids[a.id]![i] - ids[b.id]![i];
        if (v != 0) return v;
      }
      return 0;
    });
    return NuTimeline._(
      List.unmodifiable(ordered),
      Set.unmodifiable(all.keys.toSet().difference(ticks.keys.toSet())),
      Set.unmodifiable(conflicts),
    );
  }

  Map<String, ({int seq, String id})> get heads => {
    for (final op in ordered) op.from: (seq: op.seq, id: op.id),
  };

  List<NuAppend> missingAt(Map<String, ({int seq, String id})> remote) {
    final local = heads;
    final bySlot = {for (final op in ordered) (op.from, op.seq): op.id};
    for (final entry in remote.entries) {
      final h = entry.value;
      if (h.seq < 1) throw const FormatException('保存位置が無効です');
      if ((local[entry.key]?.seq ?? 0) < h.seq) continue;
      if (bySlot[(entry.key, h.seq)] != h.id) {
        throw const FormatException('同じ連番に異なる発言があります');
      }
    }
    return ordered
        .where((op) => op.seq > (remote[op.from]?.seq ?? 0))
        .toList(growable: false);
  }

  List<NuAppend> at(String revision) {
    final wanted = {revision};
    final found = <NuAppend>[];
    for (final op in ordered.reversed) {
      if (!wanted.contains(op.id)) continue;
      found.add(op);
      wanted.addAll([op.prev, op.seen].whereType<String>());
    }
    return found.reversed.toList(growable: false);
  }
}
