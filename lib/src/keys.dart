import 'package:cryptography/cryptography.dart';

abstract interface class NuSigner {
  Future<String> getPublicKeyBase64();
  Future<Signature> sign(List<int> bytes);
}

abstract interface class NuRecipient {
  Future<String> getEncryptionPublicKeyBase64();
  Future<SimpleKeyPair> encryptionKeyPair();
}
