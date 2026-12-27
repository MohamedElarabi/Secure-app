import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// The smallest ASN.1 reader that can pull a certificate's
/// SubjectPublicKeyInfo out of DER.
///
/// Pinning compares the SHA-256 of the SubjectPublicKeyInfo, not the digest of
/// the whole certificate: the SPKI stays the same across a re-issue of the same
/// key, so a pin on the key survives a certificate renewal while a whole-cert
/// digest does not. That distinction is the single most common reason a pin
/// looks broken when it is fine.
class DerTlv {
  const DerTlv(
      {required this.tag,
      required this.start,
      required this.contentStart,
      required this.end});

  final int tag;
  final int start;
  final int contentStart;
  final int end;

  int get contentLength => end - contentStart;
}

/// Thrown when a certificate is not DER we can walk.
class DerFormatException implements Exception {
  const DerFormatException(this.message);

  final String message;

  @override
  String toString() => message;
}

DerTlv readTlv(List<int> bytes, int offset) {
  if (offset + 2 > bytes.length) {
    throw const DerFormatException('truncated DER element');
  }
  final tag = bytes[offset];
  if (tag & 0x1f == 0x1f) {
    throw const DerFormatException('high tag numbers are not supported');
  }
  var cursor = offset + 1;
  var length = bytes[cursor++];
  if (length & 0x80 != 0) {
    final octets = length & 0x7f;
    if (octets == 0 || octets > 4) {
      throw const DerFormatException('unsupported DER length form');
    }
    length = 0;
    for (var index = 0; index < octets; index++) {
      if (cursor >= bytes.length) {
        throw const DerFormatException('truncated DER length');
      }
      length = (length << 8) | bytes[cursor++];
    }
  }
  final end = cursor + length;
  if (end > bytes.length || end < cursor) {
    throw const DerFormatException('DER element runs past the buffer');
  }
  return DerTlv(tag: tag, start: offset, contentStart: cursor, end: end);
}

List<DerTlv> childrenOf(List<int> bytes, DerTlv parent) {
  final out = <DerTlv>[];
  var cursor = parent.contentStart;
  while (cursor < parent.end) {
    final child = readTlv(bytes, cursor);
    out.add(child);
    cursor = child.end;
  }
  return out;
}

/// The SubjectPublicKeyInfo of a DER certificate, as its own DER element.
Uint8List certificateSpki(List<int> der) {
  final certificate = readTlv(der, 0);
  if (certificate.tag != 0x30) {
    throw const DerFormatException('certificate is not a SEQUENCE');
  }
  final top = childrenOf(der, certificate);
  if (top.length < 3 || top.first.tag != 0x30) {
    throw const DerFormatException('certificate has no TBSCertificate');
  }
  final tbs = childrenOf(der, top.first);
  // version [0] is optional; serialNumber, signature, issuer, validity,
  // subject, subjectPublicKeyInfo follow it.
  final offset = tbs.isNotEmpty && tbs.first.tag == 0xa0 ? 1 : 0;
  final index = offset + 5;
  if (tbs.length <= index) {
    throw const DerFormatException('TBSCertificate is shorter than expected');
  }
  final spki = tbs[index];
  if (spki.tag != 0x30) {
    throw const DerFormatException('SubjectPublicKeyInfo is not a SEQUENCE');
  }
  return Uint8List.fromList(der.sublist(spki.start, spki.end));
}

/// Base64 of SHA-256 over the SPKI: the value an Android `<pin>` and an iOS
/// `SPKI-SHA256-BASE64` entry carry.
String spkiSha256Base64(List<int> der) =>
    base64.encode(sha256.convert(certificateSpki(der)).bytes);

/// Lowercase hex of SHA-256 over the SPKI.
String spkiSha256Hex(List<int> der) =>
    sha256.convert(certificateSpki(der)).toString();

/// Base64 of SHA-256 over the whole certificate, for pins written that way.
String certificateSha256Base64(List<int> der) =>
    base64.encode(sha256.convert(der).bytes);

/// Lowercase hex of SHA-256 over the whole certificate.
String certificateSha256Hex(List<int> der) => sha256.convert(der).toString();
