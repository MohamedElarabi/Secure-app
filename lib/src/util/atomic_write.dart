import 'dart:io';

import 'package:path/path.dart' as p;

/// Writes a file so that a crash leaves either the old contents or the new
/// ones, never a half written file.
///
/// The bytes go to a temporary file in the same directory, are flushed, and the
/// temporary file is renamed over the target. Rename within one directory is
/// atomic on every filesystem the tool runs on, which a plain write is not.
class AtomicWrite {
  const AtomicWrite._();

  static void writeString(String path, String contents) {
    final target = File(path);
    final directory = target.parent;
    if (!directory.existsSync()) directory.createSync(recursive: true);
    final temp =
        File(p.join(directory.path, '.${p.basename(path)}.secure_app.tmp'));
    try {
      final handle = temp.openSync(mode: FileMode.writeOnly);
      try {
        handle.writeStringSync(contents);
        handle.flushSync();
      } finally {
        handle.closeSync();
      }
      var mode = 0;
      if (target.existsSync()) {
        try {
          mode = target.statSync().mode & 0xFFF;
        } on FileSystemException {
          mode = 0;
        }
      }
      temp.renameSync(target.path);
      // Keep the permissions of the file that was replaced: a build script the
      // fixer edits must not silently lose its executable bit.
      if (mode != 0) {
        try {
          Process.runSync(
              'chmod', <String>[mode.toRadixString(8), target.path]);
        } on ProcessException {
          // Not being able to copy the mode is not a reason to fail the write.
        }
      }
    } on FileSystemException {
      if (temp.existsSync()) {
        try {
          temp.deleteSync();
        } on FileSystemException {
          // The rename is what matters; a leftover temp file is reported by the
          // caller as a write failure.
        }
      }
      rethrow;
    }
  }
}
