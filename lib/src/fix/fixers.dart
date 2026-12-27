import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:xml/xml.dart';

import '../engine/scan_context.dart';
import '../models/finding.dart';
import 'fix_action.dart';

/// What a fixer needs: the file on disk and the project root.
class FixerContext {
  const FixerContext({required this.rootPath, required this.files});

  final String rootPath;
  final Map<String, SourceFile> files;

  SourceFile? file(String? relativePath) {
    if (relativePath == null) return null;
    return files[relativePath.replaceAll('\\', '/')];
  }
}

/// Decides what can be done about one finding.
///
/// A fixer returns null when the finding is not its business; the engine then
/// falls back to the manual classification, so a new rule can never be "fixed"
/// by accident.
abstract class Fixer {
  bool handles(Finding finding);

  FixEntry? propose(Finding finding, FixerContext context);
}

/// Everything the fixers need, in the order they are asked.
List<Fixer> defaultFixers() => <Fixer>[
      CredentialFileFixer(),
      AndroidManifestFixer(),
      NetworkSecurityConfigFixer(),
      GradleFixer(),
      BuildScriptFixer(),
      DependencyPatchFixer(),
      CleartextEndpointPatchFixer(),
    ];

// ---------------------------------------------------------------------------
// Android manifest: allowBackup, usesCleartextTraffic, debuggable
// ---------------------------------------------------------------------------

class AndroidManifestFixer implements Fixer {
  @override
  bool handles(Finding finding) =>
      finding.ruleId == 'SA-ANDROID-ALLOW_BACKUP' ||
      finding.ruleId == 'SA-ANDROID-BACKUP_RULES' ||
      finding.ruleId == 'SA-ANDROID-CLEARTEXT' ||
      finding.ruleId == 'SA-ANDROID-DEBUGGABLE';

  @override
  FixEntry? propose(Finding finding, FixerContext context) {
    final file = context.file(finding.file);
    if (file == null) return null;
    final text = file.text;

    // Never rewrite a manifest that does not parse: the edit is text based and
    // a broken document has no trustworthy span to edit.
    try {
      XmlDocument.parse(text);
    } on XmlException catch (error) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.unparsable',
        params: <String, String>{'error': error.message},
      );
    }

    final span = _startTagSpan(text, 'application');
    if (span == null) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.noApplicationTag',
      );
    }

    switch (finding.ruleId) {
      case 'SA-ANDROID-ALLOW_BACKUP':
        return _withAttributeEdit(
          finding,
          file,
          text,
          span,
          attribute: 'android:allowBackup',
          transform: (body) =>
              _setAttribute(body, 'android:allowBackup', 'false'),
          labelKey: 'fix.edit.allowBackupOff',
        );
      case 'SA-ANDROID-BACKUP_RULES':
        return _withAttributeEdit(
          finding,
          file,
          text,
          span,
          attribute: 'android:allowBackup',
          transform: (body) =>
              _insertAttribute(body, 'android:allowBackup', 'false'),
          labelKey: 'fix.edit.allowBackupAdded',
        );
      case 'SA-ANDROID-CLEARTEXT':
        return _withAttributeEdit(
          finding,
          file,
          text,
          span,
          attribute: 'android:usesCleartextTraffic',
          transform: (body) =>
              _setAttribute(body, 'android:usesCleartextTraffic', 'false'),
          labelKey: 'fix.edit.cleartextOff',
        );
      case 'SA-ANDROID-DEBUGGABLE':
        return _withAttributeEdit(
          finding,
          file,
          text,
          span,
          attribute: 'android:debuggable',
          transform: (body) => _removeAttribute(body, 'android:debuggable'),
          labelKey: 'fix.edit.debuggableRemoved',
        );
      default:
        return null;
    }
  }

  FixEntry _withAttributeEdit(
    Finding finding,
    SourceFile file,
    String text,
    _TagSpan span, {
    required String attribute,
    required String Function(String) transform,
    required String labelKey,
  }) {
    final body = text.substring(span.start, span.end);
    final updated = transform(body);
    if (updated == body) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.editDidNotApply',
        params: <String, String>{'attribute': attribute},
      );
    }
    final candidate = text.replaceRange(span.start, span.end, updated);
    // The result has to parse too, otherwise the edit is not safe to write.
    try {
      XmlDocument.parse(candidate);
    } on XmlException catch (error) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.editInvalid',
        params: <String, String>{'error': error.message},
      );
    }
    return FixEntry(
      finding: finding,
      status: FixStatus.autoFixed,
      reasonKey: labelKey,
      params: <String, String>{'file': file.relativePath},
      edits: <FixEdit>[
        FixEdit(
          path: file.relativePath,
          labelKey: labelKey,
          transform: (content) {
            final current = _startTagSpan(content, 'application');
            if (current == null) return content;
            final currentBody = content.substring(current.start, current.end);
            final next = transform(currentBody);
            if (next == currentBody) return content;
            return content.replaceRange(current.start, current.end, next);
          },
        ),
      ],
    );
  }
}

// ---------------------------------------------------------------------------
// Network security config: cleartext for every domain
// ---------------------------------------------------------------------------

class NetworkSecurityConfigFixer implements Fixer {
  @override
  bool handles(Finding finding) =>
      finding.ruleId == 'SA-ANDROID-CLEARTEXT_CONFIG';

  @override
  FixEntry? propose(Finding finding, FixerContext context) {
    final file = context.file(finding.file);
    if (file == null) return null;
    final text = file.text;
    final XmlDocument document;
    try {
      document = XmlDocument.parse(text);
    } on XmlException catch (error) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.unparsable',
        params: <String, String>{'error': error.message},
      );
    }

    // Only the all-domain case is deterministic. A named domain may genuinely
    // only speak cleartext, so turning it off can break the app.
    final baseConfigs = document
        .findAllElements('base-config')
        .where((element) =>
            element.getAttribute('cleartextTrafficPermitted') == 'true')
        .toList();
    if (baseConfigs.isEmpty) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.cleartextNamedDomain',
      );
    }

    return FixEntry(
      finding: finding,
      status: FixStatus.autoFixed,
      reasonKey: 'fix.edit.cleartextBaseConfig',
      params: <String, String>{'file': file.relativePath},
      edits: <FixEdit>[
        FixEdit(
          path: file.relativePath,
          labelKey: 'fix.edit.cleartextBaseConfig',
          transform: (content) => _clearBaseConfig(content),
        ),
      ],
    );
  }

  /// Rewrites `cleartextTrafficPermitted="true"` to `"false"` inside every
  /// `<base-config>` start tag, and leaves `<domain-config>` alone.
  static String _clearBaseConfig(String content) {
    final buffer = StringBuffer();
    var cursor = 0;
    final pattern = RegExp(r'<base-config\b');
    for (final match in pattern.allMatches(content)) {
      final start = match.start;
      final end = _startTagEnd(content, start);
      if (end == null) continue;
      final body = content.substring(start, end);
      final replaced = body.replaceAll(
        RegExp("cleartextTrafficPermitted\\s*=\\s*([\"'])true\\1"),
        'cleartextTrafficPermitted="false"',
      );
      if (replaced == body) continue;
      buffer.write(content.substring(cursor, start));
      buffer.write(replaced);
      cursor = end;
    }
    if (cursor == 0) return content;
    buffer.write(content.substring(cursor));
    return buffer.toString();
  }
}

// ---------------------------------------------------------------------------
// Gradle: minifyEnabled / shrinkResources in the release build type
// ---------------------------------------------------------------------------

class GradleFixer implements Fixer {
  @override
  bool handles(Finding finding) => finding.ruleId == 'SA-BUILD-MINIFY_DISABLED';

  static final RegExp _off =
      RegExp(r'((?:is)?(?:minifyEnabled|shrinkResources)\s*=?\s*)false');

  @override
  FixEntry? propose(Finding finding, FixerContext context) {
    final file = context.file(finding.file);
    final line = finding.line;
    if (file == null || line == null) return null;
    final lines = file.lines;
    if (line < 1 || line > lines.length) return null;

    final range = _releaseBlockRange(lines, line - 1);
    if (range == null) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.noReleaseBlock',
        params: <String, String>{'file': file.relativePath},
      );
    }

    final current = lines[line - 1];
    if (!_off.hasMatch(current)) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.editDidNotApply',
        params: <String, String>{'attribute': 'minifyEnabled'},
      );
    }

    return FixEntry(
      finding: finding,
      status: FixStatus.autoFixed,
      reasonKey: 'fix.edit.gradleReleaseOn',
      params: <String, String>{'file': file.relativePath, 'line': '$line'},
      edits: <FixEdit>[
        FixEdit(
          path: file.relativePath,
          labelKey: 'fix.edit.gradleReleaseOn',
          transform: (content) {
            final target = content.split('\n');
            if (line - 1 >= target.length) return content;
            final currentRange = _releaseBlockRange(target, line - 1);
            if (currentRange == null) return content;
            // Both switches are set in the same block: the check reports the
            // line it matched, and a release block that keeps one of them off
            // is still a release block that keeps one of them off.
            for (var index = currentRange.$1;
                index <= currentRange.$2 && index < target.length;
                index++) {
              target[index] = target[index]
                  .replaceAllMapped(_off, (match) => '${match.group(1)}true');
            }
            return target.join('\n');
          },
        ),
      ],
    );
  }

  /// First and last line of the innermost `release { ... }` block around
  /// [lineIndex], or null when that line is not inside one.
  ///
  /// Brace counting is enough for Gradle files, and a file this cannot follow
  /// is reported as manual rather than guessed at.
  static (int, int)? _releaseBlockRange(List<String> lines, int lineIndex) {
    final stack = <String>[];
    final openAt = <int>[];
    final ranges = <String, (int, int)>{};
    final namePattern = RegExp(r'([A-Za-z0-9_.]+)\s*\{\s*$');
    for (var index = 0; index < lines.length; index++) {
      final text = lines[index];
      var opened = '';
      final match = namePattern.firstMatch(text.trimRight());
      if (match != null) opened = match.group(1)!;
      for (var position = 0; position < text.length; position++) {
        final char = text[position];
        if (char == '{') {
          stack.add(opened);
          openAt.add(index);
          opened = '';
        } else if (char == '}') {
          if (stack.isNotEmpty) {
            final name = stack.removeLast();
            final start = openAt.removeLast();
            if (name == 'release') ranges['$start:$index'] = (start, index);
          }
        }
      }
    }
    (int, int)? best;
    ranges.forEach((key, range) {
      if (range.$1 <= lineIndex && lineIndex <= range.$2) {
        if (best == null || range.$1 > best!.$1) best = range;
      }
    });
    return best;
  }
}

// ---------------------------------------------------------------------------
// Flutter build scripts and CI: --obfuscate --split-debug-info
// ---------------------------------------------------------------------------

class BuildScriptFixer implements Fixer {
  @override
  bool handles(Finding finding) => finding.ruleId == 'SA-BUILD-NO_OBFUSCATION';

  static final RegExp _flutterBuild =
      RegExp(r'\bflutter\s+build\s+(?:apk|appbundle|ipa|ios|aar)\b');

  @override
  FixEntry? propose(Finding finding, FixerContext context) {
    final file = context.file(finding.file);
    final line = finding.line;
    if (file == null || line == null) return null;
    final lines = file.lines;
    if (line < 1 || line > lines.length) return null;
    final current = lines[line - 1];
    final match = _flutterBuild.firstMatch(current);
    // A command inside a quoted string is text the script prints, not a build
    // it runs: editing it would change the output and still not build anything.
    if (match == null || _isQuoted(current, match.start)) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.noBuildCommand',
        params: <String, String>{'command': current.trim()},
      );
    }

    final additions = <String>[];
    if (!current.contains('--obfuscate')) additions.add('--obfuscate');
    if (!current.contains('--split-debug-info')) {
      additions.add('--split-debug-info=build/symbols');
    }
    if (additions.isEmpty) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.editDidNotApply',
        params: <String, String>{'attribute': '--obfuscate'},
      );
    }

    return FixEntry(
      finding: finding,
      status: FixStatus.autoFixed,
      reasonKey: 'fix.edit.obfuscateFlags',
      params: <String, String>{'file': file.relativePath, 'line': '$line'},
      edits: <FixEdit>[
        FixEdit(
          path: file.relativePath,
          labelKey: 'fix.edit.obfuscateFlags',
          transform: (content) {
            final target = content.split('\n');
            if (line - 1 >= target.length) return content;
            final found = _flutterBuild.firstMatch(target[line - 1]);
            if (found == null) return content;
            final missing = <String>[
              if (!target[line - 1].contains('--obfuscate')) '--obfuscate',
              if (!target[line - 1].contains('--split-debug-info'))
                '--split-debug-info=build/symbols',
            ];
            if (missing.isEmpty) return content;
            target[line - 1] = target[line - 1].replaceRange(
              found.end,
              found.end,
              ' ${missing.join(' ')}',
            );
            return target.join('\n');
          },
        ),
      ],
    );
  }
}

/// True when [index] sits inside a single or double quoted run on [line].
bool _isQuoted(String line, int index) {
  String? quote;
  for (var position = 0;
      position < index && position < line.length;
      position++) {
    final char = line[position];
    if (quote != null) {
      if (char == quote) quote = null;
      continue;
    }
    if (char == '"' || char == "'") quote = char;
  }
  return quote != null;
}

// ---------------------------------------------------------------------------
// Credential files: .gitignore, plus a rotation warning
// ---------------------------------------------------------------------------

class CredentialFileFixer implements Fixer {
  @override
  bool handles(Finding finding) =>
      finding.checkId == 'SA-SECRET' && isCredentialShaped(finding.file);

  static const List<String> _nameFragments = <String>[
    'service-account',
    'serviceaccount',
    'service_account',
    'credentials',
    'credential',
    'secrets',
    'secret',
    'token',
    'apikey',
    'api-key',
    'keystore',
    'signing',
  ];

  static const Set<String> _extensions = <String>{
    'keystore',
    'jks',
    'p12',
    'pfx',
    'pem',
    'key',
    'mobileprovision',
    'p8',
  };

  /// True for the file shapes that hold a credential by design.
  static bool isCredentialShaped(String? path) {
    if (path == null) return false;
    final name = p.basename(path).toLowerCase();
    final dot = name.lastIndexOf('.');
    final extension = dot <= 0 ? '' : name.substring(dot + 1);
    if (_extensions.contains(extension)) return true;
    if (extension == 'json' ||
        extension == 'pem' ||
        extension == 'txt' ||
        extension == 'env') {
      return _nameFragments.any(name.contains);
    }
    return false;
  }

  @override
  FixEntry? propose(Finding finding, FixerContext context) {
    final path = finding.file;
    if (path == null) return null;
    final gitignore = p.join(context.rootPath, '.gitignore');
    final existing = _readGitignore(gitignore);
    final alreadyIgnored = existing.any((pattern) => _covers(pattern, path));

    if (alreadyIgnored) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.credentialAlreadyIgnored',
        params: <String, String>{'file': path},
        rotate: true,
      );
    }

    return FixEntry(
      finding: finding,
      status: FixStatus.autoFixed,
      reasonKey: 'fix.edit.gitignoreCredential',
      params: <String, String>{'file': path},
      rotate: true,
      edits: <FixEdit>[
        FixEdit(
          path: '.gitignore',
          labelKey: 'fix.edit.gitignoreCredential',
          params: <String, String>{'file': path},
          transform: (content) {
            final lines = content.split('\n');
            if (lines.any((line) => _covers(line.trim(), path))) return content;
            final buffer = StringBuffer(content);
            if (content.isNotEmpty && !content.endsWith('\n')) {
              buffer.write('\n');
            }
            if (!content.contains('# Added by secure_app fix')) {
              buffer.writeln('# Added by secure_app fix');
            }
            buffer.writeln(path);
            return buffer.toString();
          },
        ),
      ],
    );
  }

  static List<String> _readGitignore(String path) {
    try {
      final file = File(path);
      if (!file.existsSync()) return const <String>[];
      return file
          .readAsStringSync()
          .split('\n')
          .map((line) => line.trim())
          .where((line) => line.isNotEmpty && !line.startsWith('#'))
          .toList(growable: false);
    } on FileSystemException {
      return const <String>[];
    }
  }

  /// True when [pattern] already ignores [path]. Handles the plain, leading
  /// slash, `**` and `*` forms people actually write.
  static bool _covers(String pattern, String path) {
    var normalized = pattern.trim();
    if (normalized.isEmpty || normalized.startsWith('#')) return false;
    if (normalized.startsWith('!')) return false;
    while (normalized.startsWith('./')) {
      normalized = normalized.substring(2);
    }
    if (normalized.startsWith('/')) normalized = normalized.substring(1);
    if (normalized.endsWith('/')) {
      normalized = '${normalized.substring(0, normalized.length - 1)}/**';
    }
    if (!normalized.contains('*')) {
      if (path == normalized) return true;
      if (path.startsWith('$normalized/')) return true;
      return false;
    }
    final regex = StringBuffer('^');
    var index = 0;
    while (index < normalized.length) {
      final char = normalized[index];
      if (char == '*') {
        final isDouble =
            index + 1 < normalized.length && normalized[index + 1] == '*';
        if (isDouble) {
          regex.write('.*');
          index += 2;
          if (index < normalized.length && normalized[index] == '/') index++;
          continue;
        }
        regex.write('[^/]*');
        index++;
        continue;
      }
      if (char == '?') {
        regex.write('[^/]');
        index++;
        continue;
      }
      regex.write(RegExp.escape(char));
      index++;
    }
    regex.write(r'$');
    return RegExp(regex.toString()).hasMatch(path);
  }
}

// ---------------------------------------------------------------------------
// Patch only: dependency upgrade, cleartext endpoint
// ---------------------------------------------------------------------------

class DependencyPatchFixer implements Fixer {
  @override
  bool handles(Finding finding) => finding.ruleId == 'SA-DEPS-VULNERABLE';

  static final RegExp _version = RegExp(r'^v?(\d+\.\d+[0-9A-Za-z.\-+]*)');

  @override
  FixEntry? propose(Finding finding, FixerContext context) {
    final package = finding.params['package'];
    final fixed = finding.params['fixed'];
    if (package == null || fixed == null) return null;
    final match = _version.firstMatch(fixed.trim());
    if (match == null) {
      return FixEntry(
        finding: finding,
        status: FixStatus.manual,
        reasonKey: 'fix.reason.dependencyNoFixedVersion',
        params: <String, String>{'package': package},
      );
    }
    final target = match.group(1)!;

    for (final path in <String>['pubspec.yaml', 'package.json']) {
      final file = context.file(path);
      if (file == null) continue;
      final edit = _editFor(file, package, target);
      if (edit != null) {
        return FixEntry(
          finding: finding,
          status: FixStatus.patchAvailable,
          reasonKey: 'fix.reason.dependencyPatch',
          params: <String, String>{
            'package': package,
            'version': target,
            'file': path
          },
          edits: <FixEdit>[edit],
        );
      }
    }
    return FixEntry(
      finding: finding,
      status: FixStatus.manual,
      reasonKey: 'fix.reason.dependencyNoPin',
      params: <String, String>{'package': package},
    );
  }

  static FixEdit? _editFor(SourceFile file, String package, String target) {
    final lines = file.lines;
    if (file.basename == 'pubspec.yaml') {
      final pattern = RegExp(
          '^(\\s*)${RegExp.escape(package)}:\\s*[\'"]?([0-9][^\'"\\s]*)');
      for (var index = 0; index < lines.length; index++) {
        final match = pattern.firstMatch(lines[index]);
        if (match == null) continue;
        final lineIndex = index;
        final indent = match.group(1)!;
        final current = match.group(2)!;
        if (current == target) return null;
        return FixEdit(
          path: file.relativePath,
          labelKey: 'fix.edit.dependencyBump',
          params: <String, String>{
            'package': package,
            'from': current,
            'to': target
          },
          transform: (content) {
            final target_ = content.split('\n');
            if (lineIndex >= target_.length) return content;
            target_[lineIndex] = '$indent$package: $target';
            return target_.join('\n');
          },
        );
      }
      return null;
    }
    // package.json: only the exact pinned form is a safe patch.
    final pattern = RegExp('"${RegExp.escape(package)}"\\s*:\\s*"([^"]*)"');
    for (var index = 0; index < lines.length; index++) {
      final match = pattern.firstMatch(lines[index]);
      if (match == null) continue;
      final current = match.group(1)!;
      if (current.startsWith('^') || current.startsWith('~')) return null;
      final lineIndex = index;
      return FixEdit(
        path: file.relativePath,
        labelKey: 'fix.edit.dependencyBump',
        params: <String, String>{
          'package': package,
          'from': current,
          'to': target
        },
        transform: (content) {
          final target_ = content.split('\n');
          if (lineIndex >= target_.length) return content;
          target_[lineIndex] = target_[lineIndex].replaceFirst(
            '"$package": "$current"',
            '"$package": "$target"',
          );
          return target_.join('\n');
        },
      );
    }
    return null;
  }
}

class CleartextEndpointPatchFixer implements Fixer {
  @override
  bool handles(Finding finding) =>
      finding.ruleId == 'SA-DATA-CLEARTEXT-ENDPOINT' ||
      finding.ruleId == 'SA-DATA-CLEARTEXT';

  static final RegExp _http = RegExp('http://[^\\s\'"`)]+');

  @override
  FixEntry? propose(Finding finding, FixerContext context) {
    final file = context.file(finding.file);
    final line = finding.line;
    if (file == null || line == null) return null;
    final lines = file.lines;
    if (line < 1 || line > lines.length) return null;
    final current = lines[line - 1];
    final match = _http.firstMatch(current);
    if (match == null) return null;
    final before = match.group(0)!;
    final after = before.replaceFirst('http://', 'https://');

    return FixEntry(
      finding: finding,
      status: FixStatus.patchAvailable,
      reasonKey: 'fix.reason.cleartextPatch',
      params: <String, String>{'url': after, 'file': file.relativePath},
      edits: <FixEdit>[
        FixEdit(
          path: file.relativePath,
          labelKey: 'fix.edit.cleartextEndpoint',
          params: <String, String>{'from': before, 'to': after},
          transform: (content) {
            final target = content.split('\n');
            if (line - 1 >= target.length) return content;
            if (!target[line - 1].contains(before)) return content;
            target[line - 1] = target[line - 1].replaceFirst(before, after);
            return target.join('\n');
          },
        ),
      ],
    );
  }
}

// ---------------------------------------------------------------------------
// Text helpers shared by the XML fixers
// ---------------------------------------------------------------------------

class _TagSpan {
  const _TagSpan(this.start, this.end);

  /// Index of `<`.
  final int start;

  /// Index of the closing `>` of the start tag.
  final int end;
}

_TagSpan? _startTagSpan(String text, String tag) {
  final match = RegExp('<$tag[\\s>/]').firstMatch(text);
  if (match == null) return null;
  final end = _startTagEnd(text, match.start);
  if (end == null) return null;
  // Inclusive of the closing `>`: the span is what gets replaced, and an
  // attribute inserted before the bracket belongs inside it.
  return _TagSpan(match.start, end + 1);
}

/// Index of the `>` that closes the start tag beginning at [start], skipping
/// quoted attribute values.
int? _startTagEnd(String text, int start) {
  String? quote;
  for (var index = start; index < text.length; index++) {
    final char = text[index];
    if (quote != null) {
      if (char == quote) quote = null;
      continue;
    }
    if (char == '"' || char == "'") {
      quote = char;
      continue;
    }
    if (char == '>') return index;
  }
  return null;
}

String _setAttribute(String body, String name, String value) {
  final pattern = RegExp('${RegExp.escape(name)}\\s*=\\s*(["\'])([^"\']*)\\1');
  return body.replaceAllMapped(pattern, (match) => '$name="$value"');
}

String _insertAttribute(String body, String name, String value) {
  if (body.contains(name)) return _setAttribute(body, name, value);
  final closing = body.length - 1;
  final head = body.substring(0, closing);
  final tail = body.substring(closing);
  if (head.isEmpty) return body;
  final lastChar = head[head.length - 1];
  final lineStart = head.lastIndexOf('\n');
  final indent = lineStart < 0
      ? ''
      : RegExp(r'^[ \t]*')
              .firstMatch(head.substring(lineStart + 1))
              ?.group(0) ??
          '';
  if (lastChar == ' ' || lastChar == '\n' || lastChar == '\t') {
    return '$head$name="$value"$tail';
  }
  if (lineStart < 0) return '$head $name="$value"$tail';
  return '$head\n$indent$name="$value"$tail';
}

String _removeAttribute(String body, String name) {
  final pattern =
      RegExp('\\s*${RegExp.escape(name)}\\s*=\\s*(["\'])[^"\']*\\1');
  final match = pattern.firstMatch(body);
  if (match == null) return body;
  var start = match.start;
  var end = match.end;
  // If the attribute is alone on its line, take the whole line with it.
  var lineStart = start;
  while (lineStart > 0 && body[lineStart - 1] != '\n') {
    lineStart--;
  }
  final beforeOnLine = body.substring(lineStart, start).trim();
  var lineEnd = end;
  while (lineEnd < body.length && body[lineEnd] != '\n') {
    lineEnd++;
  }
  final afterOnLine = body.substring(end, lineEnd).trim();
  if (beforeOnLine.isEmpty && afterOnLine.isEmpty && lineStart > 0) {
    start = lineStart - 1;
    end = lineEnd;
  }
  return body.replaceRange(start, end, '');
}
