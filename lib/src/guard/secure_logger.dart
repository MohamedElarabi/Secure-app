import 'dart:developer' as developer;

import '../../redact.dart';

/// How loud a log line is.
enum LogLevel {
  debug('debug'),
  info('info'),
  warn('warn'),
  error('error');

  const LogLevel(this.id);

  final String id;
}

/// One line, already redacted, on its way to a sink.
class LogRecord {
  const LogRecord({
    required this.level,
    required this.message,
    required this.time,
    this.tag,
    this.data = const <String, Object?>{},
    this.error,
    this.stackTrace,
  });

  final LogLevel level;
  final String message;
  final DateTime time;
  final String? tag;
  final Map<String, Object?> data;
  final Object? error;
  final StackTrace? stackTrace;

  String format() {
    final buffer =
        StringBuffer('${time.toIso8601String()} ${level.id.toUpperCase()}');
    if (tag != null) buffer.write(' [$tag]');
    buffer.write(' $message');
    if (data.isNotEmpty) buffer.write(' $data');
    if (error != null) buffer.write(' error=$error');
    return buffer.toString();
  }
}

/// Where log records go. Swap it for your own logger, a file, or a test buffer.
abstract class LogSink {
  void write(LogRecord record);
}

/// The default: `dart:developer`, which the DevTools log view and the IDE
/// console already understand.
class DeveloperSink implements LogSink {
  const DeveloperSink();

  @override
  void write(LogRecord record) {
    developer.log(
      record.format(),
      name: record.tag ?? 'secure_app',
      level: _levelValue(record.level),
      error: record.error,
      stackTrace: record.stackTrace,
      time: record.time,
    );
  }

  static int _levelValue(LogLevel level) => switch (level) {
        LogLevel.debug => 500,
        LogLevel.info => 800,
        LogLevel.warn => 900,
        LogLevel.error => 1000,
      };
}

/// Keeps records in memory. Useful in tests, and in the example app.
class BufferSink implements LogSink {
  final List<LogRecord> records = <LogRecord>[];

  @override
  void write(LogRecord record) => records.add(record);

  List<String> get lines =>
      records.map((record) => record.format()).toList(growable: false);

  void clear() => records.clear();
}

/// A logger that redacts before it writes.
///
/// The redaction is not optional and not a wrapper the caller can forget: the
/// message, the data map and the error are all passed through [Redactor] before
/// a [LogRecord] exists, so a sink can never receive a raw token.
class SecureLogger {
  SecureLogger({
    this.tag,
    LogSink? sink,
    Redactor? redactor,
    this.minimumLevel = LogLevel.debug,
  })  : sink = sink ?? const DeveloperSink(),
        redactor = redactor ?? Redactor();

  /// The logger used when a caller does not make its own.
  static SecureLogger instance = SecureLogger(tag: 'secure_app');

  final String? tag;
  final LogSink sink;
  final Redactor redactor;
  final LogLevel minimumLevel;

  void debug(String message,
          {Map<String, Object?>? data,
          Object? error,
          StackTrace? stackTrace}) =>
      log(message,
          level: LogLevel.debug,
          data: data,
          error: error,
          stackTrace: stackTrace);

  void info(String message,
          {Map<String, Object?>? data,
          Object? error,
          StackTrace? stackTrace}) =>
      log(message,
          level: LogLevel.info,
          data: data,
          error: error,
          stackTrace: stackTrace);

  void warn(String message,
          {Map<String, Object?>? data,
          Object? error,
          StackTrace? stackTrace}) =>
      log(message,
          level: LogLevel.warn,
          data: data,
          error: error,
          stackTrace: stackTrace);

  void error(String message,
          {Map<String, Object?>? data,
          Object? error,
          StackTrace? stackTrace}) =>
      log(message,
          level: LogLevel.error,
          data: data,
          error: error,
          stackTrace: stackTrace);

  void log(
    String message, {
    LogLevel level = LogLevel.info,
    Map<String, Object?>? data,
    Object? error,
    StackTrace? stackTrace,
  }) {
    if (level.index < minimumLevel.index) return;
    final redactedData = <String, Object?>{};
    if (data != null) {
      for (final entry in data.entries) {
        redactedData[entry.key] =
            redactor.redactValue(entry.value, key: entry.key);
      }
    }
    sink.write(LogRecord(
      level: level,
      message: redactor.redactText(message),
      time: DateTime.now(),
      tag: tag,
      data: redactedData,
      error: error == null ? null : redactor.redactText(error.toString()),
      stackTrace: stackTrace,
    ));
  }

  /// Logs a request or response header map, with the sensitive values masked.
  void logHeaders(Map<String, String> headers,
          {LogLevel level = LogLevel.debug, String message = 'headers'}) =>
      log(message,
          level: level,
          data: redactor
              .redactHeaders(headers)
              .map((key, value) => MapEntry(key, value as Object?)));

  /// Logs a body, JSON or form encoded, with keys and patterns redacted.
  void logBody(String body,
          {LogLevel level = LogLevel.debug, String message = 'body'}) =>
      log(message,
          level: level,
          data: <String, Object?>{'body': redactor.redactBody(body)});

  /// Logs a URL with its query redacted.
  void logUrl(Uri url,
          {LogLevel level = LogLevel.debug, String message = 'request'}) =>
      log(message,
          level: level,
          data: <String, Object?>{'url': redactor.redactUrl(url)});
}
