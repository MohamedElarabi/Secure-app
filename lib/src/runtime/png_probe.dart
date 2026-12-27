import 'dart:io';
import 'dart:typed_data';

/// What a screenshot looks like, in the only terms this tool needs: is the
/// frame effectively black?
class PngStats {
  const PngStats(
      {required this.width,
      required this.height,
      required this.nonBlackFraction,
      required this.sampled});

  final int width;
  final int height;

  /// Fraction of sampled pixels with any channel above [PngProbe.blackLevel].
  final double nonBlackFraction;

  final int sampled;

  bool get isBlank => nonBlackFraction < 0.002;
}

/// Reads a PNG far enough to answer one question.
///
/// A FLAG_SECURE window makes `screencap` return a black frame, so the check is
/// "is anything drawn". Supports the format `screencap -p` produces: 8 bit
/// channels, colour type 0, 2 or 6, not interlaced. Anything else returns null,
/// and the caller reports inconclusive rather than guessing.
class PngProbe {
  const PngProbe._();

  /// A channel value at or below this counts as black.
  static const int blackLevel = 10;

  static PngStats? analyze(List<int> bytes) {
    if (bytes.length < 8) return null;
    const signature = <int>[137, 80, 78, 71, 13, 10, 26, 10];
    for (var index = 0; index < 8; index++) {
      if (bytes[index] != signature[index]) return null;
    }
    final data = Uint8List.fromList(bytes);
    final view = ByteData.sublistView(data);

    var offset = 8;
    int? width;
    int? height;
    int? bitDepth;
    int? colorType;
    var interlace = 0;
    final idat = BytesBuilder();

    while (offset + 8 <= data.length) {
      final length = view.getUint32(offset);
      final type = String.fromCharCodes(data.sublist(offset + 4, offset + 8));
      final start = offset + 8;
      if (start + length > data.length) break;
      final chunk = data.sublist(start, start + length);
      if (type == 'IHDR' && chunk.length >= 13) {
        final header = ByteData.sublistView(chunk);
        width = header.getUint32(0);
        height = header.getUint32(4);
        bitDepth = chunk[8];
        colorType = chunk[9];
        interlace = chunk[12];
      } else if (type == 'IDAT') {
        idat.add(chunk);
      } else if (type == 'IEND') {
        break;
      }
      offset = start + length + 4;
    }

    if (width == null || height == null || bitDepth != 8) return null;
    if (interlace != 0) return null;
    final channels = switch (colorType) {
      0 => 1,
      2 => 3,
      6 => 4,
      _ => 0,
    };
    if (channels == 0) return null;
    if (idat.length == 0) return null;

    final List<int> raw;
    try {
      raw = ZLibCodec().decode(idat.takeBytes());
    } on FormatException {
      return null;
    }

    final stride = width * channels;
    if (raw.length < (stride + 1) * height) return null;
    final pixels = Uint8List(stride * height);
    var position = 0;
    for (var row = 0; row < height; row++) {
      final filter = raw[position++];
      final line = raw.sublist(position, position + stride);
      position += stride;
      final previous =
          row == 0 ? null : pixels.sublist((row - 1) * stride, row * stride);
      final target = Uint8List(stride);
      for (var index = 0; index < stride; index++) {
        final left = index >= channels ? target[index - channels] : 0;
        final up = previous == null ? 0 : previous[index];
        final upLeft = previous == null || index < channels
            ? 0
            : previous[index - channels];
        target[index] =
            (line[index] + _predict(filter, left, up, upLeft)) & 0xFF;
      }
      pixels.setRange(row * stride, (row + 1) * stride, target);
    }

    // Sample a grid instead of every pixel: the answer is a fraction, and a
    // full scan of a 1440x3200 frame is wasted work.
    final stepX = (width / 80).ceil();
    final stepY = (height / 80).ceil();
    var sampled = 0;
    var nonBlack = 0;
    for (var y = 0; y < height; y += stepY) {
      for (var x = 0; x < width; x += stepX) {
        final base = y * stride + x * channels;
        var lit = false;
        for (var channel = 0; channel < channels; channel++) {
          if (pixels[base + channel] > blackLevel) {
            lit = true;
            break;
          }
        }
        sampled++;
        if (lit) nonBlack++;
      }
    }
    if (sampled == 0) return null;
    return PngStats(
      width: width,
      height: height,
      nonBlackFraction: nonBlack / sampled,
      sampled: sampled,
    );
  }

  static int _predict(int filter, int left, int up, int upLeft) =>
      switch (filter) {
        0 => 0,
        1 => left,
        2 => up,
        3 => ((left + up) / 2).floor(),
        4 => _paeth(left, up, upLeft),
        _ => 0,
      };

  static int _paeth(int a, int b, int c) {
    final estimate = a + b - c;
    final pa = (estimate - a).abs();
    final pb = (estimate - b).abs();
    final pc = (estimate - c).abs();
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
  }
}
