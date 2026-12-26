import 'package:xml/xml.dart';

/// Converts a plist XML element into plain Dart values: maps, lists, strings,
/// numbers and booleans.
Object? plistValue(XmlElement element) {
  switch (element.name.local) {
    case 'dict':
      final map = <String, Object?>{};
      final children = element.childElements.toList();
      for (var index = 0; index + 1 < children.length; index += 2) {
        if (children[index].name.local != 'key') continue;
        map[children[index].innerText.trim()] = plistValue(children[index + 1]);
      }
      return map;
    case 'array':
      return element.childElements.map(plistValue).toList();
    case 'true':
      return true;
    case 'false':
      return false;
    case 'integer':
      return int.tryParse(element.innerText.trim());
    case 'real':
      return double.tryParse(element.innerText.trim());
    default:
      return element.innerText.trim();
  }
}
