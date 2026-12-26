import '../checks/android_manifest_check.dart';
import '../checks/build_hygiene_check.dart';
import '../checks/data_exposure_check.dart';
import '../checks/dependency_check.dart';
import '../checks/firebase_rules_check.dart';
import '../checks/ios_plist_check.dart';
import '../checks/pin_verify_check.dart';
import '../checks/protection_check.dart';
import '../checks/secrets_check.dart';
import '../checks/storage_check.dart';
import '../pinning/tls_probe.dart';
import 'check.dart';

/// Every check shipped in v0.1, in report order.
List<Check> defaultChecks() => <Check>[
      SecretsCheck(),
      StorageCheck(),
      DataExposureCheck(),
      AndroidManifestCheck(),
      IosPlistCheck(),
      DependencyCheck(),
      FirebaseRulesCheck(),
      BuildHygieneCheck(),
      ProtectionCheck(),
      PinVerifyCheck(probe: const SystemTlsProbe()),
    ];
