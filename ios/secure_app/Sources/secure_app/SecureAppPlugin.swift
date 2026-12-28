import CFNetwork
import Flutter
import UIKit

/// The iOS half of the guard library.
///
/// Method channel `secure_app/guard`: isAvailable, integritySignals,
/// setSecureScreen, isScreenCaptured. Event channel
/// `secure_app/guard/screenshots`: one event per screenshot.
public class SecureAppPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {
  private var eventSink: FlutterEventSink?
  private var coverView: UIView?

  public static func register(with registrar: FlutterPluginRegistrar) {
    let instance = SecureAppPlugin()
    let methods = FlutterMethodChannel(name: "secure_app/guard", binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(instance, channel: methods)
    let events = FlutterEventChannel(name: "secure_app/guard/screenshots", binaryMessenger: registrar.messenger())
    events.setStreamHandler(instance)

    NotificationCenter.default.addObserver(
      instance,
      selector: #selector(instance.userDidTakeScreenshot),
      name: UIApplication.userDidTakeScreenshotNotification,
      object: nil
    )
    NotificationCenter.default.addObserver(
      instance,
      selector: #selector(instance.applicationWillResignActive),
      name: UIApplication.willResignActiveNotification,
      object: nil
    )
    NotificationCenter.default.addObserver(
      instance,
      selector: #selector(instance.applicationDidBecomeActive),
      name: UIApplication.didBecomeActiveNotification,
      object: nil
    )
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "isAvailable":
      result(true)
    case "integritySignals":
      result(integritySignals())
    case "setSecureScreen":
      let arguments = call.arguments as? [String: Any]
      let enabled = arguments?["enabled"] as? Bool ?? false
      setSecureScreen(enabled)
      result(nil)
    case "vpnActive":
      result(vpnActive())
    case "isScreenCaptured":
      if #available(iOS 11.0, *) {
        result(UIScreen.main.isCaptured)
      } else {
        result(nil)
      }
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  /// True when a tunnel interface is in the system proxy settings, which is how
  /// a VPN shows up to an app on iOS. Nil when the settings cannot be read.
  private func vpnActive() -> Bool? {
    guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
      return nil
    }
    guard let scoped = settings["__SCOPED__"] as? [String: Any] else {
      return false
    }
    for key in scoped.keys {
      let name = key.lowercased()
      if name.contains("utun") || name.contains("tun") || name.contains("tap") || name.contains("ppp") {
        return true
      }
    }
    return false
  }

  private func integritySignals() -> [[String: String]] {
    var signals: [[String: String]] = []
    let paths = [
      "/Applications/Cydia.app",
      "/Applications/Sileo.app",
      "/Library/MobileSubstrate/MobileSubstrate.dylib",
      "/bin/bash",
      "/usr/sbin/sshd",
      "/etc/apt",
      "/private/var/lib/cydia",
      "/usr/lib/libjailbreak.dylib"
    ]
    for path in paths where FileManager.default.fileExists(atPath: path) {
      signals.append(["name": "jailbreak-path", "source": "ios", "detail": path])
    }
    let schemes = ["cydia://", "sileo://", "zbra://", "filza://"]
    for scheme in schemes {
      if let url = URL(string: scheme), UIApplication.shared.canOpenURL(url) {
        signals.append(["name": "jailbreak-url-scheme", "source": "ios", "detail": scheme])
      }
    }
    // A sandboxed app cannot write outside its container. If this succeeds, the
    // sandbox is gone.
    let probe = "/private/jailbreak_probe_secure_app.txt"
    do {
      try "probe".write(toFile: probe, atomically: true, encoding: .utf8)
      try FileManager.default.removeItem(atPath: probe)
      signals.append(["name": "sandbox-escape", "source": "ios", "detail": probe])
    } catch {
      // Expected on a stock device.
    }
    return signals
  }

  private func setSecureScreen(_ enabled: Bool) {
    DispatchQueue.main.async {
      if enabled {
        self.installCover()
      } else {
        self.coverView?.removeFromSuperview()
        self.coverView = nil
      }
    }
  }

  /// A cover over the window: it hides the app in the switcher and in
  /// screenshots taken by the system while the app is inactive.
  private func installCover() {
    guard coverView == nil,
          let window = UIApplication.shared.windows.first(where: { $0.isKeyWindow })
    else { return }
    let cover = UIView(frame: window.bounds)
    cover.backgroundColor = .systemBackground
    cover.isUserInteractionEnabled = false
    cover.alpha = 0
    window.addSubview(cover)
    coverView = cover
  }

  @objc private func userDidTakeScreenshot() {
    eventSink?(["type": "screenshot"])
  }

  @objc private func applicationWillResignActive() {
    // Instant, not animated: the app switcher takes its snapshot as soon as the
    // app stops being active, and a cover that is still fading in is a snapshot
    // of the content with a tint over it.
    self.coverView?.alpha = 1
  }

  @objc private func applicationDidBecomeActive() {
    UIView.animate(withDuration: 0.1) { self.coverView?.alpha = 0 }
  }

  public func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
    eventSink = events
    return nil
  }

  public func onCancel(withArguments arguments: Any?) -> FlutterError? {
    eventSink = nil
    return nil
  }
}
