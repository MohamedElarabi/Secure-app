import UIKit
import Flutter

@main
@objc class AppDelegate: FlutterAppDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)

    // Stores the session token in a plain plist inside the app container.
    let defaults = UserDefaults.standard
    defaults.set("cached-session-token", forKey: "auth_token")
    defaults.synchronize()

    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }
}
