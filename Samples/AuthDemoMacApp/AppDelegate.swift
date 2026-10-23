#if os(macOS)
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        // Avoid AppKit trying to persist/index window tabs when the app is run
        // outside a bundle (for example, via `swift run`).
        NSWindow.allowsAutomaticWindowTabbing = false
    }
}
#endif
