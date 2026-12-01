#if os(iOS) || os(macOS)
import AuthenticationServices
import Foundation
#if os(iOS)
import UIKit
#else
import AppKit
#endif

/// Only system-browser presentation and its lifecycle require the main actor.
@MainActor
final class OIDCBrowserSession: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var browser: ASWebAuthenticationSession?
    private var continuation: CheckedContinuation<URL, Error>?
    private var isCancelled = false

    func authenticate(url: URL, callbackURLScheme: String?) async throws -> URL {
        try Task.checkCancellation()
        isCancelled = false
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                Task { @MainActor in
                    self.start(url: url, callbackURLScheme: callbackURLScheme, continuation: continuation)
                }
            }
        } onCancel: {
            Task { @MainActor in self.cancel() }
        }
    }

    private func start(
        url: URL,
        callbackURLScheme: String?,
        continuation: CheckedContinuation<URL, Error>
    ) {
        guard !isCancelled else {
            continuation.resume(throwing: CancellationError())
            return
        }
        self.continuation = continuation
        // The system may invoke its completion handler on a background thread.
        // Keep the callback itself nonisolated and hop before accessing actor state.
        let completionHandler: @Sendable (URL?, Error?) -> Void = { [weak self] url, error in
            Task { @MainActor in
                guard let self else { return }
                if let url { self.finish(.success(url)) }
                else { self.finish(.failure(error ?? URLError(.cancelled))) }
            }
        }
        let session = ASWebAuthenticationSession(
            url: url,
            callbackURLScheme: callbackURLScheme,
            completionHandler: completionHandler
        )
        browser = session
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = true
        if !session.start() { finish(.failure(URLError(.cannotLoadFromNetwork))) }
    }

    private func cancel() {
        isCancelled = true
        let session = browser
        finish(.failure(CancellationError()))
        session?.cancel()
    }

    /// Cancellation, start failure and the browser callback may race; complete exactly once.
    private func finish(_ result: Result<URL, Error>) {
        guard let continuation else { return }
        self.continuation = nil
        browser = nil
        continuation.resume(with: result)
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        #if os(iOS)
        return UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows).first { $0.isKeyWindow } ?? ASPresentationAnchor()
        #else
        return NSApplication.shared.windows.first { $0.isKeyWindow } ?? ASPresentationAnchor()
        #endif
    }
}
#endif
