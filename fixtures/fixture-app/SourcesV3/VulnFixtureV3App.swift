import CryptoKit
import SwiftUI
import WebKit

enum V3Plants {
    static let pinned = URL(string: "https://pinned.dokimos.test/api/session")!
    static let okHealth = URL(string: "https://ok.dokimos.test/health")!
    static let unresolvable = URL(string: "https://unresolvable.dokimos.test/ping")!
    static let slow = URL(string: "https://slow.dokimos.test/launch")!
    static let web = URL(string: "https://web.dokimos.test/page")!
    static let leak = URL(string: "https://leak.dokimos.test/t?token=DOKIMOS_FX_NETTOKEN_91c2")!
}

// Generated at build time by build-fixture.sh --v3 (gitignored).
// enum PinnedCA { static let sha256Base64 = "<base64 of SHA256(CA cert DER)>" }

final class PinningDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard let trust = challenge.protectionSpace.serverTrust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let pin = Data(base64Encoded: PinnedCA.sha256Base64)
        else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        for cert in chain where Data(SHA256.hash(data: SecCertificateCopyData(cert) as Data)) == pin {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        completionHandler(.cancelAuthenticationChallenge, nil)
    }
}

@MainActor
final class PlantModel: ObservableObject {
    @Published var results: [String: String] = [:]  // plant name -> outcome text
    private let pinned = URLSession(configuration: .ephemeral, delegate: PinningDelegate(), delegateQueue: nil)
    private let plain = URLSession(configuration: .ephemeral)

    func runAll() {
        fetch("pinned", request: URLRequest(url: V3Plants.pinned), session: pinned)
        fetch("ok", request: URLRequest(url: V3Plants.okHealth), session: plain)
        fetch("upstream-fail", request: URLRequest(url: V3Plants.unresolvable), session: plain)
        fetch("leak", request: URLRequest(url: V3Plants.leak), session: plain)

        // client-abort: cancel mid-flight
        results["abort"] = "running"
        let task = plain.dataTask(with: V3Plants.slow) { [weak self] _, response, error in
            let outcome = (error as? URLError)?.code == .cancelled
                ? "cancelled"
                : response.map { "\(($0 as! HTTPURLResponse).statusCode)" } ?? error.map(String.init(describing:)) ?? "?"
            Task { @MainActor in self?.results["abort"] = outcome }
        }
        task.resume()
        DispatchQueue.global().asyncAfter(deadline: .now() + 1.5) { task.cancel() }
    }

    private func fetch(_ name: String, request: URLRequest, session: URLSession) {
        results[name] = "running"
        session.dataTask(with: request) { [weak self] data, response, error in
            let outcome: String
            if let http = response as? HTTPURLResponse {
                outcome = "http \(http.statusCode)"
            } else if let error = error {
                let code = (error as? URLError)?.code ?? URLError.Code.badServerResponse
                outcome = "error \(code)"
            } else {
                outcome = "error ?"
            }
            _ = data
            Task { @MainActor in self?.results[name] = outcome }
        }.resume()
    }
}

struct WebViewBox: UIViewRepresentable {
    let url: URL
    func makeUIView(context: Context) -> WKWebView { WKWebView() }
    func updateUIView(_ webView: WKWebView, context: Context) {
        webView.load(URLRequest(url: url))
    }
}

struct ContentView: View {
    @StateObject private var model = PlantModel()
    var body: some View {
        VStack(spacing: 12) {
            ForEach(["pinned", "ok", "upstream-fail", "abort", "leak"], id: \.self) { name in
                Text("\(name): \(model.results[name] ?? "idle")")
            }
            WebViewBox(url: V3Plants.web).frame(height: 320)
            Button("Run all") { model.runAll() }
        }.padding().onAppear { model.runAll() }
    }
}

@main
struct VulnFixtureV3App: App {
    var body: some Scene { WindowGroup { ContentView() } }
}
