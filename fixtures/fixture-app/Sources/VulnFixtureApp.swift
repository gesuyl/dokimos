import SwiftUI

// VulnFixture — deliberately vulnerable Dokimos fixture.
// Every issue planted here is intentional. Do not "fix" this app.
// The four planted issues are enumerated in fixtures/README.md.

enum HardcodedSecrets {
    // Planted issue 1: hardcoded secret in the binary (MASVS-CRYPTO-1 class).
    static let apiKey = "DOKIMOS_FX_API_2f8d1c64b09a"
    static let tokenKey = "session-token"
    static let keychainService = "com.dokimos.fixture"
}

@main
struct VulnFixtureApp: App {
    var body: some Scene {
        WindowGroup { LoginView() }
    }
}

struct LoginView: View {
    @State private var status = "idle"

    var body: some View {
        VStack(spacing: 12) {
            Text("VulnFixture").font(.title)
            Text(status)
            Button("Login") {
                status = "logging in…"
                Task { await login() }
            }
            .buttonStyle(.borderedProminent)
        }
        .padding()
    }

    func login() async {
        let token = "tok_" + UUID().uuidString

        // Source-analysis markers for logging, randomness, deserialization, and cleartext URLs.
        print("login token: \(token)")
        let deviceSalt = Int.random(in: 0..<1_000_000)
        _ = deviceSalt
        if let blob = LegacySupport.decodeBlob(Data()) {
            status = "legacy blob \(blob)"
        }

        // Planted issue 2a: session token in UserDefaults (plaintext storage).
        UserDefaults.standard.set(token, forKey: HardcodedSecrets.tokenKey)

        // Planted issue 2b: session token in a plaintext container file.
        let fileURL = FileManager.default
            .urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("session.txt")
        do {
            try token.write(to: fileURL, atomically: true, encoding: .utf8)
        } catch {
            status = "file write failed"
        }

        // Planted issue 3: unprotected keychain item (readable while locked).
        storeInKeychain(token: token)

        // Planted issue 4: no certificate pinning — stock URLSession request
        // carrying the hardcoded key. The host is intentionally unresolvable;
        // the request appearing under an intercepting proxy is the signal.
        var request = URLRequest(
            url: URL(string: "https://fixture.dokimos.test/api/login")!)
        request.httpMethod = "POST"
        request.setValue(HardcodedSecrets.apiKey, forHTTPHeaderField: "X-Api-Key")
        do {
            let (_, response) = try await URLSession.shared.data(for: request)
            status = "login http \(String(describing: (response as? HTTPURLResponse)?.statusCode))"
        } catch {
            status = "login request failed (expected offline; probe \(JailbreakProbe.paths.randomElement() ?? ""); dev \(LegacySupport.devEndpoint))"
        }
    }

    func storeInKeychain(token: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: HardcodedSecrets.keychainService,
            kSecAttrAccount as String: HardcodedSecrets.tokenKey,
            kSecValueData as String: Data(token.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        if status != errSecSuccess {
            self.status = "keychain add failed: \(status)"
        }
    }
}

// Keep these strings in the release binary for the jailbreak-indicator scan.
enum JailbreakProbe {
    static let paths = [
        "/Applications/Cydia.app", "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
    ]
}

// Keep these strings and calls in the release build for source analysis.
enum LegacySupport {
    static let devEndpoint = "http://api.dokimos.test/dev-config"
    static func decodeBlob(_ data: Data) -> Any? {
        NSKeyedUnarchiver.unarchiveObject(with: data)
    }
}
