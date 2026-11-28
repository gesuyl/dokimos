import Security
import SwiftUI
import WebKit

// VulnFixtureV2 — interactive playground for element-level drive validation
// with observable controls. Every control performs
// a real, observable action and appends a row to the shared activity log, so
// an agent can assert cause → effect by reading the UI alone. Deliberately
// insecure actions are labeled "planted:" in code and listed in
// fixtures/README.md. This app is NOT the acceptance fixture — VulnFixture (v1)
// is; v2 exists to be poked at.

enum V2Plants {
    // Planted: hardcoded secret in the binary (binary-secrets check lead).
    static let legacyKey = "DOKIMOS_V2_API_77c0ffee12da"
    // Planted: cleartext http:// URL (hardcoded-http / ATS lead).
    static let devConfigURL = "http://dev.dokimos.test/config"
    static let keychainService = "com.dokimos.fixturev2"
    static let tokenFile = "v2-token.txt"
}

struct LogRow: Identifiable {
    let id: Int
    let text: String
}

final class ActivityLog: ObservableObject {
    static let shared = ActivityLog()

    @Published var rows: [LogRow] = []
    private var next = 0
    private let stamp: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()

    func add(_ text: String) {
        next += 1
        rows.insert(LogRow(id: next, text: "[\(stamp.string(from: Date()))] \(text)"), at: 0)
        if rows.count > 200 {
            rows.removeLast(rows.count - 200)
        }
    }

    func clear() {
        rows = []
        add("log cleared")
    }
}

@main
struct VulnFixtureV2App: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    var body: some View {
        TabView {
            LoginView().tabItem { Label("Login", systemImage: "person.crop.circle") }
            WalletView().tabItem { Label("Wallet", systemImage: "creditcard") }
            VaultView().tabItem { Label("Vault", systemImage: "lock.shield") }
            WebPlaygroundView().tabItem { Label("Web", systemImage: "network") }
            LogView().tabItem { Label("Log", systemImage: "list.bullet.rectangle") }
        }
    }
}

// MARK: - Login

struct LoginView: View {
    @ObservedObject private var log = ActivityLog.shared
    @State private var username = ""
    @State private var password = ""
    @State private var rememberMe = false
    @State private var biometrics = false
    @State private var status = "signed out"

    var body: some View {
        Form {
            Section("Credentials") {
                TextField("Username", text: $username)
                SecureField("Password", text: $password)
                Toggle("Remember me (planted: token → UserDefaults)", isOn: $rememberMe)
                Toggle("Biometric unlock", isOn: $biometrics)
            }
            Section {
                Button("Login") { login() }
                Button("Logout") { logout() }
            }
            Section("Status") {
                Text(status)
            }
        }
    }

    private func login() {
        guard !username.isEmpty, !password.isEmpty else {
            status = "login failed: username and password required"
            log.add("login rejected: empty credentials")
            return
        }
        let token = "tok_" + UUID().uuidString
        if rememberMe {
            // Planted: session token persisted in plaintext UserDefaults.
            UserDefaults.standard.set(token, forKey: "v2.session-token")
            log.add("planted: session token written to UserDefaults")
        }
        status = "signed in as \(username)"
        log.add("login ok user=\(username) rememberMe=\(rememberMe) biometrics=\(biometrics)")
    }

    private func logout() {
        status = "signed out"
        log.add("logout")
    }
}

// MARK: - Wallet

struct WalletView: View {
    @ObservedObject private var log = ActivityLog.shared
    @State private var balance = 1_000
    @State private var deposit = 50
    @State private var currency = "USD"
    @State private var risk = 0.5
    @State private var spin = "not spun"
    @State private var showJackpotAlert = false
    @State private var showSheet = false

    private let currencies = ["USD", "EUR", "BTC"]

    var body: some View {
        Form {
            Section("Balance") {
                Text("Balance: \(balance) \(currency)")
            }
            Section("Deposit") {
                Stepper("Amount: \(deposit)", value: $deposit, in: 10...500, step: 10)
                Picker("Currency", selection: $currency) {
                    ForEach(currencies, id: \.self) { Text($0) }
                }
                .pickerStyle(.segmented)
                Button("Deposit \(deposit) \(currency)") {
                    balance += deposit
                    log.add("deposit \(deposit) \(currency) → balance \(balance)")
                }
            }
            Section("Wheel") {
                Slider(value: $risk, in: 0...1)
                    .accessibilityLabel("Risk slider")
                Text("Risk: \(Int(risk * 100))%")
                Button("Spin the wheel (planted: Int.random)") { spinWheel() }
                Text(spin)
            }
            Section("UI states") {
                Button("Show alert") { showJackpotAlert = true }
                Button("Open sheet") { showSheet = true }
            }
        }
        .alert("Wheel", isPresented: $showJackpotAlert) {
            Button("OK") { log.add("alert dismissed") }
        } message: {
            Text(spin)
        }
        .sheet(isPresented: $showSheet) {
            SheetDemoView(log: log)
        }
    }

    private func spinWheel() {
        // Planted: non-cryptographic randomness deciding a payout.
        let number = Int.random(in: 0..<37)
        if number == 7 {
            let payout = Int(Double(deposit) * (1.0 + risk * 9.0))
            balance += payout
            spin = "jackpot \(number)! payout \(payout) \(currency)"
            log.add("planted: wheel jackpot number=\(number) payout=\(payout)")
        } else {
            spin = "rolled \(number), no win"
            log.add("planted: wheel roll number=\(number)")
        }
    }
}

struct SheetDemoView: View {
    @ObservedObject var log: ActivityLog
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 12) {
            Text("Sheet detail").font(.title2)
            Text("A second presentation layer for element reads.")
            Button("Cash out everything") {
                log.add("sheet action: cash out")
            }
            Button("Close sheet") {
                log.add("sheet closed")
                dismiss()
            }
        }
        .padding()
    }
}

// MARK: - Vault

struct VaultView: View {
    @ObservedObject private var log = ActivityLog.shared
    @State private var status = "vault idle"

    var body: some View {
        Form {
            Section("Keychain") {
                Button("Store legacy key (planted: kSecAttrAccessibleAlways)") { storeLegacyKey() }
                Button("Read keychain") { readKeychain() }
                Button("Delete keychain item") { deleteKeychain() }
            }
            Section("Files") {
                Button("Write token file (planted: plaintext Documents)") { writeTokenFile() }
                Button("Read token file") { readTokenFile() }
            }
            Section("UserDefaults") {
                Button("Wipe session token") {
                    UserDefaults.standard.removeObject(forKey: "v2.session-token")
                    status = "session token wiped"
                    log.add("session token wiped from UserDefaults")
                }
            }
            Section("Status") {
                Text(status)
                    .accessibilityLabel(status)
                    .accessibilityIdentifier("status-line")
            }
        }
    }

    private func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: V2Plants.keychainService,
            kSecAttrAccount as String: "legacy-key",
        ]
    }

    private func storeLegacyKey() {
        SecItemDelete(baseQuery() as CFDictionary)
        var query = baseQuery()
        query[kSecValueData as String] = Data(V2Plants.legacyKey.utf8)
        // Planted: the item stays readable while the device is locked.
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAlways
        let rc = SecItemAdd(query as CFDictionary, nil)
        status = rc == errSecSuccess ? "legacy key stored" : "keychain store failed (\(rc))"
        log.add("planted: legacy key stored via SecItemAdd rc=\(rc)")
    }

    private func readKeychain() {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let rc = SecItemCopyMatching(query as CFDictionary, &out)
        if rc == errSecSuccess, let data = out as? Data, let value = String(data: data, encoding: .utf8) {
            status = "keychain holds: \(value.prefix(12))…"
            log.add("keychain read ok (legacy key present)")
        } else {
            status = "keychain read failed (\(rc))"
            log.add("keychain read rc=\(rc)")
        }
    }

    private func deleteKeychain() {
        let rc = SecItemDelete(baseQuery() as CFDictionary)
        status = rc == errSecSuccess ? "keychain item deleted" : "delete failed (\(rc))"
        log.add("keychain delete rc=\(rc)")
    }

    private var tokenFileURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(V2Plants.tokenFile)
    }

    private func writeTokenFile() {
        do {
            // Planted: the legacy key in a plaintext container file.
            try V2Plants.legacyKey.write(to: tokenFileURL, atomically: true, encoding: .utf8)
            status = "token file written"
            log.add("planted: legacy key written to \(V2Plants.tokenFile)")
        } catch {
            status = "file write failed"
            log.add("file write failed: \(error.localizedDescription)")
        }
    }

    private func readTokenFile() {
        do {
            let value = try String(contentsOf: tokenFileURL, encoding: .utf8)
            status = "file holds: \(value.prefix(12))…"
            log.add("token file read ok")
        } catch {
            status = "file read failed"
            log.add("token file read failed: \(error.localizedDescription)")
        }
    }
}

// MARK: - Web

struct WebViewBox: UIViewRepresentable {
    let url: URL

    func makeUIView(context: Context) -> WKWebView {
        WKWebView()
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        webView.load(URLRequest(url: url))
    }
}

struct WebPlaygroundView: View {
    @ObservedObject private var log = ActivityLog.shared
    @State private var urlText = V2Plants.devConfigURL
    @State private var loadedURL: URL?

    var body: some View {
        Form {
            Section("URL") {
                TextField("URL", text: $urlText)
                    .keyboardType(.URL)
                    .autocorrectionDisabled()
                Button("Load") { load() }
                Button("Reset to dev config URL") {
                    urlText = V2Plants.devConfigURL
                    log.add("url field reset to planted dev config url")
                }
            }
            Section("Preview") {
                if let loadedURL {
                    WebViewBox(url: loadedURL)
                        .frame(minHeight: 220)
                } else {
                    Text("no page loaded")
                        .accessibilityIdentifier("webview-empty")
                }
            }
        }
    }

    private func load() {
        guard let url = URL(string: urlText) else {
            log.add("invalid url rejected: \(urlText)")
            return
        }
        loadedURL = url
        log.add("webview loading \(urlText)")
    }
}

// MARK: - Log

struct LogView: View {
    @ObservedObject private var log = ActivityLog.shared

    var body: some View {
        List {
            Section {
                ForEach(log.rows) { row in
                    Text(row.text)
                        .font(.footnote.monospaced())
                        .accessibilityLabel(row.text)
                        .accessibilityIdentifier("log-row-\(row.id)")
                }
            }
        }
        .toolbar {
            Button("Clear") { log.clear() }
        }
        .overlay {
            if log.rows.isEmpty {
                Text("no activity yet — go press something")
                    .accessibilityIdentifier("log-empty")
            }
        }
    }
}
