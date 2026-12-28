import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

private let terminalRefreshErrors: Set<String> = [
    "invalid_grant",
    "invalid_client",
    "unauthorized_client",
]

private func constantTimeEqual(_ a: String, _ b: String) -> Bool {
    let aBytes = Array(a.utf8)
    let bBytes = Array(b.utf8)
    guard aBytes.count == bBytes.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<aBytes.count {
        diff |= aBytes[i] ^ bBytes[i]
    }
    return diff == 0
}

private func isValidOrgSlug(_ value: String) -> Bool {
    guard !value.isEmpty, value.count <= 64 else { return false }
    guard let regex = try? NSRegularExpression(pattern: "^[a-z0-9][a-z0-9_-]{0,63}$") else {
        return false
    }
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    return regex.firstMatch(in: value, options: [], range: range) != nil
}

public enum KlavoError: Error, Sendable, Equatable {
    case invalidIssuer(String)
    case invalidOrgSlug(String)
    case invalidPath(String)
    case invalidURL(String)
    case invalidIssuerCallback(expected: String, actual: String?)
    case stateMismatch
    case missingAuthorizationCode
    case missingIDToken
    case invalidIDToken
    case nonceMismatch
    case oauthError(code: String, description: String?)
    case noRefreshToken
    case httpError(statusCode: Int, body: String)
    case keychainError(status: Int32)
    case deviceAuthorizationExpired
}

public protocol KlavoHTTPTransport: Sendable {
    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

private final class NoCrossOriginRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

public struct URLSessionKlavoTransport: KlavoHTTPTransport, Sendable {
    private let session: URLSession

    public init(session: URLSession? = nil, timeoutInterval: TimeInterval = 15) {
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = timeoutInterval
            config.timeoutIntervalForResource = max(timeoutInterval * 2, 30)
            self.session = URLSession(configuration: config, delegate: NoCrossOriginRedirectDelegate(), delegateQueue: nil)
        }
    }

    public func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw KlavoError.httpError(statusCode: 0, body: "Non-HTTP response")
        }
        return (data, http)
    }
}

public struct KlavoDeviceAuthorization: Sendable, Codable, Equatable {
    public let deviceCode: String
    public let userCode: String
    public let verificationURI: String
    public let verificationURIComplete: String?
    public let expiresIn: Int
    public let interval: Int

    enum CodingKeys: String, CodingKey {
        case deviceCode = "device_code"
        case userCode = "user_code"
        case verificationURI = "verification_uri"
        case verificationURIComplete = "verification_uri_complete"
        case expiresIn = "expires_in"
        case interval
    }
}

/// Swift 6 strict-concurrency actor client for Klavo OIDC / OAuth 2.1.
/// Guarantees single-flight token refresh coalescing across concurrent `Task`s,
/// including cold-start actor reentrancy and coordination with `switchOrganization` / `signOut`.
public actor KlavoClient {
    public let issuer: URL
    public let clientID: String
    public let redirectURI: URL
    public let scope: String
    public let resource: String?
    public let allowInsecureHttp: Bool

    private let store: any KlavoTokenStore
    private let transport: any KlavoHTTPTransport
    private var cachedSession: KlavoSession?
    private var refreshTask: Task<KlavoSession, Error>?

    public init(
        issuer: URL,
        clientID: String,
        redirectURI: URL,
        scope: String = "openid profile email organizations offline_access",
        resource: String? = nil,
        allowInsecureHttp: Bool = false,
        store: (any KlavoTokenStore)? = nil,
        transport: any KlavoHTTPTransport = URLSessionKlavoTransport()
    ) {
        let trimmed = issuer.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.issuer = URL(string: trimmed) ?? issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.scope = scope
        self.resource = resource
        self.allowInsecureHttp = allowInsecureHttp
        #if canImport(Security)
        self.store = store ?? KeychainTokenStore()
        #else
        self.store = store ?? InMemoryTokenStore()
        #endif
        self.transport = transport
    }

    private func validateIssuerScheme() throws {
        let scheme = issuer.scheme?.lowercased()
        guard scheme == "https" || (allowInsecureHttp && scheme == "http") else {
            throw KlavoError.invalidIssuer(issuer.absoluteString)
        }
    }

    public func currentSession() async -> KlavoSession? {
        if let cachedSession {
            return cachedSession
        }
        let loaded = try? await store.load()
        // Re-check cachedSession in case another actor call populated it while awaiting store.load()
        if let cachedSession {
            return cachedSession
        }
        cachedSession = loaded
        return loaded
    }

    public func buildAuthorizationURL(
        pkce: KlavoPKCE,
        prompt: String? = nil,
        organization: String? = nil,
        connection: String? = nil,
        loginHint: String? = nil
    ) throws -> URL {
        try validateIssuerScheme()
        guard var components = URLComponents(
            url: issuer.appendingPathComponent("oidc/authorize"),
            resolvingAgainstBaseURL: false
        ) else {
            throw KlavoError.invalidURL("\(issuer.absoluteString)/oidc/authorize")
        }
        var items = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI.absoluteString),
            URLQueryItem(name: "scope", value: scope),
            URLQueryItem(name: "state", value: pkce.state),
            URLQueryItem(name: "nonce", value: pkce.nonce),
            URLQueryItem(name: "code_challenge", value: pkce.challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        if let resource {
            items.append(URLQueryItem(name: "resource", value: resource))
        }
        if let prompt {
            items.append(URLQueryItem(name: "prompt", value: prompt))
        }
        if let organization {
            guard isValidOrgSlug(organization) else {
                throw KlavoError.invalidOrgSlug(organization)
            }
            items.append(URLQueryItem(name: "organization", value: organization))
        }
        if let connection {
            items.append(URLQueryItem(name: "connection", value: connection))
        }
        if let loginHint {
            items.append(URLQueryItem(name: "login_hint", value: loginHint))
        }
        components.queryItems = items
        guard let finalURL = components.url else {
            throw KlavoError.invalidURL("\(issuer.absoluteString)/oidc/authorize")
        }
        return finalURL
    }

    /// Validates exact RFC 9207 `iss`, constant-time `state`, and optional fail-closed OIDC `nonce`.
    public func handleRedirectCallback(
        url: URL,
        expectedState: String,
        codeVerifier: String,
        expectedNonce: String? = nil,
        scopes: [String]? = nil
    ) async throws -> KlavoSession {
        try validateIssuerScheme()
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let query = Dictionary(items.compactMap { item in item.value.map { (item.name, $0) } }, uniquingKeysWith: { a, _ in a })

        let expectedIssuer = issuer.absoluteString
        guard let actualIssuer = query["iss"], actualIssuer == expectedIssuer else {
            throw KlavoError.invalidIssuerCallback(expected: expectedIssuer, actual: query["iss"])
        }
        guard let actualState = query["state"], constantTimeEqual(actualState, expectedState) else {
            throw KlavoError.stateMismatch
        }
        if let errCode = query["error"] {
            throw KlavoError.oauthError(code: errCode, description: query["error_description"])
        }
        guard let code = query["code"], !code.isEmpty else {
            throw KlavoError.missingAuthorizationCode
        }

        var params: [String: String] = [
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirectURI.absoluteString,
            "client_id": clientID,
            "code_verifier": codeVerifier,
        ]
        if let resource { params["resource"] = resource }
        let session = try await exchangeForm(
            params,
            fallbackRefresh: nil,
            expectedNonce: expectedNonce,
            scopes: scopes
        )
        cachedSession = session
        try await store.save(session)
        return session
    }

    /// Single-flight access token getter: coalesces concurrent refresh Tasks even across cold start.
    public func validAccessToken(forceRefresh: Bool = false) async throws -> String {
        try validateIssuerScheme()
        if let existingTask = refreshTask {
            return try await existingTask.value.accessToken
        }
        let current = await currentSession()
        // Re-check refreshTask after awaiting store.load() to eliminate actor reentrancy races
        if let existingTask = refreshTask {
            return try await existingTask.value.accessToken
        }
        if !forceRefresh, let current, current.isFresh() {
            return current.accessToken
        }
        guard let current, let refreshToken = current.refreshToken else {
            throw KlavoError.noRefreshToken
        }

        let task = Task<KlavoSession, Error> {
            var params: [String: String] = [
                "grant_type": "refresh_token",
                "refresh_token": refreshToken,
                "client_id": self.clientID,
            ]
            if let resource = self.resource { params["resource"] = resource }
            return try await self.exchangeForm(params, fallbackRefresh: refreshToken)
        }
        refreshTask = task
        defer { refreshTask = nil }

        do {
            let updated = try await task.value
            cachedSession = updated
            try await store.save(updated)
            return updated.accessToken
        } catch let err as KlavoError {
            if case let .oauthError(code, _) = err, terminalRefreshErrors.contains(code) {
                cachedSession = nil
                try? await store.clear()
            }
            throw err
        } catch {
            throw error
        }
    }

    /// Zero-redirect workspace switch coordinated with any active refresh task.
    public func switchOrganization(_ slugOrID: String) async throws -> KlavoSession {
        try validateIssuerScheme()
        guard isValidOrgSlug(slugOrID) else {
            throw KlavoError.invalidOrgSlug(slugOrID)
        }
        if let existingTask = refreshTask {
            _ = try? await existingTask.value
        }
        guard let current = await currentSession(), let refreshToken = current.refreshToken else {
            throw KlavoError.noRefreshToken
        }
        let task = Task<KlavoSession, Error> {
            var params: [String: String] = [
                "grant_type": "refresh_token",
                "refresh_token": refreshToken,
                "client_id": self.clientID,
                "organization": slugOrID,
            ]
            if let resource = self.resource { params["resource"] = resource }
            return try await self.exchangeForm(params, fallbackRefresh: refreshToken)
        }
        refreshTask = task
        defer { refreshTask = nil }
        let updated = try await task.value
        cachedSession = updated
        try await store.save(updated)
        return updated
    }

    public func signOut() async {
        if let existingTask = refreshTask {
            _ = try? await existingTask.value
        }
        if let refresh = (await currentSession())?.refreshToken {
            var req = URLRequest(url: issuer.appendingPathComponent("oidc/revoke"))
            req.httpMethod = "POST"
            req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            req.httpBody = formEncode(["token": refresh, "client_id": clientID])
            _ = try? await transport.data(for: req)
        }
        cachedSession = nil
        try? await store.clear()
    }

    /// Branded hosted `/flows/account/` URL for passkeys, MFA, sessions & GDPR controls.
    nonisolated public func accountPortalURL(returnTo: URL? = nil) -> URL {
        let fallback = issuer.appendingPathComponent("flows/account/")
        guard var components = URLComponents(url: fallback, resolvingAgainstBaseURL: false) else {
            return fallback
        }
        var items = [URLQueryItem(name: "client_id", value: clientID)]
        if let returnTo {
            items.append(URLQueryItem(name: "return_to", value: returnTo.absoluteString))
        }
        components.queryItems = items
        return components.url ?? fallback
    }

    /// Branded hosted `/flows/org/` (or `/flows/org/<slug>/`) workspace portal URL.
    nonisolated public func orgPortalURL(orgSlug: String? = nil, returnTo: URL? = nil) -> URL {
        let baseURL: URL
        if let rawSlug = orgSlug {
            let trimmed = rawSlug.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty
                || trimmed == "."
                || trimmed == ".."
                || trimmed.contains("/")
                || trimmed.contains("\\")
                || trimmed.contains("..")
            {
                baseURL = issuer.appendingPathComponent("flows/org/")
            } else {
                let allowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/\\"))
                let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: allowed) ?? trimmed
                baseURL = issuer.appendingPathComponent("flows/org/\(encoded)/")
            }
        } else {
            baseURL = issuer.appendingPathComponent("flows/org/")
        }
        guard var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
            return baseURL
        }
        var items = [URLQueryItem(name: "client_id", value: clientID)]
        if let returnTo {
            items.append(URLQueryItem(name: "return_to", value: returnTo.absoluteString))
        }
        components.queryItems = items
        return components.url ?? baseURL
    }

    public func startDeviceAuthorization(scopeOverride: String? = nil) async throws -> KlavoDeviceAuthorization {
        try validateIssuerScheme()
        var req = URLRequest(url: issuer.appendingPathComponent("oidc/device_authorization"))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var params = ["client_id": clientID, "scope": scopeOverride ?? scope]
        if let resource { params["resource"] = resource }
        req.httpBody = formEncode(params)
        let (data, http) = try await transport.data(for: req)
        guard (200..<300).contains(http.statusCode) else {
            throw KlavoError.httpError(statusCode: http.statusCode, body: String(decoding: data, as: UTF8.self))
        }
        return try JSONDecoder().decode(KlavoDeviceAuthorization.self, from: data)
    }

    /// Poll `/oidc/token` for RFC 8628 Device Flow completion, honoring `authorization_pending` and `+5s` `slow_down`.
    public func pollDeviceToken(_ auth: KlavoDeviceAuthorization) async throws -> KlavoSession {
        try validateIssuerScheme()
        var interval = max(1, auth.interval)
        let deadline = Date().addingTimeInterval(TimeInterval(auth.expiresIn))
        while Date() < deadline {
            var req = URLRequest(url: issuer.appendingPathComponent("oidc/token"))
            req.httpMethod = "POST"
            req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            req.httpBody = formEncode([
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": auth.deviceCode,
                "client_id": clientID,
            ])
            let (data, http) = try await transport.data(for: req)
            let obj = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            if (200..<300).contains(http.statusCode), let access = obj["access_token"] as? String {
                let expiresIn = (obj["expires_in"] as? TimeInterval) ?? 3600
                let session = KlavoSession(
                    accessToken: access,
                    refreshToken: obj["refresh_token"] as? String,
                    expiresAt: Date().addingTimeInterval(expiresIn),
                    scope: obj["scope"] as? String,
                    principal: KlavoPrincipal.decodeUnsafe(from: access)
                )
                cachedSession = session
                try await store.save(session)
                return session
            }
            let code = (obj["error"] as? String) ?? ""
            if code == "authorization_pending" {
                try await Task.sleep(nanoseconds: UInt64(interval) * 1_000_000_000)
                continue
            }
            if code == "slow_down" {
                interval += 5
                try await Task.sleep(nanoseconds: UInt64(interval) * 1_000_000_000)
                continue
            }
            throw KlavoError.oauthError(code: code.isEmpty ? "http_\(http.statusCode)" : code, description: obj["error_description"] as? String)
        }
        throw KlavoError.deviceAuthorizationExpired
    }

    public func orgRequest(method: String = "GET", path: String, jsonBody: Data? = nil) async throws -> (Data, HTTPURLResponse) {
        try validateIssuerScheme()
        guard path.hasPrefix("/"), !path.hasPrefix("//"), !path.contains("\\") else {
            throw KlavoError.invalidPath(path)
        }
        guard let targetURL = URL(string: path, relativeTo: issuer)?.absoluteURL,
              targetURL.scheme?.lowercased() == issuer.scheme?.lowercased(),
              targetURL.host?.lowercased() == issuer.host?.lowercased(),
              targetURL.port == issuer.port else {
            throw KlavoError.invalidPath(path)
        }
        let token = try await validAccessToken()
        var req = URLRequest(url: targetURL)
        req.httpMethod = method
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let jsonBody {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = jsonBody
        }
        return try await transport.data(for: req)
    }

    private func exchangeForm(
        _ params: [String: String],
        fallbackRefresh: String?,
        expectedNonce: String? = nil,
        scopes: [String]? = nil
    ) async throws -> KlavoSession {
        var req = URLRequest(url: issuer.appendingPathComponent("oidc/token"))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = formEncode(params)
        let (data, http) = try await transport.data(for: req)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw KlavoError.httpError(statusCode: http.statusCode, body: String(decoding: data, as: UTF8.self))
        }
        guard (200..<300).contains(http.statusCode), let access = obj["access_token"] as? String else {
            let code = (obj["error"] as? String) ?? "http_\(http.statusCode)"
            throw KlavoError.oauthError(code: code, description: obj["error_description"] as? String)
        }
        if let expectedNonce, !expectedNonce.isEmpty {
            let effectiveScopes = scopes ?? scope.split(whereSeparator: \.isWhitespace).map(String.init)
            if effectiveScopes.contains("openid") {
                guard let idToken = obj["id_token"] as? String, !idToken.isEmpty else {
                    throw KlavoError.missingIDToken
                }
                try verifyIDTokenNonce(idToken, expectedNonce: expectedNonce)
            } else if let idToken = obj["id_token"] as? String, !idToken.isEmpty {
                try verifyIDTokenNonce(idToken, expectedNonce: expectedNonce)
            }
        }
        let expiresIn = (obj["expires_in"] as? TimeInterval) ?? 3600
        let refresh = (obj["refresh_token"] as? String) ?? fallbackRefresh
        return KlavoSession(
            accessToken: access,
            refreshToken: refresh,
            expiresAt: Date().addingTimeInterval(expiresIn),
            scope: obj["scope"] as? String,
            principal: KlavoPrincipal.decodeUnsafe(from: access)
        )
    }

    private func verifyIDTokenNonce(_ idToken: String, expectedNonce: String) throws {
        let parts = idToken.split(separator: ".")
        guard parts.count == 3,
              let payloadData = KlavoPKCE.base64URLDecode(String(parts[1])),
              let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            throw KlavoError.invalidIDToken
        }
        guard let actualNonce = payload["nonce"] as? String,
              constantTimeEqual(actualNonce, expectedNonce) else {
            throw KlavoError.nonceMismatch
        }
    }

    private func formEncode(_ params: [String: String]) -> Data {
        var comps = URLComponents()
        comps.queryItems = params.sorted(by: { $0.key < $1.key }).map { URLQueryItem(name: $0.key, value: $0.value) }
        return Data((comps.percentEncodedQuery ?? "").utf8)
    }
}

#if canImport(AuthenticationServices) && !os(Linux)
/// Thin `@MainActor` coordinator for `ASWebAuthenticationSession` (iOS 16+ & macOS 13+).
@MainActor
public final class KlavoWebAuthCoordinator: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let anchorProvider: () -> ASPresentationAnchor
    private var activeSession: ASWebAuthenticationSession?

    public init(anchorProvider: @escaping () -> ASPresentationAnchor) {
        self.anchorProvider = anchorProvider
    }

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        anchorProvider()
    }

    public func authenticate(
        url: URL,
        callbackURLScheme: String?,
        prefersEphemeralSession: Bool = false
    ) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackURLScheme) { [weak self] callbackURL, error in
                Task { @MainActor in
                    self?.activeSession = nil
                }
                if let error {
                    continuation.resume(throwing: error)
                } else if let callbackURL {
                    continuation.resume(returning: callbackURL)
                } else {
                    continuation.resume(throwing: KlavoError.missingAuthorizationCode)
                }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = prefersEphemeralSession
            self.activeSession = session
            if !session.start() {
                self.activeSession = nil
                continuation.resume(throwing: KlavoError.invalidURL(url.absoluteString))
            }
        }
    }
}
#endif
