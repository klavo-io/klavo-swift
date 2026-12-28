import Foundation
import XCTest
@testable import KlavoSwift

private actor MockTransport: KlavoHTTPTransport {
    var refreshCallCount = 0
    var failTransient = false
    var devicePollCount = 0
    private let freshToken: String

    init(freshToken: String, failTransient: Bool = false) {
        self.freshToken = freshToken
        self.failTransient = failTransient
    }

    func setFailTransient(_ value: Bool) {
        failTransient = value
    }

    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let body = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
        if body.contains("device_code") {
            devicePollCount += 1
            if devicePollCount == 1 {
                let err = try JSONSerialization.data(withJSONObject: ["error": "authorization_pending"])
                return (err, HTTPURLResponse(url: request.url!, statusCode: 400, httpVersion: nil, headerFields: nil)!)
            }
            let ok = try JSONSerialization.data(withJSONObject: ["access_token": freshToken, "refresh_token": "dev-ref", "expires_in": 3600])
            return (ok, HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }
        if body.contains("grant_type=refresh_token") {
            refreshCallCount += 1
            if failTransient {
                let err = try JSONSerialization.data(withJSONObject: ["error": "server_error"])
                return (err, HTTPURLResponse(url: request.url!, statusCode: 503, httpVersion: nil, headerFields: nil)!)
            }
            try await Task.sleep(nanoseconds: 25_000_000)
            let payload: [String: Any] = [
                "access_token": freshToken,
                "refresh_token": "ref-rotated",
                "expires_in": 3600,
            ]
            let json = try JSONSerialization.data(withJSONObject: payload)
            let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (json, resp)
        }
        let json = try JSONSerialization.data(withJSONObject: ["access_token": freshToken, "refresh_token": "ref-1", "expires_in": 3600])
        let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
        return (json, resp)
    }
}

private func makeJWT(payload: [String: Any]) throws -> String {
    let h = KlavoPKCE.base64URLEncode(try JSONSerialization.data(withJSONObject: ["alg": "RS256", "typ": "at+jwt"]))
    let p = KlavoPKCE.base64URLEncode(try JSONSerialization.data(withJSONObject: payload))
    return "\(h).\(p).sig"
}

final class KlavoSwiftTests: XCTestCase {
    func testRFC7636PKCEVector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        XCTAssertEqual(KlavoPKCE.challenge(for: verifier), expectedChallenge)
    }

    func testPrincipalPublicInitAndActorParsing() throws {
        let manual = KlavoPrincipal(sub: "manual-1", email: "dev@klavo.io", orgPermissions: ["orders:read"])
        XCTAssertTrue(manual.hasPermission("orders:read"))

        let jwt = try makeJWT(payload: [
            "sub": "user-77",
            "principal_type": "delegated_agent",
            "org_id": "org-1",
            "org_slug": "acme",
            "org_role": "admin",
            "org_roles": ["admin", "auditor"],
            "org_permissions": ["orders:read", "reports:export"],
            "act": ["sub": "agent:a1", "agent_slug": "triage-bot", "client_id": "ios-app"],
        ])
        let p = try XCTUnwrap(KlavoPrincipal.decodeUnsafe(from: jwt))
        XCTAssertTrue(p.isDelegatedAgent)
        XCTAssertEqual(p.actor?.agentSlug, "triage-bot")
        XCTAssertTrue(p.hasRole("auditor"))
        XCTAssertTrue(p.hasAllPermissions(["orders:read", "reports:export"]))
        XCTAssertFalse(p.hasPermission("billing:admin"))
    }

    func testRFC9207ExactIssuerAndStateAndOrgRequestValidation() async throws {
        let issuer = URL(string: "https://auth.klavo.test")!
        let redirect = URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1")!
        let token = try makeJWT(payload: ["sub": "u-1", "org_roles": ["member"], "org_permissions": []])
        let store = InMemoryTokenStore(initial: KlavoSession(accessToken: token, refreshToken: "r1", expiresAt: Date().addingTimeInterval(3600), scope: "openid", principal: nil))
        let client = KlavoClient(
            issuer: issuer,
            clientID: "ios-1",
            redirectURI: redirect,
            store: store,
            transport: MockTransport(freshToken: token)
        )

        for badURL in [
            URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1?code=c1&state=s1")!,
            URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1?code=c1&state=s1&iss=https://auth.klavo.test/")!,
        ] {
            do {
                _ = try await client.handleRedirectCallback(url: badURL, expectedState: "s1", codeVerifier: "v1")
                XCTFail("Expected invalidIssuerCallback")
            } catch let err as KlavoError {
                if case .invalidIssuerCallback = err {} else { XCTFail("Unexpected error \(err)") }
            }
        }

        let badState = URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1?code=c1&state=bad&iss=https://auth.klavo.test")!
        do {
            _ = try await client.handleRedirectCallback(url: badState, expectedState: "s1", codeVerifier: "v1")
            XCTFail("Expected stateMismatch")
        } catch let err as KlavoError {
            XCTAssertEqual(err, .stateMismatch)
        }

        for unsafePath in [".evil.com/x", "//evil.com/x", "oidc/org/current"] {
            do {
                _ = try await client.orgRequest(path: unsafePath)
                XCTFail("Expected invalidPath for \(unsafePath)")
            } catch let err as KlavoError {
                if case .invalidPath = err {} else { XCTFail("Unexpected error \(err)") }
            }
        }
    }

    func testColdStartSingleFlightAndTransientErrorPreservesSession() async throws {
        let issuer = URL(string: "https://auth.klavo.test")!
        let redirect = URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1")!
        let expiredToken = try makeJWT(payload: ["sub": "u-1"])
        let freshToken = try makeJWT(payload: ["sub": "u-1", "org_permissions": ["orders:read"]])
        let expiredSession = KlavoSession(
            accessToken: expiredToken,
            refreshToken: "ref-expired",
            expiresAt: Date().addingTimeInterval(-60),
            scope: "openid",
            principal: nil
        )
        let store = InMemoryTokenStore(initial: expiredSession)
        let transport = MockTransport(freshToken: freshToken, failTransient: true)
        let client = KlavoClient(
            issuer: issuer,
            clientID: "ios-1",
            redirectURI: redirect,
            store: store,
            transport: transport
        )

        // Transient 503 must preserve session in store
        do {
            _ = try await client.validAccessToken()
            XCTFail("Expected transient oauthError")
        } catch {}
        let preserved = await client.currentSession()
        XCTAssertEqual(preserved?.refreshToken, "ref-expired")

        await transport.setFailTransient(false)
        let client2 = KlavoClient(
            issuer: issuer,
            clientID: "ios-1",
            redirectURI: redirect,
            store: InMemoryTokenStore(initial: expiredSession),
            transport: transport
        )
        let results = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<10 {
                group.addTask { try await client2.validAccessToken() }
            }
            var out: [String] = []
            for try await t in group { out.append(t) }
            return out
        }

        let calls = await transport.refreshCallCount
        XCTAssertEqual(calls, 2) // 1 transient failure + 1 coalesced cold-start refresh
        XCTAssertTrue(results.allSatisfy { $0 == freshToken })

        // Poll device token succeeds after authorization_pending
        let polled = try await client2.pollDeviceToken(
            KlavoDeviceAuthorization(
                deviceCode: "dc-1",
                userCode: "ABCD-EFGH",
                verificationURI: "https://auth.klavo.test/flows/device/",
                verificationURIComplete: nil,
                expiresIn: 30,
                interval: 1
            )
        )
        XCTAssertEqual(polled.accessToken, freshToken)
    }

    func testSDKVersionIsV1() {
        XCTAssertEqual(klavoSwiftVersion, "1.0.0")
    }

    func testPortalURLHelpersIncludeClientIDAndReturnTo() {
        let client = KlavoClient(
            issuer: URL(string: "https://auth.klavo.test")!,
            clientID: "ios-1",
            redirectURI: URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1")!
        )
        let acct = client.accountPortalURL(returnTo: URL(string: "https://app.test/settings"))
        XCTAssertTrue(acct.absoluteString.contains("/flows/account/"))
        XCTAssertTrue(acct.absoluteString.contains("client_id=ios-1"))
        XCTAssertTrue(acct.absoluteString.contains("return_to=https"))

        let org = client.orgPortalURL(orgSlug: "acme", returnTo: URL(string: "https://app.test"))
        XCTAssertTrue(org.absoluteString.contains("/flows/org/acme/"))
        XCTAssertTrue(org.absoluteString.contains("client_id=ios-1"))

        for unsafeSlug in ["..", ".", "../portal", "acme/../admin", "acme/admin", "acme\\admin", "  "] {
            let safeURL = client.orgPortalURL(orgSlug: unsafeSlug)
            XCTAssertEqual(
                safeURL.absoluteString,
                "https://auth.klavo.test/flows/org/?client_id=ios-1",
                "Unsafe orgSlug '\(unsafeSlug)' must fall back to /flows/org/"
            )
        }
    }

    func testNonceVerificationAndOrgSlugValidation() async throws {
        struct StaticTransport: KlavoHTTPTransport {
            let raw: Data
            func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
                let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (raw, resp)
            }
        }
        let issuer = URL(string: "https://auth.klavo.test")!
        let redirect = URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1")!
        let cb = URL(string: "https://auth.klavo.test/oidc/native-callback/ios-1?code=c&state=s&iss=https://auth.klavo.test")!
        let access = try makeJWT(payload: ["sub": "u-ios"])

        let missingClient = KlavoClient(
            issuer: issuer,
            clientID: "ios-1",
            redirectURI: redirect,
            store: InMemoryTokenStore(),
            transport: StaticTransport(raw: try JSONSerialization.data(withJSONObject: ["access_token": access, "expires_in": 300]))
        )
        do {
            _ = try await missingClient.handleRedirectCallback(url: cb, expectedState: "s", codeVerifier: "v", expectedNonce: "n-ok")
            XCTFail("Expected missingIDToken")
        } catch let err as KlavoError {
            XCTAssertEqual(err, .missingIDToken)
        }

        let badNonceClient = KlavoClient(
            issuer: issuer,
            clientID: "ios-1",
            redirectURI: redirect,
            store: InMemoryTokenStore(),
            transport: StaticTransport(raw: try JSONSerialization.data(withJSONObject: ["access_token": access, "id_token": try makeJWT(payload: ["sub": "u-ios", "nonce": "n-bad"]), "expires_in": 300]))
        )
        do {
            _ = try await badNonceClient.handleRedirectCallback(url: cb, expectedState: "s", codeVerifier: "v", expectedNonce: "n-ok")
            XCTFail("Expected nonceMismatch")
        } catch let err as KlavoError {
            XCTAssertEqual(err, .nonceMismatch)
        }

        let goodClient = KlavoClient(
            issuer: issuer,
            clientID: "ios-1",
            redirectURI: redirect,
            store: InMemoryTokenStore(),
            transport: StaticTransport(raw: try JSONSerialization.data(withJSONObject: ["access_token": access, "id_token": try makeJWT(payload: ["sub": "u-ios", "nonce": "n-ok"]), "refresh_token": "rt", "expires_in": 300]))
        )
        let session = try await goodClient.handleRedirectCallback(url: cb, expectedState: "s", codeVerifier: "v", expectedNonce: "n-ok")
        XCTAssertEqual(session.principal?.sub, "u-ios")

        do {
            _ = try await goodClient.buildAuthorizationURL(pkce: KlavoPKCE.generate(), organization: "../evil")
            XCTFail("Expected invalidOrgSlug")
        } catch let err as KlavoError {
            XCTAssertEqual(err, .invalidOrgSlug("../evil"))
        }
        do {
            _ = try await goodClient.switchOrganization("bad slug")
            XCTFail("Expected invalidOrgSlug")
        } catch let err as KlavoError {
            XCTAssertEqual(err, .invalidOrgSlug("bad slug"))
        }
    }
}
