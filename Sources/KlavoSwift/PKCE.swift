import CryptoKit
import Foundation
#if canImport(Security)
import Security
#endif

/// RFC 7636 PKCE S256 challenge/verifier pair + cryptographic state & nonce.
public struct KlavoPKCE: Sendable, Equatable {
    public let verifier: String
    public let challenge: String
    public let state: String
    public let nonce: String

    public init(verifier: String, challenge: String, state: String, nonce: String) {
        self.verifier = verifier
        self.challenge = challenge
        self.state = state
        self.nonce = nonce
    }

    public static func generate() -> KlavoPKCE {
        let verifier = randomURLSafe(byteCount: 32)
        let challenge = challenge(for: verifier)
        let state = randomURLSafe(byteCount: 24)
        let nonce = randomURLSafe(byteCount: 24)
        return KlavoPKCE(verifier: verifier, challenge: challenge, state: state, nonce: nonce)
    }

    public static func challenge(for verifier: String) -> String {
        let digest = SHA256.hash(data: Data(verifier.utf8))
        return base64URLEncode(Data(digest))
    }

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func base64URLDecode(_ value: String) -> Data? {
        var str = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = str.count % 4
        if rem > 0 {
            str += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: str)
    }

    private static func randomURLSafe(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        #if canImport(Security)
        let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed with status \(status)")
        #else
        var generator = SystemRandomNumberGenerator()
        for i in 0..<byteCount {
            bytes[i] = UInt8.random(in: 0...255, using: &generator)
        }
        #endif
        return base64URLEncode(Data(bytes))
    }
}
