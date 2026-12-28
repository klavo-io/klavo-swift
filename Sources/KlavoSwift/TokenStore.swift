import Foundation
#if canImport(Security)
import Security
#endif

public protocol KlavoTokenStore: Sendable {
    func save(_ session: KlavoSession) async throws
    func load() async throws -> KlavoSession?
    func clear() async throws
}

/// Thread-safe in-memory token store for headless tests and previews.
public actor InMemoryTokenStore: KlavoTokenStore {
    private var session: KlavoSession?

    public init(initial: KlavoSession? = nil) {
        self.session = initial
    }

    public func save(_ session: KlavoSession) async throws {
        self.session = session
    }

    public func load() async throws -> KlavoSession? {
        session
    }

    public func clear() async throws {
        session = nil
    }
}

#if canImport(Security)
/// Hardware-backed Apple Keychain store (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
public struct KeychainTokenStore: KlavoTokenStore, Sendable {
    public let service: String
    public let account: String

    public init(service: String = "io.klavo.sdk", account: String = "session") {
        self.service = service
        self.account = account
    }

    private func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    public func save(_ session: KlavoSession) async throws {
        let data = try JSONEncoder().encode(session)
        let query = baseQuery()
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw KlavoError.keychainError(status: updateStatus)
        }
        var addAttrs = query
        addAttrs[kSecValueData as String] = data
        addAttrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addAttrs as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw KlavoError.keychainError(status: addStatus)
        }
    }

    public func load() async throws -> KlavoSession? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KlavoError.keychainError(status: status)
        }
        do {
            return try JSONDecoder().decode(KlavoSession.self, from: data)
        } catch {
            // Gracefully wipe corrupt entries so cold-start never crashes
            try? await clear()
            return nil
        }
    }

    public func clear() async throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KlavoError.keychainError(status: status)
        }
    }
}
#endif
