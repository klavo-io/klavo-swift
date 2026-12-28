#if canImport(Observation)
import Foundation
import Observation

/// SwiftUI `@Observable` authentication model wrapping the Swift 6 `KlavoClient` actor.
@available(iOS 17.0, macOS 14.0, *)
@MainActor
@Observable
public final class KlavoAuthModel {
    public private(set) var session: KlavoSession?
    public private(set) var isLoading = false
    public private(set) var lastError: String?

    public let client: KlavoClient

    public init(client: KlavoClient) {
        self.client = client
    }

    public var isAuthenticated: Bool { session != nil }
    public var principal: KlavoPrincipal? { session?.principal }

    public func hydrate() async {
        isLoading = true
        defer { isLoading = false }
        session = await client.currentSession()
    }

    public func switchOrganization(_ slugOrID: String) async {
        lastError = nil
        do {
            session = try await client.switchOrganization(slugOrID)
        } catch {
            lastError = String(describing: error)
        }
    }

    public func signOut() async {
        await client.signOut()
        session = nil
    }
}
#endif
