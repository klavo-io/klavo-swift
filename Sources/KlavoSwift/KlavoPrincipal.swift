import Foundation

/// RFC 8693 `act` claim representing a delegated AI agent workload.
public struct KlavoActor: Sendable, Equatable, Codable {
    public let sub: String
    public let agentSlug: String?
    public let clientID: String?

    public init(sub: String, agentSlug: String? = nil, clientID: String? = nil) {
        self.sub = sub
        self.agentSlug = agentSlug
        self.clientID = clientID
    }
}

/// Verified/decoded principal claims from a Klavo RFC 9068 `at+jwt` access token.
public struct KlavoPrincipal: Sendable, Equatable, Codable {
    public let sub: String
    public let email: String?
    public let name: String?
    public let principalType: String
    public let orgID: String?
    public let orgSlug: String?
    public let orgName: String?
    public let orgRole: String?
    public let orgRoles: [String]
    public let orgPermissions: Set<String>
    public let actor: KlavoActor?

    public init(
        sub: String,
        email: String? = nil,
        name: String? = nil,
        principalType: String = "user",
        orgID: String? = nil,
        orgSlug: String? = nil,
        orgName: String? = nil,
        orgRole: String? = nil,
        orgRoles: [String] = [],
        orgPermissions: Set<String> = [],
        actor: KlavoActor? = nil
    ) {
        self.sub = sub
        self.email = email
        self.name = name
        self.principalType = principalType
        self.orgID = orgID
        self.orgSlug = orgSlug
        self.orgName = orgName
        self.orgRole = orgRole
        self.orgRoles = orgRoles
        self.orgPermissions = orgPermissions
        self.actor = actor
    }

    public var isDelegatedAgent: Bool {
        principalType == "delegated_agent" || actor != nil
    }

    public func hasPermission(_ permission: String) -> Bool {
        orgPermissions.contains(permission)
    }

    public func hasAnyPermission(_ permissions: [String]) -> Bool {
        permissions.contains { orgPermissions.contains($0) }
    }

    public func hasAllPermissions(_ permissions: [String]) -> Bool {
        permissions.allSatisfy { orgPermissions.contains($0) }
    }

    public func hasRole(_ role: String) -> Bool {
        orgRole == role || orgRoles.contains(role)
    }

    /// Decode claims from an `at+jwt` string (signature verification is enforced server-side).
    public static func decodeUnsafe(from jwt: String) -> KlavoPrincipal? {
        let parts = jwt.split(separator: ".")
        guard parts.count == 3,
              let data = KlavoPKCE.base64URLDecode(String(parts[1])),
              let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let sub = raw["sub"] as? String else {
            return nil
        }

        let role = raw["org_role"] as? String
        let roles: [String]
        if let arr = raw["org_roles"] as? [String] {
            roles = arr
        } else if let role {
            roles = [role]
        } else {
            roles = []
        }
        let perms = Set((raw["org_permissions"] as? [String]) ?? [])
        var actor: KlavoActor?
        if let actDict = raw["act"] as? [String: Any], let actSub = actDict["sub"] as? String {
            actor = KlavoActor(
                sub: actSub,
                agentSlug: actDict["agent_slug"] as? String,
                clientID: actDict["client_id"] as? String
            )
        }

        return KlavoPrincipal(
            sub: sub,
            email: raw["email"] as? String,
            name: raw["name"] as? String,
            principalType: (raw["principal_type"] as? String) ?? "user",
            orgID: raw["org_id"] as? String,
            orgSlug: raw["org_slug"] as? String,
            orgName: raw["org_name"] as? String,
            orgRole: role,
            orgRoles: roles,
            orgPermissions: perms,
            actor: actor
        )
    }
}

/// Persisted session model stored in Keychain (omits raw `id_token` to stay compact).
public struct KlavoSession: Sendable, Equatable, Codable {
    public let accessToken: String
    public let refreshToken: String?
    public let expiresAt: Date
    public let scope: String?
    public let principal: KlavoPrincipal?

    public init(
        accessToken: String,
        refreshToken: String?,
        expiresAt: Date,
        scope: String?,
        principal: KlavoPrincipal?
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.scope = scope
        self.principal = principal
    }

    public func isFresh(leewaySeconds: TimeInterval = 30, now: Date = Date()) -> Bool {
        expiresAt.timeIntervalSince(now) > leewaySeconds
    }
}
