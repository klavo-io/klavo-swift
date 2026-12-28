# Changelog — `KlavoSwift`

## 1.0.0

- **GA v1.0.0 release** targeting standalone SwiftPM repo `https://github.com/klavo-io/klavo-swift.git` in lockstep with the Klavo SDK suite.
- Added `PrivacyInfo.xcprivacy` privacy manifest bundled via `Package.swift` resources and MIT `LICENSE` (`Copyright (c) 2026 Klavo Contributors`).
- Hardened `KlavoPKCE` (`SecRandomCopyBytes` error check), `KeychainTokenStore` (`SecItemUpdate` with `errSecItemNotFound` fallback), `KlavoClient` (cold-start actor reentrancy fix, coordinated `switchOrganization`/`signOut`, terminal-only Keychain wipe, removed force-unwraps, HTTPS enforcement, `URLSession` timeouts + redirect block, `/`-prefixed `orgRequest`, exact RFC 9207 `iss`, constant-time `state`, `pollDeviceToken`), `KlavoPrincipal` `public init`, and `KlavoWebAuthCoordinator` cleanup.
