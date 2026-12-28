# Contributing to Klavo SDKs

Thank you for contributing to the open-source MIT client SDKs for Klavo.

## Development Setup

- **Python (`python/`)**: Python 3.10+, run `pytest -W error`.
- **TypeScript (`typescript/`)**: Node 22+, run `npm ci && npm run build && npm run typecheck && npm test && npm run pack:verify`.
- **Flutter (`flutter/`)**: Flutter stable, run `flutter pub get && dart format --output=none --set-exit-if-changed . && flutter analyze && flutter test`.
- **Android (`android/`)**: JDK 17 + Android SDK 35, run `./gradlew :klavo:testDebugUnitTest --no-daemon`.
- **Swift (`klavo-swift`)**: Swift 6, run `swift test`.

## Pull Request Guidelines

- Keep changes narrowly scoped and covered by unit tests.
- Never commit secrets, tokens, or local environment files.
- Follow the repository Code of Conduct.
