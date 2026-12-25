<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/klavidor-wordmark-dark.svg">
    <img alt="Klavidor" src=".github/assets/klavidor-wordmark-light.svg" width="360">
  </picture>
</p>

<h3 align="center">Klavidor Server</h3>

<p align="center">
  A self-hosted, end-to-end encrypted sync server for Klavidor.
</p>

<p align="center">
  <sub>Klavidor Server was called Kemlock Server until December 2026.</sub>
</p>

<p align="center">
  <a href="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/audit.yml"><img alt="Audit" src="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/audit.yml/badge.svg"></a>
  <a href="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/fuzz.yml"><img alt="Fuzz" src="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/fuzz.yml/badge.svg"></a>
  <a href="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/Arsslensoft/Klavidor-Server/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Arsslensoft/Klavidor-Server"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/Arsslensoft/Klavidor-Server/badge"></a>
  <a href="LICENSE"><img alt="Licence: AGPL-3.0-only" src="https://img.shields.io/badge/licence-AGPL--3.0--only-blue"></a>
  <br>
  <img alt="Rust 1.100" src="https://img.shields.io/badge/Rust-1.100-000000?logo=rust&logoColor=white">
  <a href="https://github.com/Arsslensoft/Klavidor-Server/pkgs/container/klavidor-server"><img alt="Docker image" src="https://img.shields.io/badge/image-ghcr.io%2Farsslensoft%2Fklavidor--server-2496ED?logo=docker&logoColor=white"></a>
  <a href="DCO"><img alt="DCO: signed off" src="https://img.shields.io/badge/DCO-signed--off-3fb950"></a>
  <img alt="SQLite, PostgreSQL, MySQL" src="https://img.shields.io/badge/database-SQLite%20%7C%20PostgreSQL%20%7C%20MySQL-336791">
  <img alt="ML-KEM-1024 + X25519" src="https://img.shields.io/badge/crypto-ML--KEM--1024%20%2B%20X25519-6f42c1">
  <img alt="Status: in development" src="https://img.shields.io/badge/status-in%20development-orange">
</p>

<p align="center">
  <a href="docs/self-hosting.md">Self-hosting</a> ·
  <a href="docs/crypto.md">Cryptography</a> ·
  <a href="docs/federation.md">Federation</a> ·
  <a href="docs/push-relay.md">Push relay (optional)</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security policy</a> ·
  <a href="https://github.com/Arsslensoft/Klavidor">Klavidor app</a>
</p>

---

A self-hosted sync server for [Klavidor](https://github.com/Arsslensoft/Klavidor), the post-quantum
encrypted authenticator and password manager:

- **End-to-end encrypted.** Every item is sealed on the device that wrote it. The server stores
  ciphertext, wrapped keys, sizes and dates, and never holds a key that opens a vault.
- **One API, for Klavidor's own apps.** The Klavidor API carries every Klavidor kind with ML-KEM-1024
  + X25519 key sharing. The Klavidor app, the browser extension and Amethystora Vault use it; no
  other client does.
- **Federation.** Servers can copy chosen vaults to each other as ciphertext, and Klavidor apps fall
  back to a replica when a vault's home server is down.
- **SSO without key escrow.** OpenID Connect decides who signs in; a trusted device, an approval
  from another device or the master password opens the vault.
- **Homelab friendly.** One static binary and multi-arch images for the common architectures,
  SQLite by default, PostgreSQL or MySQL when wanted.

Written in Rust (axum, SeaORM) in clean-architecture crates, with a React and TypeScript web vault
built into the binary.

## Documentation

| Page | What it covers |
|---|---|
| [Self-hosting](docs/self-hosting.md) | Installing on each platform, reverse proxies, checking downloads |
| [Cryptography](docs/crypto.md) | The byte formats every client and the server agree on |
| [Federation](docs/federation.md) | The formats two servers agree on to copy vaults to each other |
| [Push relay](docs/push-relay.md) | The contract for a push relay of your own, an optional fallback for iPhones on a server with no Apple key |
| [Custom fields and trusted devices](docs/custom-fields.md) | The fields an admin offers for items, and stopping trust in a device: what the apps read |
| [Security policy](SECURITY.md) | Reporting a vulnerability |

## Status

The design is done and implementation is starting. Nothing here is ready to run yet.

## Contributing

Bug reports, fixes and docs are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the Docker-based
dev setup, the checks CI runs, Conventional Commits and the DCO sign-off (`git commit -s`). Please
follow the [code of conduct](CODE_OF_CONDUCT.md). For questions, see [SUPPORT.md](SUPPORT.md); the
project is run as described in [GOVERNANCE.md](GOVERNANCE.md), and changes are listed in the
[changelog](CHANGELOG.md).

## Security

Report a vulnerability privately, with a
[GitHub security advisory](https://github.com/Arsslensoft/Klavidor-Server/security/advisories/new),
never in a public issue. [SECURITY.md](SECURITY.md) says what to include and what to expect.

## Licence

[AGPL-3.0](LICENSE). Anyone who runs a modified server for others must offer them its source.
