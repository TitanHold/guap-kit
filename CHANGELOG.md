# Changelog

All notable changes to **`guap-kit`** are documented in this file.
Releases follow GUAP Policy G10 (`YYYY.MM.DD-<h4 >` Git tags; Cargo SemVer `YYYY.M.D+<h4 >`).

## [Unreleased]

- Added `SECURITY.md`, `CHANGELOG.md`, and `.github/workflows/codeql.yml` (CodeQL scanning for Rust and GitHub Actions).
- Updated workspace `homepage` and `documentation` metadata to canonical `https://guap.ca/guap-kit/`, aligned MSRV to Rust `1.89`, and enforced `cargo-deny` (`advisories bans licenses sources`).
- Hardened `guap-export` Merkle custody with RFC 6962 `0x00`/`0x01` domain separation, `metadata_merkle_root_sha256`, `CustodyVerifyMode::StrictV2`, 64 KiB streaming dual SHA-256/SHA-512 hashing, and `<artifact>.custody.json` sidecars.

## [0.1.0] - 2026-11-28

- Initial shared pure-Rust workspace (`guap-table`, `guap-export`, `guap-gui-win32`, `guap-gui-iced`, `guap-mcp`).
- Switched `guap-gui-iced` to `tiny-skia` software rendering for zero-GPU portability.
