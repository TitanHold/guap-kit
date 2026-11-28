# Changelog

All notable changes to **`guap-kit`** are documented in this file.
Releases follow GUAP Policy G10 (`YYYY.MM.DD-<h4 >` Git tags; Cargo SemVer `YYYY.M.D+<h4 >`).

## [Unreleased]

- Added `SECURITY.md` and `CHANGELOG.md`.
- Updated workspace `homepage` and `documentation` metadata to canonical `https://guap.ca/guap-kit/`.

## [0.1.0] - 2026-11-28

- Initial shared pure-Rust workspace (`guap-table`, `guap-export`, `guap-gui-win32`, `guap-gui-iced`, `guap-mcp`).
- Switched `guap-gui-iced` to `tiny-skia` software rendering for zero-GPU portability.
