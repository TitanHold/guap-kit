# Security Policy

## Architectural Security Boundaries

- **Memory-Safe Shared Core:** `#![forbid(unsafe_code)]` is enforced across `guap-table`, `guap-export`, `guap-gui-iced`, and `guap-mcp`. Native Win32 FFI is isolated strictly inside `guap-gui-win32` under `#[cfg(all(windows, feature = "native-host", not(test)))]`, and read-only volume probes are isolated inside `guap-volume` under `#![deny(clippy::undocumented_unsafe_blocks)]` with documented `// SAFETY:` invariants.
- **Safe Forensic Exports:** HTML exports enforce a strict `default-src 'none'` CSP and HTML entity escaping; CSV/TSV exports neutralize spreadsheet formula prefixes by default.
- **Tiered MCP Autonomy:** `guap-mcp` defaults to `PolicyMode::ReadOnlyOnly`, rejecting mutating actions with JSON-RPC error `-32003` unless explicitly enabled.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

1. **Primary Channel — GitHub Private Vulnerability Reporting:**  
   Open the **Security** tab on [`TitanHold/guap-kit`](https://github.com/TitanHold/guap-kit/security/advisories/new) and select **Report a vulnerability** to submit a private advisory directly to maintainers.
2. **Secondary Channel — Email:**  
   If Private Vulnerability Reporting is unavailable, email **security@titanhold.ca** with:
   - Affected repository name, commit SHA (64-character SHA-256) or release tag
   - Clear description of the issue and potential impact
   - Minimal steps or proof-of-concept to reproduce
   - Any suggested remediation or patches
3. **Direct Messaging:**  
   Message **+1 (437) 332-1211** via **Telegram ([TitanHoldCA](https://t.me/TitanHoldCA))** or **Signal**.

## Scope & Response Expectations

- We aim to acknowledge vulnerability reports within **72 hours** and provide an initial assessment once reproduced.
- Please allow reasonable time for investigation and remediation before public disclosure.
- Security fixes are shipped alongside automated verification checks and SHA-256 provenance metadata.
