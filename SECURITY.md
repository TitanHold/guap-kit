# Security Policy

## Architectural Security Boundaries

- **Memory-Safe Shared Core:** `#![forbid(unsafe_code)]` is enforced across `guap-table`, `guap-export`, `guap-gui-iced`, and `guap-mcp`. Native Win32 FFI is isolated strictly inside `guap-gui-win32` under `#[cfg(all(windows, feature = "native-host", not(test)))]`.
- **Safe Forensic Exports:** HTML exports enforce a strict `default-src 'none'` CSP and HTML entity escaping; CSV/TSV exports neutralize spreadsheet formula prefixes by default.
- **Tiered MCP Autonomy:** `guap-mcp` defaults to `PolicyMode::ReadOnlyOnly`, rejecting mutating actions with JSON-RPC error `-32003` unless explicitly enabled.

## Reporting Vulnerabilities

Report suspected security issues privately via GitHub Security Advisories on `https://github.com/adpaolucci/guap-kit`.
