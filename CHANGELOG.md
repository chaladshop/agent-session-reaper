# Changelog

## 1.0.0 — 2026-12-25
- Initial MIT Open-Core release of `agent-session-reaper`.
- Added deterministic 10-rule process scanner (`ASR001`–`ASR010`) with Linux `/proc` + cross-platform `LC_ALL=C ps` fallback + reproducible JSON snapshot support and SARIF 2.1.0 export.
- Added fail-closed dry-run reaper with SHA-256 `plan_digest`, `0600`/`O_NOFOLLOW` checkpoint-before-signal, `(pid, start_time, uid, exe)` TOCTOU re-verification, and optional graceful `SIGTERM` → `SIGKILL` escalation.
- Added 5 hardened policy profiles (`laptop_dev`, `ci_runner`, `shared_server`, `strict_audit`, `agent_farm`), policy scaffolder, and 0–100 policy hardening auditor.
- Added 5-tool JSON-RPC 2.0 stdio MCP server (`reaper_scan`, `reaper_plan`, `reaper_policy_check`, `reaper_explain`, `reaper_scaffold_policy`) plus plugin manifests for Claude Code, Cursor, Grok, and Glama.
