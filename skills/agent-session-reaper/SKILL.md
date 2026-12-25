---
name: agent-session-reaper
description: Use when auditing or safely dry-run reaping idle, orphaned, or runaway CPU/RAM AI coding-agent sessions (Claude Code, Codex, Cursor, Aider, OpenCode, Gemini CLI, Hermes, stdio MCP workers).
---

# agent-session-reaper

Local-first, zero-dependency MIT CLI, fail-closed process reaper, and 5-tool stdio MCP server that detects and safely reaps runaway or orphaned AI coding-agent sessions (`ASR001`–`ASR010`).

## When to Trigger
- Auditing local workstations, dev servers, or self-hosted CI runners for idle agent sessions, 99% CPU burn, RSS memory leaks, PPID=1 orphans, duplicate session storms, or leaked stdio MCP workers (`ASR001`–`ASR010`).
- Generating a dry-run reap plan with SHA-256 `plan_digest`, allowlist exclusions, and estimated CPU/RAM reclaimed before terminating any process.
- Validating or scaffolding fail-closed reaper policy JSON files for team rollouts and CI gates.

## Workflows (5 stdio MCP Tools)
1. `reaper_scan(snapshot_json?, snapshot_path?, live?, profile?, sarif?)` — Scan a process snapshot or live host process table against `ASR001`–`ASR010` and emit JSON or SARIF 2.1.0.
2. `reaper_plan(snapshot_json?, snapshot_path?, live?, profile?)` — Build a deterministic dry-run reap plan with protected allowlist exclusions and estimated CPU/RAM reclaimed (strictly read-only over MCP).
3. `reaper_policy_check(policy_json?, policy_path?)` — Score a reaper policy JSON 0–100 for fail-closed hardening invariants.
4. `reaper_explain(rule)` — Inspect any rule (`ASR001`–`ASR010`) or slug with remediation guidance and bad/good examples.
5. `reaper_scaffold_policy(profile?, extra_allowlist?, max_idle_minutes?, max_cpu_pct?, max_rss_mb?)` — Generate a hardened policy JSON (`laptop_dev`, `ci_runner`, `shared_server`, `strict_audit`, `agent_farm`).

## CLI Quick Reference

```bash
PYTHONPATH=src python3 -m agent_session_reaper.cli self-test
PYTHONPATH=src python3 -m agent_session_reaper.cli scan --snapshot examples/runaway_storm.json --json
PYTHONPATH=src python3 -m agent_session_reaper.cli scan --snapshot examples/runaway_storm.json --sarif
PYTHONPATH=src python3 -m agent_session_reaper.cli reap --snapshot examples/runaway_storm.json
PYTHONPATH=src python3 -m agent_session_reaper.cli scaffold-policy --profile strict_audit
PYTHONPATH=src python3 -m agent_session_reaper.cli explain ASR002
PYTHONPATH=src python3 -m agent_session_reaper.cli mcp
```

## Safety Rules
- Always run dry-run (`reap` without `--execute`) first and inspect `plan_digest`, `targets`, and `protected_processes`.
- Never disable `dry_run_default`, `require_checkpoint`, or mandatory system allowlists (`init`, `systemd`, `launchd`, `sshd`, `dockerd`).
- All scanning, secret redaction, and checkpoint writing run locally with zero external dependencies and zero outbound telemetry.
