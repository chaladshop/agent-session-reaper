# agent-session-reaper

[![agent-session-reaper 30s narrated HD demo](https://www.chaladshop.store/demos/media/demo-agent-session-reaper.gif)](https://www.chaladshop.store/demos/media/demo-agent-session-reaper.mp4)

> **[Watch the 30-second narrated 1280×720 HD demo (with audio) ↗](https://www.chaladshop.store/demos/media/demo-agent-session-reaper.mp4)** · **[Threat Model](THREAT_MODEL.md)** · **[Live Hosted MCP](https://www.chaladshop.store/mcp/reaper)**

**Fail-closed AI coding-agent session scanner, dry-run reaper & 5-tool stdio MCP server for idle, orphaned, and 99%-CPU Claude Code, Codex, Cursor, Aider & MCP workers.**

Stop ghost coding-agent sessions and leaked stdio MCP child processes from silently burning 99% CPU, battery, RAM, and API quotas in the background. Built with **Python >=3.11 stdlib only** — zero external dependencies, offline-first, zero telemetry, MIT licensed.

[Storefront](https://www.chaladshop.store) · [Live Hosted MCP](https://www.chaladshop.store/mcp/reaper) · [Threat Model](THREAT_MODEL.md) · [Changelog](CHANGELOG.md)

---

## Why `agent-session-reaper`?

Running Claude Code, Codex CLI, Cursor, Aider, OpenCode, Gemini CLI, or multi-server stdio MCP setups leaves orphaned and stuck processes behind whenever a terminal closes or an agent enters a retry loop. Left unchecked, 15–35 forgotten sessions quietly pin CPU at 99%, exhaust laptop batteries, trigger OOM kills, and leak credentials in process command lines:
- Stale idle sessions outliving their TTL (`ASR001`)
- Runaway 85–99% CPU retry/watcher loops (`ASR002`)
- Memory-bloated agent/LSP sessions risking OOM kills (`ASR003`)
- Orphaned agent processes reparented to PID 1 after terminal/SSH exit (`ASR004`)
- Duplicate session storms exceeding per-agent concurrency caps (`ASR005`)
- Defunct zombie (`Z`) / uninterruptible (`D`) processes flagged report-only (`ASR006`)
- Leaked stdio MCP server child workers (`ASR007`)
- API keys/tokens exposed in command lines — automatically redacted before emission (`ASR008`)
- Protected system daemons, UID mismatches, and reaper ancestry shielded fail-closed (`ASR009`)
- Incomplete/negative telemetry or weakened policy invariants rejected fail-closed (`ASR010`)

`agent-session-reaper` **always defaults to dry-run**, writes a `0600` (`O_NOFOLLOW`) JSON checkpoint **before** sending `SIGTERM`, and re-verifies each target's immutable `(pid, start_time, uid, exe)` identity immediately before signaling to eliminate PID-reuse (TOCTOU) hazards.

---

## 30-Second Proof (Reproducible)

```bash
git clone https://github.com/chaladshop/agent-session-reaper.git
cd agent-session-reaper
bash scripts/demo.sh
```

What happens:
1. **`0–5s`**: `agent-session-reaper scan --snapshot examples/healthy_sessions.json` → passes **`100/100`** (`0` violations).
2. **`5–20s`**: `agent-session-reaper scan --snapshot examples/runaway_storm.json` → fails closed (**exit code `1`**), catching runaway CPU burn (`ASR002`), RAM bloat (`ASR003`), PPID=1 orphans (`ASR004`), duplicate storm (`ASR005`), zombie report-only (`ASR006`), leaked MCP workers (`ASR007`), and automatically redacting a leaked CLI token (`ASR008`) while shielding `systemd` and `sshd` (`ASR009`).
3. **`20–30s`**: `agent-session-reaper reap --snapshot examples/runaway_storm.json` produces a deterministic dry-run plan with SHA-256 `plan_digest` and reclaimable CPU/RAM totals, then `scaffold-policy --profile strict_audit` + `policy-check` verifies `100/100` hardening.

---

## Install & Quick Start

```bash
# Run instantly via uvx (zero global install)
uvx chaladshop-agent-session-reaper self-test

# Or install from PyPI
pip install chaladshop-agent-session-reaper

# Or install Agent Skill (Claude Code / Cursor / Codex / Hermes)
npx skills add chaladshop/agent-session-reaper --skill agent-session-reaper
```

### CLI Commands

```bash
# Scan live host processes (read-only)
agent-session-reaper scan --profile laptop_dev

# Scan a reproducible process snapshot (JSON or SARIF 2.1.0)
agent-session-reaper scan --snapshot examples/runaway_storm.json --json
agent-session-reaper scan --snapshot examples/runaway_storm.json --sarif

# Build a dry-run reap plan (default safe mode — never kills without --execute)
agent-session-reaper reap --snapshot examples/runaway_storm.json

# Execute checkpointed graceful SIGTERM reap on live host processes
agent-session-reaper reap --profile laptop_dev --execute --checkpoint-dir ~/.agent-session-reaper/checkpoints

# Scaffold & audit fail-closed reaper policies
agent-session-reaper scaffold-policy --profile strict_audit --output reaper-policy.json
agent-session-reaper policy-check reaper-policy.json

# Inspect rules & run deterministic offline self-test
agent-session-reaper explain ASR002
agent-session-reaper self-test
agent-session-reaper version
```

---

## 10 Deterministic Fail-Closed Rules (`ASR001`–`ASR010`)

| Rule | Slug | Severity | What It Detects / Enforces |
|---|---|---|---|
| `ASR001` | `idle-agent-session` | `HIGH` | Stale idle AI coding-agent session exceeding `max_idle_minutes` |
| `ASR002` | `runaway-cpu-burn` | `CRITICAL` | Runaway agent or MCP worker exceeding `max_cpu_pct` ceiling |
| `ASR003` | `memory-bloat-leak` | `HIGH` | Agent session exceeding `max_rss_mb` resident memory cap |
| `ASR004` | `orphaned-agent-process` | `HIGH` | Orphaned coding agent reparented to `PPID 1` after shell/IDE exit |
| `ASR005` | `duplicate-session-storm` | `CRITICAL` | Concurrent sessions for one agent exceeding `max_sessions_per_agent` |
| `ASR006` | `zombie-defunct-process` | `MEDIUM` | Defunct `Z` / `D` state agent process (flagged report-only, never kills IDE parent) |
| `ASR007` | `orphaned-mcp-child-leak` | `HIGH` | Leaked stdio MCP server child (`node`/`python`/`uvx`) reparented to `PPID 1` |
| `ASR008` | `cmdline-secret-exposure` | `CRITICAL` | API key/token exposed in process `cmdline` (auto-redacted in all outputs) |
| `ASR009` | `protected-target-blocked` | `INFO` | Allowlisted daemon, `PID <= 1`, UID mismatch, or reaper ancestry shielded fail-closed |
| `ASR010` | `ambiguous-or-policy-violation` | `HIGH` | Incomplete/negative process telemetry or weakened policy invariants rejected fail-closed |

---

## MCP Server (5 Stdio Tools + Hosted Streamable HTTP)

- **Hosted Live MCP endpoint**: `https://www.chaladshop.store/mcp/reaper`
- **Local Stdio MCP** (manifests included in `.claude-plugin/`, `.cursor-plugin/`, `.grok-plugin/`, `mcp.json`, and `glama.json`):

```json
{
  "mcpServers": {
    "agent-session-reaper": {
      "command": "uvx",
      "args": ["chaladshop-agent-session-reaper", "mcp"]
    }
  }
}
```

| Tool | Inputs | Behavior |
|---|---|---|
| `reaper_scan` | `{snapshot_json?, snapshot_path?, live?, profile?, sarif?}` | Scan process snapshot or live host against `ASR001`–`ASR010` (JSON or SARIF 2.1.0) |
| `reaper_plan` | `{snapshot_json?, snapshot_path?, live?, profile?}` | Build deterministic dry-run reap plan with SHA-256 `plan_digest` & reclaimable CPU/RAM |
| `reaper_policy_check` | `{policy_json?, policy_path?}` | Audit a reaper policy JSON for fail-closed hardening (0–100 score) |
| `reaper_explain` | `{rule}` | Explain any rule (`ASR001`–`ASR010`) with remediation & bad/good examples |
| `reaper_scaffold_policy` | `{profile?, extra_allowlist?, max_idle_minutes?, max_cpu_pct?, max_rss_mb?}` | Generate a hardened reaper policy JSON (read-only) |

---

## Open-Core (MIT) vs Pro Pack ($39 One-Time)

The CLI, all 10 rules (`ASR001`–`ASR010`), dry-run & checkpointed reaper, SARIF 2.1.0 export, and 5-tool stdio MCP server are **MIT-licensed forever**.

Need team-wide schedules, webhook alerts, and agent presets in minutes? Visit [chaladshop.store](https://www.chaladshop.store) for the **agent-session-reaper Pro Pack ($39 one-time)** shipping 9 production files:
1. `PRO_QUICKSTART.md` — 2-minute rollout guide for macOS laptops, Linux dev servers, and CI runners.
2. `reaper-policy-packs.json` — 24 curated team policy packs for Claude Code, Codex, Cursor, Aider, OpenCode, Gemini CLI, Hermes, and self-hosted CI fleets.
3. `agent-signature-presets.json` — Process-matching and allowlist presets for 18 AI coding agents and MCP runtimes.
4. `reaper-scheduler.service` & `reaper-scheduler.timer` — Hardened systemd user/system service + timer units with `0600` checkpoint storage.
5. `com.chaladshop.agent-session-reaper.plist` — Drop-in macOS `launchd` background schedule for Apple Silicon dev laptops.
6. `webhook-alert-notifier.py` — Zero-dependency Slack, Discord, PagerDuty & generic webhook alert dispatcher with deduplication cooldown.
7. `audit-log-exporter.py` — Exports checkpoint JSON/JSONL audit trails to CSV, Markdown incident digests, and SIEM NDJSON.
8. `ci-github-reaper-gate.yml` — Drop-in GitHub Actions self-hosted runner health gate with SARIF 2.1.0 Code Scanning upload.
9. `enterprise-ops-playbook.md` & `LICENSE-PRO.txt` — Fleet deployment runbook + commercial team license with free v1.x updates.

---

MIT License · Copyright (c) 2026 [Chaladshop AI Tools](https://www.chaladshop.store)
