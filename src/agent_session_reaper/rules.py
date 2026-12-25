"""Deterministic rules ASR001-ASR010, cmdline secret redaction, and prompt-injection sanitization."""
from __future__ import annotations

import re
from typing import Any

RULES: dict[str, dict[str, Any]] = {
    "ASR001": {
        "id": "ASR001",
        "slug": "idle-agent-session",
        "severity": "HIGH",
        "title": "Stale idle AI coding-agent session exceeds maximum idle TTL",
        "description": (
            "An AI coding-agent process (Claude Code, Codex, Cursor, Aider, OpenCode, Gemini CLI, "
            "Hermes, or MCP server) has been running past the policy idle threshold with no active parent interaction."
        ),
        "remediation": "Reap idle sessions after checkpointing session metadata, or configure idle TTL in your reaper policy.",
        "bad_example": '{"pid": 4120, "agent": "claude-code", "elapsed_min": 240, "cpu_pct": 0.2}',
        "good_example": '{"pid": 4120, "agent": "claude-code", "elapsed_min": 12, "cpu_pct": 4.5}',
    },
    "ASR002": {
        "id": "ASR002",
        "slug": "runaway-cpu-burn",
        "severity": "CRITICAL",
        "title": "Runaway AI agent process burning sustained high CPU",
        "description": (
            "An agent session or orphaned MCP child process exceeds the configured CPU ceiling "
            "(e.g., stuck retry loop or runaway watcher burning 90%+ CPU and draining battery/quota)."
        ),
        "remediation": "Checkpoint the process context and terminate gracefully with SIGTERM before escalating to SIGKILL.",
        "bad_example": '{"pid": 5201, "agent": "codex", "cpu_pct": 98.7, "elapsed_min": 55}',
        "good_example": '{"pid": 5201, "agent": "codex", "cpu_pct": 12.0, "elapsed_min": 5}',
    },
    "ASR003": {
        "id": "ASR003",
        "slug": "memory-bloat-leak",
        "severity": "HIGH",
        "title": "AI agent session exceeds RSS memory ceiling",
        "description": (
            "An agent process or language-server child holds excessive resident memory (RSS MB), "
            "risking OOM kills of IDE, browser, or database workloads on the same machine."
        ),
        "remediation": "Set max_rss_mb in reaper policy and recycle bloated sessions after saving checkpoints.",
        "bad_example": '{"pid": 6012, "agent": "cursor-agent", "rss_mb": 4200, "elapsed_min": 180}',
        "good_example": '{"pid": 6012, "agent": "cursor-agent", "rss_mb": 340, "elapsed_min": 20}',
    },
    "ASR004": {
        "id": "ASR004",
        "slug": "orphaned-agent-process",
        "severity": "HIGH",
        "title": "Orphaned AI agent reparented to PID 1 (init/systemd/launchd)",
        "description": (
            "The terminal, SSH shell, or IDE that spawned the agent exited, leaving a detached "
            "agent or MCP server process reparented to PPID 1."
        ),
        "remediation": "Reap orphaned agent processes that outlive their parent shell unless explicitly allowlisted as a daemon.",
        "bad_example": '{"pid": 7300, "ppid": 1, "agent": "claude-code", "elapsed_min": 95}',
        "good_example": '{"pid": 7300, "ppid": 2210, "agent": "claude-code", "elapsed_min": 10}',
    },
    "ASR005": {
        "id": "ASR005",
        "slug": "duplicate-session-storm",
        "severity": "CRITICAL",
        "title": "Duplicate agent session storm exceeds concurrency cap",
        "description": (
            "Too many concurrent sessions of the same AI agent (e.g., 10-35 duplicate Claude Code / Codex / MCP "
            "processes) are running simultaneously, multiplying CPU, RAM, and API rate-limit pressure."
        ),
        "remediation": "Keep the newest active sessions within max_sessions_per_agent and dry-run reap older duplicates.",
        "bad_example": '{"agent": "claude-code", "active_count": 35, "max_sessions_per_agent": 3}',
        "good_example": '{"agent": "claude-code", "active_count": 2, "max_sessions_per_agent": 3}',
    },
    "ASR006": {
        "id": "ASR006",
        "slug": "zombie-defunct-process",
        "severity": "MEDIUM",
        "title": "Zombie (Z) or uninterruptible (D) agent process detected (report-only)",
        "description": (
            "A defunct zombie process (state Z) cannot be killed directly and requires its parent wrapper to reap it; "
            "reaper flags it report-only to prevent blindly killing shared IDE or terminal parents."
        ),
        "remediation": "Inspect the parent process (PPID) and only restart the parent if it is an orphaned agent wrapper.",
        "bad_example": '{"pid": 8821, "ppid": 8800, "state": "Z", "agent": "mcp-server"}',
        "good_example": '{"pid": 8821, "ppid": 8800, "state": "S", "agent": "mcp-server"}',
    },
    "ASR007": {
        "id": "ASR007",
        "slug": "orphaned-mcp-child-leak",
        "severity": "HIGH",
        "title": "Orphaned stdio MCP server child process leaked after host exit",
        "description": (
            "An MCP stdio worker (npx/node/python/uvx MCP server) stayed alive after its parent agent exited, "
            "holding open file descriptors, ports, or memory indefinitely."
        ),
        "remediation": "Include stdio MCP workers in orphan reap rules while protecting supervised systemd/s6 daemons.",
        "bad_example": '{"pid": 9102, "ppid": 1, "agent": "mcp-server", "cmdline": "node mcp-server-fs"}',
        "good_example": '{"pid": 9102, "ppid": 4400, "agent": "mcp-server", "cmdline": "node mcp-server-fs"}',
    },
    "ASR008": {
        "id": "ASR008",
        "slug": "cmdline-secret-exposure",
        "severity": "CRITICAL",
        "title": "Credential or API token exposed in agent process command line",
        "description": (
            "A live API key, bearer token, or secret flag was detected in a process command line (visible via ps/proc). "
            "agent-session-reaper automatically redacts it from logs, checkpoints, SARIF, and MCP output."
        ),
        "remediation": "Pass secrets via scoped env files or a vault rather than CLI flags; rotate exposed credentials.",
        "bad_example": "claude --api-key sk-ant-REDACTED_EXAMPLE",
        "good_example": "claude # reads token from protected keychain/env",
    },
    "ASR009": {
        "id": "ASR009",
        "slug": "protected-target-blocked",
        "severity": "INFO",
        "title": "Protected system, ancestor, or allowlisted process shielded from reaping",
        "description": (
            "A candidate process matched an allowlist rule, PID <= 1, UID mismatch, or the reaper's own "
            "process ancestry chain and was fail-closed excluded from reaping."
        ),
        "remediation": "No action required; keep core system daemons and active host shells in protected allowlists.",
        "bad_example": '{"pid": 1, "comm": "systemd", "action": "kill"}',
        "good_example": '{"pid": 1, "comm": "systemd", "action": "protected_skip"}',
    },
    "ASR010": {
        "id": "ASR010",
        "slug": "ambiguous-or-policy-violation",
        "severity": "HIGH",
        "title": "Ambiguous process telemetry, invalid snapshot, or fail-closed policy cap violation",
        "description": (
            "Process telemetry is missing/negative (e.g., unknown start_time, unreadable exe, negative CPU/RSS) "
            "or a reaper policy weakens fail-closed safety invariants (missing allowlist, immediate SIGKILL, dry_run disabled)."
        ),
        "remediation": "Fix policy hardening issues and treat processes with incomplete telemetry as non-reapable.",
        "bad_example": '{"pid": 5500, "cpu_pct": -1, "start_time": ""}',
        "good_example": '{"pid": 5500, "cpu_pct": 14.2, "start_time": "1735100000"}',
    },
}

SLUG_TO_ID: dict[str, str] = {meta["slug"]: rid for rid, meta in RULES.items()}

# Patterns for redacting secrets from command lines before any output/checkpoint/SARIF/MCP emission
_SECRET_SUBS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(--?(?:api[-_]?key|token|secret|password|passwd|auth|bearer)[=\s]+)([^\s\"']+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)[A-Z0-9_]*=)([^\s\"']+)"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk-(?:proj-|ant-)?|sk_live_|rk_live_|ghp_|gho_|github_pat_|AIza|AKIA)[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_SECRET]"),
]

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def redact_secrets(text: str) -> tuple[str, bool]:
    """Scrub secret patterns from untrusted process strings. Returns (redacted_text, found_secret)."""
    out = str(text or "")
    found = False
    for pat, repl in _SECRET_SUBS:
        new_out, count = pat.subn(repl, out)
        if count > 0:
            found = True
            out = new_out
    return out, found


def sanitize_untrusted(text: str, max_len: int = 240) -> tuple[str, bool]:
    """Redact secrets, strip control characters/newlines, and bound length for safe MCP/SARIF output."""
    redacted, had_secret = redact_secrets(text)
    cleaned = _CONTROL_CHARS_RE.sub(" ", redacted).replace("\r", " ").replace("\n", " ").strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned, had_secret


def explain_rule(rule_ref: str) -> dict[str, Any]:
    """Look up a rule by ID (ASR001-ASR010) or slug."""
    raw = str(rule_ref or "").strip()
    upper = raw.upper()
    lower = raw.lower()
    if upper in RULES:
        return {"ok": True, "rule": dict(RULES[upper])}
    if lower in SLUG_TO_ID:
        return {"ok": True, "rule": dict(RULES[SLUG_TO_ID[lower]])}
    return {
        "ok": False,
        "error": f"Unknown rule '{raw}'. Valid IDs: {', '.join(sorted(RULES.keys()))}",
        "valid_rules": sorted(RULES.keys()),
    }
