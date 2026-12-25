"""Fail-closed reaper policy definitions, profiles, scaffolder, and 0-100 hardening auditor."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MANDATORY_PROTECTED_PROCESSES: tuple[str, ...] = (
    "init",
    "systemd",
    "launchd",
    "sshd",
    "login",
    "sudo",
    "dockerd",
    "containerd",
    "dbus-daemon",
    "windowserver",
    "s6-svscan",
    "s6-supervise",
)

DEFAULT_AGENT_SIGNATURES: dict[str, tuple[str, ...]] = {
    "claude-code": ("claude", "@anthropic-ai/claude-code", "claude-code"),
    "codex": ("codex", "@openai/codex", "openai-codex"),
    "cursor-agent": ("cursor-agent", "cursor-server", "cursor-cli"),
    "aider": ("aider", "aider-chat"),
    "opencode": ("opencode", "open-code"),
    "openclaw": ("openclaw", "openmausbot"),
    "gemini-cli": ("gemini-cli", "@google/gemini-cli", "gflow"),
    "hermes-agent": ("hermes-agent", "hermes_cli"),
    "mcp-server": ("mcp-server", "modelcontextprotocol", "fastmcp", "mcp_server", "cli mcp"),
}


@dataclass(frozen=True)
class ReaperPolicy:
    profile: str = "laptop_dev"
    description: str = "Balanced local workstation policy: dry-run by default, protects system & IDE trees."
    dry_run_default: bool = True
    require_checkpoint: bool = True
    grace_seconds: float = 5.0
    allow_sigkill_escalation: bool = False
    allow_kill_process_group: bool = False
    reap_orphans: bool = True
    max_idle_minutes: float = 45.0
    max_cpu_pct: float = 85.0
    max_rss_mb: float = 2048.0
    max_sessions_per_agent: int = 4
    max_reap_per_run: int = 20
    allowlist_names: list[str] = field(default_factory=lambda: list(MANDATORY_PROTECTED_PROCESSES))
    allowlist_cmdline_substrings: list[str] = field(default_factory=lambda: ["moli-infra-supervisor", "cliproxyapi"])
    target_agents: list[str] = field(default_factory=lambda: sorted(DEFAULT_AGENT_SIGNATURES.keys()))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


PROFILES: dict[str, ReaperPolicy] = {
    "laptop_dev": ReaperPolicy(
        profile="laptop_dev",
        description="Developer laptop policy protecting battery and RAM from idle Claude/Codex/Cursor/MCP sessions.",
        dry_run_default=True,
        require_checkpoint=True,
        grace_seconds=5.0,
        allow_sigkill_escalation=False,
        allow_kill_process_group=False,
        reap_orphans=True,
        max_idle_minutes=45.0,
        max_cpu_pct=85.0,
        max_rss_mb=2048.0,
        max_sessions_per_agent=4,
        max_reap_per_run=15,
    ),
    "ci_runner": ReaperPolicy(
        profile="ci_runner",
        description="Self-hosted CI runner hygiene policy reaping leaked agent/MCP workers after builds finish.",
        dry_run_default=True,
        require_checkpoint=True,
        grace_seconds=4.0,
        allow_sigkill_escalation=True,
        allow_kill_process_group=False,
        reap_orphans=True,
        max_idle_minutes=15.0,
        max_cpu_pct=80.0,
        max_rss_mb=1536.0,
        max_sessions_per_agent=2,
        max_reap_per_run=25,
    ),
    "shared_server": ReaperPolicy(
        profile="shared_server",
        description="Multi-user Linux server policy with strict UID isolation, generous grace period, and memory caps.",
        dry_run_default=True,
        require_checkpoint=True,
        grace_seconds=10.0,
        allow_sigkill_escalation=False,
        allow_kill_process_group=False,
        reap_orphans=True,
        max_idle_minutes=60.0,
        max_cpu_pct=75.0,
        max_rss_mb=1536.0,
        max_sessions_per_agent=3,
        max_reap_per_run=10,
    ),
    "strict_audit": ReaperPolicy(
        profile="strict_audit",
        description="Strict read-only audit policy for security teams: never escalates to SIGKILL, tight thresholds.",
        dry_run_default=True,
        require_checkpoint=True,
        grace_seconds=8.0,
        allow_sigkill_escalation=False,
        allow_kill_process_group=False,
        reap_orphans=True,
        max_idle_minutes=30.0,
        max_cpu_pct=70.0,
        max_rss_mb=1024.0,
        max_sessions_per_agent=2,
        max_reap_per_run=10,
    ),
    "agent_farm": ReaperPolicy(
        profile="agent_farm",
        description="High-density coding-agent VM policy capping duplicate sessions and runaway MCP worker leaks.",
        dry_run_default=True,
        require_checkpoint=True,
        grace_seconds=6.0,
        allow_sigkill_escalation=True,
        allow_kill_process_group=False,
        reap_orphans=True,
        max_idle_minutes=25.0,
        max_cpu_pct=85.0,
        max_rss_mb=1280.0,
        max_sessions_per_agent=5,
        max_reap_per_run=30,
    ),
}


def get_profile(name: str = "laptop_dev") -> ReaperPolicy:
    key = str(name or "laptop_dev").strip().lower()
    return PROFILES.get(key, PROFILES["laptop_dev"])


def load_policy_dict(raw: dict[str, Any]) -> ReaperPolicy:
    base = get_profile(str(raw.get("profile") or "laptop_dev")).to_dict()
    merged = {**base, **{k: v for k, v in raw.items() if k in base}}
    # Always preserve mandatory system protections inside loaded allowlist
    al = [str(x).lower() for x in (merged.get("allowlist_names") or []) if str(x).strip()]
    for req in MANDATORY_PROTECTED_PROCESSES:
        if req not in al:
            al.append(req)
    merged["allowlist_names"] = al
    return ReaperPolicy(
        profile=str(merged["profile"]),
        description=str(merged["description"]),
        dry_run_default=bool(merged["dry_run_default"]),
        require_checkpoint=bool(merged["require_checkpoint"]),
        grace_seconds=float(merged["grace_seconds"]),
        allow_sigkill_escalation=bool(merged["allow_sigkill_escalation"]),
        allow_kill_process_group=bool(merged["allow_kill_process_group"]),
        reap_orphans=bool(merged["reap_orphans"]),
        max_idle_minutes=float(merged["max_idle_minutes"]),
        max_cpu_pct=float(merged["max_cpu_pct"]),
        max_rss_mb=float(merged["max_rss_mb"]),
        max_sessions_per_agent=int(merged["max_sessions_per_agent"]),
        max_reap_per_run=int(merged["max_reap_per_run"]),
        allowlist_names=list(merged["allowlist_names"]),
        allowlist_cmdline_substrings=[str(x) for x in (merged.get("allowlist_cmdline_substrings") or [])],
        target_agents=[str(x) for x in (merged.get("target_agents") or sorted(DEFAULT_AGENT_SIGNATURES.keys()))],
    )


def scaffold_policy(
    profile: str = "laptop_dev",
    extra_allowlist: list[str] | None = None,
    max_idle_minutes: float | None = None,
    max_cpu_pct: float | None = None,
    max_rss_mb: float | None = None,
) -> dict[str, Any]:
    key = str(profile or "laptop_dev").strip().lower()
    if key not in PROFILES:
        return {
            "ok": False,
            "error": f"Unknown profile '{key}'. Valid profiles: {', '.join(sorted(PROFILES.keys()))}",
        }
    base = PROFILES[key].to_dict()
    if extra_allowlist:
        al = list(base["allowlist_names"])
        for item in extra_allowlist:
            clean = str(item or "").strip().lower()
            if clean and clean not in al:
                al.append(clean)
        base["allowlist_names"] = al
    if max_idle_minutes is not None:
        val = float(max_idle_minutes)
        if not (5.0 <= val <= 1440.0):
            return {"ok": False, "error": "max_idle_minutes must be between 5.0 and 1440.0"}
        base["max_idle_minutes"] = val
    if max_cpu_pct is not None:
        val = float(max_cpu_pct)
        if not (20.0 <= val <= 400.0):
            return {"ok": False, "error": "max_cpu_pct must be between 20.0 and 400.0"}
        base["max_cpu_pct"] = val
    if max_rss_mb is not None:
        val = float(max_rss_mb)
        if not (128.0 <= val <= 32768.0):
            return {"ok": False, "error": "max_rss_mb must be between 128.0 and 32768.0"}
        base["max_rss_mb"] = val
    return {"ok": True, "policy": base}


def check_policy(policy_data: dict[str, Any] | str | Path) -> dict[str, Any]:
    """Audit a reaper policy JSON for fail-closed hardening invariants (0-100 score)."""
    if isinstance(policy_data, Path):
        raw_text = policy_data.read_text(encoding="utf-8")
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return {"ok": False, "score": 0, "issues": [{"rule_id": "ASR010", "severity": "CRITICAL", "message": f"Invalid policy JSON: {exc}"}]}
    elif isinstance(policy_data, str):
        try:
            data = json.loads(policy_data)
        except json.JSONDecodeError as exc:
            return {"ok": False, "score": 0, "issues": [{"rule_id": "ASR010", "severity": "CRITICAL", "message": f"Invalid policy JSON: {exc}"}]}
    elif isinstance(policy_data, dict):
        data = dict(policy_data)
    else:
        return {"ok": False, "score": 0, "issues": [{"rule_id": "ASR010", "severity": "CRITICAL", "message": "Policy must be a JSON object."}]}

    if not isinstance(data, dict):
        return {"ok": False, "score": 0, "issues": [{"rule_id": "ASR010", "severity": "CRITICAL", "message": "Policy root must be a JSON object."}]}

    issues: list[dict[str, str]] = []
    score = 100

    def add_issue(severity: str, penalty: int, message: str) -> None:
        nonlocal score
        score = max(0, score - penalty)
        issues.append({"rule_id": "ASR010", "severity": severity, "message": message})

    if data.get("dry_run_default") is not True:
        add_issue("CRITICAL", 30, "dry_run_default must be true so unattended runs fail closed.")
    if data.get("require_checkpoint") is not True:
        add_issue("CRITICAL", 25, "require_checkpoint must be true (checkpoint-before-signal invariant).")
    if data.get("allow_kill_process_group") is True:
        add_issue("HIGH", 20, "allow_kill_process_group=true risks terminating shared IDE/terminal sessions.")

    grace = data.get("grace_seconds", -1)
    if not isinstance(grace, (int, float)) or grace < 2.0 or grace > 60.0:
        add_issue("HIGH", 15, "grace_seconds must be between 2.0 and 60.0 to allow clean SIGTERM flush.")

    idle = data.get("max_idle_minutes", -1)
    if not isinstance(idle, (int, float)) or idle < 5.0 or idle > 1440.0:
        add_issue("HIGH", 15, "max_idle_minutes must be bounded between 5.0 and 1440.0.")

    cpu = data.get("max_cpu_pct", -1)
    if not isinstance(cpu, (int, float)) or cpu < 20.0 or cpu > 400.0:
        add_issue("MEDIUM", 10, "max_cpu_pct must be bounded between 20.0 and 400.0.")

    rss = data.get("max_rss_mb", -1)
    if not isinstance(rss, (int, float)) or rss < 128.0 or rss > 65536.0:
        add_issue("MEDIUM", 10, "max_rss_mb must be bounded between 128.0 and 65536.0.")

    max_reap = data.get("max_reap_per_run", 0)
    if not isinstance(max_reap, int) or max_reap < 1 or max_reap > 100:
        add_issue("HIGH", 15, "max_reap_per_run must be an integer between 1 and 100 (blast-radius cap).")

    al = data.get("allowlist_names")
    if not isinstance(al, list) or len(al) == 0:
        add_issue("CRITICAL", 25, "allowlist_names cannot be empty; critical system daemons must be protected.")
    else:
        lower_al = {str(x).lower() for x in al}
        missing_core = [p for p in ("init", "systemd", "sshd") if p not in lower_al]
        if missing_core:
            add_issue("HIGH", 15, f"allowlist_names missing mandatory system protections: {', '.join(missing_core)}.")

    ok = (score >= 85) and not any(i["severity"] == "CRITICAL" for i in issues)
    return {
        "ok": ok,
        "score": score,
        "profile": str(data.get("profile") or "custom"),
        "issue_count": len(issues),
        "issues": issues,
    }
