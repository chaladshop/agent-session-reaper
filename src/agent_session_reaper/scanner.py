"""Cross-platform AI agent session scanner (/proc on Linux, LC_ALL=C ps fallback, deterministic JSON snapshots)."""
from __future__ import annotations

import json
import os
import platform
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .policy import DEFAULT_AGENT_SIGNATURES, MANDATORY_PROTECTED_PROCESSES, ReaperPolicy, get_profile
from .rules import RULES, sanitize_untrusted

_LINUX_STAT_RE = re.compile(r"^(\d+)\s+\((.*)\)\s+([A-Za-z])\s+(.*)$")


@dataclass
class SessionProcess:
    pid: int
    ppid: int
    uid: int
    comm: str
    cmdline: str
    exe: str
    state: str
    cpu_pct: float
    rss_mb: float
    elapsed_min: float
    start_time: str
    pgid: int = 0
    agent: str = ""
    protected: bool = False
    protection_reason: str = ""
    cmdline_had_secret: bool = False
    findings: list[dict[str, Any]] = field(default_factory=list)

    def identity_tuple(self) -> tuple[int, str, int, str]:
        return (self.pid, self.start_time, self.uid, self.exe)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def get_ancestor_pids(start_pid: int | None = None, ppid_map: dict[int, int] | None = None) -> set[int]:
    """Return current process PID plus its entire PPID ancestor chain up to PID 1."""
    cur = os.getpid() if start_pid is None else start_pid
    ancestors: set[int] = {0, 1, cur}
    seen: set[int] = set()
    while cur > 1 and cur not in seen:
        seen.add(cur)
        parent = None
        if ppid_map is not None:
            parent = ppid_map.get(cur)
        else:
            stat_path = Path(f"/proc/{cur}/stat")
            if stat_path.exists():
                try:
                    raw = stat_path.read_text(encoding="utf-8", errors="ignore")
                    m = _LINUX_STAT_RE.match(raw.strip())
                    if m:
                        rest = m.group(4).split()
                        if rest:
                            parent = int(rest[0])
                except (OSError, ValueError):
                    parent = None
            elif cur == os.getpid():
                parent = os.getppid()
        if parent is None or parent <= 0:
            break
        ancestors.add(parent)
        cur = parent
    return ancestors


def classify_agent(comm: str, cmdline: str, exe: str, target_agents: list[str] | None = None) -> str:
    """Identify known AI coding-agent or MCP server process using comm, exe basename, and cmdline."""
    haystack = f"{comm} {Path(exe).name if exe else ''} {cmdline}".lower()
    allowed = set(target_agents) if target_agents else set(DEFAULT_AGENT_SIGNATURES.keys())
    for agent_name, tokens in DEFAULT_AGENT_SIGNATURES.items():
        if agent_name not in allowed:
            continue
        for tok in tokens:
            if tok in haystack:
                return agent_name
    return ""


def _read_linux_proc() -> list[SessionProcess]:
    proc_root = Path("/proc")
    if not proc_root.exists():
        return []
    # Read system uptime & clock ticks for elapsed time calculation
    try:
        uptime_s = float((proc_root / "uptime").read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        uptime_s = 0.0
    clk_tck = float(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100.0
    page_size = float(os.sysconf("SC_PAGE_SIZE")) if hasattr(os, "sysconf") else 4096.0

    procs: list[SessionProcess] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_raw = (entry / "stat").read_text(encoding="utf-8", errors="ignore").strip()
            m = _LINUX_STAT_RE.match(stat_raw)
            if not m:
                continue
            comm = m.group(2)
            state = m.group(3)
            fields = m.group(4).split()
            if len(fields) < 22:
                continue
            ppid = int(fields[0])
            pgid = int(fields[1])
            utime = int(fields[10])
            stime = int(fields[11])
            start_ticks = int(fields[18])
            rss_pages = int(fields[20])
            rss_mb = round((rss_pages * page_size) / (1024.0 * 1024.0), 2)

            start_s = start_ticks / clk_tck
            elapsed_s = max(0.0, uptime_s - start_s) if uptime_s > 0 else 0.0
            elapsed_min = round(elapsed_s / 60.0, 2)
            total_cpu_s = (utime + stime) / clk_tck
            cpu_pct = round((total_cpu_s / elapsed_s) * 100.0, 2) if elapsed_s >= 1.0 else 0.0

            uid = entry.stat().st_uid
            raw_cmd = (entry / "cmdline").read_bytes()
            cmd_parts = [p.decode("utf-8", "ignore") for p in raw_cmd.split(b"\x00") if p]
            raw_cmdline = " ".join(cmd_parts) if cmd_parts else comm
            clean_cmd, had_secret = sanitize_untrusted(raw_cmdline)
            clean_comm, _ = sanitize_untrusted(comm, max_len=64)

            try:
                exe = os.path.realpath(str(entry / "exe"))
            except OSError:
                exe = ""

            procs.append(
                SessionProcess(
                    pid=pid,
                    ppid=ppid,
                    uid=uid,
                    comm=clean_comm,
                    cmdline=clean_cmd,
                    exe=exe,
                    state=state,
                    cpu_pct=cpu_pct,
                    rss_mb=rss_mb,
                    elapsed_min=elapsed_min,
                    start_time=str(start_ticks),
                    pgid=pgid,
                    cmdline_had_secret=had_secret,
                )
            )
        except (OSError, ValueError, PermissionError):
            continue
    return procs


def _read_ps_fallback() -> list[SessionProcess]:
    env = {**os.environ, "LC_ALL": "C"}
    cmd = ["ps", "-eo", "pid=,ppid=,pgid=,uid=,state=,pcpu=,rss=,etimes=,comm=,args="]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if res.returncode != 0:
        return []
    procs: list[SessionProcess] = []
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 9)
        if len(parts) < 9:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            pgid = int(parts[2])
            uid = int(parts[3])
            state = parts[4][:1]
            cpu_pct = round(float(parts[5]), 2)
            rss_mb = round(float(parts[6]) / 1024.0, 2)
            elapsed_s = float(parts[7])
            elapsed_min = round(elapsed_s / 60.0, 2)
            comm, _ = sanitize_untrusted(parts[8], max_len=64)
            raw_args = parts[9] if len(parts) >= 10 else parts[8]
            cmdline, had_secret = sanitize_untrusted(raw_args)
        except ValueError:
            continue
        procs.append(
            SessionProcess(
                pid=pid,
                ppid=ppid,
                uid=uid,
                comm=comm,
                cmdline=cmdline,
                exe=comm,
                state=state,
                cpu_pct=cpu_pct,
                rss_mb=rss_mb,
                elapsed_min=elapsed_min,
                start_time=f"ps:{pid}:{int(elapsed_s)}",
                pgid=pgid,
                cmdline_had_secret=had_secret,
            )
        )
    return procs


def collect_live_processes() -> list[SessionProcess]:
    if platform.system() == "Linux" and Path("/proc").exists():
        return _read_linux_proc()
    return _read_ps_fallback()


def parse_snapshot(snapshot_data: dict[str, Any] | list[dict[str, Any]] | str | Path) -> list[SessionProcess]:
    """Parse a deterministic JSON process snapshot for offline testing, CI gates, and hosted MCP."""
    if isinstance(snapshot_data, Path):
        raw = json.loads(snapshot_data.read_text(encoding="utf-8"))
    elif isinstance(snapshot_data, str):
        raw = json.loads(snapshot_data)
    else:
        raw = snapshot_data

    items = raw.get("processes", []) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ValueError("Snapshot must be a JSON list of processes or an object with a 'processes' list.")

    procs: list[SessionProcess] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        comm_raw = str(item.get("comm") or "")
        cmd_raw = str(item.get("cmdline") or comm_raw)
        clean_cmd, had_secret = sanitize_untrusted(cmd_raw)
        clean_comm, _ = sanitize_untrusted(comm_raw, max_len=64)
        procs.append(
            SessionProcess(
                pid=int(item.get("pid", -1)),
                ppid=int(item.get("ppid", -1)),
                uid=int(item.get("uid", os.geteuid() if hasattr(os, "geteuid") else 1000)),
                comm=clean_comm,
                cmdline=clean_cmd,
                exe=str(item.get("exe") or ""),
                state=str(item.get("state") or "S")[:1],
                cpu_pct=float(item.get("cpu_pct", -1.0)),
                rss_mb=float(item.get("rss_mb", -1.0)),
                elapsed_min=float(item.get("elapsed_min", -1.0)),
                start_time=str(item.get("start_time") or ""),
                pgid=int(item.get("pgid", item.get("pid", 0))),
                agent=str(item.get("agent") or ""),
                cmdline_had_secret=had_secret,
            )
        )
    return procs


def _add_finding(proc: SessionProcess, rule_id: str, message: str) -> None:
    meta = RULES[rule_id]
    proc.findings.append(
        {
            "rule_id": rule_id,
            "slug": meta["slug"],
            "severity": meta["severity"],
            "pid": proc.pid,
            "agent": proc.agent or proc.comm,
            "message": message,
        }
    )


def scan_sessions(
    processes: list[SessionProcess],
    policy: ReaperPolicy | None = None,
    current_uid: int | None = None,
    self_pid: int | None = None,
) -> dict[str, Any]:
    """Evaluate processes deterministically against ASR001-ASR010 and return a structured audit report."""
    pol = policy or get_profile("laptop_dev")
    eff_uid = current_uid if current_uid is not None else (os.geteuid() if hasattr(os, "geteuid") else 1000)
    ppid_map = {p.pid: p.ppid for p in processes if p.pid > 0}
    ancestors = get_ancestor_pids(start_pid=self_pid, ppid_map=ppid_map)
    allow_names = {x.lower() for x in pol.allowlist_names} | set(MANDATORY_PROTECTED_PROCESSES)
    allow_subs = [x.lower() for x in pol.allowlist_cmdline_substrings if x.strip()]

    agent_buckets: dict[str, list[SessionProcess]] = {}
    all_findings: list[dict[str, Any]] = []
    reap_candidates: list[SessionProcess] = []
    protected_processes: list[SessionProcess] = []

    for proc in processes:
        proc.findings = []
        if not proc.agent:
            proc.agent = classify_agent(proc.comm, proc.cmdline, proc.exe, pol.target_agents)

        # Always inspect secret exposure even on non-agent processes if flagged
        if proc.cmdline_had_secret:
            _add_finding(
                proc,
                "ASR008",
                f"PID {proc.pid} ({proc.comm}) exposed a credential in cmdline (redacted automatically).",
            )

        # Protection precedence: allowlist & system/ancestry invariants ALWAYS win
        exe_base = Path(proc.exe).name.lower() if proc.exe else ""
        comm_l = proc.comm.lower()
        cmd_l = proc.cmdline.lower()

        if proc.pid <= 1:
            proc.protected, proc.protection_reason = True, "kernel_or_init_pid"
        elif proc.pid in ancestors:
            proc.protected, proc.protection_reason = True, "reaper_self_or_ancestor"
        elif proc.uid != eff_uid:
            proc.protected, proc.protection_reason = True, f"uid_mismatch({proc.uid}!={eff_uid})"
        elif comm_l in allow_names or exe_base in allow_names:
            proc.protected, proc.protection_reason = True, f"allowlisted_name({comm_l or exe_base})"
        elif any(sub in cmd_l for sub in allow_subs):
            proc.protected, proc.protection_reason = True, "allowlisted_cmdline_substring"

        if not proc.agent:
            if proc.cmdline_had_secret:
                all_findings.extend(proc.findings)
            continue

        if proc.protected:
            _add_finding(proc, "ASR009", f"Protected PID {proc.pid} ({proc.agent}): {proc.protection_reason}")
            protected_processes.append(proc)
            all_findings.extend(proc.findings)
            continue

        # Fail-closed telemetry completeness check (ASR010)
        if (
            proc.pid <= 1
            or proc.cpu_pct < 0
            or proc.rss_mb < 0
            or proc.elapsed_min < 0
            or not proc.start_time
            or not proc.exe
        ):
            proc.protected = True
            proc.protection_reason = "ambiguous_telemetry_fail_closed"
            _add_finding(
                proc,
                "ASR010",
                f"PID {proc.pid} ({proc.agent}) has incomplete/negative telemetry; excluded fail-closed.",
            )
            protected_processes.append(proc)
            all_findings.extend(proc.findings)
            continue

        # Zombie / D-state detection (report-only, never blindly signal)
        if proc.state.upper() in ("Z", "D"):
            proc.protected = True
            proc.protection_reason = f"state_{proc.state.upper()}_report_only"
            _add_finding(
                proc,
                "ASR006",
                f"PID {proc.pid} ({proc.agent}) is in state '{proc.state}' (PPID {proc.ppid}); report-only.",
            )
            protected_processes.append(proc)
            all_findings.extend(proc.findings)
            continue

        agent_buckets.setdefault(proc.agent, []).append(proc)

        # Core resource & orphan rules
        if proc.cpu_pct >= pol.max_cpu_pct:
            _add_finding(
                proc,
                "ASR002",
                f"PID {proc.pid} ({proc.agent}) CPU {proc.cpu_pct:.1f}% >= {pol.max_cpu_pct:.1f}% ceiling.",
            )
        if proc.rss_mb >= pol.max_rss_mb:
            _add_finding(
                proc,
                "ASR003",
                f"PID {proc.pid} ({proc.agent}) RSS {proc.rss_mb:.1f} MB >= {pol.max_rss_mb:.1f} MB ceiling.",
            )
        if proc.elapsed_min >= pol.max_idle_minutes and proc.cpu_pct < 5.0:
            _add_finding(
                proc,
                "ASR001",
                f"PID {proc.pid} ({proc.agent}) idle {proc.elapsed_min:.1f}m >= {pol.max_idle_minutes:.1f}m (CPU {proc.cpu_pct:.1f}%).",
            )
        if pol.reap_orphans and proc.ppid == 1:
            if proc.agent == "mcp-server":
                _add_finding(
                    proc,
                    "ASR007",
                    f"Orphaned stdio MCP worker PID {proc.pid} reparented to PPID 1 (elapsed {proc.elapsed_min:.1f}m).",
                )
            else:
                _add_finding(
                    proc,
                    "ASR004",
                    f"Orphaned {proc.agent} session PID {proc.pid} reparented to PPID 1 (elapsed {proc.elapsed_min:.1f}m).",
                )

    # Duplicate session storm detection (ASR005): keep newest N sessions, flag older excess
    for agent_name, bucket in agent_buckets.items():
        if len(bucket) > pol.max_sessions_per_agent:
            ordered = sorted(bucket, key=lambda p: p.elapsed_min, reverse=True)
            excess = len(ordered) - pol.max_sessions_per_agent
            for proc in ordered[:excess]:
                _add_finding(
                    proc,
                    "ASR005",
                    f"Duplicate {agent_name} storm: {len(bucket)} active > max {pol.max_sessions_per_agent} (older PID {proc.pid}, {proc.elapsed_min:.1f}m).",
                )

    for bucket in agent_buckets.values():
        for proc in bucket:
            if proc.findings:
                all_findings.extend(proc.findings)
                # Reapable only if at least one actionable rule fired and not protected
                actionable = [f for f in proc.findings if f["rule_id"] in {"ASR001", "ASR002", "ASR003", "ASR004", "ASR005", "ASR007"}]
                if actionable and not proc.protected:
                    reap_candidates.append(proc)

    # Sort candidates deterministically: highest CPU first, then RSS, then elapsed_min, then PID
    reap_candidates.sort(key=lambda p: (-p.cpu_pct, -p.rss_mb, -p.elapsed_min, p.pid))

    penalties = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "INFO": 0}
    score = 100
    for f in all_findings:
        score = max(0, score - penalties.get(f["severity"], 5))

    reclaim_cpu = round(sum(p.cpu_pct for p in reap_candidates), 2)
    reclaim_rss = round(sum(p.rss_mb for p in reap_candidates), 2)
    agent_sessions_count = sum(len(b) for b in agent_buckets.values()) + len(protected_processes)
    ok = len([f for f in all_findings if f["severity"] in ("CRITICAL", "HIGH")]) == 0

    return {
        "ok": ok,
        "score": score,
        "profile": pol.profile,
        "total_processes_scanned": len(processes),
        "agent_sessions_detected": agent_sessions_count,
        "reap_candidates_count": len(reap_candidates),
        "protected_count": len(protected_processes),
        "estimated_reclaim": {
            "cpu_pct": reclaim_cpu,
            "rss_mb": reclaim_rss,
        },
        "violation_count": len([f for f in all_findings if f["severity"] != "INFO"]),
        "findings": all_findings,
        "reap_candidates": [p.to_dict() for p in reap_candidates],
        "protected_processes": [p.to_dict() for p in protected_processes],
    }


def to_sarif(scan_report: dict[str, Any]) -> dict[str, Any]:
    """Export scan findings to SARIF 2.1.0 for GitHub Code Scanning & CI workflows."""
    rules_arr = []
    for rid in sorted(RULES.keys()):
        meta = RULES[rid]
        rules_arr.append(
            {
                "id": rid,
                "name": meta["slug"],
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["description"]},
                "help": {"text": meta["remediation"]},
                "properties": {"severity": meta["severity"]},
            }
        )
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "INFO": "note"}
    results = []
    for f in scan_report.get("findings", []):
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"proc://{f['pid']}/{f['agent']}"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-session-reaper",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/chaladshop/agent-session-reaper",
                        "rules": rules_arr,
                    }
                },
                "results": results,
            }
        ],
    }
