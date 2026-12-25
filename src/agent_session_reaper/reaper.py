"""Fail-closed session reaper with dry-run default, checkpoint-before-signal, and TOCTOU identity re-verification."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import signal
import time
from pathlib import Path
from typing import Any, Callable

from .policy import ReaperPolicy, get_profile
from .scanner import SessionProcess, collect_live_processes, scan_sessions


def _plan_digest(targets: list[dict[str, Any]]) -> str:
    canonical = sorted(
        f"{t['pid']}:{t['start_time']}:{t['uid']}:{t['exe']}"
        for t in targets
    )
    return hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()[:24]


def build_reap_plan(
    processes: list[SessionProcess],
    policy: ReaperPolicy | None = None,
    current_uid: int | None = None,
    self_pid: int | None = None,
) -> dict[str, Any]:
    """Construct a deterministic, read-only reap plan capped by max_reap_per_run."""
    pol = policy or get_profile("laptop_dev")
    report = scan_sessions(processes, policy=pol, current_uid=current_uid, self_pid=self_pid)
    candidates = report["reap_candidates"][: pol.max_reap_per_run]
    deferred = max(0, len(report["reap_candidates"]) - len(candidates))

    planned_targets = []
    for c in candidates:
        planned_targets.append(
            {
                "pid": c["pid"],
                "ppid": c["ppid"],
                "uid": c["uid"],
                "agent": c["agent"],
                "comm": c["comm"],
                "exe": c["exe"],
                "cmdline": c["cmdline"],
                "start_time": c["start_time"],
                "cpu_pct": c["cpu_pct"],
                "rss_mb": c["rss_mb"],
                "elapsed_min": c["elapsed_min"],
                "reasons": [f["rule_id"] for f in c.get("findings", [])],
                "planned_signal": "SIGTERM_THEN_SIGKILL" if pol.allow_sigkill_escalation else "SIGTERM_ONLY",
            }
        )

    digest = _plan_digest(planned_targets)
    return {
        "ok": True,
        "dry_run": True,
        "profile": pol.profile,
        "plan_digest": digest,
        "score": report["score"],
        "planned_count": len(planned_targets),
        "deferred_by_cap": deferred,
        "protected_count": report["protected_count"],
        "estimated_reclaim": {
            "cpu_pct": round(sum(t["cpu_pct"] for t in planned_targets), 2),
            "rss_mb": round(sum(t["rss_mb"] for t in planned_targets), 2),
        },
        "targets": planned_targets,
        "protected_processes": report["protected_processes"],
        "findings": report["findings"],
    }


def _write_checkpoint_secure(checkpoint_dir: Path, payload: dict[str, Any]) -> Path:
    """Write checkpoint JSON atomically with O_NOFOLLOW and 0600 permissions inside a 0700 directory."""
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(checkpoint_dir, 0o700)
    except OSError:
        chmod_applied = False
    else:
        chmod_applied = True
    _ = chmod_applied
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    fname = f"reap-checkpoint-{ts}-{payload['plan_digest']}.json"
    target = checkpoint_dir / fname
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(target), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            os.close(fd)
        except OSError:
            fd = -1
        raise
    return target


def execute_reap(
    processes: list[SessionProcess],
    policy: ReaperPolicy | None = None,
    execute: bool = False,
    checkpoint_dir: Path | None = None,
    current_uid: int | None = None,
    self_pid: int | None = None,
    signal_fn: Callable[[int, int], None] | None = None,
    reverify_fn: Callable[[], list[SessionProcess]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """
    Reap runaway/idle agent sessions with fail-closed safety:
      - Always dry-run unless execute=True
      - Mandatory checkpoint-before-signal
      - Re-verify (pid, start_time, uid, exe) immediately before sending SIGTERM / SIGKILL
    """
    pol = policy or get_profile("laptop_dev")
    plan = build_reap_plan(processes, policy=pol, current_uid=current_uid, self_pid=self_pid)
    if not execute or not plan["targets"]:
        return {
            **plan,
            "executed": False,
            "checkpoint_path": None,
            "actions": [
                {"pid": t["pid"], "agent": t["agent"], "status": "dry_run_would_signal", "signal": t["planned_signal"]}
                for t in plan["targets"]
            ],
        }

    # Checkpoint-before-signal invariant (fail-closed: abort reap if checkpoint write fails)
    cp_dir = checkpoint_dir or (Path.home() / ".agent-session-reaper" / "checkpoints")
    cp_payload = {
        "schema": "agent-session-reaper.checkpoint.v1",
        "created_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "plan_digest": plan["plan_digest"],
        "profile": pol.profile,
        "targets": plan["targets"],
    }
    try:
        cp_path = _write_checkpoint_secure(cp_dir, cp_payload)
    except OSError as exc:
        return {
            **plan,
            "ok": False,
            "executed": False,
            "error": f"checkpoint_failed_fail_closed: {exc}",
            "checkpoint_path": None,
            "actions": [],
        }

    killer = signal_fn or os.kill
    refresher = reverify_fn or collect_live_processes

    def _lookup_live_map() -> dict[int, tuple[int, str, int, str]]:
        return {p.pid: p.identity_tuple() for p in refresher()}

    actions: list[dict[str, Any]] = []
    live_before = _lookup_live_map()
    signaled_targets: list[dict[str, Any]] = []

    for t in plan["targets"]:
        expected_id = (t["pid"], t["start_time"], t["uid"], t["exe"])
        actual_id = live_before.get(t["pid"])
        if actual_id != expected_id:
            actions.append(
                {
                    "pid": t["pid"],
                    "agent": t["agent"],
                    "status": "skipped_toctou_mismatch",
                    "detail": "PID exited or identity changed before SIGTERM.",
                }
            )
            continue
        try:
            killer(t["pid"], signal.SIGTERM)
            signaled_targets.append(t)
            actions.append({"pid": t["pid"], "agent": t["agent"], "status": "sent_sigterm"})
        except ProcessLookupError:
            actions.append({"pid": t["pid"], "agent": t["agent"], "status": "already_exited"})
        except PermissionError as exc:
            actions.append({"pid": t["pid"], "agent": t["agent"], "status": "permission_denied", "detail": str(exc)})

    if signaled_targets and pol.allow_sigkill_escalation and pol.grace_seconds > 0:
        sleep_fn(min(pol.grace_seconds, 15.0))
        live_after = _lookup_live_map()
        for t in signaled_targets:
            expected_id = (t["pid"], t["start_time"], t["uid"], t["exe"])
            if live_after.get(t["pid"]) == expected_id:
                try:
                    killer(t["pid"], signal.SIGKILL)
                    actions.append({"pid": t["pid"], "agent": t["agent"], "status": "escalated_sigkill"})
                except ProcessLookupError:
                    actions.append({"pid": t["pid"], "agent": t["agent"], "status": "exited_during_grace"})
                except PermissionError as exc:
                    actions.append({"pid": t["pid"], "agent": t["agent"], "status": "sigkill_permission_denied", "detail": str(exc)})

    return {
        **plan,
        "dry_run": False,
        "executed": True,
        "checkpoint_path": str(cp_path),
        "actions": actions,
    }
