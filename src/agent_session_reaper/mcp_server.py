"""Zero-dependency 5-tool JSON-RPC 2.0 stdio MCP server for agent-session-reaper."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .policy import check_policy, get_profile, load_policy_dict, scaffold_policy
from .reaper import build_reap_plan
from .rules import explain_rule
from .scanner import collect_live_processes, parse_snapshot, scan_sessions, to_sarif

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "reaper_scan",
        "description": (
            "Scan a process snapshot JSON (inline 'snapshot_json' or local 'snapshot_path') or live local processes "
            "against fail-closed agent session rules ASR001-ASR010 (idle TTL, 99% CPU burn, RAM bloat, PPID=1 orphans, "
            "duplicate session storms, leaked stdio MCP workers, cmdline secret leaks). Returns JSON or SARIF 2.1.0."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot_json": {
                    "type": "string",
                    "description": "Raw JSON string containing a process list or {\"processes\": [...]}.",
                },
                "snapshot_path": {
                    "type": "string",
                    "description": "Path to a local JSON process snapshot file.",
                },
                "live": {
                    "type": "boolean",
                    "description": "If true and no snapshot is given, inspect live host processes (read-only).",
                    "default": False,
                },
                "profile": {
                    "type": "string",
                    "enum": ["laptop_dev", "ci_runner", "shared_server", "strict_audit", "agent_farm"],
                    "description": "Reaper policy profile (default 'laptop_dev').",
                    "default": "laptop_dev",
                },
                "sarif": {
                    "type": "boolean",
                    "description": "Emit SARIF 2.1.0 output instead of JSON report.",
                    "default": False,
                },
            },
        },
    },
    {
        "name": "reaper_plan",
        "description": (
            "Generate a deterministic, fail-closed DRY-RUN reap plan with SHA-256 plan_digest, allowlist exclusions, "
            "and estimated CPU/RAM reclaimed. Strictly read-only over MCP (never kills processes directly)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot_json": {
                    "type": "string",
                    "description": "Raw JSON string containing a process snapshot.",
                },
                "snapshot_path": {
                    "type": "string",
                    "description": "Path to a local JSON process snapshot file.",
                },
                "live": {
                    "type": "boolean",
                    "description": "If true and no snapshot is given, inspect live host processes (dry-run plan only).",
                    "default": False,
                },
                "profile": {
                    "type": "string",
                    "enum": ["laptop_dev", "ci_runner", "shared_server", "strict_audit", "agent_farm"],
                    "description": "Reaper policy profile (default 'laptop_dev').",
                    "default": "laptop_dev",
                },
            },
        },
    },
    {
        "name": "reaper_policy_check",
        "description": (
            "Audit a reaper policy JSON (inline 'policy_json' or 'policy_path') for fail-closed hardening invariants "
            "(dry_run_default, checkpoint-before-signal, mandatory allowlists, bounded grace/blast-radius caps). Score 0-100."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_json": {
                    "type": "string",
                    "description": "Raw JSON string of a reaper policy object.",
                },
                "policy_path": {
                    "type": "string",
                    "description": "Path to a local reaper policy JSON file.",
                },
            },
        },
    },
    {
        "name": "reaper_explain",
        "description": (
            "Explain any agent-session-reaper rule ID (ASR001-ASR010) or slug "
            "(e.g. runaway-cpu-burn, duplicate-session-storm, orphaned-mcp-child-leak) with remediation examples."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule": {
                    "type": "string",
                    "description": "Rule ID (ASR001-ASR010) or slug.",
                },
            },
            "required": ["rule"],
        },
    },
    {
        "name": "reaper_scaffold_policy",
        "description": (
            "Generate a hardened fail-closed reaper policy JSON for a profile "
            "(laptop_dev, ci_runner, shared_server, strict_audit, agent_farm). Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {
                    "type": "string",
                    "enum": ["laptop_dev", "ci_runner", "shared_server", "strict_audit", "agent_farm"],
                    "description": "Base reaper profile (default 'laptop_dev').",
                    "default": "laptop_dev",
                },
                "extra_allowlist": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Additional protected process names to append to the mandatory allowlist.",
                },
                "max_idle_minutes": {
                    "type": "number",
                    "description": "Idle TTL threshold in minutes (5-1440).",
                },
                "max_cpu_pct": {
                    "type": "number",
                    "description": "CPU burn ceiling percentage (20-400).",
                },
                "max_rss_mb": {
                    "type": "number",
                    "description": "Memory RSS ceiling in MB (128-32768).",
                },
            },
        },
    },
]


def _load_procs_from_args(args: dict[str, Any]) -> tuple[list[Any] | None, str | None]:
    if args.get("snapshot_json"):
        try:
            return parse_snapshot(str(args["snapshot_json"])), None
        except Exception as exc:
            return None, f"Invalid snapshot_json: {exc}"
    if args.get("snapshot_path"):
        p = Path(str(args["snapshot_path"]))
        if not p.exists():
            return None, f"Snapshot file not found: {p}"
        try:
            return parse_snapshot(p), None
        except Exception as exc:
            return None, f"Failed to parse snapshot_path: {exc}"
    if args.get("live"):
        return collect_live_processes(), None
    return None, "Provide 'snapshot_json', 'snapshot_path', or set 'live': true."


def dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "reaper_scan":
        procs, err = _load_procs_from_args(args)
        if err is not None or procs is None:
            return {"ok": False, "error": err}
        pol = get_profile(str(args.get("profile") or "laptop_dev"))
        report = scan_sessions(procs, policy=pol)
        if args.get("sarif"):
            return to_sarif(report)
        return report

    if name == "reaper_plan":
        procs, err = _load_procs_from_args(args)
        if err is not None or procs is None:
            return {"ok": False, "error": err}
        pol = get_profile(str(args.get("profile") or "laptop_dev"))
        return build_reap_plan(procs, policy=pol)

    if name == "reaper_policy_check":
        if args.get("policy_json"):
            return check_policy(str(args["policy_json"]))
        if args.get("policy_path"):
            p = Path(str(args["policy_path"]))
            if not p.exists():
                return {"ok": False, "error": f"Policy file not found: {p}"}
            return check_policy(p)
        return {"ok": False, "error": "Provide either 'policy_json' or 'policy_path'."}

    if name == "reaper_explain":
        return explain_rule(str(args.get("rule") or ""))

    if name == "reaper_scaffold_policy":
        return scaffold_policy(
            profile=str(args.get("profile") or "laptop_dev"),
            extra_allowlist=args.get("extra_allowlist"),
            max_idle_minutes=args.get("max_idle_minutes"),
            max_cpu_pct=args.get("max_cpu_pct"),
            max_rss_mb=args.get("max_rss_mb"),
        )

    return {"ok": False, "error": f"Unknown tool: {name}"}


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": str(params.get("protocolVersion") or "2024-11-05"),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-session-reaper", "version": __version__},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        t_name = str(params.get("name") or "")
        t_args = params.get("arguments") or {}
        if not isinstance(t_args, dict):
            t_args = {}
        result = dispatch_tool(t_name, t_args)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=True)}],
                "structuredContent": result,
                "isError": result.get("ok") is False,
            },
        }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Serve newline-delimited JSON-RPC 2.0 over stdin/stdout (zero stray stdout output)."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp, ensure_ascii=True) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
            sys.stdout.flush()
    return 0
