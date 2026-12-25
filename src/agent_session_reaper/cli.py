"""Command-line interface for agent-session-reaper (MIT, Python >=3.11 stdlib only)."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .mcp_server import serve_stdio
from .policy import check_policy, get_profile, load_policy_dict, scaffold_policy
from .reaper import build_reap_plan, execute_reap
from .rules import explain_rule
from .scanner import SessionProcess, collect_live_processes, parse_snapshot, scan_sessions, to_sarif


def _resolve_policy(profile: str, policy_path: str | None) -> Any:
    if policy_path:
        raw = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        return load_policy_dict(raw)
    return get_profile(profile)


def _load_processes(snapshot_path: str | None) -> list[SessionProcess]:
    if snapshot_path:
        return parse_snapshot(Path(snapshot_path))
    return collect_live_processes()


def _print_scan_human(report: dict[str, Any]) -> None:
    status = "PASS" if report["ok"] else "FAIL"
    print(
        f"agent-session-reaper [{status}] score={report['score']}/100 "
        f"profile={report['profile']} scanned={report['total_processes_scanned']} "
        f"agents={report['agent_sessions_detected']} reapable={report['reap_candidates_count']} "
        f"protected={report['protected_count']}"
    )
    reclaim = report["estimated_reclaim"]
    if report["reap_candidates_count"]:
        print(
            f"Reclaimable (dry-run): CPU={reclaim['cpu_pct']:.1f}% | RAM={reclaim['rss_mb']:.1f} MB"
        )
    for f in report["findings"]:
        print(f"  [{f['severity']}] {f['rule_id']} ({f['slug']}) PID={f['pid']} — {f['message']}")


def _run_self_test() -> int:
    uid = os.geteuid() if hasattr(os, "geteuid") else 1000
    cur_pid = os.getpid()
    sample = [
        SessionProcess(
            pid=1, ppid=0, uid=0, comm="systemd", cmdline="/sbin/init",
            exe="/sbin/init", state="S", cpu_pct=0.1, rss_mb=18.0, elapsed_min=9999.0, start_time="1",
        ),
        SessionProcess(
            pid=cur_pid, ppid=1, uid=uid, comm="python3", cmdline="claude-code self-test",
            exe="/usr/bin/python3", state="R", cpu_pct=99.0, rss_mb=200.0, elapsed_min=200.0, start_time="100",
        ),
        SessionProcess(
            pid=40010, ppid=1, uid=uid, comm="node",
            cmdline="node /usr/local/bin/claude --api-key sk-ant-FAKEKEY1234567890",
            exe="/usr/bin/node", state="R", cpu_pct=97.4, rss_mb=2400.0, elapsed_min=185.0, start_time="2001",
        ),
        SessionProcess(
            pid=40011, ppid=1, uid=uid, comm="node",
            cmdline="node mcp-server-filesystem /workspace",
            exe="/usr/bin/node", state="S", cpu_pct=0.2, rss_mb=320.0, elapsed_min=120.0, start_time="2002",
        ),
        SessionProcess(
            pid=40012, ppid=40000, uid=uid, comm="node",
            cmdline="node codex --idle",
            exe="/usr/bin/node", state="Z", cpu_pct=0.0, rss_mb=12.0, elapsed_min=90.0, start_time="2003",
        ),
    ]
    # Note: sanitize cmdline as parse_snapshot would
    snap_json = json.dumps({"processes": [p.to_dict() for p in sample]})
    procs = parse_snapshot(snap_json)
    pol = get_profile("laptop_dev")

    rep = scan_sessions(procs, policy=pol, current_uid=uid, self_pid=cur_pid)
    if rep["ok"]:
        print("SELF-TEST FAIL: expected runaway snapshot to fail closed", file=sys.stderr)
        return 1
    if rep["reap_candidates_count"] != 2:
        print(f"SELF-TEST FAIL: expected 2 reap candidates, got {rep['reap_candidates_count']}", file=sys.stderr)
        return 1
    if any("FAKEKEY1234567890" in json.dumps(rep) for _ in (1,)):
        print("SELF-TEST FAIL: cmdline secret leaked in scan output", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as td:
        sent: list[tuple[int, int]] = []
        res = execute_reap(
            procs,
            policy=pol,
            execute=True,
            checkpoint_dir=Path(td),
            current_uid=uid,
            self_pid=cur_pid,
            signal_fn=lambda pid, sig: sent.append((pid, sig)),
            reverify_fn=lambda: procs,
            sleep_fn=lambda _s: None,
        )
        if not res["executed"] or len(sent) != 2 or not res["checkpoint_path"]:
            print("SELF-TEST FAIL: checkpoint/reap verification failed", file=sys.stderr)
            return 1
        if not Path(res["checkpoint_path"]).exists():
            print("SELF-TEST FAIL: checkpoint file missing on disk", file=sys.stderr)
            return 1

    sc = scaffold_policy("strict_audit")
    pc = check_policy(sc["policy"])
    if not pc["ok"] or pc["score"] != 100:
        print("SELF-TEST FAIL: scaffolded strict_audit policy did not score 100/100", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "version": __version__,
                "checks": [
                    "scan_runaway_and_orphan_fail_closed",
                    "self_and_pid1_protection",
                    "zombie_report_only",
                    "cmdline_secret_redaction",
                    "checkpoint_before_signal_and_toctou",
                    "policy_scaffold_and_audit_100",
                ],
                "reap_candidates_caught": rep["reap_candidates_count"],
                "reclaimed_cpu_pct": rep["estimated_reclaim"]["cpu_pct"],
                "reclaimed_rss_mb": rep["estimated_reclaim"]["rss_mb"],
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="agent-session-reaper",
        description="Fail-closed AI coding-agent session scanner, safe reaper, and 5-tool stdio MCP server.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan live processes or a JSON snapshot against ASR001-ASR010")
    p_scan.add_argument("--snapshot", help="Path to JSON process snapshot (omit to scan live host processes)")
    p_scan.add_argument("--profile", default="laptop_dev", choices=["laptop_dev", "ci_runner", "shared_server", "strict_audit", "agent_farm"])
    p_scan.add_argument("--policy", help="Optional custom policy JSON file")
    p_scan.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    p_scan.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 output")

    p_reap = sub.add_parser("reap", help="Build a dry-run reap plan (default) or execute safe checkpointed reap (--execute)")
    p_reap.add_argument("--snapshot", help="Path to JSON process snapshot (dry-run simulation)")
    p_reap.add_argument("--profile", default="laptop_dev", choices=["laptop_dev", "ci_runner", "shared_server", "strict_audit", "agent_farm"])
    p_reap.add_argument("--policy", help="Optional custom policy JSON file")
    p_reap.add_argument("--execute", action="store_true", help="Actually send SIGTERM after checkpointing (only for live scans; default is dry-run)")
    p_reap.add_argument("--checkpoint-dir", help="Directory for 0600 checkpoint files before signaling")
    p_reap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_pc = sub.add_parser("policy-check", help="Audit a reaper policy JSON for fail-closed hardening (0-100)")
    p_pc.add_argument("policy_file", help="Path to policy JSON file")
    p_pc.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_sp = sub.add_parser("scaffold-policy", help="Generate a hardened fail-closed reaper policy JSON")
    p_sp.add_argument("--profile", default="laptop_dev", choices=["laptop_dev", "ci_runner", "shared_server", "strict_audit", "agent_farm"])
    p_sp.add_argument("--output", help="Optional file path to write policy JSON")

    p_ex = sub.add_parser("explain", help="Explain rule ASR001-ASR010 or slug")
    p_ex.add_argument("rule", help="Rule ID (ASR001-ASR010) or slug")
    p_ex.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    sub.add_parser("self-test", help="Run built-in deterministic offline security & reaper verification")
    sub.add_parser("mcp", help="Start the 5-tool JSON-RPC 2.0 stdio MCP server")
    sub.add_parser("version", help="Print agent-session-reaper version")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.cmd == "version":
        print(f"agent-session-reaper {__version__}")
        return 0

    if args.cmd == "mcp":
        return serve_stdio()

    if args.cmd == "self-test":
        return _run_self_test()

    if args.cmd == "explain":
        res = explain_rule(args.rule)
        if args.as_json:
            print(json.dumps(res, indent=2))
        elif res["ok"]:
            r = res["rule"]
            print(f"{r['id']} ({r['slug']}) [{r['severity']}] — {r['title']}")
            print(f"Description: {r['description']}")
            print(f"Remediation: {r['remediation']}")
            print(f"Bad example: {r['bad_example']}")
            print(f"Good example: {r['good_example']}")
        else:
            print(res["error"], file=sys.stderr)
        return 0 if res["ok"] else 1

    if args.cmd == "scaffold-policy":
        res = scaffold_policy(profile=args.profile)
        if not res["ok"]:
            print(res["error"], file=sys.stderr)
            return 1
        out_txt = json.dumps(res["policy"], indent=2) + "\n"
        if args.output:
            Path(args.output).write_text(out_txt, encoding="utf-8")
            print(f"Wrote hardened policy ({args.profile}) to {args.output}")
        else:
            sys.stdout.write(out_txt)
        return 0

    if args.cmd == "policy-check":
        p = Path(args.policy_file)
        if not p.exists():
            print(f"Policy file not found: {p}", file=sys.stderr)
            return 1
        res = check_policy(p)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            status = "PASS" if res["ok"] else "FAIL"
            print(f"policy-check [{status}] score={res['score']}/100 profile={res.get('profile', 'custom')}")
            for issue in res.get("issues", []):
                print(f"  [{issue['severity']}] {issue['rule_id']} — {issue['message']}")
        return 0 if res["ok"] else 1

    if args.cmd == "scan":
        pol = _resolve_policy(args.profile, args.policy)
        procs = _load_processes(args.snapshot)
        report = scan_sessions(procs, policy=pol)
        if args.sarif:
            print(json.dumps(to_sarif(report), indent=2))
        elif args.as_json:
            print(json.dumps(report, indent=2))
        else:
            _print_scan_human(report)
        return 0 if report["ok"] else 1

    if args.cmd == "reap":
        pol = _resolve_policy(args.profile, args.policy)
        procs = _load_processes(args.snapshot)
        # Never execute real OS signals against a synthetic JSON snapshot!
        do_execute = bool(args.execute and not args.snapshot)
        cp_dir = Path(args.checkpoint_dir) if args.checkpoint_dir else None
        if do_execute:
            res = execute_reap(procs, policy=pol, execute=True, checkpoint_dir=cp_dir)
        else:
            res = execute_reap(procs, policy=pol, execute=False, checkpoint_dir=cp_dir)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            mode = "EXECUTED" if res["executed"] else "DRY-RUN"
            reclaim = res["estimated_reclaim"]
            print(
                f"agent-session-reaper reap [{mode}] plan_digest={res['plan_digest']} "
                f"targets={res['planned_count']} protected={res['protected_count']} "
                f"reclaim_cpu={reclaim['cpu_pct']:.1f}% reclaim_ram={reclaim['rss_mb']:.1f}MB"
            )
            if res.get("checkpoint_path"):
                print(f"Checkpoint: {res['checkpoint_path']}")
            for t in res["targets"]:
                print(
                    f"  PID={t['pid']} agent={t['agent']} cpu={t['cpu_pct']}% rss={t['rss_mb']}MB "
                    f"idle={t['elapsed_min']}m reasons={','.join(t['reasons'])} -> {t['planned_signal']}"
                )
        return 0 if res["ok"] else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
