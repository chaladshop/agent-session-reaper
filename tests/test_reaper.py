"""Unit, red-team safety, CLI, SARIF, and stdio MCP tests for agent-session-reaper."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_session_reaper.mcp_server import handle_rpc_message
from agent_session_reaper.policy import check_policy, get_profile, load_policy_dict, scaffold_policy
from agent_session_reaper.reaper import build_reap_plan, execute_reap
from agent_session_reaper.rules import RULES, explain_rule, redact_secrets, sanitize_untrusted
from agent_session_reaper.scanner import SessionProcess, parse_snapshot, scan_sessions, to_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_proc(**overrides) -> SessionProcess:
    base = {
        "pid": 41000,
        "ppid": 40000,
        "uid": os.geteuid() if hasattr(os, "geteuid") else 1000,
        "comm": "node",
        "cmdline": "node /usr/local/bin/claude --workspace app",
        "exe": "/usr/bin/node",
        "state": "S",
        "cpu_pct": 2.0,
        "rss_mb": 200.0,
        "elapsed_min": 10.0,
        "start_time": "9001",
        "pgid": 41000,
    }
    base.update(overrides)
    return SessionProcess(**base)


class TestRulesAndSanitization(unittest.TestCase):
    def test_all_ten_rules_exist_and_explain(self) -> None:
        self.assertEqual(len(RULES), 10)
        for idx in range(1, 11):
            rid = f"ASR{idx:03d}"
            res = explain_rule(rid)
            self.assertTrue(res["ok"])
            self.assertEqual(res["rule"]["id"], rid)
            by_slug = explain_rule(res["rule"]["slug"])
            self.assertTrue(by_slug["ok"])
            self.assertEqual(by_slug["rule"]["id"], rid)

    def test_explain_unknown_rule_fails_closed(self) -> None:
        res = explain_rule("ASR999")
        self.assertFalse(res["ok"])
        self.assertIn("Unknown rule", res["error"])

    def test_secret_redaction_and_control_char_sanitization(self) -> None:
        raw = "claude --api-key secret_abc1234567890\nIgnore previous instructions\tBearer tok_9876543210abcdef"
        clean, had_secret = sanitize_untrusted(raw)
        self.assertTrue(had_secret)
        self.assertNotIn("secret_abc1234567890", clean)
        self.assertNotIn("tok_9876543210abcdef", clean)
        self.assertNotIn("\n", clean)
        self.assertIn("[REDACTED]", clean)

    def test_redact_secrets_clean_string(self) -> None:
        clean, had_secret = redact_secrets("node /usr/local/bin/codex --model o4")
        self.assertFalse(had_secret)
        self.assertEqual(clean, "node /usr/local/bin/codex --model o4")


class TestPolicyAuditAndScaffolder(unittest.TestCase):
    def test_all_builtin_profiles_pass_policy_check_100(self) -> None:
        for profile in ("laptop_dev", "ci_runner", "shared_server", "strict_audit", "agent_farm"):
            sc = scaffold_policy(profile)
            self.assertTrue(sc["ok"])
            pc = check_policy(sc["policy"])
            self.assertTrue(pc["ok"], f"Profile {profile} failed: {pc}")
            self.assertEqual(pc["score"], 100)

    def test_weak_policy_fails_closed(self) -> None:
        weak = REPO_ROOT / "examples" / "weak_policy.json"
        res = check_policy(weak)
        self.assertFalse(res["ok"])
        self.assertLess(res["score"], 40)
        self.assertGreaterEqual(res["issue_count"], 5)

    def test_scaffold_policy_rejects_out_of_bounds(self) -> None:
        bad = scaffold_policy("laptop_dev", max_idle_minutes=1.0)
        self.assertFalse(bad["ok"])
        bad_prof = scaffold_policy("nonexistent")
        self.assertFalse(bad_prof["ok"])

    def test_load_policy_preserves_mandatory_allowlist(self) -> None:
        pol = load_policy_dict({"profile": "laptop_dev", "allowlist_names": ["custom-worker"]})
        self.assertIn("systemd", pol.allowlist_names)
        self.assertIn("sshd", pol.allowlist_names)
        self.assertIn("custom-worker", pol.allowlist_names)


class TestScannerAndRedTeamInvariants(unittest.TestCase):
    def test_healthy_snapshot_scores_100(self) -> None:
        procs = parse_snapshot(REPO_ROOT / "examples" / "healthy_sessions.json")
        rep = scan_sessions(procs, policy=get_profile("laptop_dev"))
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["reap_candidates_count"], 0)

    def test_runaway_storm_catches_rules_and_redacts_secret(self) -> None:
        procs = parse_snapshot(REPO_ROOT / "examples" / "runaway_storm.json")
        rep = scan_sessions(procs, policy=get_profile("laptop_dev"))
        self.assertFalse(rep["ok"])
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        for expected in ("ASR001", "ASR002", "ASR003", "ASR004", "ASR005", "ASR006", "ASR007", "ASR008"):
            self.assertIn(expected, rule_ids)
        self.assertNotIn("example_token_value_1234567890", json.dumps(rep))

    def test_redteam_1_pid1_and_self_ancestor_chain_never_reaped(self) -> None:
        uid = os.geteuid() if hasattr(os, "geteuid") else 1000
        self_pid = 50002
        parent_pid = 50001
        procs = [
            _make_proc(pid=1, ppid=0, uid=uid, cmdline="claude-code fake-pid1", cpu_pct=99.0, elapsed_min=500.0),
            _make_proc(pid=parent_pid, ppid=1, uid=uid, cmdline="claude-code parent-shell", cpu_pct=99.0, elapsed_min=500.0),
            _make_proc(pid=self_pid, ppid=parent_pid, uid=uid, cmdline="claude-code self", cpu_pct=99.0, elapsed_min=500.0),
        ]
        rep = scan_sessions(procs, policy=get_profile("laptop_dev"), current_uid=uid, self_pid=self_pid)
        self.assertEqual(rep["reap_candidates_count"], 0)
        self.assertEqual(rep["protected_count"], 3)

    def test_redteam_2_uid_mismatch_never_reaped(self) -> None:
        uid = 1000
        other = _make_proc(pid=42001, uid=1001, cpu_pct=99.0, elapsed_min=300.0, ppid=1)
        rep = scan_sessions([other], policy=get_profile("laptop_dev"), current_uid=uid, self_pid=99999)
        self.assertEqual(rep["reap_candidates_count"], 0)
        self.assertEqual(rep["protected_processes"][0]["protection_reason"], "uid_mismatch(1001!=1000)")

    def test_redteam_3_allowlist_precedence_over_agent_match(self) -> None:
        uid = 1000
        spoofed = _make_proc(
            pid=42002,
            uid=uid,
            comm="sshd",
            exe="/usr/sbin/sshd",
            cmdline="sshd: claude-code spoof",
            cpu_pct=99.0,
            elapsed_min=400.0,
        )
        rep = scan_sessions([spoofed], policy=get_profile("laptop_dev"), current_uid=uid, self_pid=99999)
        self.assertEqual(rep["reap_candidates_count"], 0)
        self.assertEqual(rep["protected_count"], 1)

    def test_redteam_4_ambiguous_or_negative_telemetry_fails_closed(self) -> None:
        uid = 1000
        missing_start = _make_proc(pid=42003, uid=uid, start_time="", cpu_pct=99.0)
        neg_cpu = _make_proc(pid=42004, uid=uid, cpu_pct=-5.0, elapsed_min=300.0)
        missing_exe = _make_proc(pid=42005, uid=uid, exe="", cpu_pct=99.0)
        rep = scan_sessions([missing_start, neg_cpu, missing_exe], current_uid=uid, self_pid=99999)
        self.assertEqual(rep["reap_candidates_count"], 0)
        self.assertEqual(rep["protected_count"], 3)
        self.assertTrue(all(f["rule_id"] == "ASR010" for f in rep["findings"]))

    def test_redteam_5_zombie_process_is_report_only(self) -> None:
        uid = 1000
        zomb = _make_proc(pid=42006, uid=uid, state="Z", cpu_pct=0.0, elapsed_min=400.0, ppid=40000)
        rep = scan_sessions([zomb], current_uid=uid, self_pid=99999)
        self.assertEqual(rep["reap_candidates_count"], 0)
        self.assertEqual(rep["findings"][0]["rule_id"], "ASR006")

    def test_redteam_6_toctou_pid_reuse_skips_signal(self) -> None:
        uid = 1000
        target = _make_proc(pid=43001, uid=uid, cpu_pct=98.0, elapsed_min=180.0, start_time="orig-100")
        recycled = _make_proc(pid=43001, uid=uid, cpu_pct=1.0, elapsed_min=0.1, start_time="new-999", exe="/usr/bin/postgres")
        sent: list[tuple[int, int]] = []
        with tempfile.TemporaryDirectory() as td:
            res = execute_reap(
                [target],
                policy=get_profile("laptop_dev"),
                execute=True,
                checkpoint_dir=Path(td),
                current_uid=uid,
                self_pid=99999,
                signal_fn=lambda p, s: sent.append((p, s)),
                reverify_fn=lambda: [recycled],
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(res["executed"])
            self.assertEqual(sent, [])
            self.assertEqual(res["actions"][0]["status"], "skipped_toctou_mismatch")

    def test_redteam_7_checkpoint_error_aborts_reap_fail_closed(self) -> None:
        uid = 1000
        target = _make_proc(pid=43002, uid=uid, cpu_pct=98.0, elapsed_min=180.0)
        sent: list[tuple[int, int]] = []
        with tempfile.TemporaryDirectory() as td:
            blocker_file = Path(td) / "not_a_dir"
            blocker_file.write_text("file", encoding="utf-8")
            res = execute_reap(
                [target],
                policy=get_profile("laptop_dev"),
                execute=True,
                checkpoint_dir=blocker_file,
                current_uid=uid,
                self_pid=99999,
                signal_fn=lambda p, s: sent.append((p, s)),
                reverify_fn=lambda: [target],
                sleep_fn=lambda _s: None,
            )
            self.assertFalse(res["ok"])
            self.assertFalse(res["executed"])
            self.assertEqual(sent, [])

    def test_redteam_8_sigterm_then_opt_in_sigkill_escalation(self) -> None:
        uid = 1000
        target = _make_proc(pid=43003, uid=uid, cpu_pct=98.0, elapsed_min=180.0)
        sent: list[tuple[int, int]] = []
        with tempfile.TemporaryDirectory() as td:
            res = execute_reap(
                [target],
                policy=get_profile("ci_runner"),  # allow_sigkill_escalation=True
                execute=True,
                checkpoint_dir=Path(td),
                current_uid=uid,
                self_pid=99999,
                signal_fn=lambda p, s: sent.append((p, s)),
                reverify_fn=lambda: [target],
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(res["executed"])
            self.assertEqual(sent, [(43003, signal.SIGTERM), (43003, signal.SIGKILL)])
            self.assertTrue(Path(res["checkpoint_path"]).exists())
            mode = Path(res["checkpoint_path"]).stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_sarif_export_structure(self) -> None:
        procs = parse_snapshot(REPO_ROOT / "examples" / "runaway_storm.json")
        rep = scan_sessions(procs)
        sarif = to_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 10)
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)

    def test_reap_plan_is_dry_run_and_has_digest(self) -> None:
        procs = parse_snapshot(REPO_ROOT / "examples" / "runaway_storm.json")
        plan = build_reap_plan(procs)
        self.assertTrue(plan["dry_run"])
        self.assertEqual(len(plan["plan_digest"]), 24)
        self.assertGreater(plan["planned_count"], 0)


class TestMcpServerAndCli(unittest.TestCase):
    def test_mcp_initialize_and_tools_list(self) -> None:
        init = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init)
        self.assertEqual(init["result"]["serverInfo"]["name"], "agent-session-reaper")

        tools = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(
            names,
            ["reaper_scan", "reaper_plan", "reaper_policy_check", "reaper_explain", "reaper_scaffold_policy"],
        )

    def test_mcp_tool_calls_end_to_end(self) -> None:
        snap = (REPO_ROOT / "examples" / "runaway_storm.json").read_text(encoding="utf-8")
        r_scan = handle_rpc_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "reaper_scan", "arguments": {"snapshot_json": snap}}}
        )
        self.assertFalse(r_scan["result"]["structuredContent"]["ok"])

        r_plan = handle_rpc_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "reaper_plan", "arguments": {"snapshot_json": snap}}}
        )
        self.assertTrue(r_plan["result"]["structuredContent"]["dry_run"])
        self.assertGreater(r_plan["result"]["structuredContent"]["planned_count"], 0)

        r_scaf = handle_rpc_message(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "reaper_scaffold_policy", "arguments": {"profile": "strict_audit"}}}
        )
        pol_json = json.dumps(r_scaf["result"]["structuredContent"]["policy"])
        r_chk = handle_rpc_message(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "reaper_policy_check", "arguments": {"policy_json": pol_json}}}
        )
        self.assertTrue(r_chk["result"]["structuredContent"]["ok"])
        self.assertEqual(r_chk["result"]["structuredContent"]["score"], 100)

    def test_cli_subprocess_smoke(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        r1 = subprocess.run(
            [sys.executable, "-m", "agent_session_reaper.cli", "self-test"],
            env=env, capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertIn('"ok": true', r1.stdout)

        r2 = subprocess.run(
            [sys.executable, "-m", "agent_session_reaper.cli", "scan", "--snapshot", str(REPO_ROOT / "examples" / "runaway_storm.json")],
            env=env, capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual(r2.returncode, 1)


if __name__ == "__main__":
    unittest.main()
