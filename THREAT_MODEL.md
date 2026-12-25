# Threat Model & Fail-Closed Safety Invariants (`agent-session-reaper`)

`agent-session-reaper` inspects and optionally terminates runaway or orphaned AI coding-agent sessions on developer workstations, dev VMs, and CI runners. Because process termination carries high blast-radius risk if misconfigured or weaponized via prompt injection, every code path enforces eight fail-closed invariants:

1. **PID Reuse (TOCTOU) & Ancestry Protection**
   - Every candidate process is keyed by the immutable tuple `(pid, start_time, uid, exe)`.
   - Immediately before sending `SIGTERM` (and again before opt-in `SIGKILL`), the reaper re-verifies the live process tuple. Any mismatch skips the PID (`skipped_toctou_mismatch`).
   - `pid <= 1`, `os.getpid()`, the entire `ppid` ancestor chain up to PID 1, and any process with `uid != os.geteuid()` are unconditionally blocked (`ASR009`).

2. **Allowlist Precedence Over Reap Matches**
   - Mandatory system daemons (`init`, `systemd`, `launchd`, `sshd`, `login`, `sudo`, `dockerd`, `containerd`, `dbus-daemon`, `windowserver`, `s6-svscan`, `s6-supervise`) plus policy allowlists are evaluated **before** any reap rule.
   - Ambiguous or unreadable telemetry (missing `start_time`, missing `exe`, negative CPU/RSS/elapsed) fails closed (`ASR010`) and is excluded from reaping.

3. **Dry-Run Default & Read-Only MCP Safety**
   - CLI `reap` defaults to dry-run and requires explicit `--execute` on live host scans (synthetic snapshots never trigger OS signals).
   - MCP tools (`reaper_scan`, `reaper_plan`, `reaper_policy_check`, `reaper_explain`, `reaper_scaffold_policy`) are strictly read-only and cannot terminate processes directly, blocking prompt-injection weaponization from untrusted process command lines.
   - Untrusted `cmdline` and `comm` strings are stripped of control characters/newlines and length-capped before entering JSON, SARIF, or MCP output.

4. **Zombie (`Z`) & Process-Group Blast-Radius Containment**
   - Zombie (`Z`) and uninterruptible (`D`) processes are flagged report-only (`ASR006`) so the reaper never blindly terminates a shared IDE or terminal parent.
   - Process-group kills (`allow_kill_process_group`) are disabled by default and penalized by `policy-check`.

5. **Cross-Platform Safe Telemetry Collection**
   - On Linux, telemetry is read directly from `/proc/<pid>/stat`, NUL-delimited `/proc/<pid>/cmdline`, and `os.path.realpath(/proc/<pid>/exe)`.
   - On macOS/BSD, fallback `ps` runs with `shell=False`, `LC_ALL=C`, fixed numeric columns first, and `args` last; malformed rows are skipped fail-closed.

6. **Secret Redaction & Symlink-Safe Checkpoints**
   - Command lines are scrubbed for API keys, bearer tokens, and secret CLI flags before emission to stdout, checkpoints, SARIF, or MCP responses (`ASR008`).
   - Checkpoints are created atomically with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`) inside a `0700` directory.

7. **Checkpoint-Before-Signal Guarantee**
   - If checkpoint creation fails for any reason (permissions, disk full, symlink collision), `execute_reap()` aborts fail-closed without sending any signal.

8. **Zero External Dependencies & Zero Telemetry**
   - Uses Python >=3.11 standard library exclusively. Makes zero outbound network calls.
