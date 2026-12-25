#!/usr/bin/env bash
set -euo pipefail

export PYTHONPATH="${PYTHONPATH:-src}"
PY="${PYTHON:-python3}"

echo "=== 1. Healthy sessions snapshot (should PASS 100/100) ==="
"$PY" -m agent_session_reaper.cli scan --snapshot examples/healthy_sessions.json

echo ""
echo "=== 2. Runaway 35-session agent storm (should FAIL CLOSED exit 1) ==="
set +e
"$PY" -m agent_session_reaper.cli scan --snapshot examples/runaway_storm.json
RC=$?
set -e
echo "Exit code: $RC (fail-closed expected: 1)"

echo ""
echo "=== 3. Safe DRY-RUN reap plan (protects systemd/sshd, computes plan_digest) ==="
"$PY" -m agent_session_reaper.cli reap --snapshot examples/runaway_storm.json

echo ""
echo "=== 4. Explain ASR002 & verify strict_audit policy hardening ==="
"$PY" -m agent_session_reaper.cli explain ASR002
"$PY" -m agent_session_reaper.cli scaffold-policy --profile strict_audit --output /tmp/demo_reaper_policy.json
"$PY" -m agent_session_reaper.cli policy-check /tmp/demo_reaper_policy.json
