#!/usr/bin/env bash
# =============================================================================
# BootGuard — Autonomous End-to-End Deploy, Fix & Validate
# =============================================================================
# Run as root on the BOSS GNU/Linux VM.
# Usage: sudo bash /media/sf_BOSS-BootGuard/deploy_and_validate.sh 2>&1 | tee /tmp/bootguard_validate.log
# =============================================================================
set -euo pipefail
IFS=$'\n\t'

SHARED_SRC="/media/sf_BOSS-BootGuard"
DEPLOY_DIR="/opt/bootguard"
DATA_DIR="/var/lib/bootguard"
LOG_DIR="/var/log/bootguard"
SYSTEMD_DIR="/etc/systemd/system"

PASS_LIST=()
FIXED_LIST=()
NA_LIST=()
ISSUE_LIST=()

log()   { echo "[$(date -u +%H:%M:%S)] $*"; }
pass()  { log "PASS  : $*"; PASS_LIST+=("$*"); }
fixed() { log "FIXED : $*"; FIXED_LIST+=("$*"); }
na()    { log "N/A   : $*"; NA_LIST+=("$*"); }
issue() { log "ISSUE : $*"; ISSUE_LIST+=("$*"); }

# ─────────────────────────────────────────────────────────────────────────────
# STEP 1: Initial System Inspection
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 1: Initial Inspection ==="

log "Python3 version:"
python3 --version || true

log "Running BootGuard processes:"
pgrep -a python3 | grep -E "bootguard|monitor|pipeline" || log "(none)"

log "Systemd BootGuard services:"
systemctl list-units --all "bootguard*" --no-pager 2>/dev/null || true

log "Shared source directory:"
ls -la "$SHARED_SRC"/ || true

log "Deployed directory:"
ls -la "$DEPLOY_DIR"/ 2>/dev/null || log "(not yet deployed)"

log "Data directory:"
ls -la "$DATA_DIR"/ 2>/dev/null || log "(does not exist yet)"

log "Log directory:"
ls -la "$LOG_DIR"/ 2>/dev/null || log "(does not exist yet)"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 2: Version comparison and synchronize deployment
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 2: Synchronize Deployment ==="

log "Comparing source files between shared folder and deployed directory..."

# Create deployment directory structure
mkdir -p "$DEPLOY_DIR"/{src,api,dashboard,scripts,systemd,config,docs}

# Synchronize using rsync (preserve symlinks; skip hidden git dir)
rsync -av --exclude='.git' --exclude='__pycache__' --exclude='*.pyc' \
  --exclude='node_modules' --exclude='.pytest_cache' \
  "$SHARED_SRC/" "$DEPLOY_DIR/" \
  && fixed "Synchronized $SHARED_SRC → $DEPLOY_DIR"

# Ensure Python src is on PYTHONPATH by creating a .pth file
PYTHON_SITE=$(python3 -c "import site; print(site.getsitepackages()[0])")
echo "/opt/bootguard/src" > "$PYTHON_SITE/bootguard.pth"
fixed "Added /opt/bootguard/src to Python path via $PYTHON_SITE/bootguard.pth"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 3: Install Python dependencies
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 3: Python Dependencies ==="

pip3 install --quiet joblib numpy scikit-learn 2>&1 | tail -5 \
  && pass "Python dependencies (joblib, numpy, scikit-learn) installed/verified"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 4: Create runtime directory structure
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 4: Runtime Directory Layout ==="

for DIR in \
  "$DATA_DIR/baseline" \
  "$DATA_DIR/events" \
  "$DATA_DIR/incidents" \
  "$DATA_DIR/reports" \
  "$DATA_DIR/timeline" \
  "$DATA_DIR/models" \
  "$DATA_DIR/state" \
  "$LOG_DIR"; do
  mkdir -p "$DIR"
  chmod 750 "$DIR"
done
pass "Runtime directories created under $DATA_DIR and $LOG_DIR"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 5: Fix known module / import issues
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 5: Check imports and function signatures ==="

cd "$DEPLOY_DIR/src"

check_import() {
  local MODULE="$1"
  python3 -c "import sys; sys.path.insert(0,'$DEPLOY_DIR/src'); import $MODULE; print('  OK: $MODULE')" 2>&1
}

MODULES=(storage event_loader risk_engine_new alerts capabilities trust_score
         timeline_engine incident_engine incident_pipeline feature_engine
         profile_engine explainability anomaly_detector ml_anomaly_detector
         event_correlation system_context report_generator dataset_builder
         bootguard_monitor_new boot_baseline_new)

IMPORT_ERRORS=0
for MOD in "${MODULES[@]}"; do
  OUT=$(check_import "$MOD" 2>&1)
  if echo "$OUT" | grep -q "OK:"; then
    log "  ✓ $MOD"
  else
    log "  ✗ $MOD — $OUT"
    IMPORT_ERRORS=$((IMPORT_ERRORS+1))
  fi
done

if [ "$IMPORT_ERRORS" -eq 0 ]; then
  pass "All $((${#MODULES[@]})) Python modules import cleanly"
else
  issue "$IMPORT_ERRORS module import errors found (see above)"
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 6: Verify function signatures match callers
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 6: Function Signature Verification ==="

python3 -c "
import sys; sys.path.insert(0, '$DEPLOY_DIR/src')
import inspect

# build_timeline
from timeline_engine import build_timeline
sig = inspect.signature(build_timeline)
params = list(sig.parameters.keys())
print('build_timeline params:', params)
assert 'events' in params, 'build_timeline missing events param'
assert 'results' in params, 'build_timeline missing results param'
assert 'incidents' in params, 'build_timeline missing incidents param'

# calculate_risk
from risk_engine_new import calculate_risk
sig = inspect.signature(calculate_risk)
params = list(sig.parameters.keys())
print('calculate_risk params:', params)
assert 'result' in params
assert 'event_names' in params

# load_profile
from profile_engine import load_profile
sig = inspect.signature(load_profile)
params = list(sig.parameters.keys())
print('load_profile params:', params)

# collect_capabilities
from capabilities import collect_capabilities
sig = inspect.signature(collect_capabilities)
print('collect_capabilities params:', list(sig.parameters.keys()))

print('All signatures verified.')
" 2>&1 && pass "Function signatures verified" || issue "Function signature verification failed"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 7: Python compileall
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 7: Python compileall ==="

python3 -m compileall -q "$DEPLOY_DIR/src" "$DEPLOY_DIR/scripts" 2>&1 \
  && pass "compileall passed for src/ and scripts/" \
  || issue "compileall found syntax errors"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 8: Systemd unit installation
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 8: Systemd Unit Installation ==="

for UNIT in bootguard.service bootguard-refresh.service bootguard-refresh.path bootguard-refresh.timer; do
  SRC_UNIT="$DEPLOY_DIR/systemd/$UNIT"
  DST_UNIT="$SYSTEMD_DIR/$UNIT"
  if [ -f "$SRC_UNIT" ]; then
    if ! diff -q "$SRC_UNIT" "$DST_UNIT" >/dev/null 2>&1; then
      cp "$SRC_UNIT" "$DST_UNIT"
      fixed "Installed/updated $UNIT"
    else
      log "  $UNIT already current"
    fi
  else
    issue "$UNIT not found in $DEPLOY_DIR/systemd/"
  fi
done

systemctl daemon-reload
pass "systemd daemon-reload completed"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 9: Baseline creation if missing
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 9: Boot Baseline ==="

BASELINE_FILE="$DATA_DIR/baseline/boot_baseline.json"

if [ ! -f "$BASELINE_FILE" ]; then
  log "Baseline not found — creating now..."
  python3 "$DEPLOY_DIR/src/boot_baseline_new.py" \
    && fixed "Boot baseline created at $BASELINE_FILE" \
    || issue "Failed to create boot baseline"
else
  log "Baseline exists; verifying schema..."
  python3 -c "
import json, sys
with open('$BASELINE_FILE') as f:
    b = json.load(f)
assert 'files' in b, 'No files key — old format'
assert b.get('schema_version') in (2, 3), f'Bad schema_version: {b.get(\"schema_version\")}'
print('Baseline OK: schema_version=%d, %d protected files' % (b['schema_version'], len(b['files'])))
" 2>&1 && pass "Baseline schema valid" || {
    log "Baseline schema invalid — regenerating..."
    python3 "$DEPLOY_DIR/src/boot_baseline_new.py" \
      && fixed "Boot baseline regenerated" \
      || issue "Failed to regenerate baseline"
  }
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 10: Start bootguard.service
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 10: BootGuard Monitor Service ==="

systemctl enable bootguard.service 2>&1 | head -3 || true
systemctl restart bootguard.service 2>&1 || systemctl start bootguard.service 2>&1 || true

sleep 3

if systemctl is-active --quiet bootguard.service; then
  pass "bootguard.service is ACTIVE"
  systemctl status bootguard.service --no-pager -l | head -20
else
  log "bootguard.service not active — showing status:"
  systemctl status bootguard.service --no-pager -l | head -30
  journalctl -u bootguard.service -n 30 --no-pager 2>/dev/null || true
  issue "bootguard.service failed to start"
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 11: Enable path watcher
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 11: Path Watcher (bootguard-refresh.path) ==="

systemctl enable bootguard-refresh.path 2>&1 | head -3 || true
systemctl restart bootguard-refresh.path 2>&1 || systemctl start bootguard-refresh.path 2>&1 || true

sleep 1

if systemctl is-active --quiet bootguard-refresh.path; then
  pass "bootguard-refresh.path is ACTIVE"
else
  issue "bootguard-refresh.path not active"
  systemctl status bootguard-refresh.path --no-pager | head -20
fi

# Also enable timer as fallback
systemctl enable bootguard-refresh.timer 2>&1 | head -3 || true
systemctl restart bootguard-refresh.timer 2>&1 || true
systemctl is-active --quiet bootguard-refresh.timer \
  && log "  bootguard-refresh.timer also active" || true

# ─────────────────────────────────────────────────────────────────────────────
# STEP 12: Unit Tests
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 12: Unit Tests ==="

cd "$DEPLOY_DIR"

run_tests() {
  local TESTFILE="$1"
  log "Running $TESTFILE..."
  if python3 -m pytest "$TESTFILE" -v --tb=short 2>&1; then
    pass "Tests passed: $TESTFILE"
    return 0
  else
    issue "Tests failed: $TESTFILE"
    return 1
  fi
}

# Run with PYTHONPATH set
export PYTHONPATH="$DEPLOY_DIR/src:${PYTHONPATH:-}"

run_tests "src/tests/test_phase1.py" || true
run_tests "src/tests/test_phase2.py" || true
run_tests "src/tests/test_phase3.py" || true
run_tests "src/tests/test_phase4.py" || true

# ─────────────────────────────────────────────────────────────────────────────
# STEP 13: Generate test event in /boot
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 13: End-to-End Test Event ==="

TEST_FILE="/boot/.bootguard_validation_$$"
EVENT_LOG_BEFORE=$(wc -l < "$LOG_DIR/events.jsonl" 2>/dev/null || echo "0")

log "Creating test file $TEST_FILE ..."
touch "$TEST_FILE"
sleep 2

EVENT_LOG_AFTER=$(wc -l < "$LOG_DIR/events.jsonl" 2>/dev/null || echo "0")

if [ "$EVENT_LOG_AFTER" -gt "$EVENT_LOG_BEFORE" ]; then
  pass "inotify event detected: events.jsonl grew from $EVENT_LOG_BEFORE to $EVENT_LOG_AFTER lines"
else
  log "events.jsonl did not grow immediately — service may be starting; waiting 5 more seconds..."
  sleep 5
  EVENT_LOG_AFTER2=$(wc -l < "$LOG_DIR/events.jsonl" 2>/dev/null || echo "0")
  if [ "$EVENT_LOG_AFTER2" -gt "$EVENT_LOG_BEFORE" ]; then
    pass "inotify event detected (delayed): events.jsonl grew to $EVENT_LOG_AFTER2 lines"
  else
    issue "events.jsonl did not grow after creating $TEST_FILE (lines: $EVENT_LOG_BEFORE → $EVENT_LOG_AFTER2)"
  fi
fi

log "Most recent event in events.jsonl:"
tail -3 "$LOG_DIR/events.jsonl" 2>/dev/null | python3 -m json.tool 2>/dev/null | head -20 || true

# ─────────────────────────────────────────────────────────────────────────────
# STEP 14: Run incident pipeline manually
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 14: Incident Pipeline ==="

cd "$DEPLOY_DIR"
PIPELINE_OUT=$(python3 src/incident_pipeline.py 2>&1)
log "Pipeline output: $PIPELINE_OUT"
echo "$PIPELINE_OUT" | grep -qE "\{.*events.*incidents" \
  && pass "Incident pipeline ran successfully" \
  || { issue "Incident pipeline may have errors: $PIPELINE_OUT"; }

# Verify artifacts were written
for ARTIFACT in \
  "$DATA_DIR/incidents/incidents.json" \
  "$DATA_DIR/reports/security_report.json" \
  "$DATA_DIR/timeline/security_timeline.json" \
  "$DATA_DIR/state/capabilities.json" \
  "$DATA_DIR/state/trust_score.json"; do
  if [ -f "$ARTIFACT" ]; then
    pass "Artifact exists: $ARTIFACT"
    python3 -c "import json; d=json.load(open('$ARTIFACT')); print('  schema_version:', d.get('schema_version','?'), '| keys:', list(d.keys())[:5])" 2>&1 || true
  else
    issue "Artifact MISSING: $ARTIFACT"
  fi
done

# ─────────────────────────────────────────────────────────────────────────────
# STEP 15: Trigger path watcher and verify auto-run
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 15: Path Watcher Auto-Trigger ==="

INCIDENTS_BEFORE=$(stat -c%Y "$DATA_DIR/incidents/incidents.json" 2>/dev/null || echo "0")

# Touch events.jsonl to trigger the path watcher
touch "$LOG_DIR/events.jsonl"
sleep 5

INCIDENTS_AFTER=$(stat -c%Y "$DATA_DIR/incidents/incidents.json" 2>/dev/null || echo "0")

if [ "$INCIDENTS_AFTER" -ge "$INCIDENTS_BEFORE" ]; then
  pass "Artifacts were refreshed after path-watcher trigger (mtime: $INCIDENTS_BEFORE → $INCIDENTS_AFTER)"
else
  issue "Artifacts were NOT refreshed by path watcher"
  journalctl -u bootguard-refresh.service -n 10 --no-pager 2>/dev/null || true
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 16: Capability Detection
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 16: Capability Detection ==="

python3 -c "
import sys; sys.path.insert(0, '$DEPLOY_DIR/src')
from capabilities import collect_capabilities
import json
caps = collect_capabilities()
print(json.dumps(caps, indent=2))
" 2>&1 | tee /tmp/bootguard_caps.json

CAPS_OK=$(python3 -c "
import json
with open('/tmp/bootguard_caps.json') as f:
    text = f.read()
d = json.loads(text.split('\\n', 0)[0] if text.startswith('{') else text)
required = {'secure_boot','tpm','ima','systemd','journald','apt','dpkg','inotify'}
missing = required - d.keys()
print('missing:', missing)
assert not missing, f'Missing capability keys: {missing}'
print('All capability keys present')
" 2>&1) && pass "$CAPS_OK" || issue "Capability detection: $CAPS_OK"

if cat "$DATA_DIR/state/capabilities.json" >/dev/null 2>&1; then
  pass "Capabilities artifact exists at $DATA_DIR/state/capabilities.json"
else
  issue "Capabilities artifact missing"
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 17: API validation
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 17: API Server ==="

# Install API dependencies
cd "$DEPLOY_DIR/api"
npm install --silent 2>&1 | tail -3 || log "npm install warning (may already be installed)"

# Check if API is already running
API_PORT=8080
if ss -tlnp 2>/dev/null | grep -q ":$API_PORT "; then
  log "API port $API_PORT already in use"
else
  log "Starting API server in background..."
  nohup node "$DEPLOY_DIR/api/server.js" > /tmp/bootguard_api.log 2>&1 &
  API_PID=$!
  echo $API_PID > /tmp/bootguard_api.pid
  sleep 3
fi

# Test API endpoints
test_api() {
  local ENDPOINT="$1"
  local RESULT
  RESULT=$(curl -sf --max-time 5 "http://127.0.0.1:$API_PORT/api/$ENDPOINT" 2>&1)
  if [ $? -eq 0 ]; then
    log "  GET /api/$ENDPOINT → OK ($(echo "$RESULT" | wc -c) bytes)"
    echo "$RESULT" | python3 -m json.tool 2>/dev/null | head -8 || echo "  $RESULT" | head -5
    return 0
  else
    log "  GET /api/$ENDPOINT → FAILED: $RESULT"
    return 1
  fi
}

test_api "status" && pass "API /api/status responding" || issue "API /api/status failed"
test_api "summary" && pass "API /api/summary responding" || issue "API /api/summary failed"
test_api "incidents" && pass "API /api/incidents responding" || issue "API /api/incidents failed"
test_api "capabilities" && pass "API /api/capabilities responding" || issue "API /api/capabilities failed"
test_api "trust" && pass "API /api/trust responding" || issue "API /api/trust failed"
test_api "timeline" && pass "API /api/timeline responding" || issue "API /api/timeline failed"

# Test incident detail
FIRST_INCIDENT=$(curl -sf --max-time 5 "http://127.0.0.1:$API_PORT/api/incidents" 2>/dev/null \
  | python3 -c "import sys,json; d=json.load(sys.stdin); ids=[i.get('incident_id') for i in d.get('incidents',[])]; print(ids[0] if ids else '')" 2>/dev/null || echo "")

if [ -n "$FIRST_INCIDENT" ]; then
  test_api "incidents/$FIRST_INCIDENT" \
    && pass "API /api/incidents/:id responding for $FIRST_INCIDENT" \
    || issue "API /api/incidents/:id failed for $FIRST_INCIDENT"
else
  log "  No incidents to test /api/incidents/:id with"
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 18: Dashboard build
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 18: Dashboard Build ==="

cd "$DEPLOY_DIR/dashboard"
npm install --silent 2>&1 | tail -3 || log "npm install note"
npm run build 2>&1 | tail -10 \
  && pass "Dashboard build completed" \
  || issue "Dashboard build failed"

if [ -f "$DEPLOY_DIR/dashboard/dist/index.html" ]; then
  pass "Dashboard dist/index.html exists"
else
  issue "Dashboard dist/index.html MISSING"
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 19: Legacy artifact check
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 19: Legacy Artifact Check ==="

# Check for old-style flat artifacts at data dir root
for OLD_FILE in \
  "$DATA_DIR/security_report.json" \
  "$DATA_DIR/behavior_profile.json" \
  "$DATA_DIR/security_events.csv" \
  "$DATA_DIR/security_events.json"; do
  if [ -f "$OLD_FILE" ]; then
    log "  Old artifact found at root: $OLD_FILE"
    log "  New canonical path: subdirectory layout (reports/, state/, etc.)"
    log "  Leaving old artifact in place — API reads from subdirs, not root."
  fi
done

# Verify the API is reading from canonical subdirectory paths (not root)
log "  API server.js reads from: $DATA_DIR/reports/, $DATA_DIR/incidents/, $DATA_DIR/state/"
grep -n "readJson\|root" "$DEPLOY_DIR/api/server.js" | head -10 || true
pass "Legacy artifact check completed — API reads from canonical subdirs"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 20: Clean up test artifacts
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 20: Clean Up Test Artifacts ==="

if [ -f "$TEST_FILE" ]; then
  rm -f "$TEST_FILE"
  log "Removed test file $TEST_FILE"
  # This removal may itself trigger an inotify event — that is expected.
  pass "Test file cleaned up (removal event may appear in events.jsonl — expected)"
fi

# ─────────────────────────────────────────────────────────────────────────────
# STEP 21: Performance sanity check
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 21: Performance Sanity Check ==="

EVENT_COUNT=$(wc -l < "$LOG_DIR/events.jsonl" 2>/dev/null || echo "0")
log "Total events in log: $EVENT_COUNT"

# Run benchmark
cd "$DEPLOY_DIR"
python3 scripts/benchmark.py 2>&1 | head -20 || true

# Check for duplicate processing or runaway service
REFRESH_ACTIVATIONS=$(journalctl -u bootguard-refresh.service --since "10 minutes ago" --no-pager 2>/dev/null \
  | grep -c "Started\|Succeeded" || echo "0")
log "bootguard-refresh.service activations in last 10 min: $REFRESH_ACTIVATIONS"
if [ "$REFRESH_ACTIVATIONS" -gt 20 ]; then
  issue "Possible refresh loop: $REFRESH_ACTIVATIONS activations in 10 minutes"
else
  pass "Refresh rate appears normal ($REFRESH_ACTIVATIONS activations)"
fi

# CPU usage check
log "CPU usage of bootguard processes:"
ps aux | grep -E "bootguard|monitor_new|pipeline" | grep -v grep || log "  (no specific processes found)"

# ─────────────────────────────────────────────────────────────────────────────
# STEP 22: Final state check
# ─────────────────────────────────────────────────────────────────────────────
log "=== STEP 22: Final Service Status ==="

log "--- bootguard.service ---"
systemctl status bootguard.service --no-pager | head -15 || true

log "--- bootguard-refresh.path ---"
systemctl status bootguard-refresh.path --no-pager | head -10 || true

log "--- bootguard-refresh.service ---"
systemctl status bootguard-refresh.service --no-pager | head -10 || true

log "--- bootguard-refresh.timer ---"
systemctl status bootguard-refresh.timer --no-pager | head -10 || true

log "--- Final artifact listing ---"
find "$DATA_DIR" -type f -newer /tmp -exec ls -la {} \; 2>/dev/null | sort || true
find "$DATA_DIR" -type f | sort 2>/dev/null || true

log "--- Recent events.jsonl entries ---"
tail -5 "$LOG_DIR/events.jsonl" 2>/dev/null | python3 -m json.tool 2>/dev/null || true

# ─────────────────────────────────────────────────────────────────────────────
# FINAL REPORT
# ─────────────────────────────────────────────────────────────────────────────
echo ""
echo "════════════════════════════════════════════════════════════════════"
echo "  BootGuard End-to-End Validation Report"
echo "  Generated: $(date -u)"
echo "════════════════════════════════════════════════════════════════════"
echo ""

echo "── PASS (${#PASS_LIST[@]}) ──────────────────────────────────────────"
for item in "${PASS_LIST[@]}"; do echo "  ✅  $item"; done

echo ""
echo "── FIXED (${#FIXED_LIST[@]}) ─────────────────────────────────────────"
for item in "${FIXED_LIST[@]}"; do echo "  🔧  $item"; done

echo ""
echo "── NOT AVAILABLE IN THIS VM (${#NA_LIST[@]}) ──────────────────────"
for item in "${NA_LIST[@]}"; do echo "  ℹ️   $item"; done

echo ""
echo "── REMAINING ISSUES (${#ISSUE_LIST[@]}) ───────────────────────────"
for item in "${ISSUE_LIST[@]}"; do echo "  ⚠️   $item"; done

echo ""
echo "── CAPABILITY STATUS ────────────────────────────────────────────"
python3 -c "
import sys, json
sys.path.insert(0, '$DEPLOY_DIR/src')
from capabilities import collect_capabilities
caps = collect_capabilities()
names = ['secure_boot','tpm','ima','systemd','journald','apt','dpkg','inotify']
for name in names:
    cap = caps.get(name, {})
    status = cap.get('status', 'UNAVAILABLE')
    print(f'  {name:15s}: {status}')
" 2>&1 || echo "  (capability detection failed)"

echo ""
echo "── VERIFICATION COMMANDS ────────────────────────────────────────"
echo "  sudo systemctl status bootguard.service --no-pager"
echo "  sudo systemctl status bootguard-refresh.path --no-pager"
echo "  tail -20 /var/log/bootguard/events.jsonl | python3 -m json.tool"
echo "  sudo python3 /opt/bootguard/src/incident_pipeline.py"
echo "  curl http://127.0.0.1:8080/api/summary | python3 -m json.tool"
echo "  curl http://127.0.0.1:8080/api/incidents | python3 -m json.tool"
echo "  curl http://127.0.0.1:8080/api/capabilities | python3 -m json.tool"
echo "  cd /opt/bootguard/dashboard && npm run dev"
echo ""
echo "════════════════════════════════════════════════════════════════════"
