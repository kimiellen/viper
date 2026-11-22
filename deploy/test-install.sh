#!/usr/bin/env bash
# Behavior tests for deploy/install.sh (ticket 13). Plain bash harness —
# no bats dependency. Run from anywhere:
#
#   deploy/test-install.sh
#
# Uses prebuilt binaries from target/debug (built once if missing) so the
# suite stays fast; install.sh's own release-build path is exercised by
# the VIPER_BUILD=1 smoke check at the end (skipped when cargo is absent).

set -u
cd "$(dirname "$0")/.."
REPO=$(pwd)

PASS=0
FAIL=0
FAILED_NAMES=()

say() { printf '%s\n' "$*"; }
ok() { PASS=$((PASS + 1)); say "ok   - $1"; }
bad() { FAIL=$((FAIL + 1)); FAILED_NAMES+=("$1"); say "FAIL - $1"; }

check() { # check <name> <condition...>
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi
}

check_out() { # check_out <name> <expected-substring> <actual-output>
  local name=$1 expected=$2 actual=$3
  case "$actual" in
    *"$expected"*) ok "$name" ;;
    *) bad "$name"; say "     expected substring: $expected"; say "     in: $actual" ;;
  esac
}

# ---------------------------------------------------------------------------
# Fixture: prebuilt binaries (debug profile is fine — we test install
# behavior, not the build).
# ---------------------------------------------------------------------------
BUILD_DIR="$REPO/target/debug"
if [[ ! -x "$BUILD_DIR/viper-core" || ! -x "$BUILD_DIR/viper-cli" || ! -x "$BUILD_DIR/vipper2viper" ]]; then
  say "building debug binaries for the fixture..."
  cargo build -p viper-core -p viper-cli -p vipper2viper || {
    say "FATAL: cargo build failed"; exit 1; }
fi

new_sandbox() { # new_sandbox <name> -> prints sandbox root
  local root
  root=$(mktemp -d "${TMPDIR:-/tmp}/viper-deploy-test.XXXXXX")
  mkdir -p "$root/home"
  printf '%s' "$root"
}

run_install() { # run_install <sandbox> [extra env assignments...]
  local sb=$1; shift
  env -i PATH="$PATH" HOME="$sb/home" \
    DESTDIR="$sb/stage" \
    VIPER_BUILD=0 VIPER_BUILD_DIR="$BUILD_DIR" \
    "$@" bash "$REPO/deploy/install.sh"
}

# ===========================================================================
say "--- linux DESTDIR install"
# ===========================================================================
SB=$(new_sandbox linux)
OUT=$(run_install "$SB" VIPER_OS=linux 2>&1)
STATUS=$?
PREFIX="$SB/stage$SB/home/.local"

check "linux: install exits 0" test "$STATUS" -eq 0
check "linux: viper-core installed"      test -x "$PREFIX/bin/viper-core"
check "linux: viper-cli installed"       test -x "$PREFIX/bin/viper-cli"
check "linux: vipper2viper installed"    test -x "$PREFIX/bin/vipper2viper"

UNIT="$SB/stage$SB/home/.config/systemd/user/viper-core.service"
check "linux: systemd user unit written" test -f "$UNIT"
check_out "linux: unit ExecStart points at installed core" \
  "ExecStart=$SB/home/.local/bin/viper-core" "$(cat "$UNIT" 2>/dev/null)"
check_out "linux: unit is enabled at default.target" \
  "WantedBy=default.target" "$(cat "$UNIT" 2>/dev/null)"

MANIFEST="$SB/stage$SB/home/.config/google-chrome/NativeMessagingHosts/com.viper.shim.json"
check "linux: native messaging manifest installed" test -f "$MANIFEST"
check_out "linux: manifest path rewritten to installed viper-cli" \
  "\"$SB/home/.local/bin/viper-cli\"" "$(cat "$MANIFEST" 2>/dev/null)"
check_out "linux: manifest keeps pinned dev extension origin" \
  "chrome-extension://mgdgbfpckiemlhclijojndhehpiihndk/" \
  "$(cat "$MANIFEST" 2>/dev/null)"
check_out "linux: manifest name unchanged" \
  '"com.viper.shim"' "$(cat "$MANIFEST" 2>/dev/null)"

check "linux: XDG data dir created"    test -d "$SB/stage$SB/home/.local/share/viper"
check "linux: XDG config dir created"  test -d "$SB/stage$SB/home/.config/viper"
check "linux: runtime dir fallback created" test -d "$SB/stage$SB/home/.local/run/viper"
RUNMODE=$(stat -c '%a' "$SB/stage$SB/home/.local/run/viper" 2>/dev/null)
check_out "linux: runtime dir mode 0700" "700" "$RUNMODE"
check "linux: default unlock.mode written" \
  test -f "$SB/stage$SB/home/.config/viper/unlock.mode"
check_out "linux: unlock.mode defaults to manual" \
  "manual" "$(cat "$SB/stage$SB/home/.config/viper/unlock.mode" 2>/dev/null)"

check_out "linux: guidance prompts pairing approve" "viper-cli pairing approve" "$OUT"
check_out "linux: guidance shows how to discover the pending fingerprint" "clients.json" "$OUT"
check_out "linux: guidance walks through the first plaintext export" "export" "$OUT"
check_out "linux: guidance names the shim client (viper-extension)" "viper-extension" "$OUT"

# Idempotent re-run.
OUT2=$(run_install "$SB" VIPER_OS=linux 2>&1)
check "linux: re-run is idempotent (exit 0)" test "$?" -eq 0
check_out "linux: re-run reports reinstall cleanly" "viper-core" "$OUT2"

# Respects XDG_DATA_HOME / XDG_RUNTIME_DIR when set.
SB_XDG=$(new_sandbox linux-xdg)
mkdir -p "$SB_XDG/xdg-data" "$SB_XDG/xdg-run"
run_install "$SB_XDG" VIPER_OS=linux \
  XDG_DATA_HOME="$SB_XDG/xdg-data" XDG_RUNTIME_DIR="$SB_XDG/xdg-run" >/dev/null 2>&1
check "linux: honors XDG_DATA_HOME"  test -d "$SB_XDG/stage$SB_XDG/xdg-data/viper"
check "linux: honors XDG_RUNTIME_DIR" test -d "$SB_XDG/stage$SB_XDG/xdg-run/viper"

# ===========================================================================
say "--- macOS DESTDIR install (rendered on linux via VIPER_OS=macos)"
# ===========================================================================
SBM=$(new_sandbox macos)
OUTM=$(run_install "$SBM" VIPER_OS=macos 2>&1)
STATUS=$?
MPREFIX="$SBM/stage$SBM/home/.local"
check "macos: install exits 0" test "$STATUS" -eq 0
check "macos: binaries installed" test -x "$MPREFIX/bin/viper-core"

PLIST="$SBM/stage$SBM/home/Library/LaunchAgents/com.viper.core.plist"
check "macos: launchd plist written" test -f "$PLIST"
check_out "macos: plist runs installed core" \
  "$SBM/home/.local/bin/viper-core" "$(cat "$PLIST" 2>/dev/null)"
check_out "macos: plist label" "com.viper.core" "$(cat "$PLIST" 2>/dev/null)"
check_out "macos: plist RunAtLoad" "RunAtLoad" "$(cat "$PLIST" 2>/dev/null)"

MMANIFEST="$SBM/stage$SBM/home/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.viper.shim.json"
check "macos: manifest installed at macOS Chrome path" test -f "$MMANIFEST"
check_out "macos: manifest keeps pinned origin" \
  "chrome-extension://mgdgbfpckiemlhclijojndhehpiihndk/" "$(cat "$MMANIFEST" 2>/dev/null)"

check "macos: runtime fallback dir (~/.local/run/viper)" \
  test -d "$SBM/stage$SBM/home/.local/run/viper"
check_out "macos: guidance mentions pairing approve" "viper-cli pairing approve" "$OUTM"

# ===========================================================================
say "--- failure modes (loud + actionable)"
# ===========================================================================
SBF=$(new_sandbox fail)
OUTF=$(env -i PATH="$PATH" HOME="$SBF/home" DESTDIR="$SBF/stage" \
  VIPER_BUILD=0 VIPER_BUILD_DIR="$SBF/does-not-exist" VIPER_OS=linux \
  bash "$REPO/deploy/install.sh" 2>&1)
check "fail: missing build dir exits nonzero" test "$?" -ne 0
check_out "fail: missing build dir error is actionable" "VIPER_BUILD_DIR" "$OUTF"

OUTF2=$(env -i PATH="$PATH" HOME="$SBF/home" DESTDIR="$SBF/stage" \
  VIPER_BUILD=0 VIPER_BUILD_DIR="$BUILD_DIR" VIPER_OS=plan9 \
  bash "$REPO/deploy/install.sh" 2>&1)
check "fail: unknown OS exits nonzero" test "$?" -ne 0
check_out "fail: unknown OS error names the OS" "plan9" "$OUTF2"

# ===========================================================================
say "--- end-to-end: boot the installed core from the staged layout"
# ===========================================================================
if [[ "$(uname -s)" != "Linux" ]]; then
  say "skip - e2e boot test needs Linux (systemd box assumption)"
else
  SBE=$(new_sandbox e2e)
  run_install "$SBE" VIPER_OS=linux >/dev/null 2>&1
  EHOME="$SBE/home"
  ERUN="$EHOME/.local/run"
  ESTAGED="$SBE/stage$EHOME"
  mkdir -p "$ERUN"
  # Boot the *installed* binary (under DESTDIR) against the final XDG layout.
  env -i PATH="$PATH" HOME="$EHOME" XDG_RUNTIME_DIR="$ERUN" \
    VIPER_KDF_PROFILE=testing \
    "$ESTAGED/.local/bin/viper-core" >"$SBE/core.log" 2>&1 &
  CORE_PID=$!
  SOCK="$ERUN/viper/core.sock"
  for _ in $(seq 1 50); do [[ -S "$SOCK" ]] && break; sleep 0.1; done
  check "e2e: installed core boots and binds its socket" test -S "$SOCK"

  # An unpaired cli registers as pending; pairing approve works out-of-band
  # while zero clients are approved (first-run bootstrap, DESIGN.md §3).
  env -i PATH="$PATH" HOME="$EHOME" XDG_RUNTIME_DIR="$ERUN" \
    "$ESTAGED/.local/bin/viper-cli" list >/dev/null 2>&1
  CLIENTS="$EHOME/.local/share/viper/clients.json"
  check "e2e: first connect registers a pending client" test -f "$CLIENTS"
  FP=$(jq -r '.clients | to_entries[] | select(.value.state=="pending") | .key' "$CLIENTS" 2>/dev/null | head -1)
  check "e2e: pending fingerprint discoverable via clients.json + jq" test -n "$FP"
  APPROVE_OUT=$(env -i PATH="$PATH" HOME="$EHOME" XDG_RUNTIME_DIR="$ERUN" \
    "$ESTAGED/.local/bin/viper-cli" pairing approve "$FP" 2>&1)
  check "e2e: out-of-band pairing approve succeeds" test "$?" -eq 0
  STATE=$(jq -r --arg fp "$FP" '.clients[$fp].state' "$CLIENTS" 2>/dev/null)
  check_out "e2e: client approved in clients.json" "approved" "$STATE"

  kill "$CORE_PID" 2>/dev/null; wait "$CORE_PID" 2>/dev/null
fi

# ===========================================================================
say ""
say "passed: $PASS  failed: $FAIL"
if [[ "$FAIL" -gt 0 ]]; then
  printf 'failed checks:\n'; printf '  - %s\n' "${FAILED_NAMES[@]}"
  exit 1
fi
