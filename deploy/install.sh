#!/usr/bin/env bash
# viper deploy script (DESIGN.md §11.4; spec stories 1, 2, 4 — ticket 13).
#
# One command sets up a new machine:
#   1. builds the release binaries (viper-core, viper-cli, vipper2viper),
#   2. installs them to ~/.local/bin,
#   3. writes + enables the systemd user unit (Linux) or launchd plist (macOS),
#   4. installs the Chrome native messaging manifest (pinned allowed_origins),
#   5. creates the XDG layout (DESIGN.md §11.3; macOS runtime fallback
#      ~/.local/run/viper/) + the v1.1 login-unlock payload on Linux
#      (PAM module + pam.d fragments staged; root steps printed as
#      guidance for the user to run, §7.2),
#   6. prints post-install guidance: first `viper-cli pairing approve` for the
#      shim, then the first plaintext export (ADR-0001 recovery contract).
#
# Idempotent: re-running rebuilds/reinstalls over the previous install.
#
# Knobs (environment):
#   DESTDIR            staged install root (packaging/testing); service
#                      enable/start is skipped, guidance shows the final paths
#   VIPER_PREFIX       install prefix for binaries (default: $HOME/.local)
#   VIPER_BUILD        1 = cargo build --release first (default), 0 = reuse
#                      VIPER_BUILD_DIR as-is
#   VIPER_BUILD_DIR    where the built binaries live (default: target/release)
#   VIPER_OS           linux|macos override (default: uname; used by tests)
#   VIPER_ENABLE       0 = write units but do not enable/start them
#   VIPER_CHROME_CONFIG  Chrome profile config dir override for the manifest
#   XDG_DATA_HOME / XDG_CONFIG_HOME / XDG_RUNTIME_DIR  honored per §11.3
#
# Fails loudly: every preflight problem names the knob to fix.

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'viper-deploy: error: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------
OS=${VIPER_OS:-}
if [[ -z "$OS" ]]; then
  case $(uname -s) in
    Linux)  OS=linux ;;
    Darwin) OS=macos ;;
    *) die "unsupported OS '$(uname -s)'; set VIPER_OS=linux or VIPER_OS=macos to override" ;;
  esac
fi
case "$OS" in
  linux|macos) ;;
  *) die "unsupported VIPER_OS '$OS' (expected linux or macos)" ;;
esac

DESTDIR=${DESTDIR:-}
VIPER_PREFIX=${VIPER_PREFIX:-"$HOME/.local"}
BIN_DIR="$VIPER_PREFIX/bin"
BUILD=${VIPER_BUILD:-1}
BUILD_DIR=${VIPER_BUILD_DIR:-"$REPO_ROOT/target/release"}
ENABLE=${VIPER_ENABLE:-1}
BINS="viper-core viper-cli vipper2viper"

# stage <absolute target path> — prepend DESTDIR for the actual write.
stage() { printf '%s%s' "$DESTDIR" "$1"; }

# ---------------------------------------------------------------------------
# XDG layout (DESIGN.md §11.3 — mirrors crates/viper-vault/src/paths.rs)
# ---------------------------------------------------------------------------
xdg_dir() { # xdg_dir <env value> <home fallback suffix>
  local env_value=$1 suffix=$2
  if [[ -n "$env_value" && "$env_value" = /* ]]; then
    printf '%s/viper' "$env_value"
  else
    printf '%s/%s/viper' "$HOME" "$suffix"
  fi
}
DATA_DIR=$(xdg_dir "${XDG_DATA_HOME:-}" ".local/share")
CONFIG_DIR=$(xdg_dir "${XDG_CONFIG_HOME:-}" ".config")
RUNTIME_DIR=$(xdg_dir "${XDG_RUNTIME_DIR:-}" ".local/run")

# ---------------------------------------------------------------------------
# 1. Build
# ---------------------------------------------------------------------------
if [[ "$BUILD" != "0" ]]; then
  step "Building release binaries"
  command -v cargo >/dev/null 2>&1 || \
    die "cargo not found on PATH; install Rust (https://rustup.rs) or set VIPER_BUILD=0 VIPER_BUILD_DIR=<dir-with-binaries>"
  (cd "$REPO_ROOT" && cargo build --release --locked \
    -p viper-core -p viper-cli -p vipper2viper) \
    || die "cargo build --release failed; fix the build or set VIPER_BUILD=0 VIPER_BUILD_DIR=<dir>"
fi

step "Installing binaries to $(stage "$BIN_DIR")"
for bin in $BINS; do
  [[ -x "$BUILD_DIR/$bin" ]] || \
    die "missing binary $BUILD_DIR/$bin; build first (VIPER_BUILD=1) or fix VIPER_BUILD_DIR"
done
mkdir -p "$(stage "$BIN_DIR")"
for bin in $BINS; do
  install -m 0755 "$BUILD_DIR/$bin" "$(stage "$BIN_DIR")/$bin"
  say "  installed $(stage "$BIN_DIR")/$bin"
done

# ---------------------------------------------------------------------------
# 2. XDG directories (+ default manual unlock mode; v1 has no other mode)
# ---------------------------------------------------------------------------
step "Creating XDG layout (DESIGN.md §11.3)"
mkdir -p "$(stage "$DATA_DIR")" "$(stage "$CONFIG_DIR")" "$(stage "$RUNTIME_DIR")"
chmod 0700 "$(stage "$RUNTIME_DIR")"
say "  data    $DATA_DIR"
say "  config  $CONFIG_DIR"
say "  runtime $RUNTIME_DIR (0700)"
if [[ ! -f "$(stage "$CONFIG_DIR")/unlock.mode" ]]; then
  printf 'manual\n' > "$(stage "$CONFIG_DIR")/unlock.mode"
  say "  wrote $CONFIG_DIR/unlock.mode (manual — the default; switch via \`viper-cli unlock-mode\`)"
fi

# ---------------------------------------------------------------------------
# 2b. v1.1 login 解锁 payload (Linux only, DESIGN.md §7.2): the PAM
# module + pam.d fragments are staged under the PREFIX; the ROOT steps
# are printed in the final guidance and run BY THE USER (半自动 — 改登录
# 链路的 PAM 栈值得亲眼过目). pam.identity is generated here (0600).
# ---------------------------------------------------------------------------
PAYLOAD_DIR="$VIPER_PREFIX/share/viper"
if [[ "$OS" = linux ]]; then
  step "Preparing the v1.1 login unlock payload (DESIGN.md §7.2)"
  PAM_SO="$BUILD_DIR/libpam_viper.so"
  [[ -f "$PAM_SO" ]] || \
    die "missing PAM module $PAM_SO; build it (VIPER_BUILD=1) or fix VIPER_BUILD_DIR"
  mkdir -p "$(stage "$PAYLOAD_DIR/pam.d")"
  install -m 0755 "$PAM_SO" "$(stage "$PAYLOAD_DIR")/libpam_viper.so"
  say "  installed $(stage "$PAYLOAD_DIR")/libpam_viper.so"

  # pam.identity (0600): the PAM channel's dedicated identity private key
  # (DESIGN.md §7.2/§11.3). Generated ONCE; pam_viper never generates one
  # (its fingerprint must be approved out-of-band, binding session-unlock).
  if [[ ! -f "$(stage "$DATA_DIR")/pam.identity" ]]; then
    head -c 32 /dev/urandom > "$(stage "$DATA_DIR")/pam.identity"
    chmod 0600 "$(stage "$DATA_DIR")/pam.identity"
    say "  generated $DATA_DIR/pam.identity (PAM channel identity, 0600)"
  fi

  # Dedicated screen-unlock stack (ADR-0005): the jump syntax runs
  # pam_viper ONLY after pam_unix approved the password; `direct`
  # delivers from the auth phase (quickshell calls no session phase).
  cat > "$(stage "$PAYLOAD_DIR")/pam.d/viper-lock" <<'PAMLOCK'
# /etc/pam.d/viper-lock — dedicated screen-unlock PAM stack (ADR-0005).
# Install:  sudo install -m 0644 viper-lock /etc/pam.d/viper-lock
# Point the quickshell lockscreen's PamContext at it:  config: "viper-lock".
auth  [success=1 default=ignore]  pam_unix.so
auth  requisite                   pam_deny.so
auth  optional                   pam_viper.so  direct
PAMLOCK

  # sddm fragment: capture the password at auth (held in module data, no
  # staging file); session — reached only after a fully successful login —
  # delivers it to viper-core (DESIGN.md §7.2).
  cat > "$(stage "$PAYLOAD_DIR")/pam.d/sddm.snippet" <<'PAMSDDM'
# Appended to /etc/pam.d/sddm — viper login pass-through unlock (§7.2).
# Back up first, then append the two lines at the END of the file.
auth     optional  pam_viper.so
session  optional  pam_viper.so
PAMSDDM
  say "  wrote PAM fragments under $(stage "$PAYLOAD_DIR")/pam.d/"

  # 体检 (DESIGN.md §7.2 部署契约): the screen-lock trigger chain must
  # carry `loginctl lock-session` — that raises logind's LockedHint, the
  # signal viper locks on in login mode. Missing wiring is fail-open.
  HYPRIDLE_CONF="$HOME/.config/hypr/hypridle.conf"
  if [[ ! -f "$HYPRIDLE_CONF" ]]; then
    say "  warning: $HYPRIDLE_CONF not found; verify your screen-lock chain runs \`loginctl lock-session\` (§7.2 部署契约)"
  elif ! grep -q "lock-session" "$HYPRIDLE_CONF"; then
    say "  warning: $HYPRIDLE_CONF has no \`loginctl lock-session\`; login-mode screen-lock auto-lock will fail-open (§7.2)"
  elif ! grep -q "lock_cmd" "$HYPRIDLE_CONF"; then
    say "  warning: $HYPRIDLE_CONF has no lock_cmd; the lockscreen may not launch on lock-session"
  else
    say "  health check: hypridle lock-session wiring OK ($HYPRIDLE_CONF)"
  fi
fi

# ---------------------------------------------------------------------------
# 3. Service unit: systemd user unit (Linux) / launchd plist (macOS)
# ---------------------------------------------------------------------------
CORE_BIN="$BIN_DIR/viper-core"
write_systemd_unit() {
  local unit_dir="$HOME/.config/systemd/user"
  mkdir -p "$(stage "$unit_dir")"
  cat > "$(stage "$unit_dir")/viper-core.service" <<EOF
[Unit]
Description=viper-core password vault daemon (sole trust anchor, DESIGN.md §3)
After=default.target

[Service]
ExecStart=$CORE_BIN
Restart=on-failure

[Install]
WantedBy=default.target
EOF
  say "  wrote $(stage "$unit_dir")/viper-core.service"
}

write_launchd_plist() {
  local dir="$HOME/Library/LaunchAgents"
  mkdir -p "$(stage "$dir")"
  cat > "$(stage "$dir")/com.viper.core.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.viper.core</string>
  <key>ProgramArguments</key>
  <array>
    <string>$CORE_BIN</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>$DATA_DIR/launchd.out.log</string>
  <key>StandardErrorPath</key>
  <string>$DATA_DIR/launchd.err.log</string>
</dict>
</plist>
EOF
  say "  wrote $(stage "$dir")/com.viper.core.plist"
}

step "Writing service unit ($OS)"
SERVICES_LIVE=0
if [[ "$OS" = linux ]]; then
  write_systemd_unit
  if [[ "$ENABLE" != 0 && -z "$DESTDIR" ]]; then
    if command -v systemctl >/dev/null 2>&1; then
      systemctl --user daemon-reload
      systemctl --user enable --now viper-core.service \
        && SERVICES_LIVE=1 \
        || say "  warning: systemctl --user enable failed; start manually: systemctl --user enable --now viper-core"
      # Re-running the installer must ALSO pick up the freshly built
      # binaries: enable --now leaves an already-running unit untouched.
      if [[ "$SERVICES_LIVE" = 1 ]]; then
        systemctl --user restart viper-core.service \
          || say "  warning: could not restart viper-core; run: systemctl --user restart viper-core"
      fi
    else
      say "  warning: systemctl not found; enable manually: systemctl --user enable --now viper-core"
    fi
  fi
else
  write_launchd_plist
  if [[ "$ENABLE" != 0 && -z "$DESTDIR" ]]; then
    if command -v launchctl >/dev/null 2>&1; then
      launchctl unload "$HOME/Library/LaunchAgents/com.viper.core.plist" 2>/dev/null || true
      launchctl load -w "$HOME/Library/LaunchAgents/com.viper.core.plist" \
        && SERVICES_LIVE=1 \
        || say "  warning: launchctl load failed; start manually: launchctl load -w ~/Library/LaunchAgents/com.viper.core.plist"
    else
      say "  warning: launchctl not found; load the plist manually"
    fi
  fi
fi
[[ -n "$DESTDIR" || "$ENABLE" = 0 ]] && \
  say "  (staged/disabled install: skipping service enable/start)"

# ---------------------------------------------------------------------------
# 4. Native messaging manifest (allowed_origins pinned to the dev extension
#    ID — see extension/README.md; `path` rewritten to the installed cli)
# ---------------------------------------------------------------------------
step "Installing native messaging manifest"
SRC_MANIFEST="$REPO_ROOT/extension/native-messaging/com.viper.shim.json"
[[ -f "$SRC_MANIFEST" ]] || die "manifest source not found at $SRC_MANIFEST (run from the viper repo)"

chrome_config_default() {
  if [[ "$OS" = linux ]]; then
    printf '%s/.config/google-chrome' "$HOME"
  else
    printf '%s/Library/Application Support/Google/Chrome' "$HOME"
  fi
}

install_manifest() { # install_manifest <chrome config dir>
  local target_dir="$1/NativeMessagingHosts"
  mkdir -p "$(stage "$target_dir")"
  # Rewrite only the `path` key; keep name/allowed_origins byte-identical.
  sed "s|\"path\": \"[^\"]*\"|\"path\": \"$BIN_DIR/viper-cli\"|" "$SRC_MANIFEST" \
    > "$(stage "$target_dir")/com.viper.shim.json"
  say "  installed $(stage "$target_dir")/com.viper.shim.json"
}

CHROME_CONFIG=${VIPER_CHROME_CONFIG:-$(chrome_config_default)}
install_manifest "$CHROME_CONFIG"
# Also register for Chromium when its config dir already exists (Linux).
if [[ "$OS" = linux && -d "$HOME/.config/chromium" ]]; then
  install_manifest "$HOME/.config/chromium"
fi

# ---------------------------------------------------------------------------
# 5. Post-install guidance (spec stories 2 + 4; first-run sequence §3)
# ---------------------------------------------------------------------------
step "Done — next steps"
cat <<EOF

1. Start the daemon (skipped for staged installs):
     Linux:  systemctl --user enable --now viper-core
     macOS:  launchctl load -w ~/Library/LaunchAgents/com.viper.core.plist
   ($SERVICES_LIVE = 1 means this was already done above.)
   Make sure $BIN_DIR is on your PATH.

2. Load the extension (chrome://extensions → developer mode → load unpacked
   extension/.output/chrome-mv3) and open it once. Chrome spawns the shim,
   which registers its pairing request with the core as pending
   (client name: viper-extension).

3. Approve the shim out-of-band (DESIGN.md §3; ADR-0003 — the shim is the
   ONLY full-capability client). Discover the pending fingerprint:

     jq -r '.clients | to_entries[] | select(.value.state=="pending") | "\(.key)  \(.value.name)"' \\
       $DATA_DIR/clients.json

   (or just: cat $DATA_DIR/clients.json)
   Then approve it:

     viper-cli pairing approve <fingerprint>

4. Create the vault in the extension ("create master password" prompt), then
   make your FIRST PLAINTEXT EXPORT right away (manage page → Plaintext
   backup → Export; spec story 36). That export is the starting point of the
   recovery contract (ADR-0001): there is no "change password" flow — a new
   vault is rebuilt by importing a plaintext export. Store it somewhere safe
   and re-export after changes; the extension shows the export age.

5. Migrating from vipper? Run:
     vipper2viper <vipper-export.json>

6. v1.1 login 解锁 (optional; Linux; DESIGN.md §7.2): switch when
   主密码 == 登录密码. The root steps are yours to run (改登录链路，值得过目):

     sudo install -m 0755 $PAYLOAD_DIR/libpam_viper.so /usr/lib/security/pam_viper.so
     sudo install -m 0644 $PAYLOAD_DIR/pam.d/viper-lock /etc/pam.d/viper-lock
     sudo cp /etc/pam.d/sddm /etc/pam.d/sddm.bak \
       && sudo tee -a /etc/pam.d/sddm < $PAYLOAD_DIR/pam.d/sddm.snippet

   Point the quickshell lockscreen's PamContext at the dedicated stack
   (shim/SddmShim.qml:  PamContext { ... config: "viper-lock" }), then:

     viper-cli unlock-mode login     # double-verifies 主密码 == 登录密码

   The first PAM connect (login or screen unlock) registers pam.identity
   as pending; approve it (binds session-unlock, §8):

     viper-cli pairing list
     viper-cli pairing approve <pam fingerprint>
EOF

if [[ -n "$DESTDIR" ]]; then
  say ""
  say "(DESTDIR=$DESTDIR — nothing was enabled or started; paths above are the final, unstaged paths.)"
fi
