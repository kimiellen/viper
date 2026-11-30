# deploy/ — viper 部署脚本（ticket 13）

One command sets up a new machine (DESIGN.md §11.4; spec stories 1, 2, 4):

```sh
deploy/install.sh
```

What it does:

1. **Builds** the release binaries (`cargo build --release --locked -p
   viper-core -p viper-cli -p vipper2viper`) and installs them to
   `~/.local/bin`.
2. **Service**: writes and enables the systemd user unit
   `~/.config/systemd/user/viper-core.service` (Linux) or the launchd plist
   `~/Library/LaunchAgents/com.viper.core.plist` (macOS).
3. **Native messaging manifest**: installs `com.viper.shim.json` into the
   Chrome directory — `~/.config/google-chrome/NativeMessagingHosts/` (Linux;
   also `~/.config/chromium/…` when that profile exists) or
   `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`
   (macOS). The manifest `path` is rewritten to the installed `viper-cli`;
   `allowed_origins` stays pinned to the dev extension ID
   (`mgdgbfpckiemlhclijojndhehpiihndk`, see `extension/README.md`).
4. **XDG layout** (DESIGN.md §11.3, matching `crates/viper-vault/src/paths.rs`):
   creates `$XDG_DATA_HOME/viper` (default `~/.local/share/viper`),
   `$XDG_CONFIG_HOME/viper` (default `~/.config/viper`, with a default
   `unlock.mode` = `manual` — switchable via `viper-cli unlock-mode`), and
   the runtime dir `$XDG_RUNTIME_DIR/viper` with mode 0700 (macOS fallback
   `~/.local/run/viper`).
5. **v1.1 login 解锁 payload** (Linux; DESIGN.md §7.2): stages
   `libpam_viper.so` and the pam.d fragments (`viper-lock` dedicated stack,
   `sddm.snippet`) under `~/.local/share/viper/`, generates the PAM channel
   identity `pam.identity` (0600, once), and runs the hypridle
   `loginctl lock-session` health check. The **root steps are printed as
   guidance and run by the user** (半自动 — the PAM stack of a login chain
   deserves an eyewitness): install the module to `/usr/lib/security`,
   install `/etc/pam.d/viper-lock`, append the snippet to
   `/etc/pam.d/sddm`, point the quickshell lockscreen's `PamContext` at
   `viper-lock`, then `viper-cli unlock-mode login` and approve the
   pam.identity fingerprint (binds `session-unlock`).
6. **Guidance**: prints the post-install walkthrough — start the daemon, load
   the extension once so the shim registers, discover the pending fingerprint
   in `$XDG_DATA_HOME/viper/clients.json` (client name `viper-extension`),
   approve it with `viper-cli pairing approve <fingerprint>`, then create the
   vault in the extension and make the **first plaintext export** (ADR-0001
   recovery-contract starting point; there is no "change password" flow).

The script is **idempotent** (re-runs reinstall over the previous install)
and **fails loudly**: every preflight error names the knob to fix.

## Knobs (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `DESTDIR` | (empty) | Staged install root (packaging/testing). Files land under `$DESTDIR`; service enable/start is skipped and guidance shows the final unstaged paths. |
| `VIPER_PREFIX` | `$HOME/.local` | Install prefix; binaries go to `$VIPER_PREFIX/bin`. |
| `VIPER_BUILD` | `1` | `1` = build release first; `0` = reuse `VIPER_BUILD_DIR` as-is. |
| `VIPER_BUILD_DIR` | `target/release` | Directory containing the built binaries. |
| `VIPER_OS` | `uname` | `linux` / `macos` override (used by the tests to render macOS paths on Linux). |
| `VIPER_ENABLE` | `1` | `0` = write the unit/plist but do not enable/start it (containers). |
| `VIPER_CHROME_CONFIG` | per-OS Chrome config dir | Override where the native messaging manifest is installed. |
| `XDG_DATA_HOME` / `XDG_CONFIG_HOME` / `XDG_RUNTIME_DIR` | per XDG | Honored per §11.3. |

Example — staged test install into a temp root:

```sh
DESTDIR=$(mktemp -d) VIPER_BUILD=0 VIPER_BUILD_DIR=target/debug deploy/install.sh
```

## Linux

```sh
deploy/install.sh
systemctl --user status viper-core   # daemon is enabled + started
```

## macOS

```sh
deploy/install.sh
launchctl list | grep com.viper.core  # daemon is loaded (RunAtLoad)
```

(No XDG_RUNTIME_DIR on macOS — the runtime dir falls back to
`~/.local/run/viper`, same as the core's own path logic.)

## Tests

```sh
deploy/test-install.sh
```

Plain-bash harness (no bats dependency). It installs into a temp `DESTDIR`
with prebuilt debug binaries and asserts: binaries land and are executable,
the systemd unit / launchd plist render with the installed paths, the
manifest is installed with the pinned `allowed_origins` and a rewritten
`path`, the XDG dirs are created with the runtime dir at 0700, the v1.1
payload lands (module + fragments + `pam.identity` 0600, idempotent across
re-runs), the hypridle health check warns on missing wiring and passes on a
correct one, the guidance text covers pairing + first export + the PAM root
steps, re-runs are idempotent, failures are
loud and actionable — and it **boots the installed daemon from the staged
layout** to verify the first-connect → pending registration → out-of-band
`pairing approve` bootstrap end to end (Linux).
