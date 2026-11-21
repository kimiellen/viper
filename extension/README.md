# viper extension (Chrome MV3, WXT/TS)

Management UI for viper-core (DESIGN.md §3): the extension is the only
`full` client. Ticket 05 scope — connect via the native messaging shim,
pairing handshake, first-run master password creation, unlock, lock
button, `chrome.idle` locked detection → core lock, locked/unlocked UI
state, and locked-state metadata readability. Later tickets add CRUD UI,
git buttons, export, and tab management on top of this skeleton.

## Architecture

```
popup (UI) ──runtime messages──▶ background service worker
                                     │ chrome.runtime.connectNative("com.viper.shim")
                                     ▼
                            viper-cli native-shim  (dumb stdio↔UDS pipe)
                                     │ UDS
                                     ▼
                                 viper-core
```

- `lib/protocol.ts` — wire message types, **hand-mirrored** from
  `crates/viper-vault/src/wire.rs` (no codegen by spec decision). Keep in
  sync by hand.
- `lib/channel.ts` — channel crypto (X25519 ephemeral → HKDF-SHA256 →
  AES-GCM-256, AAD binds `{id, session}`), mirrored from
  `crates/viper-vault/src/channel.rs`, on WebCrypto.
- `lib/native.ts` — `NativeChannel`: reads the shim-local `$shim.hello`
  announcement, runs the `$peer.hello` handshake **claiming the shim's
  dedicated identity and pid** (ADR-0003: that fingerprint is the only
  `full` client), then speaks encrypted request/response.
- `lib/session-controller.ts` — serializes operations, tracks last known
  vault state, `wireIdleLock` (v1 interim auto-lock via `chrome.idle`).
- `lib/popup-model.ts` — popup UI state machine (DOM-free, testable).
- `lib/mock-core.ts` — protocol mock for contract tests.
- `entrypoints/` — thin WXT entrypoints (background service worker,
  popup). All logic lives in `lib/`.

## Fixed dev extension ID (vipper M40 scheme)

The unpacked dev extension gets a **fixed ID** from the pinned MV3 `key`
in `dev-key/key.ts` (public half of `dev-key/dev.pem`, generated once,
dev-only):

```
mgdgbfpckiemlhclijojndhehpiihndk
```

`native-messaging/com.viper.shim.json` pins `allowed_origins` to
`chrome-extension://mgdgbfpckiemlhclijojndhehpiihndk/` (DESIGN.md §3).
Never load the extension with a different ID — the shim manifest will
refuse the connection.

## Native messaging manifest

`native-messaging/com.viper.shim.json`:

- `name`: `com.viper.shim` (what the background passes to
  `connectNative`).
- `path`: absolute path to the `viper-cli` binary — Chrome invokes it
  with the extension origin as argv[1], which `viper-cli` dispatches to
  `native-shim`. The deploy ticket installs it; adjust `path` to the
  deployed binary location.
- Install location (deploy ticket): Linux
  `~/.config/google-chrome/NativeMessagingHosts/com.viper.shim.json`
  (chromium: `~/.config/chromium/NativeMessagingHosts/`), macOS
  `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`.

## Develop

```sh
pnpm install        # also runs `wxt prepare`
pnpm test           # vitest: contract tests + crypto + e2e interop
pnpm build          # production MV3 bundle in .output/chrome-mv3
pnpm dev            # watch-mode dev build
```

Load `.output/chrome-mv3` as an unpacked extension; the ID must be the
fixed one above (it is, thanks to the pinned key).

### Tests

- `tests/client.test.ts` — contract tests: first-run create, unlock/lock,
  locked-state metadata, duplicate rejection (against `MockCore`).
- `tests/idle-lock.test.ts` — `chrome.idle` `locked` → core lock.
- `tests/popup-model.test.ts` — UI modes incl. locked-state list.
- `tests/channel.test.ts` — session crypto (roundtrip, replay/reorder,
  tamper).
- `tests/e2e.node.test.ts` — **interop**: TS client over the real
  `viper-cli native-shim` binary against a real `viper-core` (skipped
  unless `../target/debug/{viper-cli,viper-core}` exist; run
  `cargo build --workspace` first).
