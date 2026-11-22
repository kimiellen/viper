import { defineConfig } from 'wxt';

import { DEV_EXTENSION_KEY } from './dev-key/key';

// See extension/README.md: the fixed dev extension ID comes from the
// pinned MV3 `key` (vipper M40 scheme); the native messaging manifest's
// `allowed_origins` is pinned to the same ID.
export default defineConfig({
  manifest: {
    name: 'viper',
    description:
      'viper password & secrets manager — management UI over viper-core (manual unlock/lock)',
    // tabs/tabGroups/storage: ticket 09 tab group snapshots (spec story
    // 18) — extension-local chrome.storage.local only, works while locked.
    // favicon: results 表首列的站点图标（/_favicon/ API，MV3 需声明）。
    permissions: ['nativeMessaging', 'idle', 'tabs', 'tabGroups', 'storage', 'favicon'],
    key: DEV_EXTENSION_KEY,
  },
});
