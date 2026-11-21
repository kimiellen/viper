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
    permissions: ['nativeMessaging', 'idle'],
    key: DEV_EXTENSION_KEY,
  },
});
