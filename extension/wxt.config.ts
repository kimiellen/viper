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
    // system.display: wui 弹窗尺寸按来源显示器 workArea 计算（lib/launcher-size.ts）。
    permissions: ['nativeMessaging', 'idle', 'tabs', 'tabGroups', 'storage', 'favicon', 'system.display'],
    // 入口纯键盘（无 browser action popup）。Chrome 的 suggested_key 上限
    // 4 个：3 个入口命令占槽；tab 管理命令需用户在
    // chrome://extensions/shortcuts 手绑（建议键见各描述）。
    // 键位口径（用户拍板，与 vipper 相反）：Alt+J/K 切标签组、Alt+H/L 组内切标签。
    commands: {
      'open-launcher': {
        suggested_key: { default: 'Alt+Period' },
        description: '打开 wui 书签管理页（再按一次关闭）',
      },
      'open-groups': {
        suggested_key: { default: 'Alt+Comma' },
        description: '打开 wui 标签组视图（再按一次关闭）',
      },
      autofill: {
        suggested_key: { default: 'Alt+P' },
        description: '在当前登录页填充账号密码；锁定则打开 wui 解锁页',
      },
      'group-prev': {
        description: '切换到上一个标签组（不环绕；建议绑定 Alt+J）',
      },
      'group-next': {
        description: '切换到下一个标签组（不环绕；建议绑定 Alt+K）',
      },
      'tab-prev': {
        description: '组内切换到左侧标签（不环绕；建议绑定 Alt+H）',
      },
      'tab-next': {
        description: '组内切换到右侧标签（不环绕；建议绑定 Alt+L）',
      },
    },
    key: DEV_EXTENSION_KEY,
  },
});
