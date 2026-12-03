import { browser, type Browser } from 'wxt/browser';
import { defineBackground } from 'wxt/utils/define-background';

import { ViperClient } from '../lib/client';
import { ConfirmWindowManager } from '../lib/confirm-window';
import { trackVaultWrites, type FlagStore } from '../lib/git-buttons';
import { createGroupOpener } from '../lib/group-open';
import { createGroupSync } from '../lib/group-sync';
import { createGroupsStore, type GroupsStorageLike } from '../lib/groups';
import { LauncherManager, LAUNCHER_SOURCE_KEY, type LauncherSource } from '../lib/launcher';
import type { DisplayLike } from '../lib/launcher-size';
import { NativeChannel, type FrameTransport } from '../lib/native';
import {
  createPickedAccountStore,
  relayPickedAccountMessage,
} from '../lib/picked-account';
import { PromptWatcher } from '../lib/prompts';
import { SessionController, wireIdleLock } from '../lib/session-controller';
import {
  buildGroupSequence,
  resolveTargetGroup,
  resolveTargetTab,
  UNGROUPED,
} from '../lib/tabnav';
import type { Request } from '../lib/protocol';

/**
 * Background service worker (MV3): owns the native messaging port to the
 * shim (Chrome spawns `viper-cli native-shim`; the port keeps the worker
 * alive), the pairing handshake + channel crypto (via `NativeChannel`),
 * and the v1 interim auto-lock: `chrome.idle` reporting the system
 * `locked` state → lock the core (spec story 7).
 *
 * 窗口层（vipper 移植）：wui 弹窗由 LauncherManager 收口（Alt+. 书签视图 /
 * Alt+, #groups 视图 toggle；锁定态 autofill 引导 show() 只聚焦不 toggle）；
 * 确认窗由 ConfirmWindowManager 收口。无 browser action popup——入口纯键盘。
 *
 * The wui page never touches the native port; it sends request messages
 * here and gets the core's responses relayed back.
 */

/** Native messaging host name (see native-messaging/com.viper.shim.json). */
const NATIVE_HOST = 'com.viper.shim';

/** storage.local adapter for the extension-tracked git dirty flag (shared
 *  by every surface: wui、content script、confirm、options 的写操作都经
 *  background 中继，所以在这里统一置位）。 */
const gitStore: FlagStore = {
  async get(key: string): Promise<unknown> {
    return (await browser.storage.local.get(key))[key];
  },
  async set(key: string, value: unknown): Promise<void> {
    await browser.storage.local.set({ [key]: value });
  },
};

/** 读取 chrome.runtime.lastError 将其标记为「已检查」。native host 退出
 *  时 Chrome 在两条路径上置位而不读就会记 "Unchecked runtime.lastError:
 *  Native host has exited"：① 向死端口 postMessage；② onDisconnect 事件
 *  本身。断开语义的恢复不在这里（onClose → 在途调用失败 + 重建 controller）。 */
function swallowLastError(): void {
  void (globalThis as { chrome?: { runtime?: { lastError?: unknown } } }).chrome?.runtime
    ?.lastError;
}

/** Frames over a native messaging port: already JSON objects. */
class PortFrameTransport implements FrameTransport {
  constructor(private readonly port: Browser.runtime.Port) {}

  send(frame: unknown): void {
    this.port.postMessage(frame);
    swallowLastError(); // 路径①：向已断开的 native 端口发消息
  }

  onFrame(callback: (frame: unknown) => void): void {
    this.port.onMessage.addListener(callback);
  }

  onClose(callback: () => void): void {
    this.port.onDisconnect.addListener(callback);
  }

  close(): void {
    this.port.disconnect();
  }
}

/** chrome.system.display 不在 webextension-polyfill 类型里（Firefox 无此
 *  API）；结构子集访问，不可用时 LauncherManager 回退默认尺寸。 */
function getDisplays(): Promise<DisplayLike[]> {
  const display = (
    globalThis as unknown as {
      chrome?: { system?: { display?: { getInfo(): Promise<DisplayLike[]> } } };
    }
  ).chrome?.system?.display;
  return display ? display.getInfo() : Promise.resolve([]);
}

export default defineBackground(() => {
  // wui 弹窗管理（vipper background.ts:72-147 移植）：Alt+. / Alt+, toggle、
  // 尺寸按来源显示器 workArea×5/6、来源 tab 记忆（storage.session）。
  const launcher = new LauncherManager({
    windows: {
      getAll: () => browser.windows.getAll({ populate: true }),
      getLastFocused: () => browser.windows.getLastFocused(),
      create: (options) => browser.windows.create(options),
      remove: (windowId) => browser.windows.remove(windowId),
      update: (windowId, info) => browser.windows.update(windowId, info),
    },
    tabs: {
      queryActive: () => browser.tabs.query({ active: true, currentWindow: true }),
      create: (options) => browser.tabs.create(options),
      group: (options) =>
        browser.tabs.group({ ...options, tabIds: options.tabIds as [number, ...number[]] }),
    },
    session: {
      get: async (key) => (await browser.storage.session.get(key))[key],
      set: (key, value) => browser.storage.session.set({ [key]: value }),
      remove: (key) => browser.storage.session.remove(key),
    },
    displays: getDisplays,
    wuiUrl: (view) => browser.runtime.getURL(view === 'groups' ? '/wui.html#groups' : '/wui.html'),
  });

  // ---------- 标签组（spec story 18）：纯扩展本地状态，不经过 core ----------
  // 详情/索引在 storage.local、打开态映射在 storage.session；保险库锁定态
  // 照样可用（不依赖 native 连接）。回流事件与管理页推送都收敛到 groupSync。

  const groups = createGroupsStore({
    local: browser.storage.local as unknown as GroupsStorageLike,
    session: browser.storage.session as unknown as GroupsStorageLike,
  });

  // 分步登录账号记忆只由 background 访问；content script 经消息中继，
  // 无需把包含其他会话状态的 storage.session 开放给所有内容脚本。
  const pickedAccounts = createPickedAccountStore(browser.storage.session);

  const groupSync = createGroupSync({
    groups,
    tabs: {
      query: (queryInfo) => browser.tabs.query(queryInfo),
      create: (props) => browser.tabs.create(props),
      remove: (tabId) => browser.tabs.remove(tabId),
      group: (options) =>
        browser.tabs.group({ groupId: options.groupId, tabIds: options.tabIds }),
      move: (tabIds, moveProperties) => browser.tabs.move(tabIds, moveProperties),
      onUpdated: {
        addListener: (cb) =>
          browser.tabs.onUpdated.addListener((tabId, changeInfo) =>
            cb(tabId, {
              url: changeInfo.url,
              title: changeInfo.title,
              groupId: changeInfo.groupId,
            }),
          ),
      },
      onRemoved: {
        addListener: (cb) =>
          browser.tabs.onRemoved.addListener((tabId, info) =>
            cb(tabId, { isWindowClosing: info.isWindowClosing }),
          ),
      },
      onCreated: { addListener: (cb) => browser.tabs.onCreated.addListener(() => cb()) },
      onMoved: { addListener: (cb) => browser.tabs.onMoved.addListener(() => cb()) },
      onAttached: { addListener: (cb) => browser.tabs.onAttached.addListener(() => cb()) },
      onDetached: { addListener: (cb) => browser.tabs.onDetached.addListener(() => cb()) },
    },
    tabGroups: {
      update: (groupId, props) =>
        browser.tabGroups.update(groupId, {
          title: props.title,
          color: props.color as Browser.tabGroups.Color | undefined,
        }),
      onRemoved: {
        addListener: (cb) => browser.tabGroups.onRemoved.addListener((group) => cb({ id: group.id })),
      },
    },
    // 回流写入后通知 wui 实时刷新（无接收方时忽略）
    notify: (groupId) => {
      void browser.runtime
        .sendMessage({ type: 'vipper:group-synced', groupId })
        .catch(() => {});
    },
  });
  groupSync.setup();

  const groupOpener = createGroupOpener({
    groups,
    tabs: {
      query: (queryInfo) => browser.tabs.query(queryInfo),
      create: (props) => browser.tabs.create(props),
      group: (options) => browser.tabs.group({ tabIds: options.tabIds }),
      update: (tabId, props) => browser.tabs.update(tabId, props),
    },
    windows: {
      get: async (windowId) =>
        (await browser.windows.get(windowId)) as unknown as { id?: number },
      getAll: async (queryInfo) =>
        (await browser.windows.getAll(
          (queryInfo?.windowTypes ? { windowTypes: queryInfo.windowTypes } : {}) as never,
        )) as Array<{ id?: number }>,
      create: async (data) =>
        (await browser.windows.create(data as never)) as unknown as {
          id?: number;
          tabs?: Array<{ id?: number }>;
        },
      remove: (windowId) => browser.windows.remove(windowId),
      update: (windowId, info) => browser.windows.update(windowId, info),
    },
    tabGroups: {
      get: (groupId) => browser.tabGroups.get(groupId),
      update: (groupId, props) =>
        browser.tabGroups.update(groupId, {
          title: props.title,
          color: props.color as Browser.tabGroups.Color | undefined,
          collapsed: props.collapsed,
        }),
      query: (queryInfo) => browser.tabGroups.query(queryInfo),
    },
  });

  let controllerPromise: Promise<SessionController> | null = null;
  // 确认窗管理（vipper §7）：跟踪 windowId→prompt、关窗=拒绝、60s 超时。
  let confirmWindows: ConfirmWindowManager | null = null;

  async function ensureController(): Promise<SessionController> {
    if (!controllerPromise) {
      controllerPromise = (async () => {
        const port = browser.runtime.connectNative(NATIVE_HOST);
        // shim 退出（core 重启/掉线、stdio 关闭）→ 作废 controller，
        // 下一次请求重连（Chrome 会在 connectNative 时重新拉起 shim）。
        port.onDisconnect.addListener(() => {
          swallowLastError(); // 路径②：host 退出触发的 disconnect 事件本身
          controllerPromise = null;
        });
        const raw = await NativeChannel.connect(new PortFrameTransport(port));
        // 成功的 vault 写操作置位 dirty（commit 成功后由 wui 清除；打开
        // wui 时再按 sync-status porcelain 校准）。
        const channel = trackVaultWrites(raw, gitStore);
        const controller = new SessionController(new ViperClient(channel));
        // v1 interim auto-lock — gated to `manual` unlock mode (login
        // mode's lock comes from system signals; see wireIdleLock, §7).
        wireIdleLock(browser.idle, controller);
        confirmWindows = new ConfirmWindowManager({
          client: new ViperClient(channel),
          windows: browser.windows,
          confirmUrl: (query) => browser.runtime.getURL(`/confirm.html${query}`),
        });
        // Shim 自身待批准（`viper-cli pairing approve` 未跑）→ 信息型
        // pair 面板：轮询 list-clients 展示 pending 客户端（例外：无
        // 超时拒绝，配对批准在 CLI 侧）。
        controller.subscribe((state) => {
          if (state === 'pairing-pending') void confirmWindows?.openPair();
        });
        // 🔔 prompt channel (ticket 07): poll the core for exposure
        // prompts; badge the action and surface the confirm window when
        // one arrives (the queued cli fetch waits for the decision).
        const watcher = new PromptWatcher(new ViperClient(channel));
        let knownPromptIds = new Set<string>();
        watcher.subscribe((prompts) => {
          // No browser action in this build (keyboard-first, vipper
          // parity): the badge target does not exist. Prompts still
          // surface through the confirm window below.
          void browser.action?.setBadgeText({ text: prompts.length > 0 ? '🔔' : '' });
          const fresh = prompts.filter((p) => !knownPromptIds.has(p.id));
          knownPromptIds = new Set(prompts.map((p) => p.id));
          for (const prompt of fresh) {
            void confirmWindows?.openAuthz(prompt.id);
          }
        });
        watcher.start();
        return controller;
      })();
      // A dead shim/daemon must not wedge later requests: next call
      // respawns the connection (Chrome respawns the shim).
      controllerPromise.catch(() => {
        controllerPromise = null;
      });
    }
    return controllerPromise;
  }

  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    // wui groups 视图回车：按快照重建 chrome 组（纯本地状态，锁定态可用）。
    // 来源窗口优先 sender.tab，回退 launcher 记住的 Alt+. 来源窗口。
    if (message?.type === 'vipper:open-group' && typeof message.groupId === 'string') {
      void (async () => {
        const { [LAUNCHER_SOURCE_KEY]: source } = (await browser.storage.session.get(
          LAUNCHER_SOURCE_KEY,
        )) as { [LAUNCHER_SOURCE_KEY]?: LauncherSource };
        await groupOpener.open(
          message.groupId as string,
          sender.tab?.windowId ?? source?.windowId,
        );
      })();
      return undefined;
    }
    // wui groups 视图编辑：组打开时实时作用到浏览器标签（M30）。
    if (message?.type === 'vipper:group-push' && typeof message.groupId === 'string') {
      const op = message.op as string;
      if (op === 'add' || op === 'remove' || op === 'reorder' || op === 'update') {
        groupSync.handleGroupPush(
          message.groupId,
          op,
          typeof message.entryId === 'string' ? message.entryId : undefined,
        );
      }
      return undefined;
    }
    // wui 回车打开书签：在来源窗口（来源组）开标签并关掉 wui 弹窗。
    if (message?.type === 'viper:open-url' && typeof message.url === 'string') {
      void launcher.openInSource(message.url, sender.tab?.windowId);
      return undefined;
    }
    // content script 的分步登录账号记忆：background 持有 storage.session，
    // 并按发送方 tab/frame 隔离；异步 sendResponse 与 core-request 同口径。
    const pickedAccountResponse = relayPickedAccountMessage(pickedAccounts, message, {
      tabId: sender.tab?.id,
      frameId: sender.frameId,
    });
    if (pickedAccountResponse) {
      void pickedAccountResponse.then(sendResponse);
      return true;
    }
    // content script：锁定态 autofill 引导 → 打开/聚焦 wui 解锁页（不 toggle）。
    if (message?.type === 'viper:open-launcher') {
      void launcher.show();
      return undefined;
    }
    const request = message?.request as Request | undefined;
    if (message?.type !== 'core-request' || !request?.op) return undefined;
    // 确认窗手动结案：清除 60s 超时兜底，页面随后自行 window.close()
    // 时 onRemoved 不再补拒（vipper §7 关窗=拒绝语义只针对未结案提示）。
    if (request.op === 'resolve-prompt') confirmWindows?.notifyResolved(request.id);
    (async () => {
      const controller = await ensureController();
      switch (request.op) {
        case 'status':
          return controller.refresh();
        case 'create':
          return controller.create(request.master_password);
        case 'unlock':
          return controller.unlock(request.master_password);
        case 'lock':
          return controller.lock();
        case 'list':
          return controller.list();
        // Manual git sync (ADR-0002, ticket 10): the settings page's
        // buttons, relayed to the core as-is.
        case 'git-status':
          return controller.gitStatus();
        case 'git-init':
          return controller.gitInit();
        case 'git-set-remote':
          return controller.gitSetRemote(request.remote);
        case 'git-commit':
          return controller.gitCommit(request.message);
        case 'git-pull':
          return controller.gitPull();
        case 'git-push':
          return controller.gitPush();
        // Password-change step 1 (ADR-0001, ticket 11): state-changing —
        // go through the controller so the popup flips to no-vault.
        case 'destroy-vault':
          return controller.destroyVault();
        default:
          // CRUD / get / exposure ops (ticket 06) and later surfaces
          // (export) pass through; the core owns all policy and rejects
          // anything unsupported.
          return controller.call(request);
      }
    })().then(
      (response) => sendResponse(response),
      (error) =>
        sendResponse({
          result: 'error',
          code: 'internal',
          message: `viper background: ${String(error)}`,
        }),
    );
    return true; // async sendResponse
  });

  // ---------- 命令分派（manifest commands；vipper 移植，键位按用户口径调换了
  //              H/L 与 J/K：Alt+J/K 切组、Alt+H/L 组内切标签，均不环绕） ----------

  browser.commands.onCommand.addListener((command) => void handleCommand(command));

  async function handleCommand(command: string): Promise<void> {
    switch (command) {
      case 'open-launcher':
        return launcher.openBookmarks();
      case 'open-groups':
        return launcher.openGroups();
      case 'autofill':
        return handleAutofill();
      case 'group-prev':
        return switchGroup(-1);
      case 'group-next':
        return switchGroup(1);
      case 'tab-prev':
        return switchTab(-1);
      case 'tab-next':
        return switchTab(1);
    }
  }

  /** Alt+P：当前页面主动填充；topUrl 供同站点登录 iframe 匹配顶层书签 */
  async function handleAutofill(): Promise<void> {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (tab?.id === undefined || !tab.url) return;
    try {
      await browser.tabs.sendMessage(tab.id, {
        type: 'viper:autofill-now',
        topUrl: tab.url,
      });
    } catch {
      // 无 content script（扩展重载前的页面 / chrome:// 等）→ 无事可做
    }
  }

  /** 每组上次活跃标签的 storage.session key（SW 可回收，不依赖内存态） */
  function lastActiveKey(windowId: number, groupId: number | null): string {
    return `lastActive:${windowId}:${groupId ?? 'implicit'}`;
  }

  /** 记忆标签激活事件，供切组时恢复到组内上次活跃标签 */
  browser.tabs.onActivated.addListener(({ tabId, windowId }) => {
    void (async () => {
      try {
        const tab = await browser.tabs.get(tabId); // 激活瞬间标签可能已被关闭
        const gid = tab.groupId === UNGROUPED ? null : tab.groupId;
        await browser.storage.session.set({ [lastActiveKey(windowId, gid)]: tabId });
      } catch {
        // 标签已不存在则放弃本次记忆
      }
    })();
  });

  /** Alt+J/K：按视觉顺序切换到前/后一个组，折叠其他组，不环绕 */
  async function switchGroup(direction: -1 | 1): Promise<void> {
    const [active] = await browser.tabs.query({ active: true, currentWindow: true });
    if (active?.id === undefined || active.windowId === undefined) return;

    const tabs = (await browser.tabs.query({ windowId: active.windowId })).sort(
      (a, b) => a.index - b.index,
    );
    const seq = buildGroupSequence(tabs);
    const target = resolveTargetGroup(seq, active.id, direction);
    if (!target) return;

    // 优先恢复目标组上次活跃的标签；记忆失效（标签已关闭/移出）则取组内首个
    const key = lastActiveKey(active.windowId, target.groupId);
    const remembered = (await browser.storage.session.get(key))[key] as number | undefined;
    const targetTabId =
      remembered && target.tabIds.includes(remembered) ? remembered : target.tabIds[0];
    if (targetTabId === undefined) return;

    await browser.tabs.update(targetTabId, { active: true });

    // 折叠其他真实组、展开目标组；目标是隐式组时折叠所有真实组
    await Promise.all(
      seq
        .filter((g): g is { groupId: number; tabIds: number[] } => g.groupId !== null)
        .map((g) =>
          browser.tabGroups.update(g.groupId, { collapsed: g.groupId !== target.groupId }),
        ),
    );
  }

  /** Alt+H/L：当前组（含隐式组）内左/右切换标签，不跨组、不环绕 */
  async function switchTab(direction: -1 | 1): Promise<void> {
    const [active] = await browser.tabs.query({ active: true, currentWindow: true });
    if (active?.id === undefined || active.windowId === undefined) return;

    const tabs = (await browser.tabs.query({ windowId: active.windowId })).sort(
      (a, b) => a.index - b.index,
    );
    const cur = buildGroupSequence(tabs).find((g) => g.tabIds.includes(active.id!));
    if (!cur) return;

    const targetTabId = resolveTargetTab(cur, active.id, direction);
    if (targetTabId === null) return;
    await browser.tabs.update(targetTabId, { active: true });
  }
});
