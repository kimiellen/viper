import { browser } from 'wxt/browser';

import '../../lib/ui/base.css';

import { BackupModel, type BackupView, type KeyValueStore } from '../../lib/backup';
import { isError, ViperClient, type BookmarkDraft } from '../../lib/client';
import { genPassword, genUsername } from '../../lib/generator';
import {
  GitButtonsModel,
  type FlagStore,
  type GitButtonsView,
} from '../../lib/git-buttons';
import { entryRef, ManageModel, type ManageMode, type ManageView } from '../../lib/manage-model';
import type {
  ExposureMode,
  ListBookmark,
  ListRecord,
  MatchRule,
  PromptInfo,
  RecordInput,
  RecordTemplate,
  Request,
  Response,
  SocketExposure,
  Tag,
  LinkedInfo,
} from '../../lib/protocol';
import { PromptWatcher } from '../../lib/prompts';
import {
  createGroupsStore,
  GROUP_COLORS,
  GROUP_COLOR_VARS,
  type GroupColor,
  type GroupEntry,
  type GroupIndexEntry,
  type GroupsStorageLike,
  type TabGroupDef,
} from '../../lib/groups';
import { filterBookmarks } from '../../lib/search';
import {
  abbrevFingerprint,
  auditRows,
  countLinkedInfoReferences,
  countTagReferences,
} from '../../lib/settings-model';
import { applyStaticLang } from '../../lib/ui/i18n';
import { groupsKey, resolveEscape, type WuiKeyState } from '../../lib/wui-keys';
import { WuiRouter, type WuiView } from '../../lib/wui-router';
import {
  applyTheme,
  loadPrefs,
  savePrefs,
  watchSystemTheme,
  type Lang,
  type Theme,
  type UiPrefs,
} from '../../lib/ui/prefs';

/**
 * wui 单页（vipper wui 移植皮）：单 HTML 页面按 hash 切两个视图——
 * `#` 书签视图（toolbar + 三块：Settings 手风琴 / results 表 / contents
 * 展示↔编辑）与 `#groups` 标签组视图（chips + 管理面板 + 书签搜索栏；
 * 组是扩展本地状态，保险库锁定态可用）；解锁是页内全屏覆盖层，不参与
 * hash 路由。
 *
 * 窗口形态：由 background 的 LauncherManager 以 type:'popup' 居中浮窗
 * 打开（Alt+. / Alt+, toggle），无 blur 自动关窗；Esc 逐层退出后关窗。
 *
 * 数据层不变：仍是 `ManageModel` + `ViperClient`（经 background 中继到
 * viper-core）。本文件只是 DOM 适配层；所有策略在 core。
 */

const $ = <T extends HTMLElement>(sel: string) => document.querySelector<T>(sel)!;

/** Relays protocol requests to the background's controller. */
class BackgroundChannel {
  async call(request: Request): Promise<Response> {
    return (await browser.runtime.sendMessage({
      type: 'core-request',
      request,
    })) as Response;
  }
}

const gitStore: FlagStore = {
  async get(key: string): Promise<unknown> {
    return (await browser.storage.local.get(key))[key];
  },
  async set(key: string, value: unknown): Promise<void> {
    await browser.storage.local.set({ [key]: value });
  },
};

const client = new ViperClient(new BackgroundChannel());

// ---------- i18n ----------

let lang: Lang = 'zh';

const T = {
  pick: { zh: '＋ 添加', en: '＋ Add' },
  addUrl: { zh: '＋ 添加 URL', en: '＋ Add URL' },
  addRecord: { zh: '＋ 添加记录', en: '＋ Add record' },
  newTag: { zh: '新建标签', en: 'New tag' },
  newLink: { zh: '新建关联信息', en: 'New linked info' },
  cancel: { zh: '取消', en: 'Cancel' },
  save: { zh: '保存', en: 'Save' },
  editBm: { zh: '编辑书签', en: 'Edit Bookmark' },
  newBm: { zh: '新增书签', en: 'New Bookmark' },
  contents: { zh: '详情', en: 'Contents' },
  delTitle: { zh: (title: string) => `删除书签「${title}」？`, en: (title: string) => `Delete bookmark “${title}”?` },
  delBody: {
    zh: '连同其全部记录一起物理删除（无墓碑，ADR-0002），不可恢复。',
    en: 'Physically deletes the bookmark with all its records (no tombstones, ADR-0002). Cannot be undone.',
  },
  delOk: { zh: '删除', en: 'Delete' },
  emptySel: { zh: '← 选择一条书签', en: '← Select a bookmark' },
  empty: { zh: '（空）', en: '(empty)' },
  username: { zh: '用户名', en: 'Username' },
  password: { zh: '密码', en: 'Password' },
  name: { zh: '名称', en: 'Name' },
  content: { zh: '内容', en: 'Content' },
  remarksPh: { zh: '备注（每条书签仅一个）', en: 'Remarks (one per bookmark)' },
  language: { zh: '语言', en: 'Language' },
  colorScheme: { zh: '配色方案', en: 'Color Scheme' },
  wordLen: { zh: '单词长度', en: 'Word length' },
  digitLen: { zh: '数字长度', en: 'Digit length' },
  passLen: { zh: '密码长度', en: 'Password length' },
  passSymbols: { zh: '包含符号', en: 'Include symbols' },
  lockNow: { zh: '立即锁定', en: 'Lock now' },
  git: { zh: 'Git', en: 'Git' },
  gitCommit: { zh: '本地提交', en: 'Commit' },
  gitPull: { zh: '拉取', en: 'Pull' },
  gitPush: { zh: '推送', en: 'Push' },
  socketExpDisabled: { zh: '⛔ 禁止（默认）', en: '⛔ Disabled (default)' },
  socketExpAsk: { zh: '🔔 每次询问', en: '🔔 Ask every time' },
  socketExpAllowed: { zh: '✅ 允许指定客户端', en: '✅ Allow specific clients' },
  exposureClientsPh: { zh: '客户端指纹，逗号分隔', en: 'client fingerprints, comma separated' },
  socketPath: { zh: '条目引用', en: 'entry ref' },
  copyRef: { zh: '复制条目引用（viper-cli get 用）', en: 'Copy entry ref (for viper-cli get)' },
  accountsRoHint: {
    zh: '账号由登录保存拦截创建/更新；此处可手动增删改密码。',
    en: 'Accounts are created/updated by the login save interceptor; you can also manage them here.',
  },
  add: { zh: '添加', en: 'Add' },
  autoArchive: { zh: '自动归档天数（0 = 关闭）', en: 'Auto-archive days (0 = off)' },
  day: { zh: '天', en: 'days' },
  refresh: { zh: '刷新', en: 'Refresh' },
  auditEmpty: { zh: '（暂无审计记录）', en: '(no audit entries)' },
  clientsCliHint: {
    zh: '配对批准在 CLI 侧执行（viper-cli pairing approve）；此处可查看与撤销。',
    en: 'Pairing approval happens CLI-side (viper-cli pairing approve); this list is view/revoke only.',
  },
  delTagTitle: { zh: (name: string) => `删除标签「${name}」？`, en: (name: string) => `Delete tag “${name}”?` },
  delTagBody: {
    zh: () => '该标签未被任何书签引用，删除后不可恢复。',
    en: () => 'This tag is not referenced by any bookmark. Cannot be undone.',
  },
  tagInUse: {
    zh: (n: number) => `被 ${n} 条书签引用，无法删除（先从书签移除该标签）`,
    en: (n: number) => `Referenced by ${n} bookmark(s) — remove it from them first`,
  },
  delLinkTitle: { zh: (name: string) => `删除关联信息「${name}」？`, en: (name: string) => `Delete linked info “${name}”?` },
  delLinkBody: {
    zh: () => '该关联信息未被任何书签引用，删除后不可恢复。',
    en: () => 'This linked info is not referenced by any bookmark. Cannot be undone.',
  },
  linkInUse: {
    zh: (n: number) => `被 ${n} 条书签引用，无法删除（先从书签移除该关联信息）`,
    en: (n: number) => `Referenced by ${n} bookmark(s) — remove it from them first`,
  },
  delAccountTitle: { zh: (u: string) => `删除账号「${u}」？`, en: (u: string) => `Delete account “${u}”?` },
  delAccountBody: {
    zh: '物理删除该账号（无墓碑，ADR-0002），不可恢复。',
    en: 'Physically deletes this account (no tombstones, ADR-0002). Cannot be undone.',
  },
  revokeTitle: { zh: (name: string) => `撤销客户端「${name}」？`, en: (name: string) => `Revoke client “${name}”?` },
  revokeBody: {
    zh: '从配对注册表删除其指纹，立即生效；该客户端将回到待批准状态。',
    en: 'Deletes its fingerprint from the pairing registry, effective immediately; the client returns to pending.',
  },
  revokeOk: { zh: '撤销', en: 'Revoke' },
  approve: { zh: '批准', en: 'Allow' },
  deny: { zh: '拒绝', en: 'Deny' },
  openConfirm: { zh: '弹窗处理', en: 'Open prompt window' },
  promptLead: {
    zh: (n: number) => `${n} 条私密记录读取请求待决定`,
    en: (n: number) => `${n} secret fetch request(s) awaiting your decision`,
  },
  revealFail: { zh: '（锁定或不可读）', en: '(locked or unreadable)' },
  secretKeep: { zh: '（留空保持不变）', en: '(leave empty to keep)' },
  destroyTitle: { zh: '清除本地数据？', en: 'Clear local vault data?' },
  destroyBody: {
    zh: '这是改密码三步曲的第 1 步（ADR-0001：清除 → 新建主密码 → 导入明文备份）。仅在手里有新的明文导出时安全。继续？',
    en: 'Step 1 of a password change (ADR-0001: clear → create → import). Only safe with a fresh plaintext export in hand. Continue?',
  },
  destroyOk: { zh: '清除', en: 'Clear' },
  backupDesc: {
    zh: '导出为明文 JSON（用于本地 git 备份，配合常规页 git 三按钮）。导入 = 全量恢复：清空本地后写入备份内容。',
    en: 'Plaintext JSON export (for local git backup; the git buttons live in General). Import = full restore.',
  },
  lastExport: { zh: '最近明文导出', en: 'Latest plaintext export' },
  exportBtn: { zh: '⇓ 导出明文备份', en: '⇓ Export plaintext backup' },
  importBtn: { zh: '⇪ 导入明文备份', en: '⇪ Import plaintext backup' },
  destroyBtn: { zh: '清除本地数据（改密码）', en: 'Clear local data (password change)' },
  retry: { zh: '重试', en: 'Retry' },
  recheck: { zh: '重新检测', en: 'Re-check' },
  list: { zh: '列表', en: 'List' },
} as const;

type TKey = { [K in keyof typeof T]: (typeof T)[K] extends { zh: string; en: string } ? K : never }[keyof typeof T];
const t = (k: TKey): string => (T[k] as { zh: string; en: string })[lang];

function applyLangAll(): void {
  applyStaticLang(lang);
  if (mainReady) {
    renderFilterPops();
    renderResults();
    renderSettings();
    if (editing) renderEditForm();
    else void renderDetail();
  }
}

// ---------- 主题 ----------

let prefs: UiPrefs;
function setTheme(theme: Theme): void {
  prefs.theme = theme;
  applyTheme(theme);
  void savePrefs({ theme });
  syncSeg('#ov-scheme-seg', theme === 'system' ? 'dark' : theme);
}

function setLang(l: Lang): void {
  lang = l;
  prefs.lang = l;
  applyLangAll();
  void savePrefs({ lang: l });
  syncSeg('#ov-lang-seg', l);
}

function syncSeg(sel: string, value: string): void {
  document.querySelectorAll(`${sel} .seg-btn`).forEach((x) => {
    const elx = x as HTMLElement;
    x.classList.toggle(
      'active',
      elx.dataset.value === value || elx.dataset.scheme === value || elx.dataset.lang === value,
    );
  });
}

// ---------- 通用小件 ----------

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className = '', text = ''): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text) e.textContent = text;
  return e;
}

const fmtTime = (ts: number): string => {
  const d = new Date(ts);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};

const faviconUrl = (pageUrl: string): string =>
  (browser.runtime.getURL as (path: string) => string)(
    `/_favicon/?pageUrl=${encodeURIComponent(pageUrl)}&size=16`,
  );

/** Catppuccin 14 彩色（vipper tag 调色板）；未知颜色回退中性 chip。 */
const TAG_COLORS = [
  'rosewater', 'flamingo', 'pink', 'mauve', 'red', 'maroon', 'peach',
  'yellow', 'green', 'teal', 'sky', 'sapphire', 'blue', 'lavender',
] as const;

function tagChip(tag: { name: string; color?: string }, withRemove?: () => void): HTMLSpanElement {
  const known = tag.color && (TAG_COLORS as readonly string[]).includes(tag.color);
  const chip = el('span', known ? 'tag' : 'tag tag-neutral', tag.name);
  if (known) {
    chip.style.background = `color-mix(in srgb, var(--cat-${tag.color}) 14%, transparent)`;
    chip.style.color = `var(--cat-${tag.color})`;
  }
  if (withRemove) {
    const x = el('button', 'tag-x', '✕');
    x.addEventListener('click', withRemove);
    chip.append(document.createTextNode(' '), x);
  }
  return chip;
}

function linkChip(link: { name: string }, withRemove?: () => void): HTMLSpanElement {
  const chip = el('span', 'tag tag-neutral', link.name);
  if (withRemove) {
    const x = el('button', 'tag-x', '✕');
    x.addEventListener('click', withRemove);
    chip.append(document.createTextNode(' '), x);
  }
  return chip;
}

function ghostBtn(text: string, title: string, onClick: () => void): HTMLButtonElement {
  const btn = el('button', 'btn btn-ghost btn-sm', text);
  btn.title = title;
  btn.addEventListener('click', onClick);
  return btn;
}

function copyBtn(text: string | (() => Promise<string> | string), title = '复制'): HTMLButtonElement {
  const getText = typeof text === 'function' ? text : () => text;
  const btn = el('button', 'btn btn-ghost btn-sm', '⧉');
  btn.title = title;
  btn.addEventListener('click', () =>
    void Promise.resolve(getText())
      .then((text) => navigator.clipboard.writeText(text))
      .then(() => {
        btn.textContent = '✓';
        setTimeout(() => {
          btn.textContent = '⧉';
        }, 800);
      })
      .catch(() => {
        btn.textContent = '✕';
        setTimeout(() => {
          btn.textContent = '⧉';
        }, 800);
      }),
  );
  return btn;
}

// ---------- 状态 ----------

let all: ListBookmark[] = [];
let statusFilter: 'active' | 'archived' = 'active';
let query = '';
const selTags = new Set<string>();
const selLinks = new Set<string>();
let selectedId: string | null = null;
let filtered: ListBookmark[] = [];
let mainReady = false;
let editing: string | null | false = false; // false=展示态；null=新建；否则为条目 id
let prompts: PromptInfo[] = [];
let gitModel: GitButtonsModel | null = null;

/** 全局 tag / linkedInfo 去重视图：从书签元数据聚合；`list` 只解析被
 *  引用的条目，故 Settings 里新建/改名但尚未被引用的条目另由
 *  knownTags/knownLinks 记忆（wire 无全局清单接口——被引用后即由
 *  list 解析覆盖；删除成功时同步移除）。 */
const knownTags = new Map<string, Tag>();
const knownLinks = new Map<string, LinkedInfo>();

function globalTags(): Tag[] {
  const seen = new Map<string, Tag>();
  // 用未过滤缓存：搜索/状态筛选不应让管理列表或删除计数缩水
  for (const b of model.bookmarks()) for (const tag of b.tags) if (!seen.has(tag.id)) seen.set(tag.id, tag);
  for (const [id, tag] of knownTags) if (!seen.has(id)) seen.set(id, tag);
  return [...seen.values()];
}
function globalLinks(): LinkedInfo[] {
  const seen = new Map<string, LinkedInfo>();
  for (const b of model.bookmarks()) for (const l of b.linked_infos) if (!seen.has(l.id)) seen.set(l.id, l);
  for (const [id, link] of knownLinks) if (!seen.has(id)) seen.set(id, link);
  return [...seen.values()];
}

// ---------- 过滤与结果表 ----------

const matchTagLinkFilters = (b: ListBookmark): boolean =>
  [...selTags].every((x) => b.tags.some((tag) => tag.id === x)) &&
  [...selLinks].every((x) => b.linked_infos.some((l) => l.id === x));

function applyFilters(): ListBookmark[] {
  return filterBookmarks(all, query).filter((b) => b.status === statusFilter && matchTagLinkFilters(b));
}

function renderResults(): void {
  const entries = applyFilters();
  filtered = entries;
  const tbody = $('#results-body');
  tbody.innerHTML = '';
  $('#results-empty').hidden = entries.length > 0;

  if (selectedId && !entries.some((e) => e.bookmark_id === selectedId)) selectedId = null;
  if (!selectedId && entries.length > 0) selectedId = entries[0]!.bookmark_id;

  for (const e of entries) {
    const tr = document.createElement('tr');
    if (e.bookmark_id === selectedId) tr.className = 'row-selected';

    const tdFav = document.createElement('td');
    if (e.urls[0]) {
      const img = el('img', 'favicon');
      img.src = faviconUrl(e.urls[0].url);
      img.alt = '';
      tdFav.append(img);
    }
    const tdTitle = document.createElement('td');
    tdTitle.title = e.title;
    tdTitle.append(el('span', 'cell-clip', e.title));

    const tdTags = document.createElement('td');
    const tagsCell = el('span', 'cell-clip chips');
    e.tags.forEach((x) => tagsCell.append(tagChip(x)));
    tdTags.append(tagsCell);
    if (e.tags.length) tdTags.title = e.tags.map((x) => x.name).join(', ');

    const tdLinks = document.createElement('td');
    const linksCell = el('span', 'cell-clip chips');
    e.linked_infos.forEach((x) => linksCell.append(linkChip(x)));
    tdLinks.append(linksCell);
    if (e.linked_infos.length) tdLinks.title = e.linked_infos.map((x) => x.name).join(', ');

    const tdUrls = el('td', 'mono', String(e.urls.length));
    const tdAccounts = el('td', 'mono', String(e.accounts.length));

    tr.append(tdFav, tdTitle, tdTags, tdLinks, tdUrls, tdAccounts);
    tr.addEventListener('click', () => {
      selectedId = e.bookmark_id;
      exitEdit();
      renderResults();
      void renderDetail();
    });
    tbody.append(tr);
  }
}

// ---------- contents 展示态 ----------

function kvRow(key: string, ...values: Node[]): HTMLDivElement {
  const row = el('div', 'kv');
  row.append(el('span', 'k', key), ...values);
  return row;
}

function kvBlock(key: string, box: HTMLElement): HTMLDivElement {
  const wrap = el('div', 'kv-block');
  const head = el('div', 'box-head');
  head.append(el('span', 'k', key));
  wrap.append(head, box);
  return wrap;
}

const currentBookmark = (): ListBookmark | undefined =>
  all.find((b) => b.bookmark_id === selectedId);

/** 记录内容懒加载（unlocked 才能 reveal；锁定态只读元数据，§7.4） */
async function revealRecord(b: ListBookmark, r: ListRecord): Promise<string | null> {
  if (!model.writable()) return null;
  return model.reveal(entryRef(b.bookmark_id, r.name));
}

async function renderDetail(): Promise<void> {
  const view = $('#contents-view');
  view.innerHTML = '';
  const b = currentBookmark();
  if (!b) {
    view.append(el('div', 'empty', t('emptySel')));
    return;
  }
  const writable = model.writable();

  const head = el('div', 'detail-head');
  head.append(el('h3', '', b.title));
  const actions = el('div', 'detail-actions');
  if (writable) {
    actions.append(
      ghostBtn('✎', '编辑', () => void enterEdit(b.bookmark_id)),
      ghostBtn('✕', '删除', () => void removeBookmark(b.bookmark_id)),
    );
    actions.lastElementChild!.setAttribute('style', 'color: var(--danger);');
  }
  head.append(actions);
  view.append(head);

  const tagSpan = el('span');
  b.tags.forEach((x) => tagSpan.append(tagChip(x), ' '));
  view.append(kvRow('tags', tagSpan));
  const linkSpan = el('span');
  b.linked_infos.forEach((x) => linkSpan.append(linkChip(x), ' '));
  view.append(kvRow('linkedInfos', linkSpan));

  const urlBox = el('div', 'box mono');
  b.urls.forEach((u, i) => {
    if (i > 0) urlBox.append(document.createElement('br'));
    urlBox.append(`${u.match} ${u.url}`);
  });
  view.append(kvBlock('urls', urlBox));

  // Accounts：list 只含用户名；密码经 get-accounts 懒取（unlocked only）
  if (b.accounts.length > 0) {
    const accBox = el('div', 'box mono');
    b.accounts.forEach((username, i) => {
      if (i > 0) accBox.append(el('hr'));
      const uRow = el('div', 'copy-row');
      uRow.append(el('span', 'txt', `user: ${username}`), copyBtn(username));
      const pRow = el('div', 'copy-row');
      const pTxt = el('span', 'txt', 'pass: ••••••••');
      pRow.append(pTxt);
      if (writable) {
        pRow.append(
          copyBtn(async () => {
            const res = await client.getAccounts(b.bookmark_id);
            if (res.result !== 'accounts') throw new Error('unavailable');
            const acc = res.accounts.find((a) => a.username === username) ?? res.accounts[0];
            if (!acc) throw new Error('unavailable');
            return acc.password;
          }),
        );
      }
      accBox.append(uRow, pRow);
    });
    view.append(kvBlock('Accounts', accBox));
  }

  // Records：遮蔽展示，⧉ 复制真实值（懒 reveal）；条目引用复制常驻
  if (b.records.length > 0) {
    const recBox = el('div', 'box mono');
    for (const r of b.records) {
      const row = el('div', 'copy-row');
      const masked = r.template === 'note' ? r.name : `${r.name}: ********`;
      row.append(el('span', 'txt', r.template === 'note' ? `${masked}: (note)` : masked));
      if (writable) {
        // 内容复制（ciphertext read；note 也走 get 取回）
        row.append(
          copyBtn(async () => {
            const content = await revealRecord(b, r);
            if (content === null) throw new Error('unavailable');
            return content;
          }, `复制 ${r.name}`),
        );
      }
      // viper 特有：条目引用复制（spec story 16）
      row.append(copyBtn(entryRef(b.bookmark_id, r.name), t('copyRef')));
      recBox.append(row);
      if (r.template === 'ssh-key') {
        if (r.public_key) {
          const pk = el('div', 'copy-row socket-path');
          pk.append(el('span', 'txt', `public: ${r.public_key}`), copyBtn(r.public_key));
          recBox.append(pk);
        }
        if (r.comment) recBox.append(el('div', 'socket-path', `comment: ${r.comment}`));
      }
      // 开启 socket 暴露（🔔/✅）的记录：缩进展示可复制的条目路径
      if (r.template !== 'note' && r.socket_exposure && r.socket_exposure.mode !== 'deny') {
        const ref = entryRef(b.bookmark_id, r.name);
        const badge = r.socket_exposure.mode === 'ask' ? '🔔' : '✅';
        const pathRow = el('div', 'copy-row socket-path');
        const pathText = el('span', 'txt', `${badge} ${t('socketPath')}: ${ref}`);
        pathText.title = `viper-cli get '${ref}'`;
        pathRow.append(pathText, copyBtn(ref, t('copyRef')));
        recBox.append(pathRow);
      }
    }
    view.append(kvBlock('records', recBox));
  }

  if (b.remarks) view.append(kvBlock('remarks', el('div', 'box', b.remarks)));

  const statusTag = el('span', 'tag', b.status);
  if (b.status === 'active') {
    statusTag.style.background = 'var(--success-soft)';
    statusTag.style.color = 'var(--success)';
  } else {
    statusTag.style.background = 'var(--warning-soft)';
    statusTag.style.color = 'var(--warning)';
  }
  view.append(kvRow('status', statusTag));

  // 只读时间：置底
  view.append(
    kvRow('createdAt', el('span', 'mono', fmtTime(b.created_at))),
    kvRow('updatedAt', el('span', 'mono', fmtTime(b.updated_at))),
    kvRow('lastUsedAt', el('span', 'mono', fmtTime(b.last_used_at))),
  );
}

// ---------- contents 编辑态 ----------

interface DraftTag {
  id?: string;
  name: string;
  color?: string;
}
interface DraftLink {
  id?: string;
  name: string;
  value?: string;
}
/** 记录行的编辑草稿；orig 非空 = 已存在记录（按 orig.name 定位 diff） */
interface RecDraft {
  orig: ListRecord | null;
  origContent: string | null; // note 已载入内容 / secret 未载入为 null
  row: HTMLDivElement;
  sub: HTMLDivElement | null;
}
interface Draft {
  id: string | null;
  title: string;
  remarks: string;
  status: 'active' | 'archived';
  tags: DraftTag[];
  links: DraftLink[];
  accounts: string[];
  records: ListRecord[];
  recordRows: RecDraft[];
  createdAt: number;
  updatedAt: number;
  lastUsedAt: number;
}

let draft: Draft | null = null;

async function enterEdit(id: string | null): Promise<void> {
  const b = id ? all.find((x) => x.bookmark_id === id) : undefined;
  if (id && !b) return;
  editing = id;
  draft = {
    id: b?.bookmark_id ?? null,
    title: b?.title ?? '',
    remarks: b?.remarks ?? '',
    status: b?.status ?? statusFilter,
    tags: (b?.tags ?? []).map((x) => ({ id: x.id, name: x.name, color: x.color })),
    links: (b?.linked_infos ?? []).map((x) => ({ id: x.id, name: x.name, value: x.value })),
    accounts: b?.accounts ?? [],
    records: b?.records ?? [],
    recordRows: [],
    createdAt: b?.created_at ?? 0,
    updatedAt: b?.updated_at ?? 0,
    lastUsedAt: b?.last_used_at ?? 0,
  };
  $('#contents-view').hidden = true;
  $('#contents-edit').hidden = false;
  const head = $('#contents-head');
  head.dataset.zh = id ? '编辑书签' : '新增书签';
  head.dataset.en = id ? 'Edit Bookmark' : 'New Bookmark';
  head.textContent = id ? t('editBm') : t('newBm');
  renderEditForm();
  // note 内容懒载入（unlocked only）：载入后回填对应输入框
  if (b && model.writable()) {
    for (const r of b.records) {
      if (r.template !== 'note') continue;
      void model.reveal(entryRef(b.bookmark_id, r.name)).then((content) => {
        if (!draft || content === null) return;
        const row = draft.recordRows.find((x) => x.orig?.name === r.name);
        if (!row) return;
        row.origContent = content;
        const input = row.row.querySelector<HTMLInputElement>('.rec-content');
        if (input) input.value = content;
      });
    }
  }
}

function exitEdit(): void {
  if (editing === false) return;
  editing = false;
  draft = null;
  $('#contents-edit').hidden = true;
  $('#contents-view').hidden = false;
  const head = $('#contents-head');
  head.dataset.zh = '详情';
  head.dataset.en = 'Contents';
  head.textContent = t('contents');
}

function editRowDelete(btn: HTMLButtonElement): void {
  btn.addEventListener('click', () => btn.closest('.frow')?.remove());
}

function pwEye(btn: HTMLButtonElement): void {
  btn.addEventListener('click', () => {
    const input = btn.parentElement!.querySelector('input')!;
    input.type = input.type === 'password' ? 'text' : 'password';
  });
}

function pwGen(btn: HTMLButtonElement): void {
  btn.addEventListener('click', () => {
    const input = btn.parentElement!.querySelector('input')!;
    input.type = 'text';
    input.value = genPassword(prefs.genPassLen, prefs.genPassSymbols);
  });
}

/** 颜色下拉选项：圆形色块 + 名称（base-select 支持 option 内任意内容） */
function colorOption(c: string, selected: boolean): HTMLOptionElement {
  const opt = new Option(c, c, false, selected);
  const sw = el('span', 'swatch');
  sw.style.background = `var(--cat-${c})`;
  opt.prepend(sw);
  return opt;
}

/** Catppuccin 14 色选色器：一排可点色块（选中加描边）。
 *  原生 <select> 无法显示色块（option 子节点不渲染），故设置页用此控件。 */
function colorPicker(initial: string, id?: string): { wrap: HTMLDivElement; value: () => string } {
  let picked = (TAG_COLORS as readonly string[]).includes(initial) ? initial : 'mauve';
  const wrap = el('div', 'palette');
  if (id) wrap.id = id;
  const btns: HTMLButtonElement[] = [];
  const sync = (): void => {
    for (const b of btns) b.classList.toggle('active', b.dataset.color === picked);
  };
  for (const c of TAG_COLORS) {
    const b = el('button', 'swatch swatch-btn') as HTMLButtonElement;
    b.type = 'button';
    b.dataset.color = c;
    b.title = c;
    b.style.background = `var(--cat-${c})`;
    b.addEventListener('click', () => {
      picked = c;
      sync();
    });
    btns.push(b);
    wrap.append(b);
  }
  sync();
  return { wrap, value: () => picked };
}

function renderEditForm(): void {
  const d = draft!;
  const box = $('#contents-edit');
  box.innerHTML = '';
  d.recordRows = [];

  // title
  const titleInput = el('input', 'input') as HTMLInputElement;
  titleInput.id = 'edit-title';
  titleInput.value = d.title;
  titleInput.placeholder = lang === 'zh' ? '书签名' : 'Bookmark title';
  box.append(kvBlock('title', titleInput));

  // tags：已选 chips（✕ 移除）+ 下拉添加既有 + 新建行
  const tagWrap = el('div', 'chip-row');
  const renderTagChips = (): void => {
    tagWrap.innerHTML = '';
    d.tags.forEach((tag, i) => {
      tagWrap.append(
        tagChip(tag, () => {
          d.tags.splice(i, 1);
          renderTagChips();
        }),
      );
    });
    const det = document.createElement('details');
    det.className = 'msel';
    const sum = document.createElement('summary');
    sum.textContent = t('pick');
    const pop = el('div', 'msel-pop');
    for (const g of globalTags()) {
      if (d.tags.some((x) => x.id === g.id)) continue;
      const label = document.createElement('label');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.addEventListener('change', () => {
        if (cb.checked) d.tags.push({ id: g.id, name: g.name, color: g.color });
        det.removeAttribute('open');
        renderTagChips();
      });
      label.append(cb, tagChip(g));
      pop.append(label);
    }
    det.append(sum, pop);
    tagWrap.append(det);
  };
  renderTagChips();
  const tagBox = el('div');
  tagBox.append(tagWrap);
  // 新建标签行（viper 通过 bookmark 草稿 upsert 全局 tag）
  const newTagRow = el('div', 'frow edit-add');
  const ntName = el('input', 'input grow') as HTMLInputElement;
  ntName.placeholder = t('newTag');
  const ntColor = el('select', 'select fixed-sm') as HTMLSelectElement;
  for (const c of TAG_COLORS) ntColor.append(colorOption(c, c === 'mauve'));
  const ntAdd = el('button', 'btn btn-ghost btn-sm', '＋') as HTMLButtonElement;
  ntAdd.addEventListener('click', () => {
    const name = ntName.value.trim();
    if (!name) return;
    d.tags.push({ name, color: ntColor.value });
    ntName.value = '';
    renderTagChips();
  });
  newTagRow.append(ntName, ntColor, ntAdd);
  tagBox.append(newTagRow);
  box.append(kvBlock('tags', tagBox));

  // linkedInfos：chips + 下拉 + 新建行（name + value）
  const linkWrap = el('div', 'chip-row');
  const renderLinkChips = (): void => {
    linkWrap.innerHTML = '';
    d.links.forEach((link, i) => {
      linkWrap.append(
        linkChip(link, () => {
          d.links.splice(i, 1);
          renderLinkChips();
        }),
      );
    });
    const det = document.createElement('details');
    det.className = 'msel';
    const sum = document.createElement('summary');
    sum.textContent = t('pick');
    const pop = el('div', 'msel-pop');
    for (const g of globalLinks()) {
      if (d.links.some((x) => x.id === g.id)) continue;
      const label = document.createElement('label');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.addEventListener('change', () => {
        if (cb.checked) d.links.push({ id: g.id, name: g.name, value: g.value });
        det.removeAttribute('open');
        renderLinkChips();
      });
      label.append(cb, document.createTextNode(g.name));
      pop.append(label);
    }
    det.append(sum, pop);
    linkWrap.append(det);
  };
  renderLinkChips();
  const linkBox = el('div');
  linkBox.append(linkWrap);
  const newLinkRow = el('div', 'frow edit-add');
  const nlName = el('input', 'input fixed-sm') as HTMLInputElement;
  nlName.placeholder = t('name');
  const nlValue = el('input', 'input grow') as HTMLInputElement;
  nlValue.placeholder = t('content');
  const nlAdd = el('button', 'btn btn-ghost btn-sm', '＋') as HTMLButtonElement;
  nlAdd.addEventListener('click', () => {
    const name = nlName.value.trim();
    if (!name) return;
    d.links.push({ name, value: nlValue.value.trim() });
    nlName.value = '';
    nlValue.value = '';
    renderLinkChips();
  });
  newLinkRow.append(nlName, nlValue, nlAdd);
  linkBox.append(newLinkRow);
  box.append(kvBlock('linkedInfos', linkBox));

  // urls（match 只在编辑态可选）
  const urlBox = el('div');
  const addUrlRow = (u: { url: string; match: string }, first = false): void => {
    const row = el('div', 'frow');
    const input = el('input', 'input mono grow') as HTMLInputElement;
    input.value = u.url;
    input.placeholder = 'https://…';
    const sel = el('select', 'select mono') as HTMLSelectElement;
    for (const m of ['host', 'exact', 'prefix']) sel.append(new Option(m, m, false, m === u.match));
    const tail = el('span', 'tail');
    tail.append(sel);
    if (!first) {
      const del = ghostBtn('✕', '删除', () => {});
      del.style.color = 'var(--danger)';
      editRowDelete(del);
      tail.append(del);
    }
    row.append(input, tail);
    urlBox.append(row);
  };
  const bookmark = d.id ? all.find((x) => x.bookmark_id === d.id) : undefined;
  const draftUrls = bookmark?.urls ?? [];
  if (draftUrls.length === 0) addUrlRow({ url: '', match: 'host' }, true);
  else draftUrls.forEach((u, i) => addUrlRow(u, i === 0));
  const addUrl = el('button', 'btn btn-ghost btn-sm', t('addUrl')) as HTMLButtonElement;
  addUrl.addEventListener('click', () => addUrlRow({ url: '', match: 'host' }));
  const urlAddWrap = el('div', 'edit-add');
  urlAddWrap.append(addUrl);
  urlBox.append(urlAddWrap);
  box.append(kvBlock('urls', urlBox));

  // accounts：wave-1 账号 ops —— 用户名是句柄；密码懒 reveal/复制保持
  // （get-accounts 按需取回），改密/删除/新建即写即生效（op 后整体刷新
  // 并重入编辑态）。
  if (d.id) {
    const bookmarkId = d.id;
    /** 账号写成功后的刷新：重拉 list，重入编辑态展示最新账号。 */
    const afterAccountWrite = async (pending: Promise<Response>): Promise<void> => {
      const res = await pending;
      if (isError(res)) {
        $('#error').textContent = res.message;
        return;
      }
      $('#error').textContent = '';
      await model.init();
      await enterEdit(bookmarkId);
    };
    const revealAccount = async (username: string): Promise<string> => {
      const res = await client.getAccounts(bookmarkId);
      if (res.result !== 'accounts') throw new Error('unavailable');
      const acc = res.accounts.find((a) => a.username === username);
      if (!acc) throw new Error('unavailable');
      return acc.password;
    };
    const accBox = el('div', 'box mono');
    if (d.accounts.length === 0) accBox.append(el('div', 'none', t('empty')));
    for (const username of d.accounts) {
      const uRow = el('div', 'copy-row');
      uRow.append(el('span', 'txt', `user: ${username}`), copyBtn(username));
      const pRow = el('div', 'copy-row');
      pRow.append(el('span', 'txt', 'pass: ••••••••'), copyBtn(() => revealAccount(username)));
      const edit = ghostBtn('✎', '修改密码', () => {
        // 行内改密：密码框（👁/⟳）+ ✓ → update-account（留空 = 不改）
        pRow.innerHTML = '';
        const grp = el('div', 'pw-group');
        const input = el('input', 'input mono') as HTMLInputElement;
        input.type = 'password';
        input.placeholder = t('password');
        grp.append(input);
        const eye = ghostBtn('👁', '显示/隐藏', () => {});
        pwEye(eye);
        const gen = ghostBtn('⟳', '生成', () => {});
        pwGen(gen);
        grp.append(eye, gen);
        const ok = ghostBtn('✓', t('save'), () => {
          const pw = input.value;
          if (!pw) return;
          void afterAccountWrite(client.updateAccount(bookmarkId, username, pw));
        });
        pRow.append(grp, ok);
        input.focus();
      });
      const del = ghostBtn('✕', '删除账号', () => {
        void (async () => {
          const ok = await confirmDialog({
            title: T.delAccountTitle[lang](username),
            body: T.delAccountBody[lang],
            okLabel: t('delOk'),
          });
          if (!ok) return;
          await afterAccountWrite(client.deleteAccount(bookmarkId, username));
        })();
      });
      del.style.color = 'var(--danger)';
      pRow.append(edit, del);
      accBox.append(uRow, pRow);
    }
    // 新建账号行：用户名 + 密码（👁/⟳）+ ＋ → create-account
    const addRow = el('div', 'frow edit-add');
    const nu = el('input', 'input fixed-sm') as HTMLInputElement;
    nu.id = 'add-acc-user';
    nu.placeholder = t('username');
    const grp = el('div', 'pw-group');
    const np = el('input', 'input mono grow') as HTMLInputElement;
    np.id = 'add-acc-pass';
    np.type = 'password';
    np.placeholder = t('password');
    grp.append(np);
    const eye = ghostBtn('👁', '显示/隐藏', () => {});
    pwEye(eye);
    const gen = ghostBtn('⟳', '生成', () => {});
    pwGen(gen);
    grp.append(eye, gen);
    const add = el('button', 'btn btn-ghost btn-sm', '＋') as HTMLButtonElement;
    add.id = 'add-acc-btn';
    add.addEventListener('click', () => {
      const username = nu.value.trim();
      const pw = np.value;
      if (!username || !pw) return;
      void afterAccountWrite(client.createAccount(bookmarkId, username, pw));
    });
    addRow.append(nu, grp, add);
    const accWrap = el('div');
    accWrap.append(accBox, addRow, el('div', 'none', t('accountsRoHint')));
    box.append(kvBlock('Accounts', accWrap));
  }

  // records（note/secret/ssh-key + socket 暴露策略子行）
  const recBox = el('div');
  const addRecRow = (orig: ListRecord | null): void => {
    const template: RecordTemplate = orig?.template ?? 'note';
    const row = el('div', 'frow');
    const tpl = el('select', 'select fixed-sm') as HTMLSelectElement;
    for (const m of ['note', 'secret', 'ssh-key'] as const) {
      tpl.append(new Option(m, m, false, m === template));
    }
    const name = el('input', 'input fixed-sm') as HTMLInputElement;
    name.value = orig?.name ?? '';
    name.placeholder = t('name');
    const grp = el('div', 'pw-group');
    const content = el('input', 'input mono rec-content') as HTMLInputElement;
    content.type = template === 'note' ? 'text' : 'password';
    content.value = '';
    content.placeholder = orig && template !== 'note' ? t('secretKeep') : t('content');
    grp.append(content);
    const eye = ghostBtn('👁', '显示/隐藏', () => {});
    pwEye(eye);
    const gen = ghostBtn('⟳', '生成', () => {});
    pwGen(gen);
    const del = ghostBtn('✕', '删除', () => {});
    del.style.color = 'var(--danger)';
    grp.append(eye, gen, del);
    row.append(tpl, name, grp);
    recBox.append(row);

    // ssh-key 附加字段（public key / comment）
    const sshSub = el('div', 'frow-sub');
    const pk = el('input', 'input mono') as HTMLInputElement;
    pk.placeholder = 'public key';
    pk.value = orig?.public_key ?? '';
    const comment = el('input', 'input mono') as HTMLInputElement;
    comment.placeholder = 'comment';
    comment.value = orig?.comment ?? '';
    sshSub.append(pk, comment);
    sshSub.hidden = template !== 'ssh-key';
    recBox.append(sshSub);

    // socket 暴露策略子行（secret/ssh-key；⛔/🔔/✅ + 指纹白名单）
    const exposure = orig?.socket_exposure;
    const sub = el('div', 'frow-sub');
    sub.hidden = template === 'note';
    sub.append(el('label', '', 'socket'));
    const expSel = el('select', 'select exposure-sel') as HTMLSelectElement;
    const mode = exposure?.mode ?? 'deny';
    expSel.append(
      new Option(t('socketExpDisabled'), 'deny', false, mode === 'deny'),
      new Option(t('socketExpAsk'), 'ask', false, mode === 'ask'),
      new Option(t('socketExpAllowed'), 'allow', false, mode === 'allow'),
    );
    sub.append(expSel);
    const clients = el('input', 'input mono exposure-clients') as HTMLInputElement;
    clients.placeholder = t('exposureClientsPh');
    clients.value = (exposure?.clients ?? []).join(', ');
    clients.hidden = mode !== 'allow';
    expSel.addEventListener('change', () => {
      clients.hidden = expSel.value !== 'allow';
    });
    sub.append(clients);
    recBox.append(sub);

    const recDraft: RecDraft = { orig, origContent: null, row, sub };
    d.recordRows.push(recDraft);
    del.addEventListener('click', () => {
      row.remove();
      sub.remove();
      sshSub.remove();
      d.recordRows.splice(d.recordRows.indexOf(recDraft), 1);
    });
    tpl.addEventListener('change', () => {
      content.type = tpl.value === 'note' ? 'text' : 'password';
      sub.hidden = tpl.value === 'note';
      sshSub.hidden = tpl.value !== 'ssh-key';
    });
  };
  d.records.forEach((r) => addRecRow(r));
  const addRec = el('button', 'btn btn-ghost btn-sm', t('addRecord')) as HTMLButtonElement;
  addRec.addEventListener('click', () => addRecRow(null));
  const recAddWrap = el('div', 'edit-add');
  recAddWrap.append(addRec);
  recBox.append(recAddWrap);
  box.append(kvBlock('records', recBox));

  // remarks
  const remarks = el('textarea', 'textarea') as HTMLTextAreaElement;
  remarks.id = 'edit-remarks';
  remarks.value = d.remarks;
  remarks.placeholder = t('remarksPh');
  box.append(kvBlock('remarks', remarks));

  // status
  const statusSeg = el('span', 'seg');
  statusSeg.id = 'edit-status-seg';
  for (const s of ['active', 'archived'] as const) {
    const b = el('button', `seg-btn${d.status === s ? ' active' : ''}`, s);
    b.dataset.status = s;
    b.addEventListener('click', () => {
      statusSeg.querySelectorAll('.seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    });
    statusSeg.append(b);
  }
  box.append(kvRow('status', statusSeg));

  // 只读时间：置底（新建时无）
  if (d.id) {
    box.append(
      kvRow('createdAt', el('span', 'mono', fmtTime(d.createdAt))),
      kvRow('updatedAt', el('span', 'mono', fmtTime(d.updatedAt))),
      kvRow('lastUsedAt', el('span', 'mono', fmtTime(d.lastUsedAt))),
    );
  }

  // 操作
  const actions = el('div', 'edit-actions');
  const cancelBtn = el('button', 'btn btn-ghost btn-sm', t('cancel')) as HTMLButtonElement;
  cancelBtn.id = 'edit-cancel';
  cancelBtn.addEventListener('click', () => {
    exitEdit();
    void renderDetail();
  });
  const saveBtn = el('button', 'btn btn-primary btn-sm', t('save')) as HTMLButtonElement;
  saveBtn.id = 'edit-save';
  saveBtn.addEventListener('click', () => void saveEdit());
  actions.append(cancelBtn, saveBtn);
  box.append(actions);
  const err = el('div', 'err-text');
  err.id = 'edit-err';
  err.hidden = true;
  box.append(err);
}

function collectExposure(row: RecDraft): SocketExposure | undefined {
  if (!row.sub || row.sub.hidden) return undefined;
  const mode = (row.sub.querySelector('.exposure-sel') as HTMLSelectElement).value as ExposureMode;
  if (mode === 'deny') return { mode: 'deny' };
  if (mode === 'ask') return { mode: 'ask' };
  const clients = (row.sub.querySelector('.exposure-clients') as HTMLInputElement).value
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s !== '');
  return { mode: 'allow', clients };
}

async function saveEdit(): Promise<void> {
  const d = draft!;
  const err = $('#edit-err');
  const fail = (message: string): void => {
    err.textContent = message;
    err.hidden = false;
  };
  const title = ($('#edit-title') as HTMLInputElement).value.trim();
  if (!title) {
    ($('#edit-title') as HTMLInputElement).focus();
    return;
  }
  const box = $('#contents-edit');
  const kvBlocks = box.querySelectorAll(':scope > .kv-block');
  // 顺序固定：title(0) tags(1) linkedInfos(2) urls(3) [accounts(4)] records(4|5) remarks(5|6)
  const urlsIndex = 3;
  const urlRows = kvBlocks[urlsIndex]!.querySelectorAll('.frow');
  const urls = [...urlRows]
    .map((row) => {
      const input = row.querySelector('input')!;
      const sel = row.querySelector('select')!;
      return { url: input.value.trim(), match: sel.value as MatchRule };
    })
    .filter((u) => u.url !== '');
  if (urls.length === 0) urls.push({ url: 'about:blank', match: 'host' });

  const status = (box.querySelector('#edit-status-seg .seg-btn.active') as HTMLElement).dataset
    .status as 'active' | 'archived';
  const remarks = ($('#edit-remarks') as HTMLTextAreaElement).value;

  const bookmarkDraft: BookmarkDraft = {
    title,
    remarks,
    tags: d.tags.map((x) => ({ ...(x.id ? { id: x.id } : {}), name: x.name, color: x.color ?? '' })),
    linkedInfos: d.links.map((x) => ({
      ...(x.id ? { id: x.id } : {}),
      name: x.name,
      value: x.value ?? '',
    })),
    urls,
  };

  // 1) 书签级字段
  let bookmarkId = d.id;
  if (bookmarkId) {
    if (!(await model.updateBookmark(bookmarkId, bookmarkDraft))) {
      fail($('#error').textContent || 'update failed');
      return;
    }
  } else {
    if (!(await model.createBookmark(bookmarkDraft))) {
      fail($('#error').textContent || 'create failed');
      return;
    }
    bookmarkId = all.find((b) => b.title === title)?.bookmark_id ?? null;
    if (!bookmarkId) {
      fail('create failed');
      return;
    }
  }

  // 2) records diff（创建/更新/删除 + 暴露策略）
  for (const row of d.recordRows) {
    if (!row.row.isConnected) continue;
    const template = row.row.querySelector('select')!.value as RecordTemplate;
    const name = (row.row.querySelector('.fixed-sm.input') as HTMLInputElement).value.trim();
    const content = (row.row.querySelector('.rec-content') as HTMLInputElement).value;
    const sshSub = row.row.nextElementSibling?.classList.contains('frow-sub')
      ? (row.row.nextElementSibling as HTMLElement)
      : null;
    const publicKey =
      template === 'ssh-key'
        ? ((sshSub?.querySelectorAll('input')[0] as HTMLInputElement | undefined)?.value ?? '')
        : '';
    const comment =
      template === 'ssh-key'
        ? ((sshSub?.querySelectorAll('input')[1] as HTMLInputElement | undefined)?.value ?? '')
        : '';
    const exposure = collectExposure(row);
    if (!name) continue; // 无名行视为未填写
    const buildInput = async (): Promise<RecordInput | null> => {
      if (template === 'note') return { template, name, content };
      let secret = content;
      if (secret === '' && row.orig) {
        // 改名/改策略但内容留空 = 保持原值（reveal 回原内容再提交）
        const kept = await model.reveal(entryRef(bookmarkId!, row.orig.name));
        if (kept === null) return null;
        secret = kept;
      }
      if (secret === '') return null;
      if (template === 'secret') {
        return { template, name, content: secret, ...(exposure ? { socket_exposure: exposure } : {}) };
      }
      return {
        template: 'ssh-key',
        name,
        private_key: secret,
        public_key: publicKey,
        comment,
        ...(exposure ? { socket_exposure: exposure } : {}),
      };
    };

    if (!row.orig) {
      // 新建记录：ciphertext 模板必须有内容
      if (template !== 'note' && content === '') {
        fail(`${name}: ${t('content')} ?`);
        return;
      }
      const input = await buildInput();
      if (!input || !(await model.createRecord(bookmarkId, input))) {
        fail(`${name}: create failed`);
        return;
      }
      continue;
    }
    // 既有记录：变更判定（内容留空 = 不变；note 与载入值比对）
    const contentChanged =
      template === 'note' ? row.origContent !== null && content !== row.origContent : content !== '';
    const templateChanged = template !== row.orig.template;
    const nameChanged = name !== row.orig.name;
    if (nameChanged || contentChanged || templateChanged) {
      const input = await buildInput();
      if (!input || !(await model.updateRecord(bookmarkId, row.orig.name, input))) {
        fail(`${name}: update failed`);
        return;
      }
    } else if (row.orig.template !== 'note') {
      // 仅暴露策略变化
      const before = row.orig.socket_exposure ?? { mode: 'deny' as const };
      const after = exposure ?? { mode: 'deny' as const };
      const sameMode = before.mode === after.mode;
      const sameClients =
        JSON.stringify([...(before.clients ?? [])].sort()) ===
        JSON.stringify([...(after.clients ?? [])].sort());
      if (!sameMode || !sameClients) {
        if (!(await model.setExposure(bookmarkId, name, after))) {
          fail(`${name}: set-exposure failed`);
          return;
        }
      }
    }
  }
  // 删除：原记录已无对应行
  for (const orig of d.records) {
    if (!d.recordRows.some((r) => r.orig?.name === orig.name && r.row.isConnected)) {
      if (!(await model.deleteRecord(bookmarkId, orig.name))) {
        fail(`${orig.name}: delete failed`);
        return;
      }
    }
  }

  // 3) status 变更（update-bookmark 不携带 status）
  if (status !== d.status) {
    if (!(await model.archiveBookmark(bookmarkId, status === 'archived'))) {
      fail('set-status failed');
      return;
    }
  }

  err.hidden = true;
  statusFilter = status;
  document.querySelectorAll('#status-seg .seg-btn').forEach((x) =>
    x.classList.toggle('active', (x as HTMLElement).dataset.status === status),
  );
  selectedId = bookmarkId;
  exitEdit();
  renderResults();
  void renderDetail();
}

async function removeBookmark(id: string): Promise<void> {
  const b = all.find((x) => x.bookmark_id === id);
  const ok = await confirmDialog({
    title: T.delTitle[lang](b?.title ?? ''),
    body: T.delBody[lang],
    okLabel: T.delOk[lang],
  });
  if (!ok) return;
  await model.deleteBookmark(id);
  if (selectedId === id) selectedId = null;
  renderResults();
  void renderDetail();
}

// ---------- Settings ----------

function setRow(label: string, ctrl: HTMLElement): HTMLDivElement {
  const row = el('div', 'inline-field');
  row.append(el('label', '', label), ctrl);
  return row;
}

function divider(): HTMLDivElement {
  return el('div', 'divider-strong');
}

function segOf(options: string[], current: string, onPick: (v: string) => void, id?: string): HTMLDivElement {
  const seg = el('div', 'seg');
  if (id) seg.id = id;
  for (const o of options) {
    const b = el('button', `seg-btn${o === current ? ' active' : ''}`, o);
    b.dataset.value = o;
    b.addEventListener('click', () => {
      seg.querySelectorAll('.seg-btn').forEach((x) => x.classList.toggle('active', x === b));
      onPick(o);
    });
    seg.append(b);
  }
  return seg;
}

function numSetting(label: string, value: number, onSave: (v: number) => void, id: string, unit = ''): HTMLDivElement {
  const row = el('div', 'inline-field');
  const ctrl = el('div', 'inline-ctrl');
  const input = el('input', 'input') as HTMLInputElement;
  input.type = 'number';
  input.min = '0';
  input.value = String(value);
  input.id = id;
  const save = ghostBtn('✓', '保存修改', () => {
    const v = Math.max(0, Math.floor(Number(input.value) || 0));
    input.value = String(v);
    onSave(v);
  });
  ctrl.append(input);
  if (unit) ctrl.append(document.createTextNode(unit));
  ctrl.append(save);
  row.append(el('label', '', label), ctrl);
  return row;
}

/** 打开提交信息确认窗；确认窗经 `viper:git-commit` 消息回传 message。 */
function openGitCommitWindow(): void {
  void browser.windows.create({
    url: browser.runtime.getURL('/confirm.html?kind=git-commit'),
    type: 'popup',
    width: 480,
    height: 340,
    focused: true,
  });
}

/** 首次 open：校准 dirty + 唯一一次静默 fetch。 */
function openGitOnStartup(): void {
  const model = gitModel;
  if (model) void model.open();
}

// 提交确认窗回传：空 message 由 GitButtonsModel 套默认 snapshot 消息。
browser.runtime.onMessage.addListener((message) => {
  if (message?.type === 'viper:git-commit' && typeof message.message === 'string') {
    void gitModel?.commit(message.message);
  }
  return undefined;
});

function renderSettings(): void {
  // ---- general ----
  const g = $('#settings-general');
  g.innerHTML = '';

  g.append(
    setRow(
      t('language'),
      segOf(['简体中文', 'english'], lang === 'zh' ? '简体中文' : 'english', (v) => {
        setLang(v === 'english' ? 'en' : 'zh');
      }, 'lang-seg'),
    ),
  );

  g.append(divider());

  g.append(
    setRow(
      t('colorScheme'),
      segOf(['dark', 'light', 'system'], prefs.theme, (v) => {
        setTheme(v as Theme);
      }, 'scheme-seg'),
    ),
  );

  g.append(divider());

  // ---- git 三按钮（ADR-0002 修正：仅 commit/push/pull，别无其他 git 设置） ----
  const gitRow = el('div', 'inline-field');
  const gitCtrl = el('div', 'inline-ctrl');
  const mkGitBtn = (label: string, onClick: () => void): HTMLButtonElement => {
    const b = el('button', 'btn btn-ghost btn-sm git-btn grey', label) as HTMLButtonElement;
    b.addEventListener('click', onClick);
    return b;
  };
  const commitBtn = mkGitBtn(t('gitCommit'), () => gitModel?.requestCommit());
  const pullBtn = mkGitBtn(t('gitPull'), () => void gitModel?.pull());
  const pushBtn = mkGitBtn(t('gitPush'), () => void gitModel?.push());
  gitCtrl.append(commitBtn, pullBtn, pushBtn);
  gitRow.append(el('label', '', t('git')), gitCtrl);
  const gitStatus = el('pre', 'git-status') as HTMLPreElement;
  gitStatus.hidden = true;
  g.append(gitRow, gitStatus);
  g.append(divider());

  const paintGit = (b: HTMLButtonElement, color: string): void => {
    b.classList.remove('grey', 'mauve', 'red');
    b.classList.add(color);
    b.disabled = color === 'grey';
  };
  const gitView: GitButtonsView = {
    setButtonStates: (states) => {
      paintGit(commitBtn, states.commit);
      paintGit(pushBtn, states.push);
      paintGit(pullBtn, states.pull);
    },
    setOutput: (text) => {
      gitStatus.textContent = text;
      gitStatus.hidden = text === '';
    },
  };
  if (gitModel) gitModel.setView(gitView);
  else gitModel = new GitButtonsModel(client, gitStore, gitView, openGitCommitWindow);

  // 用户名生成器
  const userOut = el('input', 'input mono') as HTMLInputElement;
  userOut.id = 'gen-user-out';
  userOut.readOnly = true;
  const genUserRow = el('div', 'gen-row');
  genUserRow.append(
    userOut,
    ghostBtn('⟳', '生成', () => {
      userOut.value = genUsername(prefs.genWordLen, prefs.genDigitLen);
    }),
    copyBtn(() => userOut.value),
  );
  g.append(genUserRow);
  g.append(
    numSetting(t('wordLen'), prefs.genWordLen, (v) => {
      prefs.genWordLen = v;
      void savePrefs({ genWordLen: v });
    }, 'gen-word-len'),
  );
  g.append(
    numSetting(t('digitLen'), prefs.genDigitLen, (v) => {
      prefs.genDigitLen = v;
      void savePrefs({ genDigitLen: v });
    }, 'gen-digit-len'),
  );

  g.append(divider());

  // 密码生成器
  const passOut = el('input', 'input mono') as HTMLInputElement;
  passOut.id = 'gen-pass-out';
  passOut.readOnly = true;
  const genPassRow = el('div', 'gen-row');
  genPassRow.append(
    passOut,
    ghostBtn('⟳', '生成', () => {
      passOut.value = genPassword(prefs.genPassLen, prefs.genPassSymbols);
    }),
    copyBtn(() => passOut.value),
  );
  g.append(genPassRow);
  g.append(
    numSetting(t('passLen'), prefs.genPassLen, (v) => {
      prefs.genPassLen = v;
      void savePrefs({ genPassLen: v });
    }, 'gen-pass-len'),
  );
  const symRow = el('div', 'inline-field');
  const symCb = document.createElement('input');
  symCb.type = 'checkbox';
  symCb.id = 'gen-pass-symbols';
  symCb.checked = prefs.genPassSymbols;
  symCb.addEventListener('change', () => {
    prefs.genPassSymbols = symCb.checked;
    void savePrefs({ genPassSymbols: symCb.checked });
  });
  symRow.append(el('label', '', t('passSymbols')), symCb);
  g.append(symRow);

  g.append(divider());

  // 自动归档天数（get/set-settings；0 = off）：get-settings 锁定可读，
  // set-settings 是写——锁定时禁用整行。
  const autoArchiveRow = numSetting(
    t('autoArchive'),
    0,
    (v) => {
      void client.setSettings(v).then((res) => {
        if (isError(res)) {
          showErr('general-err', res.message);
          return;
        }
        const err = document.querySelector<HTMLElement>('#general-err');
        if (err) err.hidden = true;
      });
    },
    'set-auto-archive',
    t('day'),
  );
  if (!model.writable()) {
    autoArchiveRow
      .querySelectorAll('input, button')
      .forEach((x) => ((x as HTMLInputElement | HTMLButtonElement).disabled = true));
  }
  g.append(autoArchiveRow, errLine('general-err'));
  // 初值异步回填（readable while locked）。
  void client.getSettings().then((res) => {
    if (res.result === 'settings') {
      const input = document.querySelector<HTMLInputElement>('#set-auto-archive');
      if (input) input.value = String(res.auto_archive_days);
    }
  });

  g.append(divider());

  // 手动锁定：锁回核心，门控重新接管（unlocked 才有意义）
  const lockBtn = el('button', 'btn btn-ghost btn-sm', t('lockNow')) as HTMLButtonElement;
  lockBtn.id = 'lock-btn';
  lockBtn.style.color = 'var(--warning)';
  lockBtn.disabled = !model.writable();
  lockBtn.addEventListener('click', () =>
    void client.lock().then(() => {
      void model.init();
    }),
  );
  g.append(lockBtn);

  renderSettingsTags();
  renderSettingsLinks();
  renderSettingsBackup();
  void renderSettingsClients();
  void renderSettingsAudit();
}

/** 区块内错误行（vipper errLine 模式）。 */
function errLine(id: string): HTMLDivElement {
  const err = el('div', 'err-text');
  err.id = id;
  err.hidden = true;
  return err;
}

function showErr(id: string, message: string): void {
  const err = document.querySelector<HTMLElement>(`#${id}`);
  if (!err) return;
  err.textContent = message;
  err.hidden = false;
}

/** 标签管理（create-tag / update-tag / delete-tag；删除剥离引用） */
function renderSettingsTags(): void {
  const box = $('#settings-tags');
  box.innerHTML = '';
  const writable = model.writable();

  // 添加行：名称 + Catppuccin 14 色选择 + ＋（core 分配 id）
  box.append(el('div', 'sub-title', t('add')));
  const addRow = el('div', 'gen-row');
  const name = el('input', 'input') as HTMLInputElement;
  name.id = 'new-tag-name';
  name.placeholder = t('newTag');
  const color = colorPicker('mauve', 'new-tag-color');
  const add = el('button', 'btn btn-primary btn-sm', '＋') as HTMLButtonElement;
  add.id = 'add-tag-btn';
  add.disabled = !writable;
  add.addEventListener('click', () =>
    void (async () => {
      const tagName = name.value.trim();
      if (!tagName) return;
      const res = await client.createTag(tagName, color.value());
      if (res.result !== 'tag-created') {
        showErr('tag-err', isError(res) ? res.message : 'create failed');
        return;
      }
      // 未被引用的 tag 在 list 中不可见：记忆之（先建后选，见 globalTags）。
      knownTags.set(res.id, { id: res.id, name: tagName, color: color.value() });
      name.value = '';
      document.querySelector<HTMLElement>('#tag-err')!.hidden = true;
      renderSettingsTags();
      renderFilterPops();
    })(),
  );
  addRow.append(name, color.wrap, add);
  box.append(addRow, errLine('tag-err'));

  box.append(el('div', 'sub-title', t('list')));
  const list = el('div', 'rlist');
  list.id = 'settings-tag-list';
  const tags = globalTags();
  if (tags.length === 0) list.append(el('div', 'none', t('empty')));
  for (const tag of tags) {
    const rowEl = el('div', 'rlist-row');
    const main = el('span', 'rlist-main');
    // 色点 + chip（未知颜色回退中性）
    const dot = el('span', 'swatch');
    if ((TAG_COLORS as readonly string[]).includes(tag.color)) {
      dot.style.background = `var(--cat-${tag.color})`;
    }
    main.append(dot, tagChip(tag));
    rowEl.append(main);
    const actions = el('span', 'rlist-actions');
    const edit = ghostBtn('✎', '编辑', () => {
      // 行内编辑：名称 + 颜色 + ✓（重命名全局查重排除自身）
      rowEl.innerHTML = '';
      rowEl.classList.add('rlist-edit');
      const nameIn = el('input', 'input') as HTMLInputElement;
      nameIn.value = tag.name;
      nameIn.style.maxWidth = '100px';
      const colorIn = colorPicker(tag.color || 'mauve');
      const ok = ghostBtn('✓', t('save'), () =>
        void (async () => {
          const newName = nameIn.value.trim();
          if (!newName) return;
          const res = await client.updateTag(tag.id, newName, colorIn.value());
          if (isError(res)) {
            showErr('tag-err', res.message);
            return;
          }
          const known = knownTags.get(tag.id);
          if (known) knownTags.set(tag.id, { id: tag.id, name: newName, color: colorIn.value() });
          await model.init(); // 刷新书签内嵌副本 + 各区块
        })(),
      );
      rowEl.append(nameIn, colorIn.wrap, ok);
      nameIn.focus();
      nameIn.select();
    });
    edit.disabled = !writable;
    const refCount = countTagReferences(model.bookmarks(), tag.id);
    const del = ghostBtn('✕', '删除', () => {
      void (async () => {
        // 被引用的标签拒绝删除（vipper assertNotReferenced 语义）：
        // 未被引用时确认后删除。
        const ok = await confirmDialog({
          title: T.delTagTitle[lang](tag.name),
          body: T.delTagBody[lang](),
          okLabel: t('delOk'),
        });
        if (!ok) return;
        const res = await client.deleteTag(tag.id);
        if (isError(res)) {
          showErr('tag-err', res.message);
          return;
        }
        knownTags.delete(tag.id);
        await model.init();
      })();
    });
    del.disabled = !writable || refCount > 0;
    if (refCount > 0) del.title = T.tagInUse[lang](refCount);
    if (refCount > 0) actions.append(el('span', 'row-hint', T.tagInUse[lang](refCount)));
    del.style.color = 'var(--danger)';
    actions.append(edit, del);
    rowEl.append(actions);
    list.append(rowEl);
  }
  box.append(list);
}

/** 关联信息管理（create/update/delete-linked-info；删除剥离引用） */
function renderSettingsLinks(): void {
  const box = $('#settings-links');
  box.innerHTML = '';
  const writable = model.writable();

  box.append(el('div', 'sub-title', t('add')));
  const addRow = el('div', 'gen-row');
  const name = el('input', 'input') as HTMLInputElement;
  name.id = 'new-link-name';
  name.placeholder = t('name');
  name.style.maxWidth = '100px';
  const value = el('input', 'input') as HTMLInputElement;
  value.id = 'new-link-value';
  value.placeholder = t('content');
  const add = el('button', 'btn btn-primary btn-sm', '＋') as HTMLButtonElement;
  add.id = 'add-link-btn';
  add.disabled = !writable;
  add.addEventListener('click', () =>
    void (async () => {
      const linkName = name.value.trim();
      if (!linkName) return;
      const res = await client.createLinkedInfo(linkName, value.value.trim());
      if (res.result !== 'linked-info-created') {
        showErr('link-err', isError(res) ? res.message : 'create failed');
        return;
      }
      knownLinks.set(res.id, { id: res.id, name: linkName, value: value.value.trim() });
      name.value = '';
      value.value = '';
      document.querySelector<HTMLElement>('#link-err')!.hidden = true;
      renderSettingsLinks();
      renderFilterPops();
    })(),
  );
  addRow.append(name, value, add);
  box.append(addRow, errLine('link-err'));

  box.append(el('div', 'sub-title', t('list')));
  const list = el('div', 'rlist');
  list.id = 'settings-link-list';
  const links = globalLinks();
  if (links.length === 0) list.append(el('div', 'none', t('empty')));
  for (const l of links) {
    const rowEl = el('div', 'rlist-row');
    const main = el('span', 'rlist-main');
    main.append(el('span', '', l.name), el('span', 'sub mono', l.value));
    rowEl.append(main);
    const actions = el('span', 'rlist-actions');
    const edit = ghostBtn('✎', '编辑', () => {
      rowEl.innerHTML = '';
      rowEl.classList.add('rlist-edit');
      const nameIn = el('input', 'input') as HTMLInputElement;
      nameIn.value = l.name;
      nameIn.style.maxWidth = '100px';
      const valueIn = el('input', 'input') as HTMLInputElement;
      valueIn.value = l.value;
      const ok = ghostBtn('✓', t('save'), () =>
        void (async () => {
          const newName = nameIn.value.trim();
          if (!newName) return;
          const res = await client.updateLinkedInfo(l.id, newName, valueIn.value.trim());
          if (isError(res)) {
            showErr('link-err', res.message);
            return;
          }
          const known = knownLinks.get(l.id);
          if (known) knownLinks.set(l.id, { id: l.id, name: newName, value: valueIn.value.trim() });
          await model.init();
        })(),
      );
      rowEl.append(nameIn, valueIn, ok);
      nameIn.focus();
      nameIn.select();
    });
    edit.disabled = !writable;
    const linkRefCount = countLinkedInfoReferences(model.bookmarks(), l.id);
    const del = ghostBtn('✕', '删除', () => {
      void (async () => {
        const ok = await confirmDialog({
          title: T.delLinkTitle[lang](l.name),
          body: T.delLinkBody[lang](),
          okLabel: t('delOk'),
        });
        if (!ok) return;
        const res = await client.deleteLinkedInfo(l.id);
        if (isError(res)) {
          showErr('link-err', res.message);
          return;
        }
        knownLinks.delete(l.id);
        await model.init();
      })();
    });
    del.disabled = !writable || linkRefCount > 0;
    if (linkRefCount > 0) del.title = T.linkInUse[lang](linkRefCount);
    if (linkRefCount > 0) {
      actions.append(el('span', 'row-hint', T.linkInUse[lang](linkRefCount)));
    }
    del.style.color = 'var(--danger)';
    actions.append(edit, del);
    rowEl.append(actions);
    list.append(rowEl);
  }
  box.append(list);
}

/** 已配对客户端（list-clients 任意状态可读；revoke 即撤；批准在 CLI 侧）
 *  异步渲染带世代号：renderSettings 频繁重入时只有最后一次结果落到 DOM。 */
let clientsRenderSeq = 0;
async function renderSettingsClients(): Promise<void> {
  const seq = ++clientsRenderSeq;
  const res = await client.listClients();
  if (seq !== clientsRenderSeq) return;
  const box = $('#settings-clients');
  box.innerHTML = '';
  const list = el('div', 'rlist');
  list.id = 'settings-client-list';
  const clients = res.result === 'clients' ? res.clients : [];
  if (clients.length === 0) list.append(el('div', 'none', t('empty')));
  for (const c of clients) {
    const rowEl = el('div', 'rlist-row');
    const main = el('span', 'rlist-main');
    main.append(
      el('span', '', c.name),
      el(
        'span',
        'sub mono',
        `${abbrevFingerprint(c.fingerprint)} · ${c.state}${c.capability ? ` · ${c.capability}` : ''}`,
      ),
    );
    rowEl.append(main);
    const actions = el('span', 'rlist-actions');
    const revoke = ghostBtn('✕', '撤销', () => {
      void (async () => {
        const ok = await confirmDialog({
          title: T.revokeTitle[lang](c.name),
          body: T.revokeBody[lang],
          okLabel: t('revokeOk'),
        });
        if (!ok) return;
        const res = await client.revokeClient(c.fingerprint);
        if (isError(res)) {
          $('#error').textContent = res.message;
          return;
        }
        await renderSettingsClients();
      })();
    });
    revoke.style.color = 'var(--danger)';
    actions.append(revoke);
    rowEl.append(actions);
    list.append(rowEl);
  }
  box.append(list, el('div', 'none', t('clientsCliHint')));
}

/** 审计日志（read-audit 任意状态可读；上限选择 + 手动刷新；最新在前）
 *  与客户端表同样带世代号，避免并发渲染叠行。 */
let auditLimit = 200;
let auditRenderSeq = 0;

async function renderSettingsAudit(): Promise<void> {
  const seq = ++auditRenderSeq;
  const res = await client.readAudit(auditLimit);
  if (seq !== auditRenderSeq) return;
  const box = $('#settings-audit');
  box.innerHTML = '';
  const controls = el('div', 'gen-row');
  controls.append(
    segOf(['50', '200', '1000'], String(auditLimit), (v) => {
      auditLimit = Number(v);
      void renderSettingsAudit();
    }, 'audit-limit-seg'),
    ghostBtn('⟳', t('refresh'), () => void renderSettingsAudit()),
  );
  box.append(controls);

  const list = el('div', 'rlist');
  list.id = 'settings-audit-list';
  box.append(list);
  if (res.result !== 'audit') {
    list.append(el('div', 'none', isError(res) ? res.message : t('auditEmpty')));
    return;
  }
  const rows = auditRows(res.entries);
  if (rows.length === 0) list.append(el('div', 'none', t('auditEmpty')));
  for (const r of rows) {
    const rowEl = el('div', 'rlist-row');
    const main = el('span', 'rlist-main');
    const result = el('span', 'audit-result', r.result);
    result.style.color = r.ok ? 'var(--success)' : 'var(--danger)';
    main.append(
      el('span', 'sub mono', r.time),
      el('span', '', `${r.client} → ${r.reference}`),
      result,
    );
    rowEl.append(main);
    list.append(rowEl);
  }
}

// ---- backup（viper 明文备份面板，套 vipper Settings 布局） ----

const storage: KeyValueStore = {
  get: (key) => browser.storage.local.get(key).then((r) => r[key] as unknown),
  set: (key, value) => browser.storage.local.set({ [key]: value }),
};

function downloadJson(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

class DomBackupView implements BackupView {
  setLastExport(text: string): void {
    const node = document.querySelector('#bk-last');
    if (node) node.textContent = text;
  }
  setExportWarning(warning: string | null): void {
    const node = document.querySelector<HTMLElement>('#bk-warning');
    if (!node) return;
    node.textContent = warning ?? '';
    node.hidden = warning === null;
  }
  setError(message: string): void {
    const node = document.querySelector('#bk-error');
    if (node) node.textContent = message;
  }
  setStatus(message: string): void {
    const node = document.querySelector('#bk-status');
    if (node) node.textContent = message;
  }
}

const backup = new BackupModel(client, storage, new DomBackupView(), downloadJson);

function renderSettingsBackup(): void {
  const box = $('#settings-backup');
  box.innerHTML = '';
  box.append(el('p', 'none', t('backupDesc')));

  const last = el('p', 'none');
  last.append(document.createTextNode(`${t('lastExport')}: `), el('span', 'mono', '…'));
  last.querySelector('span')!.id = 'bk-last';
  box.append(last);
  const warning = el('p', 'err-text');
  warning.id = 'bk-warning';
  warning.hidden = true;
  box.append(warning);

  const btns = el('div', 'gen-row');
  const exportBtn = el('button', 'btn btn-primary btn-sm', t('exportBtn')) as HTMLButtonElement;
  exportBtn.id = 'bk-export';
  exportBtn.addEventListener('click', () => void backup.exportNow());
  const file = el('input') as HTMLInputElement;
  file.type = 'file';
  file.accept = 'application/json';
  file.id = 'bk-file';
  file.hidden = true;
  const importBtn = el('button', 'btn btn-ghost btn-sm', t('importBtn')) as HTMLButtonElement;
  importBtn.id = 'bk-import';
  importBtn.addEventListener('click', () => file.click());
  file.addEventListener('change', () =>
    void (async () => {
      const f = file.files?.[0];
      if (!f) return;
      try {
        const ok = await backup.importJson(await f.text());
        if (ok) void model.init();
      } finally {
        file.value = '';
      }
    })(),
  );
  const destroyBtn = el('button', 'btn btn-danger btn-sm', t('destroyBtn')) as HTMLButtonElement;
  destroyBtn.id = 'bk-destroy';
  destroyBtn.addEventListener('click', () =>
    void (async () => {
      const ok = await confirmDialog({
        title: t('destroyTitle'),
        body: T.destroyBody[lang],
        okLabel: t('destroyOk'),
      });
      if (!ok) return;
      if (await backup.destroyVault()) void model.init();
    })(),
  );
  btns.append(exportBtn, importBtn, destroyBtn);
  const status = el('div', 'none');
  status.id = 'bk-status';
  const error = el('div', 'err-text');
  error.id = 'bk-error';
  box.append(btns, file, status, error);
  void backup.refresh();
}

// ---------- 🔔 提示横幅 ----------

function renderPromptBanner(): void {
  const banner = $('#prompt-banner');
  const list = $('#prompt-list');
  list.innerHTML = '';
  banner.hidden = prompts.length === 0;
  for (const p of prompts) {
    const row = el('div', 'prompt-row');
    row.append(
      el('code', '', `${p.client.slice(0, 12)}…`),
      el('span', '', '→'),
      el('code', '', p.reference),
    );
    const approve = el('button', 'btn btn-primary btn-sm', t('approve')) as HTMLButtonElement;
    approve.addEventListener('click', () => void model.approvePrompt(p.id));
    const deny = el('button', 'btn btn-danger btn-sm', t('deny')) as HTMLButtonElement;
    deny.addEventListener('click', () => void model.denyPrompt(p.id));
    const pop = ghostBtn('⧉', t('openConfirm'), () => {
      void browser.windows.create({
        url: browser.runtime.getURL(`/confirm.html?kind=authz&req=${p.id}`),
        type: 'popup',
        width: 480,
        height: 620,
      });
    });
    row.append(approve, deny, pop);
    list.append(row);
  }
}

// ---------- 过滤下拉 ----------

function renderFilterPops(): void {
  const onChange = () => {
    renderResults();
    void renderDetail();
  };
  const tagPop = $('#tag-filter-pop');
  tagPop.innerHTML = '';
  const tags = globalTags();
  // 剔除已失效的过滤选择
  for (const id of [...selTags]) if (!tags.some((x) => x.id === id)) selTags.delete(id);
  if (tags.length === 0) tagPop.append(el('div', 'none', t('empty')));
  for (const tag of tags) {
    const label = document.createElement('label');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = selTags.has(tag.id);
    cb.addEventListener('change', () => {
      if (cb.checked) selTags.add(tag.id);
      else selTags.delete(tag.id);
      onChange();
    });
    label.append(cb, tagChip(tag));
    tagPop.append(label);
  }
  const linkPop = $('#link-filter-pop');
  linkPop.innerHTML = '';
  const links = globalLinks();
  for (const id of [...selLinks]) if (!links.some((x) => x.id === id)) selLinks.delete(id);
  if (links.length === 0) linkPop.append(el('div', 'none', t('empty')));
  for (const l of links) {
    const label = document.createElement('label');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = selLinks.has(l.id);
    cb.addEventListener('change', () => {
      if (cb.checked) selLinks.add(l.id);
      else selLinks.delete(l.id);
      onChange();
    });
    label.append(cb, document.createTextNode(l.name));
    linkPop.append(label);
  }
}

// ---------- 打开书签（回车 → 新标签页打开 URL；多 URL 进二级菜单） ----------

let submenu: { urls: { url: string }[]; idx: number; onPick: (url: string) => void } | null = null;

function openUrl(url: string): void {
  // 经 background 在来源窗口（来源组）开标签并关掉 wui 弹窗
  // （vipper launcherSource 语义）；消息失败退化为当前窗口新建标签。
  void browser.runtime
    .sendMessage({ type: 'viper:open-url', url })
    .catch(() => browser.tabs.create({ url }));
}

function showSubmenu(entry: ListBookmark, onPick: (url: string) => void): void {
  submenu = { urls: entry.urls, idx: 0, onPick };
  const card = $('#url-menu-card');
  card.innerHTML = '';
  entry.urls.forEach((u, i) => {
    card.append(el('div', `menu-item${i === 0 ? ' on' : ''}`, u.url));
  });
  $('#url-menu').hidden = false;
}

function hideSubmenu(): void {
  submenu = null;
  $('#url-menu').hidden = true;
}

function moveSubmenu(delta: number): void {
  if (!submenu) return;
  submenu.idx = Math.min(submenu.urls.length - 1, Math.max(0, submenu.idx + delta));
  document.querySelectorAll('#url-menu-card .menu-item').forEach((x, i) =>
    x.classList.toggle('on', i === submenu!.idx),
  );
}

function openSelected(): void {
  const entry = filtered.find((e) => e.bookmark_id === selectedId);
  if (!entry) return;
  if (entry.urls.length <= 1) {
    openUrl(entry.urls[0]?.url ?? 'about:blank');
  } else {
    showSubmenu(entry, (url) => openUrl(url));
  }
}

// ---- 通用确认弹窗（危险操作二次确认）：默认焦点在「取消」，Esc / 点遮罩取消 ----

let confirmResolve: ((ok: boolean) => void) | null = null;

function settleConfirm(ok: boolean): void {
  const resolve = confirmResolve;
  confirmResolve = null;
  $('#confirm-overlay').hidden = true;
  resolve?.(ok);
}

function confirmDialog(opts: { title: string; body: string; okLabel: string }): Promise<boolean> {
  $('#confirm-title').textContent = opts.title;
  $('#confirm-body').textContent = opts.body;
  $('#confirm-ok').textContent = opts.okLabel;
  $('#confirm-cancel').textContent = t('cancel');
  $('#confirm-overlay').hidden = false;
  ($('#confirm-cancel') as HTMLButtonElement).focus();
  return new Promise((resolve) => {
    confirmResolve = resolve;
  });
}

$('#confirm-cancel').addEventListener('click', () => settleConfirm(false));
$('#confirm-ok').addEventListener('click', () => settleConfirm(true));
$('#confirm-overlay').addEventListener('click', (e) => {
  if (e.target === e.currentTarget) settleConfirm(false);
});
$('#confirm-overlay').addEventListener('keydown', (e) => {
  if (e.key === 'Tab') {
    e.preventDefault();
    const cancel = $('#confirm-cancel');
    const next = document.activeElement === cancel ? $('#confirm-ok') : cancel;
    next.focus();
    return;
  }
  if (e.key !== 'Escape') return;
  e.preventDefault();
  e.stopPropagation();
  settleConfirm(false);
});

// ---------- 视图路由（# 书签 / #groups 标签组；解锁是页内覆盖层） ----------

function applyView(view: WuiView): void {
  document.documentElement.dataset.view = view;
  $('#page-bookmarks').style.display = view === 'bookmarks' ? 'flex' : 'none';
  $('#page-groups').style.display = view === 'groups' ? 'flex' : 'none';
  if (view === 'bookmarks') $('#search').focus();
  // 延到模块求值后：gpStore 在下方初始化（router 构造时就会回调 applyView）
  else queueMicrotask(() => void gpEnterView());
}

const router = new WuiRouter({ initialHash: location.hash, onView: applyView });
window.addEventListener('hashchange', () => router.navigate(location.hash));

// ---------- 标签组（spec story 18；vipper wui groups 移植的紧凑版） ----------
//
// 数据全部在扩展本地（lib/groups.ts）：保险库锁定态照样可用，只有「加入
// 书签后刷新 lastUsedAt」的 touch 需要 core（锁定态失败即忽略）。

const gpStore = createGroupsStore({
  local: browser.storage.local as unknown as GroupsStorageLike,
  session: browser.storage.session as unknown as GroupsStorageLike,
});

let gpIndex: GroupIndexEntry[] = [];
let gpSelectedId: string | null = null;
let gpDef: TabGroupDef | null = null;
let gpMatches: ListBookmark[] = [];
let gpResultIdx = 0;
let gpQuery = '';
let gpNewFormOpen = false;
let gpRenameOpen = false;
let gpInitialized = false;

/** groups 视图表单/菜单打开（Esc 分层用） */
const gpFormOpen = (): boolean => gpNewFormOpen || gpRenameOpen;

const gpText = (zh: string, en: string): string => (lang === 'zh' ? zh : en);

function gpChips(): HTMLElement[] {
  return [...document.querySelectorAll<HTMLElement>('#gp-chips .gp-chip')];
}

function gpRenderChips(): void {
  const box = $('#gp-chips');
  box.innerHTML = '';
  for (const g of gpIndex) {
    const chip = el('button', `gp-chip${g.id === gpSelectedId ? ' on' : ''}`);
    chip.type = 'button';
    chip.title = g.title;
    const dot = el('span', 'gp-dot');
    dot.style.background = `var(${GROUP_COLOR_VARS[g.color]})`;
    chip.append(dot, document.createTextNode(`${g.title} · ${g.entryCount}`));
    chip.addEventListener('click', () => void gpSelect(g.id));
    box.append(chip);
  }
  const add = el('button', 'gp-chip gp-chip-new', '＋');
  add.type = 'button';
  add.title = gpText('新建组', 'New group');
  add.addEventListener('click', () => {
    gpNewFormOpen = true;
    gpRenameOpen = false;
    void gpRenderMain();
  });
  box.append(add);
}

async function gpRenderMain(): Promise<void> {
  const mount = $('#groups-mount');
  mount.innerHTML = '';
  if (gpNewFormOpen) {
    mount.append(gpNewGroupForm());
    return;
  }
  if (!gpDef) {
    mount.append(
      el('div', 'empty', gpText('← 选择或新建一个标签组', '← Select or create a tab group')),
    );
    return;
  }
  const def = gpDef;
  const head = el('div', 'gp-head');
  if (gpRenameOpen) {
    head.append(gpRenameForm(def));
  } else {
    head.append(el('h2', 'gp-title', def.title));
    const rename = el('button', 'btn btn-ghost', gpText('改名', 'Rename'));
    rename.type = 'button';
    rename.addEventListener('click', () => {
      gpRenameOpen = true;
      void gpRenderMain();
    });
    const del = el('button', 'btn btn-ghost danger', gpText('删除组', 'Delete group'));
    del.type = 'button';
    del.addEventListener('click', () => void gpDeleteGroup(def));
    head.append(rename, del);
  }

  // 9 色（chrome.tabGroups.Color）
  const colors = el('div', 'gp-colors');
  for (const c of GROUP_COLORS) {
    const b = el('button', `gp-color${c === def.color ? ' on' : ''}`);
    b.type = 'button';
    b.title = c;
    b.style.background = `var(${GROUP_COLOR_VARS[c]})`;
    b.addEventListener('click', () => void gpSetColor(c));
    colors.append(b);
  }

  const list = el('div', 'gp-entries');
  if (def.entries.length === 0) {
    list.append(el('div', 'empty', gpText('组内还没有页面', 'No pages in this group yet')));
  } else {
    for (const entry of def.entries) list.append(gpEntryRow(entry));
  }
  mount.append(head, colors, list);
}

function gpNewGroupForm(): HTMLElement {
  const form = el('div', 'gp-form');
  const title = el('input', 'input') as HTMLInputElement;
  title.placeholder = gpText('组名', 'Group name');
  let color: GroupColor = 'blue';
  const swatches = el('div', 'gp-swatches');
  for (const c of GROUP_COLORS) {
    const b = el('button', `gp-color${c === color ? ' on' : ''}`);
    b.type = 'button';
    b.title = c;
    b.style.background = `var(${GROUP_COLOR_VARS[c]})`;
    b.addEventListener('click', () => {
      color = c;
      swatches
        .querySelectorAll('.gp-color')
        .forEach((x, i) => x.classList.toggle('on', GROUP_COLORS[i] === c));
    });
    swatches.append(b);
  }
  const create = el('button', 'btn btn-primary', gpText('创建', 'Create'));
  create.type = 'button';
  const cancel = el('button', 'btn btn-ghost', gpText('取消', 'Cancel'));
  cancel.type = 'button';
  const submit = async (): Promise<void> => {
    try {
      const def = await gpStore.addGroup({ title: title.value, color });
      gpNewFormOpen = false;
      await gpRefreshAll();
      await gpSelect(def.id);
    } catch {
      title.style.borderColor = 'var(--danger)'; // 组名为空 / 非法颜色
    }
  };
  create.addEventListener('click', () => void submit());
  cancel.addEventListener('click', () => {
    gpNewFormOpen = false;
    void gpRenderMain();
  });
  title.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void submit();
    }
  });
  form.append(title, swatches, create, cancel);
  queueMicrotask(() => title.focus());
  return form;
}

function gpRenameForm(def: TabGroupDef): HTMLElement {
  const form = el('div', 'gp-form');
  const title = el('input', 'input') as HTMLInputElement;
  title.value = def.title;
  const save = el('button', 'btn btn-primary', gpText('保存', 'Save'));
  save.type = 'button';
  const cancel = el('button', 'btn btn-ghost', gpText('取消', 'Cancel'));
  cancel.type = 'button';
  const commit = async (): Promise<void> => {
    const trimmed = title.value.trim();
    if (!trimmed) {
      title.style.borderColor = 'var(--danger)';
      return;
    }
    def.title = trimmed;
    gpRenameOpen = false;
    await gpSave(def, 'update');
  };
  save.addEventListener('click', () => void commit());
  cancel.addEventListener('click', () => {
    gpRenameOpen = false;
    void gpRenderMain();
  });
  title.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void commit();
    }
  });
  form.append(title, save, cancel);
  queueMicrotask(() => title.focus());
  return form;
}

function gpEntryRow(entry: GroupEntry): HTMLElement {
  const row = el('div', 'gp-entry');
  const main = el('div', 'gp-entry-main');
  main.append(
    el('span', 'gp-entry-title', entry.title),
    el('span', 'gp-entry-url mono', entry.url),
  );
  const lock = el('button', `gp-entry-btn${entry.locked ? ' on' : ''}`, entry.locked ? '🔒' : '🔓');
  lock.type = 'button';
  lock.title = entry.locked ? gpText('解锁条目', 'Unlock entry') : gpText('锁定条目', 'Lock entry');
  lock.addEventListener('click', () => void gpToggleLock(entry));
  const del = el('button', 'gp-entry-btn', '✕');
  del.type = 'button';
  del.title = gpText('从组中移除', 'Remove from group');
  del.addEventListener('click', () => void gpRemoveEntry(entry.id));
  row.append(main, lock, del);
  return row;
}

/** 详情变更的统一出口：写回快照 + 刷新 chips/面板 + 可选推送浏览器侧 */
async function gpSave(
  def: TabGroupDef,
  op?: 'add' | 'remove' | 'reorder' | 'update',
  entryId?: string,
): Promise<void> {
  await gpStore.saveGroup(def);
  gpDef = def;
  gpIndex = await gpStore.listGroups();
  gpRenderChips();
  await gpRenderMain();
  if (op) gpPush(op, entryId);
}

/** 管理页 → 浏览器：组打开时由 SW 实时作用；未打开时 SW no-op（快照为准） */
function gpPush(op: 'add' | 'remove' | 'reorder' | 'update', entryId?: string): void {
  if (!gpSelectedId) return;
  void browser.runtime
    .sendMessage({ type: 'vipper:group-push', groupId: gpSelectedId, op, entryId })
    .catch(() => {});
}

async function gpSelect(id: string): Promise<void> {
  gpSelectedId = id;
  gpNewFormOpen = false;
  gpRenameOpen = false;
  gpDef = await gpStore.getGroup(id);
  await gpStore.setLastOpenedGroupId(id);
  gpRenderChips();
  await gpRenderMain();
  gpRenderResults();
}

async function gpRefreshAll(): Promise<void> {
  gpIndex = await gpStore.listGroups();
  if (!gpIndex.some((g) => g.id === gpSelectedId)) gpSelectedId = gpIndex[0]?.id ?? null;
  gpDef = gpSelectedId ? await gpStore.getGroup(gpSelectedId) : null;
  if (gpSelectedId) await gpStore.setLastOpenedGroupId(gpSelectedId);
  gpRenderChips();
  await gpRenderMain();
  gpRenderResults();
}

async function gpEnterView(): Promise<void> {
  if (!gpInitialized) {
    gpInitialized = true;
    const last = await gpStore.getLastOpenedGroupId();
    gpIndex = await gpStore.listGroups();
    gpSelectedId = gpIndex.find((g) => g.id === last)?.id ?? gpIndex[0]?.id ?? null;
    gpDef = gpSelectedId ? await gpStore.getGroup(gpSelectedId) : null;
  }
  gpRenderChips();
  await gpRenderMain();
  gpRenderResults();
  // 标签组是纯本地状态（spec story 18）：锁定态不拦，直接可操作
  if (gateMode === 'unlock') overlay.hidden = true;
}

async function gpSetColor(color: GroupColor): Promise<void> {
  if (!gpDef) return;
  gpDef.color = color;
  await gpSave(gpDef, 'update');
}

async function gpDeleteGroup(def: TabGroupDef): Promise<void> {
  const ok = await confirmDialog({
    title: gpText(`删除标签组「${def.title}」？`, `Delete tab group “${def.title}”?`),
    body: gpText(
      '只删除扩展里的快照，不关闭浏览器中已打开的标签页。',
      'Deletes the saved snapshot only; open browser tabs are left alone.',
    ),
    okLabel: gpText('删除', 'Delete'),
  });
  if (!ok) return;
  await gpStore.deleteGroup(def.id);
  gpSelectedId = null;
  gpDef = null;
  await gpRefreshAll();
}

async function gpToggleLock(entry: GroupEntry): Promise<void> {
  if (!gpDef) return;
  const cur = gpDef.entries.find((e) => e.id === entry.id);
  if (!cur) return;
  cur.locked = !cur.locked;
  await gpSave(gpDef); // 锁定只影响回流，无需推浏览器
}

async function gpRemoveEntry(entryId: string): Promise<void> {
  if (!gpDef) return;
  gpDef.entries = gpDef.entries.filter((e) => e.id !== entryId);
  await gpSave(gpDef, 'remove', entryId);
}

/** 回车/点击：把书签 URL 追加到当前组末尾（多 URL 走二级菜单选） */
function gpPick(b: ListBookmark): void {
  if (!gpSelectedId || !gpDef) return;
  const urls = b.urls.map((u) => u.url);
  if (urls.length === 0) return;
  if (urls.length === 1) {
    void gpAppend(urls[0]!, b);
    return;
  }
  showSubmenu(b, (url) => void gpAppend(url, b));
}

async function gpAppend(rawUrl: string, b: ListBookmark): Promise<void> {
  if (!gpDef) return;
  const url = /^[a-z][a-z0-9+.-]*:/i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  const entry: GroupEntry = {
    id: crypto.randomUUID(),
    url,
    title: b.title.trim() || url,
    locked: false,
  };
  gpDef.entries.push(entry);
  await gpSave(gpDef, 'add', entry.id);
  // 用法信号：刷新 lastUsedAt（锁定态 core 拒绝 → 忽略；组操作仍成立）
  b.last_used_at = Date.now();
  void client.touch(b.bookmark_id).catch(() => {});
  gpRenderResults();
}

function gpFilteredList(): ListBookmark[] {
  return filterBookmarks(all, gpQuery).filter(
    (b) => b.status === 'active' && b.urls.length > 0,
  );
}

function gpRenderResults(): void {
  gpMatches = gpFilteredList();
  const box = $('#gp-results');
  box.innerHTML = '';
  if (gpMatches.length === 0) {
    box.append(el('div', 'empty', gpText('无匹配书签', 'No matching bookmarks')));
    return;
  }
  if (gpResultIdx >= gpMatches.length) gpResultIdx = 0;
  gpMatches.forEach((b, i) => {
    const row = el('div', `gp-result${i === gpResultIdx ? ' on' : ''}`);
    row.append(
      el('span', 'gp-result-title', b.title),
      el('span', 'gp-result-url mono', b.urls[0]!.url),
    );
    row.addEventListener('click', () => gpPick(b));
    box.append(row);
  });
}

function gpMoveResult(delta: number): void {
  if (gpMatches.length === 0) return;
  gpResultIdx = Math.min(gpMatches.length - 1, Math.max(0, gpResultIdx + delta));
  gpRenderResults();
  document.querySelector('#gp-results .gp-result.on')?.scrollIntoView({ block: 'nearest' });
}

function gpMoveChip(delta: number): void {
  if (gpIndex.length === 0) return;
  const cur = gpIndex.findIndex((g) => g.id === gpSelectedId);
  const next = Math.min(gpIndex.length - 1, Math.max(0, (cur === -1 ? 0 : cur) + delta));
  const id = gpIndex[next]!.id;
  if (id !== gpSelectedId) void gpSelect(id);
}

/** 回车打开组：SW 按快照重建 chrome 组并关掉本弹窗 */
function gpOpenSelected(): void {
  if (!gpSelectedId) return;
  void browser.runtime
    .sendMessage({ type: 'vipper:open-group', groupId: gpSelectedId })
    .catch(() => {});
}

function gpCloseForm(): void {
  gpNewFormOpen = false;
  gpRenameOpen = false;
  void gpRenderMain();
}

function handleGroupsKey(e: KeyboardEvent): void {
  if (gpFormOpen()) return; // 表单输入不劫持（Esc 由 resolveEscape 处理）
  const action = groupsKey(e, {
    searchFocused: document.activeElement?.id === 'gp-search',
  });
  if (!action) return;
  switch (action.type) {
    case 'move-chip':
      gpMoveChip(action.delta);
      break;
    case 'open-group':
      gpOpenSelected();
      break;
    case 'focus-search':
      $('#gp-search').focus();
      break;
    case 'blur-search':
      ($('#gp-search') as HTMLInputElement).blur();
      break;
    case 'move-result':
      gpMoveResult(action.delta);
      break;
    case 'pick-result': {
      const picked = gpMatches[gpResultIdx];
      if (picked) gpPick(picked);
      break;
    }
  }
  e.preventDefault();
}

$('#gp-search').addEventListener('input', (e) => {
  gpQuery = (e.target as HTMLInputElement).value;
  gpResultIdx = 0;
  gpRenderResults();
});

// SW 回流通知（M29）：浏览器侧改写当前组时刷新 chips + 面板
browser.runtime.onMessage.addListener((message) => {
  if (message?.type !== 'vipper:group-synced' || typeof message.groupId !== 'string') {
    return undefined;
  }
  const groupId = message.groupId as string;
  void (async () => {
    gpIndex = await gpStore.listGroups();
    if (groupId === gpSelectedId) gpDef = await gpStore.getGroup(groupId);
    gpRenderChips();
    await gpRenderMain();
  })();
  return undefined;
});

// ---------- 键盘导航 ----------

function keyState(): WuiKeyState {
  return {
    view: router.view,
    confirmOpen: confirmResolve !== null,
    submenuOpen: submenu !== null,
    editing: editing !== false,
    groupsFormOpen: gpFormOpen(),
    groupsSearchFocused: document.activeElement?.id === 'gp-search',
  };
}

function moveSelection(delta: number): void {
  if (filtered.length === 0) return;
  const cur = filtered.findIndex((e) => e.bookmark_id === selectedId);
  const next = Math.min(filtered.length - 1, Math.max(0, (cur === -1 ? 0 : cur) + delta));
  selectedId = filtered[next]!.bookmark_id;
  exitEdit();
  renderResults();
  void renderDetail();
  ensureSelectionVisible();
}

/** 让选中行完整落在 results 滚动视口内（避开吸顶表头）。 */
function ensureSelectionVisible(): void {
  const tr = document.querySelector<HTMLElement>('#results-body tr.row-selected');
  const body = document.querySelector<HTMLElement>('.results-body');
  if (!tr || !body) return;
  const view = body.getBoundingClientRect();
  const row = tr.getBoundingClientRect();
  const top = view.top + (body.querySelector('thead')?.getBoundingClientRect().height ?? 0);
  if (row.top < top) body.scrollTop += row.top - top;
  else if (row.bottom > view.bottom) body.scrollTop += row.bottom - view.bottom;
}

document.addEventListener('keydown', (e) => {
  if (!mainReady) return;
  // Esc 逐层退出（lib/wui-keys.ts 判定）：确认弹窗（模态自理）→
  // 二级菜单 → 编辑态 → groups 表单/搜索 → 关窗口
  if (e.key === 'Escape') {
    switch (resolveEscape(keyState())) {
      case 'modal':
        return; // 确认弹窗自行处理（其 keydown 已 stopPropagation）
      case 'close-submenu':
        hideSubmenu();
        break;
      case 'exit-edit':
        exitEdit();
        void renderDetail();
        break;
      case 'blur-search':
        ($('#gp-search') as HTMLInputElement).blur();
        break;
      case 'close-form':
        gpCloseForm();
        break;
      case 'close-window':
        window.close();
        break;
    }
    e.preventDefault();
    return;
  }
  if (confirmResolve) return; // 确认弹窗是模态
  if (submenu) {
    if (e.key === 'ArrowDown') moveSubmenu(1);
    else if (e.key === 'ArrowUp') moveSubmenu(-1);
    else if (e.key === 'Enter') {
      const s = submenu;
      hideSubmenu();
      s.onPick(s.urls[s.idx]!.url);
    } else return;
    e.preventDefault();
    return;
  }
  if (router.view === 'groups') {
    handleGroupsKey(e);
    return;
  }
  if (editing !== false) return; // 编辑态不劫持任何键
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    moveSelection(e.key === 'ArrowDown' ? 1 : -1);
    e.preventDefault();
  } else if (e.key === 'Enter' && document.activeElement?.id === 'search') {
    openSelected();
  } else if (e.key === 'Enter' && document.activeElement === document.body) {
    openSelected();
  }
});

// ---------- 解锁门控 ----------

const overlay = $('#unlock-overlay');

const GATE_TEXT = {
  wrong: { zh: '密码错误，请重试', en: 'Wrong password, try again' },
  mismatch: { zh: '两次输入不一致', en: 'Passwords do not match' },
  empty: { zh: '密码不能为空', en: 'Password must not be empty' },
} as const;

type GateMode = 'loading' | 'setup' | 'unlock' | 'pairing' | 'error';
/** The gate's current mode, plus `closed` once the overlay is done (an
 *  already-unlocked vault never passes through a gate). */
type GateState = GateMode | 'closed';
let gateMode: GateState = 'loading';
/** Loading-gate watchdog: a dead background/core must not spin forever. */
let loadingTimer: ReturnType<typeof setTimeout> | null = null;

/** Cancel the watchdog: call whenever the gate leaves the loading state
 *  without passing through showGate (e.g. an already-unlocked vault). */
function clearLoadingWatchdog(): void {
  if (loadingTimer !== null) {
    clearTimeout(loadingTimer);
    loadingTimer = null;
  }
}

function gateApplyLang(): void {
  applyStaticLang(lang, overlay);
}

function gateError(kind: keyof typeof GATE_TEXT): void {
  const err = $('#ov-error');
  err.textContent = GATE_TEXT[kind][lang];
  err.hidden = false;
  overlay.dataset.state = 'error';
  setTimeout(() => {
    overlay.dataset.state = 'idle';
    ($('#ov-pw1') as HTMLInputElement).focus();
  }, 1200);
}

async function gateSubmit(): Promise<void> {
  if (overlay.dataset.state !== 'idle') return;
  if (gateMode === 'error') {
    // corrupt：清除本地数据重来；unreachable：重试
    if (model.vaultState() === 'corrupt') {
      if (await backup.destroyVault()) void model.init();
    } else {
      void model.init();
    }
    return;
  }
  if (gateMode === 'pairing') {
    void model.init();
    return;
  }
  const pw1 = ($('#ov-pw1') as HTMLInputElement).value;
  const pw2 = ($('#ov-pw2') as HTMLInputElement).value;
  const setup = gateMode === 'setup';
  if (!pw1 || (setup && pw1 !== pw2)) {
    gateError(!pw1 ? 'empty' : 'mismatch');
    return;
  }
  overlay.dataset.state = 'working';
  const res = setup ? await client.create(pw1) : await client.unlock(pw1);
  ($('#ov-pw1') as HTMLInputElement).value = '';
  ($('#ov-pw2') as HTMLInputElement).value = '';
  if (isError(res)) {
    gateError('wrong');
    return;
  }
  // 成功动画：环闭合变绿 → 锁扣弹开 → 涟漪铺满 → 收起覆盖层进主界面
  overlay.dataset.state = 'success';
  await new Promise((r) => setTimeout(r, 1800));
  overlay.hidden = true;
  overlay.dataset.state = 'idle';
  await model.init();
}

function showGate(mode: GateMode, errorText = ''): void {
  gateMode = mode;
  clearLoadingWatchdog();
  if (mode === 'loading') {
    loadingTimer = setTimeout(() => {
      if (gateMode === 'loading' && !overlay.hidden) {
        showGate(
          'error',
          '连接 viper-core 超时。请确认 core 正在运行（systemctl --user status viper-core），然后重试；扩展刚更新后也需要重新加载。',
        );
      }
    }, 12_000);
  }
  overlay.dataset.mode = mode;
  const setup = mode === 'setup';
  const form = mode === 'setup' || mode === 'unlock';
  ($('#ov-pw1') as HTMLInputElement).hidden = !form;
  $('#ov-pw2').hidden = !setup;
  $('#ov-warning').hidden = !setup;
  $('#ov-dismiss').hidden = mode !== 'unlock';
  const title = $('#ov-title');
  const desc = $('#ov-desc');
  const submit = $('#ov-submit') as HTMLButtonElement;
  const errBox = $('#ov-error');
  errBox.hidden = true;
  switch (mode) {
    case 'loading':
      title.dataset.zh = '连接中';
      title.dataset.en = 'Connecting';
      desc.dataset.zh = '正在连接 viper-core…';
      desc.dataset.en = 'Connecting to viper-core…';
      submit.hidden = true;
      overlay.dataset.state = 'working';
      break;
    case 'setup':
      title.dataset.zh = '创建主密码';
      title.dataset.en = 'Create Master Password';
      desc.dataset.zh = '首次使用：设置用于加密所有凭据的主密码';
      desc.dataset.en = 'First run: set the master password that encrypts all credentials';
      submit.hidden = false;
      submit.dataset.zh = '创建并解锁';
      submit.dataset.en = 'Create & Unlock';
      overlay.dataset.state = 'idle';
      break;
    case 'unlock':
      title.dataset.zh = '解锁';
      title.dataset.en = 'Unlock';
      desc.dataset.zh = '输入主密码以解密书签库';
      desc.dataset.en = 'Enter your master password to decrypt the vault';
      submit.hidden = false;
      submit.dataset.zh = '解锁';
      submit.dataset.en = 'Unlock';
      overlay.dataset.state = 'idle';
      break;
    case 'pairing':
      title.dataset.zh = '配对待批准';
      title.dataset.en = 'Pairing pending';
      desc.dataset.zh =
        '此通道尚未获批。请对 shim 指纹执行 `viper-cli pairing approve`，然后点击「重新检测」。';
      desc.dataset.en =
        'This channel is not approved yet. Run `viper-cli pairing approve` for the shim fingerprint, then press Re-check.';
      submit.hidden = false;
      submit.dataset.zh = '重新检测';
      submit.dataset.en = 'Re-check';
      overlay.dataset.state = 'idle';
      break;
    case 'error':
      title.dataset.zh = '出错了';
      title.dataset.en = 'Something went wrong';
      desc.dataset.zh = errorText || '无法连接 viper-core。';
      desc.dataset.en = errorText || 'Cannot reach viper-core.';
      submit.hidden = false;
      submit.dataset.zh = model.vaultState() === 'corrupt' ? '清除本地数据重来' : '重试';
      submit.dataset.en = model.vaultState() === 'corrupt' ? 'Clear local data and start over' : 'Retry';
      overlay.dataset.state = 'idle';
      break;
  }
  gateApplyLang();
  if (mode === 'error') {
    errBox.textContent = errorText;
    errBox.hidden = errorText === '';
  }
  overlay.hidden = false;
  if (form) ($('#ov-pw1') as HTMLInputElement).focus();
}

$('#ov-submit').addEventListener('click', () => void gateSubmit());
overlay.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') void gateSubmit();
});
$('#ov-dismiss').addEventListener('click', () => {
  // §7.4：锁定态只读浏览（元数据可搜索），门控让开但写操作仍禁用
  overlay.hidden = true;
});
$('#ov-scheme-seg').addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('.seg-btn');
  if (btn?.dataset.scheme) setTheme(btn.dataset.scheme as Theme);
});
$('#ov-lang-seg').addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('.seg-btn');
  if (btn?.dataset.lang) setLang(btn.dataset.lang as Lang);
});

// ---------- ManageModel 粘接 ----------

function handleMode(mode: ManageMode): void {
  switch (mode) {
    case 'loading':
      showGate('loading');
      break;
    case 'pairing-pending':
      showGate('pairing');
      break;
    case 'no-vault':
      showGate('setup');
      break;
    case 'locked':
      $('#lock-hint').hidden = false;
      setWritable(false);
      showGate('unlock');
      // 标签组视图纯本地状态（story 18）：锁定态让开覆盖层
      if (router.view === 'groups') overlay.hidden = true;
      break;
    case 'unlocked':
      $('#lock-hint').hidden = true;
      setWritable(true);
      // The gate is done: leaving gateMode on 'loading' would make the
      // watchdog fire a spurious error while the user browses (already
      // unlocked vaults skip the unlock gate entirely).
      clearLoadingWatchdog();
      gateMode = 'closed';
      overlay.hidden = true;
      break;
    case 'error':
      showGate('error', $('#error').textContent ?? '');
      break;
  }
}

/** 锁定态（§7.4 只读）：禁用写入口，保留搜索/浏览 */
function setWritable(flag: boolean): void {
  ($('#new-btn') as HTMLButtonElement).hidden = !flag;
  if (mainReady) {
    renderResults();
    void renderDetail();
    renderSettings();
  }
}

class DomView implements ManageView {
  setMode(mode: ManageMode): void {
    handleMode(mode);
  }
  setStatus(text: string): void {
    $('#status').textContent = text;
  }
  setBookmarks(bookmarks: ListBookmark[]): void {
    $('#error').textContent = '';
    all = bookmarks;
    if (!mainReady) return;
    renderFilterPops();
    renderResults();
    gpRenderResults(); // groups 搜索栏与书签列表同源
    if (!editing) void renderDetail();
    renderSettingsTags();
    renderSettingsLinks();
  }
  setPrompts(list: PromptInfo[]): void {
    prompts = list;
    renderPromptBanner();
  }
  setError(message: string): void {
    $('#error').textContent = message;
    if (gateMode === 'error' && !overlay.hidden) showGate('error', message);
  }
}

const model = new ManageModel(client, new DomView());

// ---------- 主界面事件接线 ----------

$('#status-seg').addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('.seg-btn');
  if (!btn) return;
  document.querySelectorAll('#status-seg .seg-btn').forEach((x) => x.classList.toggle('active', x === btn));
  statusFilter = btn.dataset.status as 'active' | 'archived';
  selectedId = null;
  exitEdit();
  renderResults();
  void renderDetail();
});

$('#search').addEventListener('input', (e) => {
  query = (e.target as HTMLInputElement).value;
  renderResults();
  void renderDetail();
});

$('#new-btn').addEventListener('click', () => void enterEdit(null));

// Settings 手风琴：展开一个，折叠其他
document.querySelectorAll('.set-head').forEach((h) => {
  h.addEventListener('click', () => {
    const g = h.parentElement!;
    const wasOpen = g.classList.contains('open');
    document.querySelectorAll('.set-group.open').forEach((x) => x.classList.remove('open'));
    if (!wasOpen) g.classList.add('open');
  });
});

// 🔔 prompt channel：页面开着时轮询，提示即时渲染
const promptWatcher = new PromptWatcher(client, 2000);
promptWatcher.subscribe(() => {
  void model.refreshPrompts();
});
promptWatcher.start();
window.addEventListener('pagehide', () => promptWatcher.stop());

// ---------- 启动：设置（主题/语言）→ 门控 → 模型探测 ----------

prefs = await loadPrefs();
lang = prefs.lang;
applyTheme(prefs.theme);
watchSystemTheme(() => prefs.theme);
syncSeg('#ov-scheme-seg', prefs.theme === 'system' ? 'dark' : prefs.theme);
syncSeg('#ov-lang-seg', lang);
applyStaticLang(lang);
showGate('loading');
renderFilterPops();
renderResults();
renderSettings();
mainReady = true;
void model.init();
openGitOnStartup();
