import { browser } from 'wxt/browser';

import { BackupModel, type BackupView, type KeyValueStore } from '../../lib/backup';
import { ViperClient, type BookmarkDraft } from '../../lib/client';
import { entryRef, ManageModel, type ManageMode, type ManageView } from '../../lib/manage-model';
import type {
  ExposureMode,
  ListBookmark,
  ListRecord,
  MatchRule,
  PromptInfo,
  RecordInput,
  Request,
  Response,
} from '../../lib/protocol';
import { PromptWatcher } from '../../lib/prompts';

/**
 * Management page (spec stories 11–16; ticket 06): full bookmark/record
 * CRUD, archive, the socketExposure 三态 editor, locked-state search
 * (metadata stays readable, §7.4) and 条目引用 copy buttons. The page is
 * a thin DOM adapter over `ManageModel`; all policy lives in the core.
 *
 * Like the popup, the page never touches the native port: requests relay
 * through the background service worker.
 */

/** Relays protocol requests to the background's controller. */
class BackgroundChannel {
  async call(request: Request): Promise<Response> {
    return (await browser.runtime.sendMessage({
      type: 'core-request',
      request,
    })) as Response;
  }
}

/** Parse "name:color, other" into tag inputs. */
function parseTags(text: string): BookmarkDraft['tags'] {
  const tags: BookmarkDraft['tags'] = [];
  for (const part of text.split(',').map((p) => p.trim())) {
    if (part === '') continue;
    const [name = '', color] = part.split(':').map((s) => s.trim());
    if (name === '') continue;
    tags.push(color ? { name, color } : { name });
  }
  return tags;
}

/** Parse "name=value, other=…" into linked-info inputs. */
function parseLinkedInfos(text: string): BookmarkDraft['linkedInfos'] {
  return text
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '')
    .map((part) => {
      const eq = part.indexOf('=');
      return eq < 0
        ? { name: part, value: '' }
        : { name: part.slice(0, eq).trim(), value: part.slice(eq + 1).trim() };
    });
}

/** Parse lines of "match url" into URL rules. */
function parseUrls(text: string): BookmarkDraft['urls'] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
    .map((line) => {
      const space = line.indexOf(' ');
      const match = (space < 0 ? 'host' : line.slice(0, space)) as MatchRule;
      const url = space < 0 ? line : line.slice(space + 1).trim();
      return { match: ['host', 'exact', 'prefix'].includes(match) ? match : 'host', url };
    });
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label: string, onClick: () => void, danger = false): HTMLButtonElement {
  const b = el('button', {}, label);
  if (danger) b.classList.add('danger');
  b.addEventListener('click', onClick);
  return b;
}

class DomView implements ManageView {
  private readonly model: () => ManageModel;

  constructor(model: () => ManageModel) {
    this.model = model;
  }

  private byId<T extends HTMLElement>(id: string): T {
    return document.getElementById(id) as T;
  }

  setMode(mode: ManageMode): void {
    for (const section of document.querySelectorAll('section[data-mode]')) {
      (section as HTMLElement).hidden = section.getAttribute('data-mode') !== (mode === 'locked' || mode === 'unlocked' ? 'main' : mode);
    }
    this.byId('lock-hint').hidden = mode !== 'locked';
    // Writes are disabled while locked (§7.4 read-only metadata).
    for (const node of document.querySelectorAll('[data-writable]')) {
      (node as HTMLFieldSetElement).disabled = mode !== 'unlocked';
    }
  }

  setStatus(text: string): void {
    this.byId('status').textContent = text;
  }

  setError(message: string): void {
    this.byId('error').textContent = message;
  }

  /** 🔔 prompt panel (spec story 22; ticket 07): per-request approve/deny. */
  setPrompts(prompts: PromptInfo[]): void {
    const section = this.byId('prompts');
    section.hidden = prompts.length === 0;
    const list = this.byId('prompt-list');
    list.replaceChildren();
    const model = this.model();
    for (const prompt of prompts) {
      const row = el('div', { class: 'row' });
      row.appendChild(el('span', { class: 'meta' }, `${prompt.client}`));
      row.appendChild(el('span', {}, ` wants `));
      row.appendChild(el('code', {}, prompt.reference));
      row.appendChild(
        button('批准 Allow', () => {
          void model.approvePrompt(prompt.id);
        }),
      );
      row.appendChild(
        button(
          '拒绝 Deny',
          () => {
            void model.denyPrompt(prompt.id);
          },
          true,
        ),
      );
      list.appendChild(row);
    }
  }

  setBookmarks(bookmarks: ListBookmark[]): void {
    this.byId('error').textContent = '';
    const container = this.byId('bookmarks');
    container.replaceChildren();
    for (const bookmark of bookmarks) {
      container.appendChild(this.renderBookmark(bookmark));
    }
  }

  private renderBookmark(bookmark: ListBookmark): HTMLElement {
    const model = this.model();
    const writable = model.writable();
    const root = el('div', { class: `bookmark${bookmark.status === 'archived' ? ' archived' : ''}` });

    const head = el('div', { class: 'row' });
    head.appendChild(el('h2', {}, bookmark.title));
    if (bookmark.status === 'archived') head.appendChild(el('span', { class: 'badge' }, 'archived'));
    if (writable) {
      head.appendChild(
        button(bookmark.status === 'archived' ? 'Unarchive' : 'Archive', () => {
          void model.archiveBookmark(bookmark.bookmark_id, bookmark.status !== 'archived');
        }),
      );
      head.appendChild(
        button('Edit', () => this.editBookmark(bookmark)),
      );
      head.appendChild(
        button('Delete', () => {
          if (confirm(`Delete "${bookmark.title}" with all its records?`)) {
            void model.deleteBookmark(bookmark.bookmark_id);
          }
        }, true),
      );
    }
    root.appendChild(head);

    const meta: string[] = [];
    if (bookmark.remarks) meta.push(bookmark.remarks);
    if (bookmark.tags.length > 0) meta.push(`tags: ${bookmark.tags.map((t) => t.name).join(', ')}`);
    if (bookmark.linked_infos.length > 0) {
      meta.push(`linked: ${bookmark.linked_infos.map((l) => `${l.name}=${l.value}`).join(', ')}`);
    }
    for (const u of bookmark.urls) meta.push(`${u.match} ${u.url}`);
    if (meta.length > 0) root.appendChild(el('div', { class: 'meta' }, meta.join(' · ')));

    for (const record of bookmark.records) {
      root.appendChild(this.renderRecord(bookmark, record, writable));
    }
    if (writable) root.appendChild(this.newRecordForm(bookmark));
    return root;
  }

  private exposureBadge(record: ListRecord): string {
    const mode = record.socket_exposure?.mode ?? 'deny';
    return mode === 'deny' ? '⛔' : mode === 'ask' ? '🔔' : '✅';
  }

  private renderRecord(
    bookmark: ListBookmark,
    record: ListRecord,
    writable: boolean,
  ): HTMLElement {
    const model = this.model();
    const root = el('div', { class: 'record' });
    const row = el('div', { class: 'row' });
    row.appendChild(el('span', { class: 'name' }, record.name));
    row.appendChild(el('span', { class: 'badge' }, record.template));
    if (record.template !== 'note') {
      row.appendChild(el('span', { title: 'socketExposure' }, this.exposureBadge(record)));
    }
    if (record.template === 'ssh-key' && record.comment) {
      row.appendChild(el('span', { class: 'meta' }, record.comment));
    }
    // 条目引用 copy button (spec story 16).
    row.appendChild(
      button('Copy ref', () => {
        void navigator.clipboard.writeText(entryRef(bookmark.bookmark_id, record.name));
      }),
    );
    if (model.writable() || record.template === 'note') {
      // Reveal is a ciphertext read for secret/ssh-key: unlocked only.
      row.appendChild(
        button('Reveal', () => {
          void model
            .reveal(entryRef(bookmark.bookmark_id, record.name))
            .then((content) => {
              if (content !== null) alert(`${record.name}:\n\n${content}`);
            });
        }),
      );
    }
    if (writable) {
      if (record.template !== 'note') {
        row.appendChild(this.exposureEditor(bookmark.bookmark_id, record));
      }
      row.appendChild(button('Edit', () => this.editRecord(bookmark, record)));
      row.appendChild(
        button('Delete', () => {
          void model.deleteRecord(bookmark.bookmark_id, record.name);
        }, true),
      );
    }
    root.appendChild(row);
    return root;
  }

  /** The 三态 editor (spec story 15): ⛔ / 🔔 / ✅ + fingerprint whitelist. */
  private exposureEditor(bookmarkId: string, record: ListRecord): HTMLElement {
    const model = this.model();
    const wrap = el('span');
    const select = el('select');
    for (const [value, label] of [
      ['deny', '⛔ deny'],
      ['ask', '🔔 ask'],
      ['allow', '✅ allow'],
    ] as const) {
      const option = el('option', { value }, label);
      if ((record.socket_exposure?.mode ?? 'deny') === value) option.selected = true;
      select.appendChild(option);
    }
    const clients = el('input', {
      type: 'text',
      placeholder: 'client fingerprints, comma separated',
    });
    clients.value = (record.socket_exposure?.clients ?? []).join(', ');
    clients.style.display = select.value === 'allow' ? '' : 'none';
    const apply = (): void => {
      const mode = select.value as ExposureMode;
      void model.setExposure(bookmarkId, record.name, {
        mode,
        clients:
          mode === 'allow'
            ? clients.value.split(',').map((s) => s.trim()).filter((s) => s !== '')
            : [],
      });
    };
    select.addEventListener('change', () => {
      clients.style.display = select.value === 'allow' ? '' : 'none';
      if (select.value !== 'allow') apply();
    });
    clients.addEventListener('change', apply);
    wrap.appendChild(select);
    wrap.appendChild(clients);
    return wrap;
  }

  private editBookmark(bookmark: ListBookmark): void {
    const model = this.model();
    const title = prompt('Title (globally unique):', bookmark.title);
    if (title === null) return;
    const remarks = prompt('Remarks:', bookmark.remarks) ?? bookmark.remarks;
    const tags = prompt(
      'Tags (name:color, comma separated):',
      bookmark.tags.map((t) => `${t.id}:${t.name}:${t.color}`).join(', '),
    );
    if (tags === null) return;
    const urls = prompt(
      'URL rules, one per line ("host|exact|prefix url"):',
      bookmark.urls.map((u) => `${u.match} ${u.url}`).join('\n'),
    );
    if (urls === null) return;
    const draft: BookmarkDraft = {
      title,
      remarks,
      // Preserve ids so global tags are upserted, not duplicated.
      tags: tags
        .split(',')
        .map((p) => p.trim())
        .filter((p) => p !== '')
        .flatMap((p) => {
          const parts = p.split(':').map((s) => s.trim());
          if (parts.length === 3) {
            return [{ id: parts[0], name: parts[1] ?? '', color: parts[2] ?? '' }];
          }
          const name = parts[0] ?? '';
          return name === '' ? [] : [{ name, color: parts[1] ?? '' }];
        }),
      linkedInfos: bookmark.linked_infos.map((l) => ({ id: l.id, name: l.name, value: l.value })),
      urls: parseUrls(urls),
    };
    void model.updateBookmark(bookmark.bookmark_id, draft);
  }

  private newRecordForm(bookmark: ListBookmark): HTMLElement {
    const model = this.model();
    const fieldset = el('fieldset', { 'data-writable': '' }) as HTMLFieldSetElement;
    fieldset.appendChild(el('legend', {}, 'Add record'));
    const template = el('select');
    for (const t of ['note', 'secret', 'ssh-key'] as const) {
      template.appendChild(el('option', { value: t }, t));
    }
    const name = el('input', { type: 'text', placeholder: 'record name' });
    const content = el('input', { type: 'text', placeholder: 'content / private key' });
    const publicKey = el('input', { type: 'text', placeholder: 'public key (ssh-key)' });
    const comment = el('input', { type: 'text', placeholder: 'comment (ssh-key)' });
    const syncVisibility = (): void => {
      publicKey.style.display = template.value === 'ssh-key' ? '' : 'none';
      comment.style.display = template.value === 'ssh-key' ? '' : 'none';
    };
    template.addEventListener('change', syncVisibility);
    syncVisibility();
    const row = el('div', { class: 'row' });
    for (const node of [template, name, content, publicKey, comment]) row.appendChild(node);
    row.appendChild(
      button('Add', () => {
        const record = this.collectRecord(template.value, name.value, content.value, publicKey.value, comment.value);
        if (record) void model.createRecord(bookmark.bookmark_id, record);
      }),
    );
    fieldset.appendChild(row);
    return fieldset;
  }

  private collectRecord(
    template: string,
    name: string,
    content: string,
    publicKey: string,
    comment: string,
  ): RecordInput | null {
    if (name.trim() === '') return null;
    switch (template) {
      case 'note':
        return { template: 'note', name, content };
      case 'secret':
        return { template: 'secret', name, content };
      case 'ssh-key':
        return { template: 'ssh-key', name, private_key: content, public_key: publicKey, comment };
      default:
        return null;
    }
  }

  private editRecord(bookmark: ListBookmark, record: ListRecord): void {
    const model = this.model();
    const name = prompt('Record name (unique within the bookmark):', record.name);
    if (name === null || name.trim() === '') return;
    // Content fields are write-only for ciphertext templates: leaving the
    // prompt empty keeps editing impossible by accident — re-enter to set.
    if (record.template === 'note') {
      const content = prompt('Content (plaintext note):', '');
      if (content === null) return;
      void model.updateRecord(bookmark.bookmark_id, record.name, {
        template: 'note',
        name,
        content,
      });
    } else if (record.template === 'secret') {
      const content = prompt('New secret content (re-encrypted on save):', '');
      if (content === null) return;
      void model.updateRecord(bookmark.bookmark_id, record.name, {
        template: 'secret',
        name,
        content,
        socket_exposure: record.socket_exposure,
      });
    } else {
      const privateKey = prompt('New private key (re-encrypted on save):', '');
      if (privateKey === null) return;
      const publicKey = prompt('Public key (plaintext):', record.public_key ?? '');
      if (publicKey === null) return;
      void model.updateRecord(bookmark.bookmark_id, record.name, {
        template: 'ssh-key',
        name,
        private_key: privateKey,
        public_key: publicKey,
        comment: record.comment ?? '',
        socket_exposure: record.socket_exposure,
      });
    }
  }
}

const model = new ManageModel(new ViperClient(new BackgroundChannel()), new DomView(() => model));

// ── Plaintext backup panel (spec stories 36–38; ADR-0001 恢复合同) ──────

/** chrome.storage.local as the backup model's key-value seam. */
const storage: KeyValueStore = {
  get: (key) => browser.storage.local.get(key).then((r) => r[key] as unknown),
  set: (key, value) => browser.storage.local.set({ [key]: value }),
};

/** Offer the export document as a download (Blob + anchor click). */
function downloadJson(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

/** Maps `BackupView` calls onto the backup panel's DOM nodes. */
class DomBackupView implements BackupView {
  private byId<T extends HTMLElement>(id: string): T {
    return document.getElementById(id) as T;
  }

  setLastExport(text: string): void {
    this.byId('bk-last').textContent = text;
  }

  setExportWarning(warning: string | null): void {
    const node = this.byId('bk-warning');
    node.textContent = warning ?? '';
    node.hidden = warning === null;
  }

  setError(message: string): void {
    this.byId('bk-error').textContent = message;
  }

  setStatus(message: string): void {
    this.byId('bk-status').textContent = message;
  }
}

const backup = new BackupModel(
  new ViperClient(new BackgroundChannel()),
  storage,
  new DomBackupView(),
  downloadJson,
);

document.getElementById('bk-export')!.addEventListener('click', () => void backup.exportNow());

document.getElementById('bk-import')!.addEventListener('click', () => {
  const input = document.getElementById('bk-file') as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  void file.text().then((text) =>
    backup.importJson(text).then((ok) => {
      input.value = '';
      // The import replaced the vault; re-render the bookmark list.
      if (ok) void model.init();
    }),
  );
});

const DESTROY_CONFIRM =
  'Clear ALL local vault data? This is step 1 of a password change (ADR-0001) ' +
  'and is only safe with a fresh plaintext export in hand. Continue?';
for (const id of ['bk-destroy', 'bk-destroy-corrupt']) {
  document.getElementById(id)?.addEventListener('click', () => {
    if (confirm(DESTROY_CONFIRM)) {
      void backup.destroyVault().then((ok) => {
        // The vault is gone; the page re-probes into no-vault state and
        // the popup offers the new-master-password prompt (step 2).
        if (ok) void model.init();
      });
    }
  });
}

void backup.refresh();

document.getElementById('search')!.addEventListener('input', (event) => {
  model.setQuery((event.target as HTMLInputElement).value);
});

// 🔔 prompt channel (ticket 07): while the manage page is open, poll for
// exposure prompts so they render without waiting for a vault re-render.
const promptWatcher = new PromptWatcher(new ViperClient(new BackgroundChannel()), 2000);
promptWatcher.subscribe(() => {
  // Route through the model so rendering stays in one place.
  void model.refreshPrompts();
});
promptWatcher.start();
window.addEventListener('pagehide', () => promptWatcher.stop());

document.getElementById('nb-create')!.addEventListener('click', () => {
  const input = (id: string): HTMLInputElement | HTMLTextAreaElement =>
    document.getElementById(id) as HTMLInputElement | HTMLTextAreaElement;
  const draft: BookmarkDraft = {
    title: input('nb-title').value,
    remarks: input('nb-remarks').value,
    tags: parseTags(input('nb-tags').value),
    linkedInfos: parseLinkedInfos(input('nb-infos').value),
    urls: parseUrls(input('nb-urls').value),
  };
  void model.createBookmark(draft).then((ok) => {
    if (ok) {
      for (const id of ['nb-title', 'nb-remarks', 'nb-tags', 'nb-infos', 'nb-urls']) {
        input(id).value = '';
      }
    }
  });
});

void model.init();
