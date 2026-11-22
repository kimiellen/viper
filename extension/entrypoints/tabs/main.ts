import { browser } from 'wxt/browser';

import '../../lib/ui/base.css';

import { TabSnapshots } from '../../lib/tabs';
import { applyTheme, loadPrefs } from '../../lib/ui/prefs';

/**
 * Tab group snapshots page (ticket 09; spec story 18): save / list /
 * rename / delete / restore tab group snapshots. Everything runs against
 * chrome.storage.local + chrome.tabs/tabGroups only — no vault, no core,
 * so this page works while the vault is locked.
 *
 * Open via chrome-extension://<id>/tabs.html (unlisted WXT entrypoint).
 */

const store = new TabSnapshots({
  tabs: browser.tabs,
  tabGroups: browser.tabGroups,
  storage: browser.storage.local,
});

function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

function setStatus(text: string): void {
  el('status').textContent = text;
}

async function refresh(): Promise<void> {
  const list = el<HTMLUListElement>('snapshot-list');
  list.replaceChildren();
  const snapshots = await store.list();
  for (const snapshot of snapshots) {
    const item = document.createElement('li');
    const when = new Date(snapshot.createdAt).toLocaleString();
    const meta = document.createElement('span');
    meta.className = 'meta';
    meta.textContent = `${snapshot.name} — ${snapshot.groupCount} groups, ${snapshot.tabCount} tabs (${when})`;
    item.append(meta);

    const actions = document.createElement('span');
    actions.className = 'actions';

    const restore = document.createElement('button');
    restore.className = 'btn btn-primary btn-sm';
    restore.textContent = 'Restore';
    restore.onclick = async () => {
      const { tabsCreated, groupsCreated } = await store.restore(snapshot.id);
      setStatus(`restored ${tabsCreated} tabs in ${groupsCreated} groups`);
    };

    const rename = document.createElement('button');
    rename.className = 'btn btn-ghost btn-sm';
    rename.textContent = 'Rename';
    rename.onclick = async () => {
      const name = window.prompt('New snapshot name', snapshot.name);
      if (name !== null) {
        await store.rename(snapshot.id, name);
        await refresh();
      }
    };

    const del = document.createElement('button');
    del.className = 'btn btn-ghost btn-sm';
    del.style.color = 'var(--danger)';
    del.textContent = 'Delete';
    del.onclick = async () => {
      await store.delete(snapshot.id);
      await refresh();
    };

    actions.append(restore, rename, del);
    item.append(actions);
    list.appendChild(item);
  }
  if (snapshots.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'empty-row';
    empty.textContent = '还没有快照。';
    list.appendChild(empty);
  }
}

el<HTMLButtonElement>('save').onclick = async () => {
  const input = el<HTMLInputElement>('snapshot-name');
  const name = input.value.trim() || undefined;
  const saved = await store.save(name);
  input.value = '';
  setStatus(
    `saved "${saved.name}": ${saved.groups.length} groups, ${
      saved.groups.reduce((n, g) => n + g.tabs.length, 0) + saved.ungrouped.length
    } tabs`,
  );
  await refresh();
};

void loadPrefs().then((prefs) => applyTheme(prefs.theme));
void refresh();
