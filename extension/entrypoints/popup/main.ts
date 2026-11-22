import { browser } from 'wxt/browser';

import '../../lib/ui/base.css';

import { ViperClient } from '../../lib/client';
import type { MessageChannel } from '../../lib/client';
import { PopupModel, type UiMode, type View } from '../../lib/popup-model';
import type { ListBookmark, Request, Response } from '../../lib/protocol';
import { SessionController } from '../../lib/session-controller';
import { applyTheme, loadPrefs } from '../../lib/ui/prefs';

/**
 * Popup (MV3 action): the management UI for ticket 05 — first-run master
 * password creation, unlock form, lock button, status display, and the
 * plaintext metadata list that stays readable while locked (§7.4). The
 * popup never touches the native port: it relays requests through the
 * background service worker, which owns the shim connection.
 */

/** Relays protocol requests to the background's controller. */
class BackgroundChannel implements MessageChannel {
  async call(request: Request): Promise<Response> {
    return (await browser.runtime.sendMessage({
      type: 'core-request',
      request,
    })) as Response;
  }
}

/** Maps `View` calls onto the popup DOM. */
class DomView implements View {
  private el<T extends HTMLElement>(id: string): T {
    return document.getElementById(id) as T;
  }

  setMode(mode: UiMode): void {
    for (const section of document.querySelectorAll('section[data-mode]')) {
      (section as HTMLElement).hidden = section.getAttribute('data-mode') !== mode;
    }
  }

  setStatus(text: string): void {
    this.el('status').textContent = text;
  }

  setError(message: string): void {
    this.el('error').textContent = message;
  }

  setBookmarks(bookmarks: ListBookmark[]): void {
    const list = this.el<HTMLUListElement>('bookmark-list');
    list.replaceChildren();
    for (const bookmark of bookmarks) {
      const item = document.createElement('li');
      item.textContent =
        bookmark.records.length > 0
          ? `${bookmark.title} — ${bookmark.records.map((r) => r.name).join(', ')}`
          : bookmark.title;
      list.appendChild(item);
    }
    this.el('bookmarks').hidden = bookmarks.length === 0;
  }
}

const model = new PopupModel(
  new SessionController(new ViperClient(new BackgroundChannel())),
  new DomView(),
);

function input(id: string): HTMLInputElement {
  return document.getElementById(id) as HTMLInputElement;
}

document.getElementById('create-btn')!.addEventListener('click', () => {
  const password = input('create-pw').value;
  input('create-pw').value = '';
  void model.createMasterPassword(password);
});
document.getElementById('unlock-btn')!.addEventListener('click', () => {
  const password = input('unlock-pw').value;
  input('unlock-pw').value = '';
  void model.unlock(password);
});
document.getElementById('lock-btn')!.addEventListener('click', () => {
  void model.lock();
});
document.getElementById('manage-btn')!.addEventListener('click', () => {
  void browser.tabs.create({ url: browser.runtime.getURL('/manage.html') });
  window.close();
});

void loadPrefs().then((prefs) => applyTheme(prefs.theme));
void model.init();
