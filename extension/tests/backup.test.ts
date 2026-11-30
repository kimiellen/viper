/**
 * Plaintext export / import + export-age reminder (spec stories 30,
 * 36–39; ADR-0001 恢复合同; ticket 11).
 *
 * Contract tests run against the protocol MockCore; the age/warning
 * logic is pure and tested directly.
 */
import { describe, expect, it } from 'vitest';

import {
  BackupModel,
  EXPORT_WARN_AGE_MS,
  exportWarning,
  formatLastExport,
  type BackupView,
  type KeyValueStore,
} from '../lib/backup';
import { ViperClient } from '../lib/client';
import { MockCore } from '../lib/mock-core';

const DAY_MS = 24 * 60 * 60 * 1000;
const NOW = 1_800_000_000_000;

function memoryStore(initial: Record<string, unknown> = {}): KeyValueStore & {
  data: Record<string, unknown>;
} {
  return {
    data: { ...initial },
    get(key: string) {
      return Promise.resolve(this.data[key]);
    },
    set(key: string, value: unknown) {
      this.data[key] = value;
      return Promise.resolve();
    },
  };
}

function recordingView(): BackupView & {
  lastExport: string[];
  warnings: Array<string | null>;
  errors: string[];
  statuses: string[];
} {
  return {
    lastExport: [],
    warnings: [],
    errors: [],
    statuses: [],
    setLastExport(text: string) {
      this.lastExport.push(text);
    },
    setExportWarning(warning: string | null) {
      this.warnings.push(warning);
    },
    setError(message: string) {
      this.errors.push(message);
    },
    setStatus(message: string) {
      this.statuses.push(message);
    },
  };
}

describe('export-age reminder (spec story 37)', () => {
  it('warns when there was never an export', () => {
    expect(exportWarning(null, NOW)).toMatch(/never/i);
    expect(formatLastExport(null)).toMatch(/never/i);
  });

  it('is quiet for a fresh export', () => {
    expect(exportWarning(NOW - DAY_MS, NOW)).toBeNull();
    expect(formatLastExport(NOW - DAY_MS, NOW)).toBe('1 day ago');
  });

  it('warns once the export is older than the documented threshold', () => {
    // The threshold is a documented constant (7 days).
    expect(EXPORT_WARN_AGE_MS).toBe(7 * DAY_MS);
    expect(exportWarning(NOW - EXPORT_WARN_AGE_MS + 1, NOW)).toBeNull();
    const warning = exportWarning(NOW - EXPORT_WARN_AGE_MS - 1, NOW);
    expect(warning).toMatch(/7 days/i);
    expect(warning).toMatch(/master.password/i);
  });

  it('formats ages human-readably', () => {
    expect(formatLastExport(NOW, NOW)).toBe('just now');
    expect(formatLastExport(NOW - 3 * 60 * 60 * 1000, NOW)).toBe('3 hours ago');
    expect(formatLastExport(NOW - 26 * 60 * 60 * 1000, NOW)).toBe('1 day ago');
    expect(formatLastExport(NOW - 30 * DAY_MS, NOW)).toBe('30 days ago');
  });
});

describe('BackupModel over MockCore', () => {
  function setup(vault = true) {
    const core = new MockCore({ paired: true, vault: vault ? { password: 'pw' } : undefined });
    const client = new ViperClient(core.channel());
    const store = memoryStore();
    const view = recordingView();
    const downloads: Array<{ filename: string; text: string }> = [];
    const model = new BackupModel(client, store, view, (filename, text) => {
      downloads.push({ filename, text });
    });
    return { core, client, store, view, model, downloads };
  }

  it('renders the persisted last-export time on refresh', async () => {
    const { model, store, view } = setup();
    await store.set('lastPlaintextExportAt', NOW - 40 * DAY_MS);
    await model.refresh(NOW);
    expect(view.lastExport.at(-1)).toBe('40 days ago');
    expect(view.warnings.at(-1)).toMatch(/master.password/i);
  });

  it('export downloads the document and persists the timestamp', async () => {
    const { core, client, model, store, view, downloads } = setup();
    await client.unlock('pw');
    await client.call({
      op: 'create-record',
      bookmark_id: await seed(core),
      record: { template: 'secret', name: 'api-key', content: 's3cr3t' },
    });
    const before = Date.now();
    await model.exportNow();
    const after = Date.now();

    expect(downloads).toHaveLength(1);
    expect(downloads[0]!.filename).toMatch(/^viper-export-.*\.json$/);
    const doc = JSON.parse(downloads[0]!.text);
    expect(doc.app).toBe('viper');
    expect(doc.version).toBe(1);
    expect(doc.exportedAt).toBeGreaterThanOrEqual(before);

    const stored = (await store.get('lastPlaintextExportAt')) as number;
    expect(stored).toBeGreaterThanOrEqual(before);
    await model.refresh(after);
    expect(view.warnings.at(-1)).toBeNull();
  });

  async function seed(core: MockCore): Promise<string> {
    const client = new ViperClient(core.channel());
    const created = await client.createBookmark({ title: 'mail', remarks: '', tags: [], linkedInfos: [], urls: [] });
    if (created.result !== 'bookmark-created') throw new Error('seed failed');
    return created.bookmark_id;
  }

  it('export on a locked vault surfaces the core error and stores nothing', async () => {
    const { model, store, view, downloads } = setup();
    await model.exportNow();
    expect(downloads).toHaveLength(0);
    expect(await store.get('lastPlaintextExportAt')).toBeUndefined();
    expect(view.errors.at(-1)).toMatch(/locked/i);
  });

  it('password-change roundtrip: export → destroy → create → import keeps data', async () => {
    const { core, client, model, downloads } = setup();
    await client.unlock('pw');
    const bookmarkId = await seed(core);
    await client.call({
      op: 'create-record',
      bookmark_id: bookmarkId,
      record: { template: 'secret', name: 'api-key', content: 's3cr3t' },
    });

    await model.exportNow();
    const exported = downloads[0]!.text;

    // Step 1: clear local data.
    const destroyed = await model.destroyVault();
    expect(destroyed).toBe(true);
    const status = await client.status();
    expect(status).toEqual({ result: 'status', state: 'no-vault', unlock_mode: 'manual' });

    // Step 2: new master password (the popup's first-run prompt).
    expect(await client.create('new-pw')).toEqual({ result: 'ok' });

    // Step 3: import the plaintext export.
    const imported = await model.importJson(exported);
    expect(imported).toBe(true);
    const fetched = await client.get(`${bookmarkId}/api-key`);
    expect(fetched).toMatchObject({ result: 'secret', content: 's3cr3t' });
  });

  it('a bad import file is rejected and the vault is untouched', async () => {
    const { core, client, model, view } = setup();
    await client.unlock('pw');
    const bookmarkId = await seed(core);
    await client.call({
      op: 'create-record',
      bookmark_id: bookmarkId,
      record: { template: 'secret', name: 'api-key', content: 's3cr3t' },
    });

    const imported = await model.importJson('{ not json');
    expect(imported).toBe(false);
    expect(view.errors.at(-1)).toBeTruthy();
    // Nothing changed: the record still serves.
    const fetched = await client.get(`${bookmarkId}/api-key`);
    expect(fetched).toMatchObject({ result: 'secret', content: 's3cr3t' });
  });

  it('import requires a parseable viper export document', async () => {
    const { client, model, view } = setup();
    await client.unlock('pw');
    const imported = await model.importJson(JSON.stringify({ app: 'vipper', version: 2 }));
    expect(imported).toBe(false);
    const last = view.errors.at(-1) ?? '';
    expect(last.length).toBeGreaterThan(0);
  });
});
