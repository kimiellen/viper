import { isError, type ViperClient } from './client';

/**
 * Plaintext export / import + export-age reminder (spec stories 30,
 * 36–39; ADR-0001 恢复合同; ticket 11).
 *
 * The management page shows the age of the latest plaintext export
 * PERSISTENTLY and warns once it is older than [`EXPORT_WARN_AGE_MS`] —
 * this is the safeguard of the recovery contract: a master-password
 * change (clear local data → create the new password → import) is only
 * possible with a plaintext export in hand, so the user must be reminded
 * to keep one fresh.
 *
 * The model is DOM-free: the entrypoint maps `BackupView` calls onto
 * nodes and supplies `chrome.storage.local` through `KeyValueStore` plus
 * a `download` seam (Blob + anchor click).
 */

/** Documented reminder threshold: warn when the latest plaintext export
 *  is older than 7 days (spec story 37; ADR-0001 consequences). */
export const EXPORT_WARN_AGE_MS = 7 * 24 * 60 * 60 * 1000;

/** chrome.storage.local key for the latest export timestamp (epoch ms). */
export const LAST_EXPORT_KEY = 'lastPlaintextExportAt';

/** Human-readable age of the latest export (epoch ms), e.g. "3 days ago". */
export function formatLastExport(lastExportAt: number | null, now: number = Date.now()): string {
  if (lastExportAt === null) return 'never exported';
  const ageMs = Math.max(0, now - lastExportAt);
  const minutes = Math.floor(ageMs / 60_000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? '' : 's'} ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} hour${hours === 1 ? '' : 's'} ago`;
  const days = Math.floor(hours / 24);
  return `${days} day${days === 1 ? '' : 's'} ago`;
}

/** The reminder text once the latest export is too old (or missing);
 *  `null` while the export is fresh. */
export function exportWarning(
  lastExportAt: number | null,
  now: number = Date.now(),
): string | null {
  if (lastExportAt === null) {
    return 'Never exported. A master-password change needs a plaintext export (clear → create → import); export now.';
  }
  const ageMs = now - lastExportAt;
  if (ageMs <= EXPORT_WARN_AGE_MS) return null;
  return `Latest plaintext export is ${formatLastExport(lastExportAt, now)}. Without a fresh export, a master-password change makes the vault unrecoverable (ADR-0001). Export now.`;
}

/** The slice of chrome.storage.local the model needs (injectable). */
export interface KeyValueStore {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
}

/** What the backup panel renders to (DOM adapter in the entrypoint). */
export interface BackupView {
  /** Persistent display of the latest export's age. */
  setLastExport(text: string): void;
  /** The past-threshold reminder, or null to clear it. */
  setExportWarning(warning: string | null): void;
  setError(message: string): void;
  setStatus(message: string): void;
}

/**
 * The backup panel's orchestration: export (download + persist the
 * timestamp), import (the core validates fully before writing), and
 * destroy-vault (password-change step 1). All vault policy lives in the
 * core; this model only sequences calls and owns the export-age state.
 */
export class BackupModel {
  constructor(
    private readonly client: ViperClient,
    private readonly store: KeyValueStore,
    private readonly view: BackupView,
    private readonly download: (filename: string, text: string) => void,
  ) {}

  /** Render the persisted last-export age + warning (call on page load
   *  and after every export). */
  async refresh(now: number = Date.now()): Promise<void> {
    const raw = await this.store.get(LAST_EXPORT_KEY);
    const lastExportAt = typeof raw === 'number' ? raw : null;
    this.view.setLastExport(formatLastExport(lastExportAt, now));
    this.view.setExportWarning(exportWarning(lastExportAt, now));
  }

  /** 「导出明文备份」: fetch the document from the core, offer it as a
   *  download, persist the timestamp. Returns success. */
  async exportNow(): Promise<boolean> {
    this.view.setError('');
    const response = await this.client.exportPlaintext();
    if (isError(response)) {
      this.view.setError(response.message);
      return false;
    }
    if (response.result !== 'exported') return false;
    const stamp = new Date(response.exported_at).toISOString().replace(/[:.]/g, '-');
    this.download(`viper-export-${stamp}.json`, response.json);
    await this.store.set(LAST_EXPORT_KEY, response.exported_at);
    await this.refresh();
    this.view.setStatus('Plaintext export downloaded. Store it somewhere safe — it is NOT encrypted.');
    return true;
  }

  /** 「导入明文备份」: the core validates the whole document first (iron
   *  rule 3); a rejection writes nothing. Returns success. */
  async importJson(json: string): Promise<boolean> {
    this.view.setError('');
    const response = await this.client.importPlaintext(json);
    if (isError(response)) {
      this.view.setError(response.message);
      return false;
    }
    if (response.result !== 'ok') return false;
    this.view.setStatus('Import complete: the vault was replaced atomically, secrets re-encrypted.');
    return true;
  }

  /** 「清除本地数据」 — password-change step 1 (ADR-0001: clear → create
   *  → import). The confirmation prompt is the entrypoint's job.
   *  Returns success. */
  async destroyVault(): Promise<boolean> {
    this.view.setError('');
    const response = await this.client.destroyVault();
    if (isError(response)) {
      this.view.setError(response.message);
      return false;
    }
    if (response.result !== 'ok') return false;
    this.view.setStatus(
      'Local vault data cleared. Step 2: create the NEW master password (open the popup), then step 3: import your plaintext export here.',
    );
    return true;
  }
}
