import { hex, random } from './bytes.ts';
import type { LockMode } from './contract.ts';
import { all, request, run, saved, transact } from './db.ts';
import { Refused } from './errors.ts';
import {
  type DataKey,
  type Dek,
  decrypt,
  encrypt,
  generate,
  HELD,
  type Held,
  type Kek,
  type Keys,
  type Sealed,
  unwrap,
  wrap,
} from './keys.ts';
import { aad, type VaultRecord } from './records.ts';

export type KeyMessage =
  | { type: 'key'; key: CryptoKey }
  | { type: 'lock' }
  | { type: 'key?' }
  | { type: 'keys'; key?: CryptoKey };

export interface Bus {
  post(message: KeyMessage): void;
}

export interface Snapshot {
  mode: LockMode;
  locked: boolean;
  id: string;
  kek: Kek | null;
  wrapped: Sealed | null;
}

export type Crested = Held & { id: string };

export async function loadKeys(db: IDBDatabase): Promise<Keys> {
  const fresh: Keys = { mode: 'auto', dek: await generate(false), id: hex(random(8)) };
  return transact(db, ['meta'], 'readwrite', async (tx) => {
    const meta = tx.objectStore('meta');
    const stored = (await request(meta.get('keys'))) as Keys | undefined;
    if (stored) return stored;
    await request(meta.put(fresh, 'keys'));
    return fresh;
  });
}

export async function reseal(
  records: VaultRecord[],
  from: DataKey,
  to: DataKey
): Promise<VaultRecord[]> {
  const resealed: VaultRecord[] = [];
  for (const record of records) {
    const label = aad(record.ns, record.kind, record.name);
    const value = await decrypt(from, record.sealed, label);
    const next: VaultRecord = { ...record, sealed: await encrypt(to, value, label) };
    if (record.replaced) {
      const old = await decrypt(from, record.replaced.sealed, label);
      next.replaced = { ...record.replaced, sealed: await encrypt(to, old, label) };
    }
    if (record.previous) {
      next.previous = await encrypt(to, await decrypt(from, record.previous, label), label);
    }
    resealed.push(next);
  }
  return resealed;
}

export const WRONG_KEY = "that key doesn't unlock this vault";

export function unchanged(now: VaultRecord[], then: VaultRecord[]): boolean {
  const stamp = (record: VaultRecord) => `${record.updatedAt}:${record.removedAt ?? ''}`;
  const stamps = new Map(then.map((record) => [record.placeholder, stamp(record)]));
  return now.length === then.length && now.every((r) => stamps.get(r.placeholder) === stamp(r));
}

export class Keyring {
  readonly db: IDBDatabase;
  readonly bus: Bus;
  readonly crest: Crested | null;
  key: DataKey | null = null;
  id = '';
  revision = 0;
  mode: LockMode = 'auto';
  kek: Kek | null = null;
  private wrapped: Keys | null = null;
  listeners = new Set<() => void>();

  constructor(db: IDBDatabase, bus: Bus, crest: Crested | null = null) {
    this.db = db;
    this.bus = bus;
    this.crest = crest;
  }

  get locked(): boolean {
    return this.key === null;
  }

  async load(key: CryptoKey | null = null): Promise<void> {
    const keys = await loadKeys(this.db);
    this.wrapped = keys;
    this.mode = keys.mode;
    this.id = keys.id;
    if (keys.mode === 'auto') {
      this.kek = null;
      if (keys.dek !== HELD) this.set(keys.dek);
      else if (this.crest) this.set(this.crest);
      return;
    }
    this.kek = keys.kek;
    this.key = key;
    if (key === null) this.bus.post({ type: 'key?' });
    this.emit();
  }

  require(): DataKey {
    if (!this.key) throw new Refused('EACCES', 'vault is locked: unlock it in the vault window');
    return this.key;
  }

  use(): Dek {
    return { key: this.require(), id: this.id };
  }

  snapshot(): Snapshot {
    const wrapped = this.wrapped?.mode === 'auto' ? null : (this.wrapped?.wrapped ?? null);
    return { mode: this.mode, locked: this.locked, id: this.id, kek: this.kek, wrapped };
  }

  accept(key: CryptoKey, id: string): void {
    if (this.mode === 'auto' || id !== this.id) {
      throw new Refused('EAGAIN', 'the vault changed while it was unlocked; try again');
    }
    this.set(key);
    this.bus.post({ type: 'key', key });
  }

  async unlock(kek: CryptoKey): Promise<void> {
    if (!this.wrapped || this.wrapped.mode === 'auto') return;
    let key: CryptoKey;
    try {
      key = await unwrap(this.wrapped.wrapped, kek);
    } catch {
      throw new Refused('EACCES', WRONG_KEY);
    }
    this.set(key);
    this.bus.post({ type: 'key', key });
  }

  lock(): void {
    if (this.mode === 'auto' || this.key === null) return;
    this.key = null;
    this.bus.post({ type: 'lock' });
    this.emit();
  }

  async protect(kek: CryptoKey, info: Kek): Promise<void> {
    const fresh = await generate(true);
    const keys: Keys = {
      mode: info.kind,
      wrapped: await wrap(fresh, kek),
      kek: info,
      id: hex(random(8)),
    };
    await this.rekey(await unwrap(keys.wrapped, kek), keys);
  }

  async rekey(key: DataKey, keys: Keys): Promise<void> {
    const from = this.require();
    const records = await transact(this.db, ['records'], 'readonly', (tx) =>
      all<VaultRecord>(tx, 'records')
    );
    await this.commit(keys, await reseal(records, from, key));
    this.set(key);
    this.bus.post(
      keys.mode === 'auto' ? { type: 'keys' } : { type: 'keys', key: key as CryptoKey }
    );
    await saved(this.db);
  }

  async unprotect(): Promise<void> {
    const dek = this.require();
    if (this.crest) return this.rekey(this.crest, { mode: 'auto', dek: HELD, id: this.crest.id });
    await this.commit({ mode: 'auto', dek: dek as CryptoKey, id: this.id }, null);
    this.bus.post({ type: 'keys' });
    await saved(this.db);
  }

  private async commit(keys: Keys, records: VaultRecord[] | null): Promise<void> {
    await run(this.db, ['meta', 'records'], 'readwrite', async (tx) => {
      if (records) {
        const now = await all<VaultRecord>(tx, 'records');
        if (!unchanged(now, records)) {
          throw new Refused('EAGAIN', 'the vault changed while it was re-keyed; try again');
        }
        for (const record of records) await request(tx.objectStore('records').put(record));
      }
      await request(tx.objectStore('meta').put(keys, 'keys'));
    });
    this.wrapped = keys;
    this.mode = keys.mode;
    this.id = keys.id;
    this.kek = keys.mode === 'auto' ? null : keys.kek;
  }

  private inbox: Promise<void> = Promise.resolve();

  receive(message: KeyMessage): Promise<void> {
    this.inbox = this.inbox.then(() => this.handle(message));
    return this.inbox;
  }

  private async handle(message: KeyMessage): Promise<void> {
    if (message.type === 'keys') return this.load(message.key ?? null);
    if (message.type === 'lock' && this.mode !== 'auto') {
      this.key = null;
      this.emit();
    }
    if (message.type === 'key' && this.mode !== 'auto') this.set(message.key);
    if (message.type === 'key?' && this.key && this.mode !== 'auto') {
      this.bus.post({ type: 'key', key: this.key as CryptoKey });
    }
  }

  private set(key: DataKey): void {
    this.key = key;
    this.emit();
  }

  private emit(): void {
    this.revision++;
    for (const listener of this.listeners) listener();
  }
}
