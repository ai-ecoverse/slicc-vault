import { base64, bytesOf, hex, text, unbase64, utf8 } from './bytes.ts';
import type { Channel } from './channel.ts';
import { all, mirror, request, run } from './db.ts';
import { Refused } from './errors.ts';
import { HELD, type Held, type Keys } from './keys.ts';
import { reseal, unchanged } from './lock.ts';
import type { VaultRecord } from './records.ts';

export const LOCK = 'slicc-vault-crest';
export const UNSAVED = 'the vault could not save this on the device; it goes when Crest quits';
export const HYDRATE_TRIES = 3;
const NO_VALUE = 'Crest answered without a value';
const STATE = 'crest';
const MARK = 'key';
const META = 'meta:';
const RECORD = 'records:';
const ENTRY = 'slicc-vault/crest/1\u0000';
const VIEW = '\u0000view';
const BUFFER = '\u0000buffer';
const SESSION_ONLY = /^(announced|sessions):/;

export type Call =
  | { op: 'get'; key: string }
  | { op: 'list' }
  | { op: 'update'; entries: Record<string, string | null> }
  | { op: 'keyEnsure' }
  | { op: 'seal' | 'open'; value: string; ad: string };

export interface Handler {
  postMessage(call: Call): Promise<unknown>;
}

interface State {
  id: string;
  known: Record<string, string>;
  failed: Record<string, string>;
}

export function handler(): Handler | undefined {
  const scope = globalThis as { webkit?: { messageHandlers?: { crestVaultStore?: Handler } } };
  return scope.webkit?.messageHandlers?.crestVaultStore;
}

export function encode(value: unknown): string {
  return JSON.stringify(value, (_, item: unknown) => {
    const view = bytesOf(item);
    if (view) return { [VIEW]: base64(view) };
    return item instanceof ArrayBuffer ? { [BUFFER]: base64(new Uint8Array(item)) } : item;
  });
}

export function decode(text: string): unknown {
  return JSON.parse(text, (_, item: unknown) => {
    const held = item as { [VIEW]?: string; [BUFFER]?: string } | null;
    if (typeof held?.[VIEW] === 'string') return unbase64(held[VIEW]);
    return typeof held?.[BUFFER] === 'string' ? unbase64(held[BUFFER]).buffer : item;
  });
}

export class Crest implements Held {
  readonly native: Handler;
  readonly id: string;

  constructor(native: Handler, id: string) {
    this.native = native;
    this.id = id;
  }

  async text(call: Call): Promise<string> {
    const answer = await this.native.postMessage(call);
    if (typeof answer !== 'string') throw new Refused('EIO', NO_VALUE);
    return answer;
  }

  async seal(
    plain: Uint8Array<ArrayBuffer>,
    ad: Uint8Array<ArrayBuffer>
  ): Promise<Uint8Array<ArrayBuffer>> {
    return unbase64(await this.text({ op: 'seal', value: base64(plain), ad: base64(ad) }));
  }

  async open(
    sealed: Uint8Array<ArrayBuffer>,
    ad: Uint8Array<ArrayBuffer>
  ): Promise<Uint8Array<ArrayBuffer>> {
    return unbase64(await this.text({ op: 'open', value: base64(sealed), ad: base64(ad) }));
  }

  async get(key: string): Promise<string | null> {
    const answer = await this.native.postMessage({ op: 'get', key });
    if (typeof answer === 'string' || answer === null) return answer;
    throw new Refused('EIO', NO_VALUE);
  }

  async list(): Promise<string[]> {
    return (await this.native.postMessage({ op: 'list' })) as string[];
  }

  async update(entries: Record<string, string | null>): Promise<void> {
    await this.native.postMessage({ op: 'update', entries });
  }

  async sealed(name: string, value: unknown): Promise<string> {
    return base64(await this.seal(utf8(encode(value)), utf8(`${ENTRY}${name}`)));
  }

  async opened(name: string, sealed: string): Promise<unknown> {
    return decode(text(await this.open(unbase64(sealed), utf8(`${ENTRY}${name}`))));
  }

  async read(name: string): Promise<unknown> {
    const sealed = await this.get(name);
    return sealed === null ? undefined : this.opened(name, sealed);
  }

  async write(entries: Record<string, unknown>): Promise<void> {
    const sealed: Record<string, string> = {};
    for (const [name, value] of Object.entries(entries))
      sealed[name] = await this.sealed(name, value);
    await this.update(sealed);
  }
}

export async function connect(native: Handler | undefined = handler()): Promise<Crest | null> {
  if (!native) return null;
  try {
    const id = await native.postMessage({ op: 'keyEnsure' });
    return typeof id === 'string' ? new Crest(native, id) : null;
  } catch {
    return null;
  }
}

async function print(name: string, value: unknown): Promise<string> {
  const kept = name.startsWith(RECORD) ? { ...(value as object), usedAt: undefined } : value;
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(encode(kept)))));
}

function recordName(record: VaultRecord): string {
  return `${RECORD}${JSON.stringify([record.ns, record.kind, record.name])}`;
}

async function current(tx: IDBTransaction): Promise<Map<string, unknown>> {
  const meta = tx.objectStore('meta');
  const [keys, values, records] = await Promise.all([
    request(meta.getAllKeys()),
    request(meta.getAll()),
    all<VaultRecord>(tx, 'records'),
  ]);
  const found = new Map<string, unknown>();
  keys.forEach((key, i) => {
    const name = String(key);
    if (name !== STATE && !SESSION_ONLY.test(name)) found.set(`${META}${name}`, values[i]);
  });
  for (const record of records) found.set(recordName(record), record);
  return found;
}

type Hydrated = 'plain' | 'same' | 'switched' | 'again';

export class Mirror {
  readonly db: IDBDatabase;
  readonly crest: Crest;
  queued: Promise<void> | null = null;

  constructor(db: IDBDatabase, crest: Crest) {
    this.db = db;
    this.crest = crest;
  }

  async hydrate(): Promise<Hydrated> {
    const local = await run(this.db, ['meta', 'records'], 'readonly', async (tx) => {
      const meta = tx.objectStore('meta');
      return {
        keys: (await request(meta.get('keys'))) as Keys | undefined,
        state: (await request(meta.get(STATE))) as State | undefined,
        held: await all<VaultRecord>(tx, 'records'),
      };
    });
    if (local.state) return local.state.id === this.crest.id ? 'same' : 'plain';
    if (local.keys && local.keys.mode !== 'auto') return 'plain';
    const names = await this.crest.list();
    const mark = names.includes(MARK) ? await this.crest.get(MARK) : null;
    const known: Record<string, string> = {};
    const saved = new Map<string, unknown>();
    for (const name of names.filter((item) => item !== MARK)) {
      const kept = mark === this.crest.id && (name.startsWith(META) || name.startsWith(RECORD));
      if (kept)
        saved.set(name, await this.crest.opened(name, (await this.crest.get(name)) as string));
      else known[name] = '';
    }
    const stored = saved.get(`${META}keys`) as Keys | undefined;
    if (stored && local.held.length > 0) return 'plain';
    const from = local.keys?.dek === HELD ? this.crest : (local.keys?.dek as CryptoKey);
    const resealed = stored ? [] : await reseal(local.held, from, this.crest);
    const keys: Keys = stored ?? { mode: 'auto', dek: HELD, id: this.crest.id };
    for (const [name, value] of saved) known[name] = await print(name, value);
    const settled = await run(this.db, ['meta', 'records'], 'readwrite', async (tx) => {
      const meta = tx.objectStore('meta');
      const records = tx.objectStore('records');
      const latest = (await request(meta.get('keys'))) as Keys | undefined;
      const held = await all<VaultRecord>(tx, 'records');
      if (latest?.id !== local.keys?.id || !unchanged(held, local.held)) return false;
      for (const [name, value] of saved) {
        if (name.startsWith(RECORD)) await request(records.put(value));
        else await request(meta.put(value, name.slice(META.length)));
      }
      for (const record of resealed) await request(records.put(record));
      await request(meta.put(keys, 'keys'));
      await request(meta.put({ id: this.crest.id, known, failed: {} }, STATE));
      return true;
    });
    if (!settled) return 'again';
    return local.keys ? 'switched' : 'same';
  }

  async write(retry: boolean): Promise<void> {
    const { now, state } = await run(this.db, ['meta', 'records'], 'readonly', async (tx) => ({
      now: await current(tx),
      state: (await request(tx.objectStore('meta').get(STATE))) as State,
    }));
    const prints = new Map<string, string>();
    for (const [name, value] of now) prints.set(name, await print(name, value));
    const changed = [...prints.keys()].filter((name) => state.known[name] !== prints.get(name));
    const gone = Object.keys(state.known).filter((name) => !prints.has(name));
    const touched = [...changed, ...gone];
    const stamp = (name: string) => prints.get(name) ?? '';
    if (!touched.some((name) => retry || state.failed[name] !== stamp(name))) return;
    const entries: Record<string, string | null> = { [MARK]: this.crest.id };
    for (const name of gone) entries[name] = null;
    try {
      for (const name of changed) entries[name] = await this.crest.sealed(name, now.get(name));
      await this.crest.update(entries);
    } catch {
      const failed = { ...state.failed };
      for (const name of touched) failed[name] = stamp(name);
      await this.save({ ...state, failed });
      throw new Refused('EAGAIN', UNSAVED);
    }
    const known = { ...state.known };
    for (const name of changed) known[name] = stamp(name);
    for (const name of gone) delete known[name];
    await this.save({ id: state.id, known, failed: {} });
  }

  save(state: State): Promise<void> {
    return run(this.db, ['meta'], 'readwrite', async (tx) => {
      await request(tx.objectStore('meta').put(state, STATE));
    });
  }

  flush(retry = false): Promise<void> {
    if (retry) return navigator.locks.request(LOCK, () => this.write(true));
    this.queued ??= Promise.resolve().then(() =>
      navigator.locks.request(LOCK, () => {
        this.queued = null;
        return this.write(false);
      })
    );
    return this.queued;
  }
}

export async function adopt(db: IDBDatabase, crest: Crest, bus: Channel): Promise<boolean> {
  const store = new Mirror(db, crest);
  let hydrated: Hydrated = 'again';
  try {
    for (let tries = 0; hydrated === 'again' && tries < HYDRATE_TRIES; tries++)
      hydrated = await navigator.locks.request(LOCK, () => store.hydrate());
  } catch {
    return false;
  }
  if (hydrated === 'plain' || hydrated === 'again') return false;
  mirror(db, () => store.flush());
  await store.flush(true).catch(() => {});
  if (hydrated === 'switched') bus.post({ type: 'keys' });
  return true;
}
