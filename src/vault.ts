import { type Channel, channel, type Message, type Part } from './channel.ts';
import { type Config, loaded } from './config.ts';
import type { PopupState, ScrubState, VaultEvent, VaultStatus } from './contract.ts';
import { adopt, type Crest, connect } from './crest.ts';
import { open } from './db.ts';
import { Exec } from './exec.ts';
import { Holder } from './holders.ts';
import { Keyring } from './lock.ts';
import { watch } from './mailbox.ts';
import { EMPTY, type Policy } from './policy.ts';
import {
  backupState,
  MAX_VALUES,
  onBump,
  records,
  reminder,
  scrubVersion,
  valueBytes,
} from './records.ts';
import { Refresher } from './refresh.ts';
import { pending, waiting } from './requests.ts';
import { loadPolicy, loadStored } from './rules.ts';
import { Scrubbers } from './scrubbers.ts';
import type { Context } from './sealed.ts';
import { Sessions } from './session.ts';

export type Listener = (ns: string, parts: Part[]) => void | Promise<void>;

export interface Vault {
  db: IDBDatabase;
  config: Config;
  keyring: Keyring;
  bus: Channel;
  crest: Crest | null;
  heard(nonce: string, state: PopupState): void;
  onPopup(listener: (nonce: string, state: PopupState) => void): void;
  policy(ns: string): Policy;
  loadPolicy(ns: string): Promise<Policy>;
  now(): number;
  changed(ns: string, parts: Part[]): Promise<void>;
  onChange(listener: Listener): () => void;
  emit(ns: string, event: VaultEvent): void;
  broadcast(ns: string, event: VaultEvent): void;
  sudoGids: Map<string, number>;
  onEvent(listener: (ns: string, event: VaultEvent) => void): void;
  context(ns: string): Context;
  scrub(ns: string): Promise<ScrubState>;
  scrubbers: Scrubbers;
  exec: Exec;
  sessions: Sessions;
  refresher: Refresher;
  status(ns: string): Promise<VaultStatus>;
  holder: Holder;
}

export interface Options {
  db?: IDBDatabase;
  bus?: Channel;
  config?: Config;
  now?: () => number;
  crest?: Crest | null;
  framed?: boolean;
}

export async function start(options: Options = {}): Promise<Vault> {
  const [db, config, crest] = await Promise.all([
    options.db ?? open(),
    options.config ?? loaded(),
    options.crest !== undefined || options.db ? (options.crest ?? null) : connect(),
  ]);
  const bus = options.bus ?? channel();
  const framed = options.framed ?? globalThis.self !== globalThis.top;
  if (crest && framed) await adopt(db, crest, bus);
  const keyring = new Keyring(db, bus, crest);
  const popups = new Set<(nonce: string, state: PopupState) => void>();
  const now = options.now ?? Date.now;
  const listeners = new Set<Listener>();
  const policies = new Map<string, Policy>();
  const eventListeners = new Set<(ns: string, event: VaultEvent) => void>();
  const notify = async (ns: string, parts: Part[]) => {
    await Promise.all([...listeners].map((listener) => listener(ns, parts)));
  };
  const vault: Vault = {
    scrubbers: undefined as unknown as Scrubbers,
    exec: undefined as unknown as Exec,
    sessions: undefined as unknown as Sessions,
    refresher: undefined as unknown as Refresher,
    db,
    config,
    keyring,
    holder: new Holder(),
    bus,
    crest,
    heard(nonce, state) {
      bus.post({ type: 'popup', nonce, state });
      for (const listener of popups) listener(nonce, state);
    },
    onPopup(listener) {
      popups.add(listener);
    },
    now,
    policy: (ns) => policies.get(ns) ?? EMPTY,
    async loadPolicy(ns) {
      const loaded = await loadPolicy(db, ns);
      policies.set(ns, loaded);
      return loaded;
    },

    async changed(ns, parts) {
      bus.post({ type: 'changed', ns, parts });
      await notify(ns, parts);
    },
    onChange(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    sudoGids: new Map(),
    emit(ns, event) {
      for (const listener of eventListeners) listener(ns, event);
    },
    broadcast(ns, event) {
      vault.emit(ns, event);
      bus.post({ type: 'event', ns, event });
    },
    onEvent(listener) {
      eventListeners.add(listener);
    },
    context(ns) {
      return {
        db,
        ns,
        keyring,
        exec: vault.exec,
        policy: () => vault.policy(ns),
        loadPolicy: () => vault.loadPolicy(ns),
        now,
        changed: () => vault.changed(ns, ['secrets', 'requests', 'audit']),
        emit: (event) => vault.broadcast(ns, event),
        watch: (listener) =>
          vault.onChange((space) => {
            if (space === ns) listener();
          }),
        sudoGid: () => vault.sudoGids.get(ns) ?? null,
        clean: async () => {
          const scrubber = await vault.scrubbers.get(ns);
          return scrubber ? (text) => scrubber.text(text).text : null;
        },
        holdsAnother: (record, value) => vault.scrubbers.holdsAnother(ns, record, value),
        holder: vault.holder,
      };
    },
    async scrub(ns) {
      const [held, version] = await Promise.all([records(db, ns), scrubVersion(db, ns)]);
      const needed = held.length > 0;
      const fits = valueBytes(held) <= MAX_VALUES;
      return { needed, version, ready: fits && vault.scrubbers.ready(ns, needed, version) };
    },
    async status(ns) {
      const [backup, held, stored] = await Promise.all([
        backupState(db, ns),
        records(db, ns),
        loadStored(db, ns),
      ]);
      const secrets = held.some((record) => record.kind === 'secret');
      return {
        version: config.version,
        protocol: 1,
        capabilities: {
          forward: 1,
          leases: 1,
          kernelOAuth: 1,
          streamWiden: 1,
          mcpScrub: 2,
          mcpClassify: 1,
        },
        origin: ns,
        locked: keyring.locked,
        lock: keyring.mode,
        scrub: await vault.scrub(ns),
        waiting: (await waiting(db, ns, now())).map(pending),
        exportedAt: backup.exportedAt,
        backupReminder: reminder(backup, secrets),
        policy: stored.last ?? [],
      };
    },
  };
  bus.listen((message: Message) => {
    if (message.type === 'changed') void reload(message.ns, message.parts);
    else if (message.type === 'scrub') vault.scrubbers.touch(message.ns);
    else if (message.type === 'event') vault.emit(message.ns, message.event);
    else if (message.type === 'popup')
      for (const listener of popups) listener(message.nonce, message.state);
    else if (message.type === 'watch') void watch(vault, message.nonce);
    else void keyring.receive(message);
  });
  vault.scrubbers = new Scrubbers(vault);
  onBump((ns) => {
    vault.scrubbers.touch(ns);
    bus.post({ type: 'scrub', ns });
  });
  vault.exec = new Exec(vault);
  vault.sessions = new Sessions(vault);
  vault.refresher = new Refresher(vault);
  const reload = async (ns: string, parts: Part[]) => {
    if (parts.includes('exits') && policies.has(ns)) await vault.loadPolicy(ns);
    await notify(ns, parts);
  };
  await keyring.load();
  return vault;
}
