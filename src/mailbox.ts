import { hex, random } from './bytes.ts';
import { type Carried, carry, pair, published, received } from './carry.ts';
import type { LockMode, PopupState, VaultError } from './contract.ts';
import type { Crest } from './crest.ts';
import { Refused, refusal } from './errors.ts';
import { claim, drop, type Handoff, hand, INTENT_LIFETIME, since } from './intents.ts';
import { generate, type Kek, type Keys, type Sealed, unwrap, wrap } from './keys.ts';
import { type Keyring, type Snapshot, WRONG_KEY } from './lock.ts';

export const POLL = 250;
export const ANSWER_WAIT = 30000;
export const OPEN_WAIT = 30000;
export const UNANSWERED = "SLICC's vault didn't answer: keep SLICC open and try again";
export const EXPIRED = 'This window was idle too long: close it and open it again from SLICC';

export interface Posted {
  nonce: string;
  ns: string;
  intent: Handoff['intent'];
  createdAt: number;
  opener: JsonWebKey;
  lock: Snapshot;
}

type Order =
  | { type: 'key'; id: string; carried: Carried }
  | { type: 'protect'; keys: Keys; carried: Carried }
  | { type: 'unprotect' }
  | { type: 'lock' };

type Note = { seq: number } & ({ type: 'state'; state: PopupState } | Order);

interface Answer {
  seq: number;
  lock: Snapshot;
  error?: VaultError;
}

type Followed = Handoff & { pending?: Answer };

export interface Watching {
  db: IDBDatabase;
  crest: Crest | null;
  keyring: Keyring;
  now(): number;
  heard(nonce: string, state: PopupState): void;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function slot(kind: 'intent' | 'popup' | 'opener', nonce: string): string {
  return `${kind}:${nonce}`;
}

export async function post(watching: Watching, crest: Crest, handoff: Handoff): Promise<void> {
  const own = await pair();
  await hand(watching.db, { ...handoff, own: own.privateKey });
  const posted: Posted = {
    nonce: handoff.nonce,
    ns: handoff.ns,
    intent: handoff.intent,
    createdAt: handoff.createdAt,
    opener: await published(own.publicKey),
    lock: watching.keyring.snapshot(),
  };
  await crest.write({ [slot('intent', handoff.nonce)]: posted });
}

async function answer(
  keyring: Keyring,
  note: Order & { seq: number },
  own: CryptoKey,
  nonce: string
) {
  try {
    if (note.type === 'key') keyring.accept(await received(note.carried, own, nonce), note.id);
    else if (note.type === 'protect') {
      await keyring.rekey(await received(note.carried, own, nonce), note.keys);
    } else if (note.type === 'unprotect') await keyring.unprotect();
    else keyring.lock();
    return { seq: note.seq, lock: keyring.snapshot() };
  } catch (error) {
    return { seq: note.seq, lock: keyring.snapshot(), error: refusal(error) };
  }
}

async function replied(
  watching: Watching,
  crest: Crest,
  handoff: Followed,
  answers: Answer[]
): Promise<boolean> {
  const pending = handoff.pending;
  if (!pending || watching.now() - since(handoff) > ANSWER_WAIT) return true;
  try {
    await crest.write({ [slot('opener', handoff.nonce)]: [...answers, pending] });
  } catch {
    return false;
  }
  answers.push(pending);
  return true;
}

async function follow(watching: Watching, crest: Crest, nonce: string): Promise<void> {
  let handoff: Followed | undefined = await claim(watching.db, nonce, watching.now());
  if (!handoff?.own) return;
  const own = handoff.own;
  const replies = slot('opener', nonce);
  const answers =
    ((await crest.read(replies).catch(() => undefined)) as Answer[] | undefined) ?? [];
  let last: string | null = null;
  let finished = false;
  while (!finished && (await claim(watching.db, nonce, watching.now()))) {
    await sleep(POLL);
    const sealed = await crest.get(slot('popup', nonce)).catch(() => null);
    if (sealed === null && watching.now() - handoff.createdAt > OPEN_WAIT) break;
    if (sealed === null || sealed === last) continue;
    last = sealed;
    const notes = (await crest.opened(slot('popup', nonce), sealed).catch(() => [])) as Note[];
    for (const note of notes.filter((item) => item.seq > (handoff?.seen ?? 0))) {
      if (note.type === 'state') {
        watching.heard(nonce, note.state);
        finished ||= note.state !== 'opened';
      } else if (handoff.pending?.seq !== note.seq) {
        const pending = await answer(watching.keyring, note, own, nonce);
        handoff = { ...handoff, pending, heardAt: watching.now() };
        await hand(watching.db, handoff);
      }
      if (!(await replied(watching, crest, handoff, answers))) {
        last = null;
        break;
      }
      handoff = { ...handoff, seen: note.seq, heardAt: watching.now(), pending: undefined };
      await hand(watching.db, handoff);
    }
  }
  await drop(watching.db, nonce);
  const gone = { [slot('intent', nonce)]: null, [slot('popup', nonce)]: null, [replies]: null };
  await crest.update(gone).catch(() => {});
}

export function watch(watching: Watching, nonce: string): Promise<void> {
  const crest = watching.crest;
  if (!crest) return Promise.resolve();
  return navigator.locks.request(`slicc-vault-popup:${nonce}`, () =>
    follow(watching, crest, nonce)
  );
}

export class Remote {
  readonly crest: Crest;
  readonly posted: Posted;
  state: Snapshot;
  notes: Note[] = [];
  sending: Promise<void> = Promise.resolve();
  wait = ANSWER_WAIT;
  said: number;

  constructor(crest: Crest, posted: Posted) {
    this.crest = crest;
    this.posted = posted;
    this.state = posted.lock;
    this.said = posted.createdAt;
  }

  get locked(): boolean {
    return this.state.locked;
  }

  get mode(): LockMode {
    return this.state.mode;
  }

  get kek(): Kek | null {
    return this.state.kek;
  }

  async unlock(kek: CryptoKey): Promise<void> {
    let dek: CryptoKey;
    try {
      dek = await unwrap(this.state.wrapped as Sealed, kek, true);
    } catch {
      throw new Refused('EACCES', WRONG_KEY);
    }
    const carried = await carry(dek, this.posted.opener, this.posted.nonce);
    await this.ask({ type: 'key', id: this.state.id, carried });
  }

  async protect(kek: CryptoKey, info: Kek): Promise<void> {
    const fresh = await generate(true);
    const keys: Keys = {
      mode: info.kind,
      wrapped: await wrap(fresh, kek),
      kek: info,
      id: hex(random(8)),
    };
    await this.ask({
      type: 'protect',
      keys,
      carried: await carry(fresh, this.posted.opener, this.posted.nonce),
    });
  }

  unprotect(): Promise<void> {
    return this.ask({ type: 'unprotect' });
  }

  lock(): Promise<void> {
    return this.ask({ type: 'lock' });
  }

  post(state: PopupState): Promise<void> {
    this.send({ type: 'state', state });
    return this.sending;
  }

  send(order: Order | { type: 'state'; state: PopupState }): number {
    const seq = this.notes.length + 1;
    this.notes.push({ seq, ...order });
    this.said = Date.now();
    const notes = [...this.notes];
    const name = slot('popup', this.posted.nonce);
    this.sending = this.sending.catch(() => {}).then(() => this.crest.write({ [name]: notes }));
    return seq;
  }

  async ask(order: Order): Promise<void> {
    if (Date.now() - this.said > INTENT_LIFETIME) throw new Refused('ETIMEDOUT', EXPIRED);
    const seq = this.send(order);
    await this.sending;
    for (const deadline = Date.now() + this.wait; Date.now() < deadline; ) {
      await sleep(POLL);
      const read = this.crest.read(slot('opener', this.posted.nonce)).catch(() => undefined);
      const found = ((await read) as Answer[] | undefined)?.find((item) => item.seq === seq);
      if (!found) continue;
      this.state = found.lock;
      if (found.error) throw new Refused(found.error.code, found.error.message);
      return;
    }
    throw new Refused('ETIMEDOUT', UNANSWERED);
  }
}

export async function claimed(crest: Crest, key: string, now: number): Promise<Remote | undefined> {
  const posted = (await crest.read(slot('intent', key)).catch(() => undefined)) as
    | Posted
    | undefined;
  return posted && now - posted.createdAt <= INTENT_LIFETIME
    ? new Remote(crest, posted)
    : undefined;
}
