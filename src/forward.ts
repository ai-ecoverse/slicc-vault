import type { Scrubber } from '@ai-ecoverse/slicc-scrub';
import type { ErrorCause, ExitName, Stamp } from './contract.ts';
import { all, request, transact } from './db.ts';
import { Refused } from './errors.ts';
import { carries, decoded, type Head, type Prepared, prepare, type Traits } from './inject.ts';
import { scrubBytes } from './json.ts';
import { PAUSED } from './policy.ts';
import { MAX_BODY } from './prepare.ts';
import { audit, records, scrubIn, scrubVersion, type VaultRecord } from './records.ts';
import {
  kernelPort,
  type McpServer,
  mcpServer,
  modelRefused,
  type Registered,
  tofu,
} from './refusal.ts';
import { Rescan, type Watch, watch } from './rescan.ts';
import { endpointsIn, loadRegistered, migrate, pin, policyIn } from './rules.ts';
import { CONSERVATIVE, classify } from './scope.ts';
import { checkStamp } from './sealed.ts';
import type { Vault } from './vault.ts';

type Fields = Record<string, unknown>;

const EXIT = /^(?:page|proxy|tailscale|device:[A-Za-z0-9._:-]+)$/;
const CANCELLED = "the vault's values changed; send the request again";
const CHANGED = 'the endpoints changed meanwhile; send it again';
const LOCKED = 'vault is locked: unlock it in the vault window';
const HEAD = 'head must be { method, url, headers: [name, value][] }';
const FAILED = 'the vault could not handle this call';
const UNAVAILABLE =
  "the vault can't scrub this call: its values are over its size limit or don't compile";

class Scoped extends Error {
  readonly reply: Fields;

  constructor(reply: Fields) {
    super('scoped');
    this.reply = reply;
  }
}

function target(value: unknown): Omit<Head, 'method'> {
  const head = (value ?? {}) as Fields;
  const headers = head.headers;
  const valid =
    typeof head.url === 'string' &&
    Array.isArray(headers) &&
    headers.every(
      (pair) =>
        Array.isArray(pair) && pair.length === 2 && pair.every((part) => typeof part === 'string')
    );
  if (!valid) throw new Refused('EINVAL', HEAD);
  return { url: head.url as string, headers: headers as [string, string][] };
}

export function checkHead(value: unknown): Head {
  const { url, headers } = target(value);
  const method = ((value ?? {}) as Fields).method;
  if (typeof method !== 'string' || !/^[A-Za-z]+$/.test(method)) throw new Refused('EINVAL', HEAD);
  return { method, url, headers };
}

export function checkTraits(value: unknown): Traits {
  const traits = (value ?? {}) as Fields;
  return {
    manualRedirects: traits.manualRedirects === true,
    encodedBodies: traits.encodedBodies === true,
  };
}

export function checkExit(value: unknown): ExitName {
  if (typeof value !== 'string' || !EXIT.test(value)) {
    throw new Refused('EINVAL', 'exit must be page, proxy, tailscale or device:<id>');
  }
  return value as ExitName;
}

function bodyOf(value: unknown): Uint8Array | null {
  if (value === undefined || value === null) return null;
  if (typeof value === 'string') return new TextEncoder().encode(value);
  if (value instanceof Uint8Array) return value;
  throw new Refused('EINVAL', 'body must be bytes or a string');
}

function unsendable(present: unknown, body: Uint8Array | null): Fields | null {
  if (typeof present !== 'boolean') {
    return {
      refused: {
        status: 400,
        reason: 'an MCP request must say whether it has a body',
        cause: 'mcp-body-framing',
      },
    };
  }
  if (present && !body) return { needsBody: true };
  if (!present && body) {
    return {
      refused: {
        status: 400,
        reason: 'an MCP request that says it has no body carries one',
        cause: 'mcp-body-framing',
      },
    };
  }
  if (body && body.byteLength > MAX_BODY) {
    throw new Refused('EINVAL', 'request bodies are at most 32 MiB');
  }
  return null;
}

type Ready = Extract<Prepared, { ok: true }>;

async function stateIn(tx: IDBTransaction, ns: string) {
  const [{ policy, registered, accepted }, live, version] = await Promise.all([
    policyIn(tx, ns),
    all<VaultRecord>(tx, 'records', ns),
    scrubIn(tx, ns),
  ]);
  const held = live.map((r) => [
    r.kind,
    r.name,
    r.placeholder,
    r.updatedAt,
    r.unpins,
    r.removedAt,
    r.expiresAt,
    r.url,
  ]);
  const print = JSON.stringify([accepted, registered, version, held]);
  return { policy, registered, live, version, print };
}

function shape(prepared: Ready): string {
  const { head, injected, server } = prepared;
  const used = injected.map(({ name, record }) => [
    record.kind,
    name,
    record.placeholder,
    record.updatedAt,
    record.unpins,
  ]);
  return JSON.stringify([head, used, server?.server, server?.url]);
}

async function record(
  vault: Vault,
  ns: string,
  prepared: Ready,
  owner: Stamp,
  exit: ExitName,
  scrubber: Scrubber,
  still: (print: string) => boolean
): Promise<boolean> {
  const now = vault.now();
  const clean = (text: string) => scrubber.text(text).text;
  const method = clean(prepared.head.method.toUpperCase());
  const { uid, tag } = owner;
  const tidy = (value: unknown): unknown => {
    if (typeof value === 'string') return clean(value);
    if (Array.isArray(value)) return value.map(tidy);
    if (!value || typeof value !== 'object') return value;
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, tidy(item)]));
  };
  return transact(vault.db, ['meta', 'records', 'audit'], 'readwrite', async (tx) => {
    const expired = prepared.injected.some(
      ({ record }) => record.expiresAt !== undefined && record.expiresAt <= now
    );
    if (expired || !still((await stateIn(tx, ns)).print)) return false;
    const store = tx.objectStore('records');
    for (const injection of prepared.injected) {
      const kind = prepared.server ? 'mcp' : 'secret';
      const stored = (await request(store.get([ns, kind, injection.name]))) as
        | VaultRecord
        | undefined;
      if (stored) await request(store.put({ ...stored, usedAt: now }));
      await audit(tx, ns, {
        type: prepared.server ? 'mcp' : 'forward',
        name: clean(injection.name),
        domain: clean(prepared.host),
        method,
        path: clean(prepared.path),
        rule: tidy(injection.rule),
        exit: clean(exit),
        uid,
        tag: tidy(tag),
        ...(prepared.server ? { server: clean(prepared.server.server) } : {}),
        at: now,
      });
    }
    return true;
  });
}

export function relay(
  port: MessagePort,
  scrubber: Scrubber,
  watcher: Watch,
  succeeded: () => void = () => {},
  credit = false
): void {
  let rescan: Rescan;
  try {
    rescan = new Rescan(scrubber, watcher);
  } catch {
    port.postMessage({ op: 'error', message: CANCELLED });
    port.close();
    return;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  let turn = Promise.resolve();
  let seen = 0;
  let done = false;
  const text = (value: unknown) =>
    typeof value === 'string' ? rescan.current.text(value).text : '';
  const send = (chunk: Uint8Array) => {
    if (chunk.length) port.postMessage({ op: 'body', chunk }, [chunk.buffer]);
  };
  const finish = (message: Fields) => {
    done = true;
    clearTimeout(timer);
    port.onmessage = null;
    port.postMessage(message);
    port.close();
  };
  const cancel = () => {
    if (!done) finish({ op: 'error', message: CANCELLED });
  };
  const inOrder = (work: () => void) => {
    const step = async () => {
      if (done) return;
      const held = await rescan.at((swapped) => {
        send(swapped);
        work();
      });
      if (!held) cancel();
    };
    turn = turn.then(step).catch(cancel);
  };
  const handle = (data: Fields) => {
    clearTimeout(timer);
    if (data.op === 'response') {
      if (typeof data.status === 'number' && data.status >= 200 && data.status < 300) succeeded();
      const headers = Array.isArray(data.headers) ? (data.headers as unknown[][]) : [];
      port.postMessage({
        op: 'response',
        status: data.status,
        statusText: text(data.statusText),
        url: text(data.url),
        redirected: data.redirected === true,
        headers: headers.map((pair) => [text(pair[0]), text(pair[1])]),
      });
    } else if (data.op === 'body' && data.chunk instanceof Uint8Array) {
      const bytes = data.chunk.byteLength;
      send(rescan.push(data.chunk));
      if (credit) port.postMessage({ op: 'credit', bytes });
      const armed = seen;
      timer = setTimeout(() => {
        inOrder(() => {
          if (armed === seen) send(rescan.idle());
        });
      }, rescan.current.idleMs);
    } else if (data.op === 'end') {
      send(rescan.end());
      finish({ op: 'end' });
    } else if (data.op === 'error') {
      send(rescan.end());
      finish({ op: 'error', message: text(data.message) });
    }
  };
  port.onmessage = (event: MessageEvent) => {
    const data = (event.data ?? {}) as Fields;
    seen += 1;
    clearTimeout(timer);
    inOrder(() => handle(data));
  };
  port.start();
}

function scrubReason(reason: string, before: Scrubber | null, after: Scrubber | null): string {
  if (!before || !after) return '';
  const clean = after.text(before.text(reason).text).text;
  return before.text(clean).hits.length || after.text(clean).hits.length ? '' : clean;
}

function inScope(cause: ErrorCause, reason: string, status = 403): Fields {
  return { scope: 'registered', refused: { status, reason, cause } };
}

function guard<T>(work: () => T, cause: ErrorCause, status: number): T {
  try {
    return work();
  } catch (error) {
    throw new Scoped(inScope(cause, error instanceof Refused ? error.message : FAILED, status));
  }
}

function routed(url: URL, registered: Registered, traits: Traits): Fields | null {
  if (url.username || url.password) {
    return inScope('url-credentials', 'credentials in the URL are refused');
  }
  if (!(url.protocol === 'https:' && url.port === '') && kernelPort(url) === null) {
    return inScope(
      'insecure-destination',
      'an MCP server is reached only over https on port 443 or at its kernel loopback URL'
    );
  }
  if (modelRefused(registered, url)) {
    return inScope('endpoint-model', 'the URL is under a model endpoint; no MCP call goes there');
  }
  if (traits.encodedBodies) {
    return inScope(
      'exit-encoded-bodies',
      'this exit returns encoded bodies, which the vault cannot scrub',
      502
    );
  }
  if (!traits.manualRedirects) {
    return inScope(
      'exit-follows-redirects',
      "an MCP call needs an exit that doesn't follow redirects"
    );
  }
  return null;
}

interface Call {
  head: Head;
  owner: Stamp;
  traits: Traits;
  url: URL;
}

async function scrubOnly(
  vault: Vault,
  ns: string,
  fields: Fields,
  call: Call,
  port?: MessagePort
): Promise<Fields> {
  const { head, owner, traits, url } = call;
  const early = await vault.scrubbers.get(ns).catch(() => null);
  if (early && (await migrate(vault.db, ns, vault.now(), (text) => early.text(text).text))) {
    await vault.loadPolicy(ns);
    await vault.changed(ns, ['secrets', 'audit', 'exits']);
  }
  const epoch = vault.scrubbers.epoch(ns);
  const state = await transact(vault.db, ['meta', 'records'], 'readonly', (tx) => stateIn(tx, ns));
  const server = mcpServer(state.registered, url);
  const stale = inScope('changed', CHANGED);
  if (!server) return stale;
  if (!vault.keyring.key) return inScope('vault-locked', LOCKED);
  if (state.policy.paused()) return inScope('policy-paused', PAUSED);
  const unroutable = routed(url, state.registered, traits);
  if (unroutable) return unroutable;
  const body = guard(() => bodyOf(fields.body), 'request-invalid', 400);
  const unready = guard(() => unsendable(fields.bodyPresent, body), 'body-too-large', 413);
  if (unready) return { ...unready, scope: 'registered' };
  const scrubber = await vault.scrubbers.get(ns).catch((): never => {
    throw new Scoped(inScope('scrub-unavailable', UNAVAILABLE, 503));
  });
  if (!scrubber) return inScope('vault-locked', LOCKED);
  if (scrubber.version !== state.version) return stale;
  const holds = (text: string) => scrubber.text(text).hits.length > 0;
  const plain = [head.method, head.url, decoded(head.url), url.href, decoded(url.href)];
  if ([...plain, ...head.headers.map(([name]) => name)].some(holds)) {
    return inScope('value-in-url', 'the method, the URL or a header name holds a stored value');
  }
  const clean = (text: string) => scrubber.text(text).text;
  const headers = head.headers.map(([name, value]): [string, string] => [name, clean(value)]);
  if (headers.some(([, value]) => /[\r\n\0]/.test(value))) {
    return inScope('header-unsafe', 'a header would contain CR, LF or NUL');
  }
  const scrubbed = body ? { body: scrubBytes(scrubber, body).bytes } : {};
  const kept = await transact(vault.db, ['meta', 'records', 'audit'], 'readwrite', async (tx) => {
    const now = await stateIn(tx, ns);
    if (vault.scrubbers.epoch(ns) !== epoch || now.print !== state.print) return false;
    await audit(tx, ns, {
      type: 'mcp',
      server: clean(server.server),
      uid: owner.uid,
      tag: owner.tag === null ? null : clean(owner.tag),
      scrubOnly: true,
      at: vault.now(),
    });
    return true;
  });
  if (!kept) return stale;
  if (port) relay(port, scrubber, watch(vault, ns, epoch), undefined, fields.streamCredit === true);
  await vault.changed(ns, ['audit']);
  return {
    mode: 'mcp',
    head: { method: head.method, url: head.url, headers },
    bodyComplete: true,
    ...scrubbed,
    scrubOnly: true,
    scope: 'registered',
  };
}

async function registeredCall(
  vault: Vault,
  ns: string,
  fields: Fields,
  port?: MessagePort
): Promise<Fields> {
  try {
    const owner = guard(() => checkStamp(fields.owner), 'request-invalid', 400);
    const head = guard(() => checkHead(fields.head), 'request-invalid', 400);
    guard(() => checkExit(fields.exit), 'request-invalid', 400);
    const traits = checkTraits(fields.rawTraits);
    return await scrubOnly(
      vault,
      ns,
      fields,
      { head, owner, traits, url: new URL(head.url) },
      port
    );
  } catch (error) {
    return error instanceof Scoped ? error.reply : inScope('vault-error', FAILED, 503);
  }
}

async function unplaced(
  vault: Vault,
  ns: string,
  fields: Fields,
  port?: MessagePort
): Promise<Fields | null> {
  const head = target(fields.head);
  const users = ((fields.owner ?? {}) as Fields).users;
  if (users !== 'enforce' || carries({ method: '', ...head })) return null;
  const known = await transact(vault.db, ['meta'], 'readonly', (tx) => endpointsIn(tx, ns));
  const found = classify(known, head.url);
  if (!found) return { unmatched: true };
  if (found.scope === 'conservative') {
    const { cause } = found;
    return { scope: 'conservative', refused: { status: 403, reason: CONSERVATIVE[cause], cause } };
  }
  return registeredCall(vault, ns, fields, port);
}

export async function forward(
  vault: Vault,
  ns: string,
  fields: Fields,
  port?: MessagePort
): Promise<Fields> {
  const plain = await unplaced(vault, ns, fields, port);
  if (plain) return plain;
  const owner = checkStamp(fields.owner);
  const head = checkHead(fields.head);
  const exit = checkExit(fields.exit);
  const traits = checkTraits(fields.rawTraits);
  const cancelled = (): never => {
    throw new Refused('EAGAIN', CANCELLED);
  };
  const scrub = () => vault.scrubbers.get(ns).catch(cancelled);
  const early = await scrub();
  const tidy = early ? (text: string) => early.text(text).text : null;
  if (tidy && (await migrate(vault.db, ns, vault.now(), tidy))) {
    await vault.loadPolicy(ns);
    await vault.changed(ns, ['secrets', 'audit', 'exits']);
  }
  const epoch = vault.scrubbers.epoch(ns);
  const started = await scrubVersion(vault.db, ns);
  const [held, registered] = await Promise.all([
    records(vault.db, ns),
    loadRegistered(vault.db, ns),
  ]);
  const asked = {
    ns,
    head,
    owner,
    exit,
    traits,
    holdsAnother: (found: VaultRecord, value: string) =>
      vault.scrubbers.holdsAnother(ns, found, value).catch(cancelled),
  };
  const prepared = await prepare({
    ...asked,
    records: held,
    policy: await vault.loadPolicy(ns),
    registered,
    key: vault.keyring.key,
    now: vault.now(),
  });
  if (!prepared.ok) {
    const { status, cause } = prepared;
    const reason =
      cause === 'mcp-server' ? scrubReason(prepared.reason, early, await scrub()) : prepared.reason;
    return { refused: { status, reason, cause } };
  }
  const server = prepared.server;
  const body = server ? bodyOf(fields.body) : null;
  const unready = server ? unsendable(fields.bodyPresent, body) : null;
  if (unready) return unready;
  const scrubber = (await scrub()) as Scrubber;
  const same = () => vault.scrubbers.epoch(ns) === epoch;
  const stale = {
    refused: {
      status: 403,
      reason: 'the endpoints changed meanwhile; send it again',
      cause: 'changed',
    },
  };
  if (scrubber.version !== started) return stale;
  const scrubbed = server && body ? { body: scrubBytes(scrubber, body).bytes } : {};
  const state = await transact(vault.db, ['meta', 'records'], 'readonly', (tx) => stateIn(tx, ns));
  const again = await prepare({
    ...asked,
    records: state.live,
    policy: state.policy,
    registered: state.registered,
    key: vault.keyring.key,
    now: vault.now(),
  });
  const fresh = state.version === scrubber.version && again.ok && shape(again) === shape(prepared);
  const unchanged = (print: string) => same() && print === state.print;
  if (!fresh || !(await record(vault, ns, prepared, owner, exit, scrubber, unchanged))) {
    return stale;
  }
  const filled = server
    ? prepared.injected.map(({ record }) => record).filter((r) => tofu(registered, server, r))
    : [];
  const clean = (text: string) => scrubber.text(text).text;
  const succeeded = () => {
    if (!filled.length) return;
    const at = [prepared.head.url];
    void pin(vault.db, ns, filled, server as McpServer, at, vault.now(), clean).then((done) =>
      done.pinned ? vault.changed(ns, ['secrets', 'audit']) : undefined
    );
  };
  if (port) relay(port, scrubber, watch(vault, ns, epoch), succeeded, fields.streamCredit === true);
  await vault.changed(ns, ['audit']);
  return server
    ? { mode: 'mcp', head: prepared.head, bodyComplete: true, ...scrubbed }
    : { mode: 'secret', head: prepared.head };
}
