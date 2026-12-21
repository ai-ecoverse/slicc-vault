import { compile, type Scrubber } from '@ai-ecoverse/slicc-scrub';
import { AgentPort } from './agent.ts';
import { Hold, withdrawOrphans } from './ask.ts';
import type { Part } from './channel.ts';
import { embedded } from './config.ts';
import type {
  AuditEntry,
  AuditPage,
  RecordKind,
  RecordSource,
  Reply,
  Role,
  SealResult,
  VaultEvent,
  VaultList,
} from './contract.ts';
import { all, transact } from './db.ts';
import { Refused, refusal } from './errors.ts';
import { forward } from './forward.ts';
import { kernelOAuth } from './kernel-oauth.ts';
import { OAuthBudget, oauthError, oauthRequest } from './oauth-control.ts';
import {
  binding,
  checkName,
  checkValue,
  dismissBackup,
  find,
  forget,
  type Lease,
  NAME,
  placeholders,
  rebind,
  records,
  remove,
  removed,
  restore,
  SOURCE,
  seal,
  state,
  uidBinding,
  usableMcp,
  type VaultRecord,
  view,
  withGrantBindings,
} from './records.ts';
import {
  checkOAuth,
  type EgressRequest,
  type EgressResponse,
  egressOver,
  JERK,
} from './refresh.ts';
import {
  current,
  type Entering,
  get,
  type HumanRequest,
  opening,
  respond,
  settle,
} from './requests.ts';
import { apply, dropCustom, migrate, registerPage } from './rules.ts';
import { destination } from './scope.ts';
import { sealed } from './sealed.ts';
import { exporter, importer } from './transfer.ts';
import type { Vault } from './vault.ts';

export const AUDIT_PAGE = 100;
export const AGENT_OPS = new Set([
  'redact',
  'redactStream',
  'push',
  'idle',
  'end',
  'drop',
  'model',
  'mcp',
  'endpoints',
  'records',
  'grant',
  'refresh',
]);
const KINDS = new Set<RecordKind>(['secret', 'grant', 'model', 'mcp']);

type Fields = Record<string, unknown>;

interface Session {
  ns: string;
  role: Role;
  port: MessagePort;
  last: string;
  queue: Promise<void>;
  agent?: AgentPort;
  silent?: boolean;
}

type StoredAudit = AuditEntry & { ns: string };

const PAYLOAD = new Set(['purged', 'adopted', 'pinned', 'unpinned']);
const ENDPOINT_FIELDS = new Set(['v', 'id', 'op', 'model', 'mcp', 'remove', 'unpin']);

export async function audit(
  vault: Vault,
  ns: string,
  before?: number,
  limit = AUDIT_PAGE
): Promise<AuditPage> {
  const stored = await transact(vault.db, ['audit'], 'readonly', (tx) =>
    all<StoredAudit>(tx, 'audit', ns)
  );
  const older = stored
    .filter((entry) => before === undefined || entry.seq < before)
    .sort((a, b) => b.seq - a.seq);
  const page = older.slice(0, limit);
  const more = older.length > page.length;
  const scrubber = page.some((e) => e.type === 'endpoints')
    ? await vault.scrubbers.get(ns).catch(() => null)
    : null;
  const scrub = (value: unknown): unknown => {
    if (typeof value === 'string') return (scrubber as Scrubber).text(value).text;
    if (Array.isArray(value)) return value.map(scrub);
    return Object.fromEntries(
      Object.entries(value as object).map(([key, item]) => [key, scrub(item)])
    );
  };
  const entries = page.map(({ ns: _ns, ...entry }) => {
    const shown =
      entry.type === 'endpoints'
        ? Object.fromEntries(
            Object.entries(entry)
              .filter(([key]) => scrubber || !PAYLOAD.has(key))
              .map(([key, item]) => [key, PAYLOAD.has(key) ? scrub(item) : item])
          )
        : entry;
    const known = shown as AuditEntry & {
      uid?: number | null;
      tag?: string | null;
    };
    return { ...known, uid: known.uid ?? null, tag: known.tag ?? null } as AuditEntry;
  });
  return { audit: entries, more, ...(more ? { next: page[page.length - 1].seq } : {}) };
}

async function consistent(vault: Vault, ns: string) {
  for (let tries = 0; tries < 3; tries++) {
    const scrubber = await vault.scrubbers.get(ns).catch(() => null);
    const held = await records(vault.db, ns);
    const again = await vault.scrubbers.get(ns).catch(() => null);
    if (again?.version === scrubber?.version) return { scrubber, held };
  }
  throw new Refused('EAGAIN', "the vault's values keep changing; try again");
}

export async function list(vault: Vault, ns: string): Promise<VaultList> {
  const now = vault.now();
  const policy = vault.policy(ns);
  const { scrubber, held } = await consistent(vault, ns);
  const clean = scrubber ? (text: string) => scrubber.text(text).text : null;
  const secrets = withGrantBindings(held)
    .sort((a, b) => a.name.localeCompare(b.name) || a.kind.localeCompare(b.kind))
    .map((record) => view(record, policy, now, clean));
  const { audit: entries, more } = await audit(vault, ns);
  return {
    secrets,
    mcp: usableMcp(held, now, clean),
    refused: policy.refused(),
    audit: entries,
    auditMore: more,
    exits: policy.view(),
  };
}

async function live(vault: Vault, ns: string): Promise<string[]> {
  return placeholders(await records(vault.db, ns), vault.now());
}

function limit(value: unknown): number {
  if (value === undefined) return AUDIT_PAGE;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > 1000) {
    throw new Refused('EINVAL', 'limit must be an integer from 1 to 1000');
  }
  return value;
}

function result(vault: Vault, ns: string, record: VaultRecord): SealResult {
  return {
    name: record.name,
    placeholder: record.placeholder,
    state: state(record, vault.policy(ns), vault.now()),
  };
}

const PUTTABLE = new Set<RecordKind>(['secret', 'model', 'mcp']);

async function put(vault: Vault, ns: string, request: Fields): Promise<Fields> {
  const name = checkName(request.name);
  const kind = (request.kind ?? 'secret') as RecordKind;
  if (!PUTTABLE.has(kind)) throw new Refused('EINVAL', 'put stores a secret, model or mcp record');
  const bound = binding(kind, request);
  if (request.value === undefined && kind !== 'secret' && request.request === undefined) {
    vault.keyring.use();
    const record = await rebind(vault.db, ns, kind, name, bound, vault.now());
    await vault.loadPolicy(ns);
    await vault.changed(ns, ['secrets', 'audit', 'exits']);
    return { ...result(vault, ns, record) };
  }
  const value = checkValue(request.value);
  const pending = request.request === undefined ? null : await get(vault.db, ns, request.request);
  if (pending && (kind !== 'secret' || pending.kind !== 'value' || pending.name !== name)) {
    throw new Refused('EINVAL', `request ${pending.id} asks for another value`);
  }
  const ended = pending ? current(pending, vault.now()) : 'pending';
  if (ended !== 'pending') throw new Refused('EINVAL', `request ${pending?.id} is ${ended}`);
  const now = vault.now();
  const { record } = await seal(vault.db, vault.keyring.use(), {
    ns,
    kind,
    name,
    value,
    source: 'settings',
    uid: null,
    tag: null,
    now,
    ...bound,
    ...(pending ? { answers: { id: pending.id, clock: () => vault.now() } } : {}),
  }).catch((error) => refused(vault, ns, pending, error));
  await vault.changed(ns, ['secrets', 'audit', 'requests']);
  return { ...result(vault, ns, record) };
}

async function refused(
  vault: Vault,
  ns: string,
  pending: HumanRequest | null,
  error: unknown
): Promise<never> {
  const answer = { error: refusal(error) };
  if (pending && answer.error.cause === 'record-uid') {
    await settle(vault.db, ns, pending.id, vault.now(), 'done', answer);
    await vault.changed(ns, ['requests']);
  }
  throw error;
}

function optionalNumber(value: unknown, field: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Refused('EINVAL', `${field} must be a number`);
  }
  return value;
}

function text(value: unknown, field: string, max: number): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value.length > max) {
    throw new Refused('EINVAL', `${field} must be a string of at most ${max} characters`);
  }
  return value;
}

function strings(value: unknown, field: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || !value.every((item) => typeof item === 'string')) {
    throw new Refused('EINVAL', `${field} must be a list of strings`);
  }
  return value as string[];
}

function row(value: unknown): Fields {
  const given = (value ?? {}) as Fields;
  if (typeof given.provider !== 'string') {
    throw new Refused(
      'EINVAL',
      'rows are { provider, name?, env, device?, signedIn?, user?, scopes? }'
    );
  }
  const out: Fields = { provider: given.provider, env: strings(given.env, 'env') ?? [] };
  for (const field of ['name', 'device', 'user']) {
    const value = text(given[field], field, 256);
    if (value !== undefined) out[field] = value;
  }
  if (typeof given.signedIn === 'boolean') out.signedIn = given.signedIn;
  const scopes = strings(given.scopes, 'scopes');
  if (scopes !== undefined) out.scopes = scopes;
  return out;
}

async function placeholderFor(
  vault: Vault,
  ns: string,
  provider: string | undefined,
  given: unknown
) {
  const own = (await records(vault.db, ns)).filter(
    (r) =>
      r.kind === 'secret' &&
      !r.removedAt &&
      (r.source === `oauth:${provider}` || r.source.startsWith(`jerk:${provider}@`))
  );
  if (given !== undefined) {
    if (!own.some((r) => r.placeholder === given))
      throw new Refused('EINVAL', "placeholder is not one of this provider's records");
    return given as string;
  }
  return own[0]?.placeholder;
}

async function answerRequest(vault: Vault, ns: string, request: Fields): Promise<Fields> {
  if (request.state !== 'progress' && request.state !== 'done') {
    throw new Refused('EINVAL', 'state must be progress or done');
  }
  if (
    request.exit !== undefined &&
    (!Number.isInteger(request.exit) || (request.exit as number) < 0)
  ) {
    throw new Refused('EINVAL', 'exit must be a non-negative integer');
  }
  if (request.rows !== undefined && !Array.isArray(request.rows))
    throw new Refused('EINVAL', 'rows must be a list');
  const answer: Fields = {};
  const progress = text(request.progress, 'progress', 200);
  const message = text(request.message, 'message', 500);
  const user = text(request.user, 'user', 256);
  const scopes = strings(request.scopes, 'scopes');
  if (progress !== undefined) answer.progress = progress;
  if (request.exit !== undefined) answer.exit = request.exit;
  if (user !== undefined) answer.user = user;
  if (scopes !== undefined) answer.scopes = scopes;
  if (message !== undefined) answer.message = message;
  if (request.rows !== undefined) answer.rows = (request.rows as unknown[]).map(row);
  const entry = await get(vault.db, ns, request.request);
  const status = entry.kind === 'jerk' && entry.jop === 'status';
  const success = request.state === 'done' && (request.exit ?? 0) === 0;
  if (success && (entry.kind === 'oauth' || entry.kind === 'jerk-seal'))
    throw new Refused('EINVAL', 'a sign-in completes with seal, not answer');
  if (request.placeholder !== undefined && !status)
    throw new Refused('EINVAL', 'only jop status answers carry a placeholder');
  if (status && success) {
    const placeholder = await placeholderFor(vault, ns, entry.provider, request.placeholder);
    if (placeholder) answer.placeholder = placeholder;
  }
  const updated = await respond(
    vault.db,
    ns,
    request.request,
    () => vault.now(),
    answer,
    request.state === 'done'
  );
  await vault.changed(ns, ['requests']);
  return { state: updated.state };
}

function signIn(pending: HumanRequest, source: string, now: number): boolean {
  if (current(pending, now) !== 'pending') return false;
  if (pending.kind === 'oauth') return source === `oauth:${pending.provider}`;
  if (pending.kind === 'jerk-seal') return source.startsWith(`jerk:${pending.provider}@`);
  return false;
}

function checkJerk(value: unknown): Fields {
  const given = (value ?? {}) as Fields;
  if (typeof given !== 'object' || Array.isArray(given) || typeof given.exit !== 'number') {
    throw new Refused('EINVAL', 'jerk must be { exit, user?, scopes?, expires_at? }');
  }
  const out: Fields = { exit: given.exit };
  if (typeof given.user === 'string') out.user = given.user;
  if (Array.isArray(given.scopes) && given.scopes.every((s) => typeof s === 'string'))
    out.scopes = given.scopes;
  if (typeof given.expires_at === 'string') out.expires_at = given.expires_at;
  return out;
}

const LEASE = /^[^\0-\x1f\x7f]{1,128}$/;
const LEASE_SHAPE = 'lease is { id, node }, 1 to 128 characters each, for a jerk secret';

function checkLease(value: unknown, kind: RecordKind, source: string): Lease | undefined {
  if (value === undefined) return undefined;
  const given = value as Fields;
  const valid =
    kind === 'secret' &&
    source.startsWith('jerk:') &&
    typeof given === 'object' &&
    given !== null &&
    !Array.isArray(given) &&
    Object.keys(given).sort().join() === 'id,node' &&
    typeof given.id === 'string' &&
    typeof given.node === 'string' &&
    LEASE.test(given.id) &&
    LEASE.test(given.node);
  if (!valid) throw new Refused('EINVAL', LEASE_SHAPE);
  return { id: given.id as string, node: given.node as string };
}

async function leased(vault: Vault, ns: string, request: Fields, kind: RecordKind, value: string) {
  const lease = checkLease(request.lease, kind, request.source as string);
  if (!lease) return {};
  vault.keyring.use();
  const scrubber = (await vault.scrubbers.get(ns)) as Scrubber;
  const own = compile([{ name: 'LEASE', placeholder: `fnox_proxy_${'0'.repeat(24)}`, value }], {
    version: 0,
  });
  const holds = (text: string) => [scrubber, own].some((s) => s.text(text).hits.length > 0);
  const check = (version: number) => {
    if (version !== scrubber.version) throw new Refused('EAGAIN', 'the vault changed meanwhile');
    if (holds(lease.id) || holds(lease.node)) {
      throw new Refused('EINVAL', 'the lease holds a stored value');
    }
  };
  check(scrubber.version);
  return { lease, guard: (_settings: Record<string, string>, version: number) => check(version) };
}

async function forgetLease(vault: Vault, ns: string, request: Fields): Promise<Fields> {
  const { provider, lease, node } = request;
  if (typeof provider !== 'string' || typeof lease !== 'string' || typeof node !== 'string') {
    throw new Refused('EINVAL', 'forgetLease takes provider, lease and node strings');
  }
  const forgotten = await forget(vault.db, ns, provider, { id: lease, node }, vault.now());
  if (forgotten) await vault.changed(ns, ['secrets', 'audit']);
  return { forgotten };
}

async function sealFromPage(vault: Vault, ns: string, request: Fields): Promise<Fields> {
  const name = checkName(request.name);
  const value = checkValue(request.value);
  const kind = (request.kind ?? 'secret') as RecordKind;
  if (!KINDS.has(kind)) throw new Refused('EINVAL', 'kind must be secret, grant, model or mcp');
  if (typeof request.source !== 'string' || !SOURCE.test(request.source)) {
    throw new Refused('EINVAL', 'source must be settings, process, jerk:, oauth: or import:');
  }
  const refresh = request.refresh;
  if (
    refresh !== undefined &&
    (typeof refresh !== 'string' || (refresh !== JERK && !NAME.test(refresh)))
  ) {
    throw new Refused('EINVAL', 'refresh must be jerk-seal or the name of a grant');
  }
  const mode = refresh === JERK ? 'jerk:' : 'oauth:';
  if (refresh !== undefined && !(request.source as string).startsWith(mode))
    throw new Refused('EINVAL', `refresh ${refresh} needs a ${mode} source`);
  if (request.oauth !== undefined && kind !== 'grant')
    throw new Refused('EINVAL', 'only a grant carries oauth');
  const oauth = request.oauth === undefined ? undefined : checkOAuth(request.oauth);
  const jerk = request.jerk === undefined ? undefined : checkJerk(request.jerk);
  const pending = request.request === undefined ? null : await get(vault.db, ns, request.request);
  if (pending && (kind !== 'secret' || !signIn(pending, request.source as string, vault.now()))) {
    throw new Refused(
      'EINVAL',
      `request ${pending.id} isn't a pending sign-in or lease of this provider`
    );
  }
  const expiresAt = optionalNumber(request.expiresAt, 'expiresAt');
  const bound = binding(kind, request);
  const uids = uidBinding(request.uids, kind);
  const lease = await leased(vault, ns, request, kind, value);
  const { record } = await seal(vault.db, vault.keyring.use(), {
    ns,
    kind,
    name,
    value,
    source: request.source as RecordSource,
    uid: null,
    tag: null,
    now: vault.now(),
    retain: true,
    ...bound,
    ...uids,
    ...(expiresAt === undefined ? {} : { expiresAt }),
    ...(refresh === undefined ? {} : { refresh: refresh as string }),
    ...(oauth === undefined ? {} : { oauth }),
    ...lease,
    ...(pending
      ? { answers: { id: pending.id, clock: () => vault.now(), ...(jerk ? { jerk } : {}) } }
      : {}),
  });
  await vault.changed(ns, ['secrets', 'audit', 'requests']);
  return { ...result(vault, ns, record) };
}

async function mark(vault: Vault, ns: string, request: Fields, removing: boolean) {
  const name = checkName(request.name);
  const kind = (request.kind ?? 'secret') as RecordKind;
  if (!KINDS.has(kind)) throw new Refused('EINVAL', 'kind must be secret, grant, model or mcp');
  const record = await (removing ? remove : restore)(vault.db, ns, name, vault.now(), kind);
  const dropped = removing && kind === 'model' && (await dropCustom(vault.db, ns, name));
  if (dropped) await vault.loadPolicy(ns);
  await vault.changed(ns, dropped ? ['secrets', 'audit', 'exits'] : ['secrets', 'audit']);
  return { ...result(vault, ns, record) };
}

async function enter(vault: Vault, ns: string, request: Fields): Promise<Fields> {
  const name = checkName(request.name);
  const kind = (request.kind ?? 'secret') as RecordKind;
  if (!PUTTABLE.has(kind)) throw new Refused('EINVAL', 'enter takes a secret, model or mcp record');
  const bound = binding(kind, request);
  if (request.replace !== undefined && typeof request.replace !== 'boolean') {
    throw new Refused('EINVAL', 'replace must be true or false');
  }
  const replace = request.replace === true;
  const existing = await find(vault.db, ns, kind, name);
  if (existing && !removed(existing) && !replace) {
    throw new Refused('EEXIST', `${name} already holds a value; replace it instead`);
  }
  if (kind === 'model' && bound.provider === undefined && existing?.provider === undefined) {
    throw new Refused('EINVAL', 'a model record needs its provider');
  }
  const entry = await opening(
    vault.db,
    { ns, name, record: kind as Entering['record'], binding: bound, replace },
    vault.now()
  );
  return { request: entry.id };
}

async function cancel(vault: Vault, ns: string, request: Fields): Promise<Fields> {
  const pending = await get(vault.db, ns, request.request);
  const to = request.reason === 'withdrawn' ? 'withdrawn' : 'cancelled';
  const now = vault.now();
  const settled = await settle(vault.db, ns, pending.id, now, to);
  if (current(pending, now) === 'pending' && settled.state === to) {
    vault.broadcast(ns, {
      v: 1,
      event: 'cancelled',
      request: pending.id,
      kind: pending.kind,
      state: to,
    });
  }
  await vault.changed(ns, ['requests']);
  return { state: settled.state };
}

export async function answer(
  vault: Vault,
  ns: string,
  request: Fields,
  port?: MessagePort,
  budget?: OAuthBudget
): Promise<Fields> {
  switch (request.op) {
    case 'forward':
      return forward(vault, ns, request, port);
    case 'classify':
      return destination(vault.db, ns, request);
    case 'materializeConsume':
      return vault.exec.consume(ns, request);
    case 'sessionMaterialize':
      return vault.sessions.materialize(ns, request);
    case 'sessionAnchors':
      return vault.sessions.anchors(ns, request);
    case 'sealed': {
      if (oauthRequest(request.req)) {
        const limit = budget ?? new OAuthBudget();
        const reply = await limit
          .run(kernelOAuth(vault, ns, request.req, request.stamp, request.kernelOAuth, limit))
          .catch(oauthError);
        return { reply };
      }
      const reply = await sealed(vault.context(ns), request.req, request.stamp);
      return reply instanceof Hold ? { held: reply } : { reply };
    }
    case 'status':
      return { status: await vault.status(ns) };
    case 'placeholders':
      return { placeholders: await live(vault, ns), scrub: await vault.scrub(ns) };
    case 'list':
      return { list: await list(vault, ns) };
    case 'audit': {
      const before = typeof request.before === 'number' ? request.before : undefined;
      return { ...(await audit(vault, ns, before, limit(request.limit))) };
    }
    case 'put':
      return put(vault, ns, request);
    case 'seal':
      return sealFromPage(vault, ns, request);
    case 'remove':
    case 'restore':
      return mark(vault, ns, request, request.op === 'remove');
    case 'cancel':
      return cancel(vault, ns, request);
    case 'enter':
      return enter(vault, ns, request);
    case 'forgetLease':
      return forgetLease(vault, ns, request);
    case 'import':
      return importer(vault, ns, request);
    case 'export':
      return exporter(vault, ns, request);
    case 'answer':
      return answerRequest(vault, ns, request);
    case 'refresh':
      return vault.refresher.refresh(ns, checkName(request.name));
    case 'lock':
      vault.keyring.lock();
      return {};
    case 'endpoints': {
      const unknown = Object.keys(request).filter((key) => !ENDPOINT_FIELDS.has(key));
      if (unknown.length) {
        throw new Refused(
          'EINVAL',
          `endpoints takes model, mcp, remove and unpin, not ${unknown[0]}`
        );
      }
      const scrubber = request.unpin === undefined ? null : await vault.scrubbers.get(ns);
      if (request.unpin !== undefined && !scrubber) {
        throw new Refused('EACCES', 'vault is locked: unlock it in the vault window');
      }
      const clean = (text: string) => (scrubber ? scrubber.text(text).text : text);
      const { changed, unpins, insecure } = await registerPage(
        vault.db,
        ns,
        request.model,
        request.mcp,
        request.remove,
        request.unpin,
        vault.now(),
        clean
      );
      await vault.loadPolicy(ns);
      if (changed || unpins) {
        await vault.changed(ns, unpins ? ['secrets', 'exits', 'audit'] : ['secrets', 'exits']);
      }
      return insecure ? { ok: true, insecure: true } : { ok: true };
    }
    case 'policy': {
      const { result, changed } = await apply(vault.db, ns, request.files, vault.now());
      await vault.loadPolicy(ns);
      if (changed) await vault.changed(ns, ['secrets', 'exits', 'audit']);
      return { ...result };
    }
    case 'dismissBackupReminder': {
      await dismissBackup(vault.db, ns);
      await vault.changed(ns, []);
      return { backupReminder: (await vault.status(ns)).backupReminder };
    }
    default:
      throw new Refused('ENOTSUP', `this vault has no op ${String(request.op)}`);
  }
}

export function forRole(role: Role, op: unknown): void {
  if (role === 'agent' && !AGENT_OPS.has(op as string)) {
    throw new Refused('EACCES', `the agent's port can't use ${String(op)}`);
  }
}

export class Server {
  readonly vault: Vault;
  readonly sessions = new Set<Session>();

  constructor(vault: Vault) {
    this.vault = vault;
    vault.onChange((ns, parts) => this.changed(ns, parts));
    vault.keyring.listeners.add(() => void this.locked());
    vault.onEvent((ns, event) => this.push(ns, event));
    vault.refresher.send = (ns, req) => this.egress(ns, req);
    vault.refresher.announce = (ns, name, source, expiresAt) =>
      this.push(ns, { v: 1, event: 'refresh', name, source: source as RecordSource, expiresAt });
  }

  egress(ns: string, req: EgressRequest): Promise<EgressResponse> {
    const session = [...this.sessions]
      .reverse()
      .find((s) => s.ns === ns && s.role === 'page' && !s.silent);
    if (!session)
      return Promise.reject(new Refused('ENOTCONN', 'no page is connected to send the refresh'));
    const channel = new MessageChannel();
    const answer = egressOver(channel.port1);
    session.port.postMessage({ v: 1, event: 'egress', request: req }, [channel.port2]);
    answer.catch((error: Refused) => {
      if (error.code === 'ETIMEDOUT') session.silent = true;
    });
    return answer;
  }

  sweep(): Promise<void[]> {
    const spaces = new Set([...this.sessions].filter((s) => s.role === 'page').map((s) => s.ns));
    return Promise.all([...spaces].map((ns) => this.vault.refresher.sweep(ns)));
  }

  accept(event: MessageEvent, parent: unknown): boolean {
    const data = event.data as Fields | null;
    if (event.source !== parent || data?.type !== 'slicc-vault' || data.op !== 'hello')
      return false;
    if (!embedded(this.vault.config, event.origin)) return false;
    const [port] = event.ports;
    if (!port) return false;
    const role = (data.role ?? 'page') as Role;
    if (data.v !== 1 || (role !== 'page' && role !== 'agent')) {
      const message = data.v !== 1 ? 'this vault speaks protocol 1' : 'role must be page or agent';
      port.postMessage({ v: 1, op: 'refused', error: { code: 'EINVAL', message } });
      return false;
    }
    const agent = role === 'agent' ? new AgentPort(this.vault, event.origin) : undefined;
    if (role === 'page') {
      if (Number.isInteger(data.sudoGid))
        this.vault.sudoGids.set(event.origin, data.sudoGid as number);
      else this.vault.sudoGids.delete(event.origin);
    }
    const session: Session = {
      ns: event.origin,
      role,
      port,
      last: '',
      queue: Promise.resolve(),
      ...(agent ? { agent } : {}),
    };
    this.sessions.add(session);
    port.onmessage = (message) => void this.handle(session, message.data, message.ports);
    port.start();
    session.queue =
      role === 'page'
        ? withdrawOrphans(this.vault.context(session.ns)).then(() => this.welcome(session))
        : this.welcome(session);
    if (role === 'page') {
      session.queue = session.queue.then(() => {
        void this.vault.refresher.sweep(session.ns);
      });
    }
    return true;
  }

  async welcome(session: Session): Promise<void> {
    const scrubber = await this.vault.scrubbers.get(session.ns).catch(() => null);
    const clean = scrubber ? (text: string) => scrubber.text(text).text : null;
    if (clean && (await migrate(this.vault.db, session.ns, this.vault.now(), clean))) {
      await this.vault.loadPolicy(session.ns);
      await this.vault.changed(session.ns, ['secrets', 'audit', 'exits']);
    }
    await this.vault.loadPolicy(session.ns);
    const status = await this.vault.status(session.ns);
    session.port.postMessage({ v: 1, op: 'welcome', role: session.role, status });
  }

  handle(session: Session, data: unknown, ports: readonly MessagePort[] = []): Promise<void> {
    const fields = (data ?? {}) as Fields;
    const budget =
      fields.op === 'sealed' && oauthRequest(fields.req) ? new OAuthBudget() : undefined;
    if (
      budget &&
      (oauthRequest(fields.req, 'oauthGrant') || oauthRequest(fields.req, 'oauthRefresh'))
    )
      budget.admitted = records(this.vault.db, session.ns);
    const queued = session.queue.then(() => this.reply(session, data, ports, budget));
    session.queue = budget
      ? budget.run(queued).catch((error) => {
          for (const port of ports) port.close();
          session.port.postMessage({
            v: 1,
            id: typeof fields.id === 'number' ? fields.id : -1,
            op: 'sealed',
            reply: oauthError(error),
          });
        })
      : queued;
    return session.queue;
  }

  async reply(
    session: Session,
    data: unknown,
    ports: readonly MessagePort[] = [],
    budget?: OAuthBudget
  ): Promise<void> {
    const request = (data ?? {}) as Fields;
    const id = typeof request.id === 'number' ? request.id : -1;
    let reply: Reply;
    try {
      budget?.check();
      if (request.v !== 1) throw new Refused('EINVAL', 'this vault speaks protocol 1');
      forRole(session.role, request.op);
      const fields = session.agent
        ? await session.agent.answer(request)
        : await answer(this.vault, session.ns, request, ports[0], budget);
      budget?.check();
      if (fields.held instanceof Hold) return this.hold(session, id, fields.held);
      reply = { v: 1, id, op: request.op, ...fields } as Reply;
    } catch (error) {
      reply = budget
        ? { v: 1, id, op: 'sealed', reply: oauthError(error) }
        : { v: 1, id, error: refusal(error) };
    }
    if (budget?.controller.signal.aborted) return;
    if (request.op !== 'forward' || !('head' in reply)) for (const port of ports) port.close();
    session.port.postMessage(reply);
  }

  hold(session: Session, id: number, held: Hold): void {
    session.port.postMessage({ v: 1, event: 'asked', call: id, request: held.request });
    void held.start().then((reply) => session.port.postMessage({ v: 1, id, op: 'sealed', reply }));
  }

  push(ns: string, event: VaultEvent): void {
    for (const session of this.sessions) {
      if (session.ns === ns && session.role === 'page') session.port.postMessage(event);
    }
  }

  async changed(ns: string, parts: Part[]): Promise<void> {
    if (![...this.sessions].some((session) => session.ns === ns)) return;
    await this.vault.scrubbers.get(ns).catch(() => null);
    const shown = parts.filter((part) => part !== 'requests') as ('secrets' | 'audit' | 'exits')[];
    const [current, scrub, status] = await Promise.all([
      live(this.vault, ns),
      this.vault.scrub(ns),
      this.vault.status(ns),
    ]);
    const key = `${current.join(',')}#${scrub.version}#${scrub.ready}`;
    for (const session of this.sessions) {
      if (session.ns !== ns || session.role !== 'page' || session.last === key) continue;
      session.last = key;
      session.port.postMessage({ v: 1, event: 'placeholders', placeholders: current, scrub });
    }
    if (shown.length) this.push(ns, { v: 1, event: 'changed', parts: shown });
    this.push(ns, { v: 1, event: 'status', status });
  }

  async locked(): Promise<void> {
    const spaces = new Set([...this.sessions].map((session) => session.ns));
    await Promise.all([...spaces].map((ns) => this.changed(ns, [])));
  }
}
