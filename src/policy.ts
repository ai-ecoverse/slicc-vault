import type {
  ConfigEntry,
  ExecMode,
  ExitName,
  ExitPolicyView,
  PolicyChange,
  PolicyFile,
  RefusedRule,
  Rule,
  SessionProtocol,
} from './contract.ts';
import { Refused } from './errors.ts';
import { PLACEHOLDER } from './records.ts';
import { parseToml, type TomlTable, type TomlValue } from './toml.ts';

export const CONFIG_FILE = '/etc/fnox/config.toml';
export const POLICY_FILE = '/etc/slicc/secrets-policy.toml';
export const FILES: readonly PolicyFile[] = [CONFIG_FILE, POLICY_FILE];
export const PAUSED = 'policy file missing: paused';

export interface Policy {
  paused(): boolean;
  refused(): RefusedRule[];
  placeholder(name: string): string | null;
  dropped(name: string): ConfigEntry | null;
  rules(name: string): Rule[];
  sessionRules(name: string): { index: number; rule: Rule }[];
  everySessionRule(): { secret: string; index: number; rule: Rule }[];
  exec(name: string): ExecMode;
  argv(name: string): string[][] | null;
  exits(name: string): ExitName[] | null;
  limits(): Limits;
  shells(): string[];
  view(): ExitPolicyView;
  revealToAgent(): boolean | 'paused';
}

export interface Limits {
  materialize_per_minute: number;
  materialize_per_day: number;
  shell_per_day: number;
}

export const LIMITS: Limits = {
  materialize_per_minute: 10,
  materialize_per_day: 200,
  shell_per_day: 5000,
};

export interface ConfigPolicy {
  secrets: Record<string, string>;
  rules: { secret: string; rule: Rule; index?: number }[];
  dropped?: Record<string, ConfigEntry>;
}

export interface ExtraPolicy {
  exec: Record<string, { mode: Exclude<ExecMode, false>; argv?: string[][] }>;
  exits: Record<string, ExitName[]>;
  limits: Limits;
  reveal?: { agent: boolean };
}

export interface Accepted {
  config: { sha256: string; parsed: ConfigPolicy } | null;
  extra: { sha256: string; parsed: ExtraPolicy } | null;
  paused?: PolicyFile[];
}

export const NONE: Accepted = { config: null, extra: null };

const DOMAIN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const EXIT = /^(?:page|proxy|tailscale|device:[A-Za-z0-9._:-]+)$/;
const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_TRUST = 8;
const MAX_ANCHOR = 8192;
const POSITIONS: Record<string, string[]> = {
  smtp: ['auth-plain', 'auth-login'],
  pg: ['password-cleartext', 'scram-sha-256'],
};

function isTable(value: TomlValue | undefined): value is TomlTable {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function strings(value: TomlValue | undefined): string[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((item) => typeof item === 'string')) return null;
  return value as string[];
}

function decoded(text: string): Uint8Array | null {
  return B64.test(text) && text.length > 0
    ? Uint8Array.from(atob(text), (char) => char.charCodeAt(0))
    : null;
}

function trust(entry: TomlTable, where: string, warnings: string[]): Partial<Rule> | null {
  const anchors = strings(entry.anchors);
  const pins = strings(entry.pins);
  if (!anchors || !pins) {
    warnings.push(`${where}: anchors and pins must be lists of base64 strings`);
    return null;
  }
  if (anchors.length > MAX_TRUST || pins.length > MAX_TRUST) {
    warnings.push(`${where}: at most ${MAX_TRUST} anchors and ${MAX_TRUST} pins`);
    return null;
  }
  const certificate = (der: Uint8Array | null) =>
    der !== null && der.length <= MAX_ANCHOR && der[0] === 0x30;
  if (!anchors.every((anchor) => certificate(decoded(anchor)))) {
    warnings.push(`${where}: an anchor must be base64 of a DER certificate of at most 8 KB`);
    return null;
  }
  if (!pins.every((pin) => decoded(pin)?.length === 32)) {
    warnings.push(`${where}: a pin must be base64 of a 32-byte SHA-256 of a public key`);
    return null;
  }
  const { roots } = entry;
  if (roots !== undefined && typeof roots !== 'boolean') {
    warnings.push(`${where}: roots must be true or false`);
    return null;
  }
  const anchored = anchors.length + pins.length > 0;
  if (!anchored && roots === false) {
    warnings.push(`${where}: a rule without anchors or pins can't refuse public roots`);
    return null;
  }
  if (!anchored) return {};
  return {
    ...(anchors.length ? { anchors } : {}),
    ...(pins.length ? { pins } : {}),
    roots: roots === true,
  };
}

function sessionFields(entry: TomlTable, where: string, warnings: string[]): Partial<Rule> | null {
  const { protocol, position, port } = entry;
  if (protocol === undefined) {
    const trusted = [entry.anchors, entry.pins, entry.roots].some((v) => v !== undefined);
    if (position === undefined && port === undefined && !trusted) return {};
    warnings.push(`${where}: port, position, anchors, pins and roots need a protocol`);
    return null;
  }
  if (protocol !== 'http1' && protocol !== 'smtp' && protocol !== 'pg') {
    warnings.push(`${where}: protocol must be http1, smtp or pg`);
    return null;
  }
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) {
    warnings.push(`${where}: a ${protocol} rule needs a port from 1 to 65535`);
    return null;
  }
  const anchored = trust(entry, where, warnings);
  if (!anchored) return null;
  if (protocol === 'http1') {
    if (position === undefined) return { protocol, port, ...anchored };
    warnings.push(`${where}: an http1 rule's position is its header`);
    return null;
  }
  if (entry.header !== undefined || entry.methods !== undefined || entry.paths !== undefined) {
    warnings.push(`${where}: a ${protocol} rule has no header, methods or paths`);
    return null;
  }
  const allowed = POSITIONS[protocol];
  if (typeof position !== 'string' || !allowed.includes(position)) {
    warnings.push(`${where}: a ${protocol} rule needs position ${allowed.join(' or ')}`);
    return null;
  }
  return {
    protocol: protocol as SessionProtocol,
    position: position as Rule['position'],
    port,
    header: '',
    ...anchored,
  };
}

export function parseRule(entry: TomlValue, index: number, warnings: string[]) {
  const where = `proxy rule ${index + 1}`;
  if (!isTable(entry) || typeof entry.secret !== 'string' || typeof entry.domain !== 'string') {
    warnings.push(`${where}: needs secret and domain`);
    return null;
  }
  const domain = entry.domain.toLowerCase();
  if (entry.header !== undefined && typeof entry.header !== 'string') {
    warnings.push(`${where}: header must be a header name`);
    return null;
  }
  const header = typeof entry.header === 'string' ? entry.header.toLowerCase() : 'authorization';
  const methods = strings(entry.methods);
  const paths = strings(entry.paths);
  if (!DOMAIN.test(domain)) {
    warnings.push(`${where}: ${entry.domain} isn't an exact host name`);
    return null;
  }
  if (!TOKEN.test(header) || entry.header === '') {
    warnings.push(`${where}: ${String(entry.header)} isn't a header name`);
    return null;
  }
  if (!methods?.every((method) => TOKEN.test(method))) {
    warnings.push(`${where}: methods must be a list of method names`);
    return null;
  }
  if (!paths?.every((path) => path.startsWith('/'))) {
    warnings.push(`${where}: paths must be a list of paths starting with /`);
    return null;
  }
  if (entry.scheme !== undefined && (entry.scheme !== 'bearer' || entry.protocol !== undefined)) {
    warnings.push(`${where}: scheme can only be "bearer", on a rule without a protocol`);
    return null;
  }
  const session = sessionFields(entry, where, warnings);
  if (!session) return null;
  const rule: Rule = {
    domain,
    header,
    methods: methods.map((m) => m.toUpperCase()),
    paths,
    ...session,
    ...(entry.scheme === 'bearer' ? { scheme: 'bearer' as const } : {}),
  };
  return { secret: entry.secret, rule };
}

export function parseConfig(text: string, warnings: string[]): ConfigPolicy {
  const root = parseToml(text);
  const fallback = typeof root.default_provider === 'string' ? root.default_provider : null;
  const secrets: Record<string, string> = Object.create(null);
  const dropped: Record<string, ConfigEntry> = Object.create(null);
  const listed = isTable(root.secrets) ? root.secrets : {};
  for (const [name, entry] of Object.entries(listed)) {
    if (!isTable(entry)) continue;
    const provider = typeof entry.provider === 'string' ? entry.provider : fallback;
    if (provider !== 'seven') continue;
    if (typeof entry.value === 'string' && PLACEHOLDER.test(entry.value)) {
      secrets[name] = entry.value;
      continue;
    }
    warnings.push(`${name}: its value isn't a vault placeholder`);
    dropped[name] = entry.value === undefined ? 'no-value' : 'not-a-placeholder';
  }
  const proxy = isTable(root.proxy) ? root.proxy.rules : undefined;
  const entries = Array.isArray(proxy) ? proxy : [];
  const rules: ConfigPolicy['rules'] = [];
  entries.forEach((entry, index) => {
    const parsed = parseRule(entry, index, warnings);
    if (!parsed) return;
    if (!(parsed.secret in secrets)) {
      warnings.push(`proxy rule ${index + 1}: ${parsed.secret} isn't a seven secret in [secrets]`);
      if (!Object.hasOwn(listed, parsed.secret)) dropped[parsed.secret] = 'no-entry';
      return;
    }
    rules.push({ ...parsed, index: index + 1 });
  });
  return { secrets, rules, dropped };
}

function execEntry(name: string, value: TomlValue, warnings: string[]) {
  if (value === true) return { mode: 'any' as const };
  if (value === false) return null;
  const keys = isTable(value) ? Object.keys(value) : [];
  const only = (key: string) => keys.length === 1 && keys[0] === key;
  if (isTable(value) && only('shell') && value.shell === true) return { mode: 'shell' as const };
  const argv = isTable(value) && only('argv') ? value.argv : undefined;
  const lists = Array.isArray(argv) ? argv.map((item) => strings(item)) : [];
  if (
    lists.length > 0 &&
    lists.every((list) => list && list.length > 0 && list[0].startsWith('/'))
  ) {
    return { mode: 'argv' as const, argv: lists as string[][] };
  }
  warnings.push(`[exec] ${name}: use true, { argv = [["/path", …]] } or { shell = true }`);
  return null;
}

function limits(table: TomlValue | undefined, warnings: string[]): Limits {
  const out = { ...LIMITS };
  if (!isTable(table)) return out;
  for (const field of Object.keys(LIMITS) as (keyof Limits)[]) {
    const value = table[field];
    if (value === undefined) continue;
    if (typeof value === 'number' && Number.isInteger(value) && value > 0) out[field] = value;
    else warnings.push(`[limits] ${field} must be a positive integer`);
  }
  return out;
}

function reveal(table: TomlValue | undefined, warnings: string[]): { agent: boolean } {
  if (table === undefined) return { agent: true };
  if (!isTable(table)) {
    warnings.push('[reveal] must be a table');
    return { agent: true };
  }
  for (const key of Object.keys(table)) {
    if (key !== 'agent') warnings.push(`[reveal] ${key} is not a setting`);
  }
  if (table.agent === undefined || typeof table.agent === 'boolean') {
    return { agent: table.agent !== false };
  }
  warnings.push('[reveal] agent must be true or false');
  return { agent: true };
}

export function parseExtra(text: string, warnings: string[]): ExtraPolicy {
  const root = parseToml(text);
  const exec: ExtraPolicy['exec'] = Object.create(null);
  for (const [name, value] of Object.entries(isTable(root.exec) ? root.exec : {})) {
    const entry = execEntry(name, value, warnings);
    if (entry) exec[name] = entry;
  }
  const exits: ExtraPolicy['exits'] = Object.create(null);
  for (const [name, value] of Object.entries(isTable(root.exits) ? root.exits : {})) {
    const list = strings(value) ?? [];
    const valid = list.filter((exit) => EXIT.test(exit)) as ExitName[];
    if (valid.length !== list.length || !Array.isArray(value)) {
      warnings.push(`[exits] ${name}: only page, proxy, tailscale and device:<id> are exits`);
    }
    exits[name] = valid;
  }
  return {
    exec,
    exits,
    limits: limits(root.limits, warnings),
    reveal: reveal(root.reveal, warnings),
  };
}

function ruleKey(secret: string, rule: Rule): string {
  const { domain, header, methods, paths, protocol, position, port, anchors, pins, roots } = rule;
  const trusted = [anchors, pins, roots];
  return JSON.stringify([
    secret,
    domain,
    header,
    methods,
    paths,
    protocol,
    position,
    port,
    trusted,
    rule.scheme,
  ]);
}

export function diffConfig(before: ConfigPolicy | null, after: ConfigPolicy): PolicyChange[] {
  const old = new Map(
    (before?.rules ?? []).map((entry) => [ruleKey(entry.secret, entry.rule), entry])
  );
  const next = new Map(after.rules.map((entry) => [ruleKey(entry.secret, entry.rule), entry]));
  const changes: PolicyChange[] = [];
  for (const [key, entry] of next) {
    if (!old.has(key))
      changes.push({ kind: 'rule', secret: entry.secret, rule: entry.rule, change: 'added' });
  }
  for (const [key, entry] of old) {
    if (!next.has(key))
      changes.push({ kind: 'rule', secret: entry.secret, rule: entry.rule, change: 'removed' });
  }
  return changes;
}

export function diffExtra(before: ExtraPolicy | null, after: ExtraPolicy): PolicyChange[] {
  const changes: PolicyChange[] = [];
  const names = new Set([...Object.keys(before?.exec ?? {}), ...Object.keys(after.exec)]);
  for (const name of names) {
    const from = before?.exec[name]?.mode ?? false;
    const to = after.exec[name]?.mode ?? false;
    const argv =
      JSON.stringify(before?.exec[name]?.argv) !== JSON.stringify(after.exec[name]?.argv);
    if (from !== to || argv) changes.push({ kind: 'exec', secret: name, from, to });
  }
  const exits = new Set([...Object.keys(before?.exits ?? {}), ...Object.keys(after.exits)]);
  for (const name of exits) {
    const from = before?.exits[name] ?? null;
    const to = after.exits[name] ?? null;
    if (JSON.stringify(from) !== JSON.stringify(to))
      changes.push({ kind: 'exits', secret: name, from, to });
  }
  const old = before?.limits ?? LIMITS;
  for (const field of Object.keys(LIMITS) as (keyof Limits)[]) {
    if (old[field] !== after.limits[field]) {
      changes.push({ kind: 'limits', field, from: old[field], to: after.limits[field] });
    }
  }
  const from = before?.reveal?.agent !== false;
  const to = after.reveal?.agent !== false;
  if (from !== to) changes.push({ kind: 'reveal', field: 'agent', from, to });
  return changes;
}

export type Refuse = (rule: Rule) => boolean;

export function build(accepted: Accepted, refuse: Refuse = () => false): Policy {
  const config = accepted.config?.parsed ?? { secrets: {}, rules: [] };
  const extra = accepted.extra?.parsed ?? { exec: {}, exits: {}, limits: LIMITS };
  const kept = config.rules.filter((entry) => !refuse(entry.rule));
  const refused = config.rules
    .filter((entry) => refuse(entry.rule))
    .map(({ secret, rule }) => ({
      secret,
      rule,
      reason: `${secret}: ${rule.domain} is a model or MCP endpoint; the vault never injects there`,
    }));
  return {
    paused: () => (accepted.paused ?? []).length > 0,
    refused: () => refused,
    placeholder: (name) => (Object.hasOwn(config.secrets, name) ? config.secrets[name] : null),
    dropped: (name) => {
      const dropped = config.dropped ?? {};
      return Object.hasOwn(dropped, name) ? dropped[name] : null;
    },
    rules: (name) => kept.filter((entry) => entry.secret === name).map((entry) => entry.rule),
    everySessionRule: () =>
      kept
        .filter((entry) => entry.rule.protocol !== undefined)
        .map((entry) => ({ secret: entry.secret, index: entry.index as number, rule: entry.rule })),
    sessionRules: (name) =>
      kept
        .filter((entry) => entry.secret === name && entry.rule.protocol !== undefined)
        .map((entry) => ({ index: entry.index as number, rule: entry.rule })),
    exec: (name) => (Object.hasOwn(extra.exec, name) ? extra.exec[name].mode : false),
    argv: (name) => (Object.hasOwn(extra.exec, name) ? (extra.exec[name].argv ?? null) : null),
    exits: (name) => (Object.hasOwn(extra.exits, name) ? extra.exits[name] : null),
    limits: () => extra.limits,
    shells: () =>
      Object.entries(extra.exec)
        .filter(([, entry]) => entry.mode === 'shell')
        .map(([name]) => name)
        .sort(),
    revealToAgent: () =>
      (accepted.paused ?? []).includes(POLICY_FILE) ? 'paused' : extra.reveal?.agent !== false,
    view: () => ({
      file: POLICY_FILE,
      sha256: accepted.extra?.sha256 ?? null,
      restricted: Object.entries(extra.exits)
        .map(([name, exits]) => ({ name, exits }))
        .sort((a, b) => a.name.localeCompare(b.name)),
    }),
  };
}

export const EMPTY: Policy = build(NONE);

export function running(policy: Policy): Policy {
  if (policy.paused()) throw new Refused('EACCES', PAUSED, 'policy-paused');
  return policy;
}
