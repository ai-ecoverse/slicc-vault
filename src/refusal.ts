import BUILT_IN from './endpoints.json' with { type: 'json' };

export interface Endpoint {
  host: string;
  path: string;
  providers?: string[];
  vars?: string[];
  exact?: boolean;
  methods?: string[];
}

export const TENANTS = new Set([
  'CLOUDFLARE_ACCOUNT_ID',
  'CLOUDFLARE_GATEWAY_ID',
  'AZURE_OPENAI_RESOURCE_NAME',
]);

export function captured(pattern: Endpoint, host: string, path: string): string[] {
  const escaped = pattern.host.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '([^.]+)');
  const labels = (new RegExp(`^${escaped}$`).exec(host) ?? []).slice(1);
  const have = segments(path);
  const parts = segments(pattern.path)
    .map((segment, i) => (segment === '*' ? have[i] : null))
    .filter((part): part is string => part !== null);
  return [...labels, ...parts];
}

function hostVars(pattern: Endpoint): number {
  return (pattern.host.match(/\*/g) ?? []).length;
}

export function tenant(
  pattern: Endpoint,
  host: string,
  path: string,
  settings: Record<string, string> | undefined
): boolean {
  const vars = pattern.vars ?? [];
  if (!settings || !vars.some((name) => TENANTS.has(name) && settings[name] !== undefined)) {
    return true;
  }
  const values = captured(pattern, host, path);
  return vars.every((name, i) => {
    const want = TENANTS.has(name) ? settings[name] : undefined;
    if (want === undefined) return true;
    const label = i < hostVars(pattern);
    return label ? values[i]?.toLowerCase() === want.toLowerCase() : values[i] === want;
  });
}

export interface McpServer {
  server: string;
  url: string;
  names: string[];
  tokenUrl?: string;
}

export interface Owned {
  provider: string;
  url: string;
}

export interface Custom {
  provider: string;
  name: string;
  url: string;
}

export interface PageEndpoints {
  model: string[];
  mcp: McpServer[];
  custom: Custom[];
}

export interface Registered {
  model: string[];
  mcp: McpServer[];
  owned?: Owned[];
  page?: PageEndpoints;
  migrated?: boolean;
  held?: string[];
  later?: McpServer[];
}

export function pageSealed(record: { source: string }): boolean {
  return record.source !== 'oauth:mcp' && record.source !== 'process';
}

export const NO_PAGE: PageEndpoints = { model: [], mcp: [], custom: [] };

export function servers(registered: Registered): McpServer[] {
  const page = (registered.page ?? NO_PAGE).mcp;
  const owned = new Set(page.map((server) => server.server));
  return [...page, ...registered.mcp.filter((server) => !owned.has(server.server))];
}

export interface Holder {
  url?: string;
  pinned?: boolean;
  server?: string;
  source: string;
}

export function pageServer(registered: Registered, name: string | undefined): boolean {
  return (registered.page ?? NO_PAGE).mcp.some((server) => server.server === name);
}

export function concrete(raw: string): boolean {
  const parsed = endpoint(raw, true);
  return parsed !== null && !/\*|%2a/i.test(parsed.host) && !parsed.path.includes('*');
}

export function tofu(registered: Registered, server: McpServer, record: Holder): boolean {
  return (
    record.url === undefined &&
    pageSealed(record) &&
    record.server === server.server &&
    new URL(server.url).protocol === 'https:' &&
    concrete(server.url) &&
    !(registered.held ?? []).includes(server.server) &&
    !pageServer(registered, record.server)
  );
}

export function holds(registered: Registered, server: McpServer, record: Holder): boolean {
  const https = new URL(server.url).protocol === 'https:';
  const page = (registered.page ?? NO_PAGE).mcp.includes(server);
  if (record.source === 'process') {
    const bridge = new URL(server.url);
    return kernelPort(bridge) !== null && bridge.href === record.url;
  }
  if (record.pinned && pageServer(registered, record.server)) return https && page;
  if (record.url !== undefined) {
    return new URL(server.url).href === record.url && (!record.pinned || concrete(record.url));
  }
  if (record.source === 'oauth:mcp') return https;
  return (https && page) || tofu(registered, server, record);
}

export function coveredByBuiltIn(provider: string, url: string): boolean {
  const parsed = URL.parse(url);
  if (!parsed) return false;
  const host = hostOf(parsed);
  return BUILT_IN_ENDPOINTS.filter((e) => e.providers.includes(provider)).some((pattern) =>
    admits(pattern, host, parsed.pathname, null)
  );
}

export const NO_ENDPOINTS: Registered = { model: [], mcp: [] };
export const BUILT_IN_ENDPOINTS: readonly (Endpoint & { providers: string[] })[] = BUILT_IN;
const KERNEL = /^(\d{1,5})\.kernel\.localhost$/;
export const AMBIGUOUS = /(^|\/)\.\.?(\/|$)|\\|%2e|%2f|%5c|%25/i;

export function rawPath(url: string): string {
  return url.replace(/^[a-z][a-z0-9+.-]*:[/\\]{2}[^/\\?#]*/i, '').split(/[?#]/)[0];
}

function hostPattern(host: string): RegExp {
  const escaped = host.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^.]+');
  return new RegExp(`^${escaped}$`);
}

function segments(path: string): string[] {
  return path.split('/').filter(Boolean);
}

export function kernelPort(url: URL): number | null {
  const match = KERNEL.exec(url.hostname);
  const port = match ? Number(match[1]) : 0;
  if (
    url.protocol !== 'http:' ||
    !match ||
    url.port !== '' ||
    port < 1 ||
    port > 65535 ||
    port === 9222
  ) {
    return null;
  }
  return port;
}

function octets(host: string): number[] | null {
  const parts = host.split('.');
  return parts.length === 4 && parts.every((part) => /^\d+$/.test(part)) ? parts.map(Number) : null;
}

export function nearby(url: URL): 'loopback' | 'network' | null {
  if (url.protocol !== 'http:' || url.username || url.password || url.port === '9222') return null;
  if (kernelPort(url) !== null) return 'loopback';
  const host = hostOf(url);
  if (KERNEL.test(host)) return null;
  const [a, b] = octets(host) ?? [0, 0];
  if (host === 'localhost' || host === '[::1]' || a === 127) return 'loopback';
  const v4 =
    a === 10 ||
    (a === 172 && b >= 16 && b < 32) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b < 128);
  const named = /.\.(local|ts\.net)$/.test(host) || /^\[f[cd][0-9a-f]{2}:/.test(host);
  return v4 || named ? 'network' : null;
}

export function endpoint(raw: string, mcp: boolean, local = false): Endpoint | null {
  const url = URL.parse(raw);
  if (!url || url.username || url.password) return null;
  const kernel = mcp && kernelPort(url) !== null;
  const near = local && nearby(url) !== null;
  if (url.protocol !== 'https:' && !kernel && !near) return null;
  if (!near && url.port !== '' && url.port !== '443') return null;
  return { host: url.hostname.toLowerCase(), path: url.pathname.replace(/\/+$/, '') };
}

export function covers(pattern: Endpoint, host: string, path: string): boolean {
  if (!hostPattern(pattern.host).test(host)) return false;
  const want = segments(pattern.path);
  const have = segments(path);
  return want.every((segment, i) => i < have.length && (segment === '*' || segment === have[i]));
}

export function admits(
  pattern: Endpoint,
  host: string,
  path: string,
  method: string | null
): boolean {
  if (!covers(pattern, host, path)) return false;
  if (pattern.methods && (method === null || !pattern.methods.includes(method))) return false;
  if (!pattern.exact) return true;
  const want = pattern.path.split('/');
  const have = path.split('/');
  return (
    want.length === have.length &&
    want.every((segment, i) => (segment === '*' ? have[i] !== '' : segment === have[i]))
  );
}

export function contains(pattern: Endpoint, domain: string, paths: string[]): boolean {
  if (!hostPattern(pattern.host).test(domain)) return false;
  const want = segments(pattern.path);
  if (want.length === 0) return true;
  if (paths.length === 0) return false;
  return paths.every((path) => {
    const have = segments(path);
    return want.every(
      (segment, i) =>
        i < have.length && !have[i].includes('*') && (segment === '*' || segment === have[i])
    );
  });
}

export function patterns(registered: Registered): Endpoint[] {
  const page = registered.page ?? NO_PAGE;
  const model = [...page.model, ...page.custom.map((entry) => entry.url)].map((url) =>
    endpoint(url, false)
  );
  const mcp = page.mcp.map((server) => endpoint(server.url, true));
  return [...BUILT_IN_ENDPOINTS, ...[...model, ...mcp].filter((e): e is Endpoint => e !== null)];
}

export function modelRefused(registered: Registered, url: URL): boolean {
  const page = registered.page ?? NO_PAGE;
  const own = page.model
    .map((base) => endpoint(base, false))
    .filter((e): e is Endpoint => e !== null);
  const host = hostOf(url);
  return (
    [...BUILT_IN_ENDPOINTS, ...own].some((pattern) => covers(pattern, host, url.pathname)) ||
    page.custom.some((entry) => under(entry.url, url))
  );
}

export function hostOf(url: URL): string {
  return url.hostname.toLowerCase().replace(/\.+$/, '');
}

export function refusedUrl(registered: Registered, url: URL): boolean {
  const host = hostOf(url);
  return patterns(registered).some((pattern) => covers(pattern, host, url.pathname));
}

export function onHost(pattern: Endpoint, host: string): boolean {
  return hostPattern(pattern.host).test(host);
}

function plain(url: URL, port: string): boolean {
  return !url.username && !url.password && url.port === port;
}

const FIXED_HOST = /^https:\/\/([^/?#]+)/i;

export function publicHost(raw: string): string {
  const match = FIXED_HOST.exec(raw);
  const host = match?.[1].toLowerCase();
  const fixed = BUILT_IN_ENDPOINTS.some((e) => e.host === host && !e.host.includes('*'));
  return fixed ? raw.slice((match as RegExpExecArray)[0].length) : raw;
}

export function modelFor(
  registered: Registered,
  provider: string,
  url: URL,
  name: string | null = null,
  settings?: Record<string, string>,
  method: string | null = null,
  raw = url.pathname
): boolean {
  const host = hostOf(url);
  const built =
    url.protocol === 'https:' &&
    plain(url, '') &&
    BUILT_IN_ENDPOINTS.some(
      (e) =>
        e.providers.includes(provider) &&
        admits(e, host, url.pathname, method) &&
        tenant(e, host, url.pathname, settings)
    );
  const owned = (registered.page ?? NO_PAGE).custom.filter(
    (entry) => entry.provider === provider && entry.name === name
  );
  return (
    built ||
    (![...raw].some((c) => c <= ' ' || c === '\u007f') &&
      !/%09|%0a|%0d/i.test(raw) &&
      !AMBIGUOUS.test(raw) &&
      owned.some((entry) => under(entry.url, url)))
  );
}

export function pageNearby(registered: Registered, url: URL): boolean {
  return (registered.page ?? NO_PAGE).custom.some(
    (entry) => nearby(new URL(entry.url)) !== null && under(entry.url, url)
  );
}

export function under(base: string, url: URL): boolean {
  const own = new URL(base);
  const pattern = endpoint(base, true, true) as Endpoint;
  return (
    own.protocol === url.protocol &&
    plain(url, own.port) &&
    covers(pattern, hostOf(url), url.pathname)
  );
}

function spot(url: URL): string {
  const path = url.pathname
    .replace(/%[0-9a-f]{2}/gi, (escape) => {
      const char = String.fromCharCode(Number.parseInt(escape.slice(1), 16));
      return /^[a-z0-9._~-]$/i.test(char) ? char : escape;
    })
    .toLowerCase()
    .replace(/\/{2,}/g, '/')
    .replace(/\/$/, '');
  return `${url.protocol}//${hostOf(url)}:${url.port}${path}`;
}

export function tokenAt(registered: Registered, server: string, url: URL, bound?: string): boolean {
  const at = spot(url);
  return servers(registered).some(
    (entry) =>
      (entry.server === server || entry.server === bound) &&
      entry.tokenUrl !== undefined &&
      spot(new URL(entry.tokenUrl)) === at
  );
}

export function serverFor(registered: Registered, server: string, url: URL): McpServer | null {
  const host = hostOf(url);
  for (const entry of servers(registered).filter((e) => e.server === server)) {
    if (entry.tokenUrl === url.href) return entry;
    const pattern = endpoint(entry.url, true) as Endpoint;
    const own = new URL(entry.url);
    const same = own.protocol === url.protocol && plain(url, own.port);
    if (same && covers(pattern, host, url.pathname)) return entry;
  }
  return null;
}

export function mcpServer(registered: Registered, url: URL): McpServer | null {
  const host = hostOf(url);
  for (const server of servers(registered)) {
    const pattern = endpoint(server.url, true);
    const sameScheme = URL.parse(server.url)?.protocol === url.protocol;
    if (pattern && sameScheme && covers(pattern, host, url.pathname)) return server;
  }
  return null;
}
