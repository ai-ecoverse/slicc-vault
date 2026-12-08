import { AMBIGUOUS, mcpServer, NO_PAGE, type Registered, rawPath } from './refusal.ts';

export type Scope =
  | { scope: 'registered' }
  | { scope: 'conservative'; cause: 'path-ambiguous' | 'mcp-scope-uncertain' }
  | null;

const AMBIGUOUS_SCOPE: Scope = { scope: 'conservative', cause: 'path-ambiguous' };
const UNCERTAIN: Scope = { scope: 'conservative', cause: 'mcp-scope-uncertain' };
const AUTHORITY = /^([a-z][a-z0-9+.-]*:)[/\\]*(?:[^/\\?#@]*@)?(\[[^\]/\\?#]*\]|[^/\\?#:]*)/i;

export const CONSERVATIVE = {
  'path-ambiguous':
    'the URL has an ambiguous path or cannot be read, on an origin that hosts an MCP server',
  'mcp-scope-uncertain':
    'the URL is near an MCP server the vault knows, but not under a registered one',
};

function stored(registered: Registered): URL[] {
  return [...(registered.page ?? NO_PAGE).mcp, ...registered.mcp, ...(registered.later ?? [])]
    .map((server) => URL.parse(server.url))
    .filter((url): url is URL => url !== null);
}

function labels(host: string): string[] {
  return host.toLowerCase().replace(/\.+$/, '').split('.');
}

function sameHost(pattern: string, host: string): boolean {
  const want = labels(pattern);
  const have = labels(host);
  return (
    want.length === have.length &&
    want.every((label, i) => label.includes('*') || label === have[i])
  );
}

function segments(path: string): string[] {
  return path
    .replace(/%[0-9a-f]{2}/gi, (escape) => {
      const char = String.fromCharCode(Number.parseInt(escape.slice(1), 16));
      return /^[a-z0-9._~-]$/i.test(char) ? char : escape;
    })
    .toLowerCase()
    .split('/')
    .filter(Boolean);
}

function beneath(base: URL, url: URL): boolean {
  const want = segments(base.pathname);
  const have = segments(url.pathname);
  return (
    want.length <= have.length &&
    want.every((segment, i) => /\*|%2a/.test(segment) || segment === have[i])
  );
}

export function classify(registered: Registered, raw: string): Scope {
  const servers = stored(registered);
  const text = raw.replace(/[\t\n\r]/g, '').replace(/^[\0- ]+|[\0- ]+$/g, '');
  const url = URL.parse(text);
  if (!url) {
    const [, scheme = '', host = ''] = AUTHORITY.exec(text) ?? [];
    const named = URL.parse(`http://${host}`)?.hostname ?? host;
    const readable = servers.some(
      (server) => server.protocol === scheme.toLowerCase() && sameHost(server.hostname, named)
    );
    return readable ? AMBIGUOUS_SCOPE : null;
  }
  const hosting = servers.filter(
    (server) =>
      server.protocol === url.protocol &&
      server.port === url.port &&
      sameHost(server.hostname, url.hostname)
  );
  if (hosting.length && AMBIGUOUS.test(rawPath(text))) return AMBIGUOUS_SCOPE;
  if (mcpServer(registered, url)) return { scope: 'registered' };
  return hosting.some((base) => beneath(base, url)) ? UNCERTAIN : null;
}
