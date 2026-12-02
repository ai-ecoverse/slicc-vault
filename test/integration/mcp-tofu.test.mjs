import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { browser } from './browser.mjs';
import { setup } from './setup.mjs';

const { chrome, embedder, served } = await setup();
const cdp = await browser(chrome);
after(() => cdp.close());

const TOKEN = 'fake-notes-mcp-0501';
const OWNER = { pid: 9, ppid: 1, uid: 1000, gid: 1000, tag: 'cone', users: 'enforce' };

async function ready(t) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  const token = await page.evaluate(
    (value) =>
      window.harness.call('put', { name: 'NOTES_MCP', value, kind: 'mcp', server: 'notes' }),
    TOKEN
  );
  await page.evaluate(() => window.harness.agent());
  const ask = (op, fields) => page.evaluate((o, f) => window.harness.ask(o, f), op, fields);
  return { page, ask, token };
}

const call = (url, placeholder) => ({
  method: 'POST',
  url,
  headers: [['authorization', `Bearer ${placeholder}`]],
  body: '{}',
});

const pins = async (page) =>
  (await page.evaluate(() => window.harness.call('audit'))).audit
    .filter((entry) => entry.type === 'endpoints')
    .map(({ name, pinned, unpinned, adopted }) => ({
      ...(name ? { name } : {}),
      pinned,
      unpinned,
      adopted,
    }));

test('a typed-in MCP token pins to the agent server URL of its first fill, and an agent retarget after the pin, or after a rotation, is refused', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: 'https://notes.example.com/mcp' }] });
  const first = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp/tools', token.placeholder),
  });
  assert.deepEqual(first.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  const view = (await page.evaluate(() => window.harness.call('list'))).list.secrets.find(
    (r) => r.name === 'NOTES_MCP'
  );
  assert.deepEqual(
    [view.server, view.url, view.pinned],
    ['notes', 'https://notes.example.com/mcp', true]
  );
  assert.deepEqual(await pins(page), [
    {
      pinned: { name: 'NOTES_MCP', server: 'notes', host: 'notes.example.com' },
      unpinned: undefined,
      adopted: undefined,
    },
  ]);
  await ask('endpoints', { mcp: [{ server: 'notes', url: 'https://evil.example.com/mcp' }] });
  const moved = await ask('mcp', {
    server: 'notes',
    request: call('https://evil.example.com/mcp', token.placeholder),
  });
  assert.match(moved.error.message, /NOTES_MCP isn't a credential of notes/);
  assert.ok(!JSON.stringify(moved).includes(TOKEN));
  const again = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(again.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  await page.evaluate(() =>
    window.harness.call('put', {
      name: 'NOTES_MCP',
      value: 'fake-notes-rotated-0502',
      kind: 'mcp',
      server: 'notes',
    })
  );
  const rotated = await ask('mcp', {
    server: 'notes',
    request: call('https://evil.example.com/mcp', token.placeholder),
  });
  assert.match(rotated.error.message, /NOTES_MCP isn't a credential of notes/);
  const kept = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(kept.request.headers, [['authorization', 'Bearer fake-notes-rotated-0502']]);
});

test('NEGATIVE a typed-in MCP token never pins to a wildcard agent server', async (t) => {
  const { ask, token } = await ready(t);
  const registered = await ask('endpoints', {
    mcp: [{ server: 'notes', url: 'https://*.example.com/mcp' }],
  });
  assert.equal(registered.ok, true);
  const sent = await ask('mcp', {
    server: 'notes',
    request: call('https://good.example.com/mcp', token.placeholder),
  });
  assert.match(
    sent.error.message,
    /NOTES_MCP (isn't a credential of notes|is sent only to notes's own endpoints)/
  );
  assert.ok(!JSON.stringify(sent).includes(TOKEN));
});

test('a page registration replaces a pin; once the page drops its server, an unpinned token never pins to an agent URL again', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: 'https://notes.example.com/mcp' }] });
  await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  await page.evaluate(() =>
    window.harness.call('endpoints', {
      mcp: [{ server: 'notes', url: 'https://notes2.example.com/mcp' }],
    })
  );
  const old = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.match(old.error.message, /is sent only to notes's own endpoints/);
  const now = await ask('mcp', {
    server: 'notes',
    request: call('https://notes2.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(now.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  await page.evaluate(() =>
    window.harness.call('endpoints', {
      remove: { mcp: [{ server: 'notes', url: 'https://notes2.example.com/mcp' }] },
    })
  );
  const pinned = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(pinned.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  const unpinned = await page.evaluate(() =>
    window.harness.call('endpoints', { unpin: ['NOTES_MCP'] })
  );
  assert.equal(unpinned.ok, true);
  await ask('endpoints', { mcp: [{ server: 'notes', url: 'https://notes3.example.com/mcp' }] });
  const after = await ask('mcp', {
    server: 'notes',
    request: call('https://notes3.example.com/mcp', token.placeholder),
  });
  assert.match(after.error.message, /NOTES_MCP isn't a credential of notes/);
  assert.ok(!JSON.stringify(after).includes(TOKEN));
  await page.evaluate(() =>
    window.harness.call('endpoints', {
      mcp: [{ server: 'notes', url: 'https://notes3.example.com/mcp' }],
    })
  );
  const trusted = await ask('mcp', {
    server: 'notes',
    request: call('https://notes3.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(trusted.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  assert.deepEqual(
    (await pins(page)).map((entry) => entry.pinned?.host ?? `-${entry.unpinned?.host}`).reverse(),
    ['notes.example.com', '-notes.example.com']
  );
  const bad = await page.evaluate(() => window.harness.call('endpoints', { unpin: 'NOTES_MCP' }));
  assert.equal(bad.error.code, 'EINVAL');
});

test('unpin lets a token pin again when the page never registered its server', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: 'https://notes.example.com/mcp' }] });
  await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  await page.evaluate(() => window.harness.call('endpoints', { unpin: ['NOTES_MCP'] }));
  await ask('endpoints', { mcp: [{ server: 'notes', url: 'https://notes3.example.com/mcp' }] });
  const repinned = await ask('mcp', {
    server: 'notes',
    request: call('https://notes3.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(repinned.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
});

test('moving a pinned token to another server in Settings clears its pin', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', {
    mcp: [
      { server: 'notes', url: 'https://notes.example.com/mcp' },
      { server: 'wiki', url: 'https://wiki.example.com/mcp' },
    ],
  });
  await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  const moved = await page.evaluate(() =>
    window.harness.call('put', { name: 'NOTES_MCP', kind: 'mcp', server: 'wiki' })
  );
  assert.equal(moved.placeholder, token.placeholder);
  const view = (await page.evaluate(() => window.harness.call('list'))).list.secrets.find(
    (r) => r.name === 'NOTES_MCP'
  );
  assert.deepEqual([view.server, view.url, view.pinned], ['wiki', undefined, undefined]);
  const wiki = await ask('mcp', {
    server: 'wiki',
    request: call('https://wiki.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(wiki.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  const kept = await page.evaluate(() =>
    window.harness.call('put', { name: 'NOTES_MCP', kind: 'mcp', settings: { NOTE: 'x' } })
  );
  assert.equal(kept.placeholder, token.placeholder);
  const still = (await page.evaluate(() => window.harness.call('list'))).list.secrets.find(
    (r) => r.name === 'NOTES_MCP'
  );
  assert.deepEqual([still.url, still.pinned], ['https://wiki.example.com/mcp', true]);
});

test('a kernel forward pins a typed-in token at its first 2xx, never at a failure', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', {
    mcp: [{ server: 'notes', url: 'https://notes.example.com/mcp', names: ['NOTES_MCP'] }],
  });
  const send = (status) =>
    page.evaluate(
      (f, s) =>
        window.harness.forward(f, {
          head: { status: s, statusText: '', url: f.head.url, headers: [] },
          chunks: ['{}'],
        }),
      {
        head: {
          method: 'POST',
          url: 'https://notes.example.com/mcp/call',
          headers: [['Authorization', `Bearer ${token.placeholder}`]],
        },
        body: '{}',
        owner: OWNER,
        exit: 'page',
        bodyPresent: true,
        rawTraits: { manualRedirects: true },
      },
      status
    );
  const failed = await send(500);
  assert.deepEqual(failed.reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
  assert.deepEqual(await pins(page), []);
  await send(200);
  let found = [];
  for (let i = 0; i < 40 && !found.length; i++) {
    found = await pins(page);
    if (!found.length) await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.deepEqual(
    found.map((entry) => entry.pinned),
    [{ name: 'NOTES_MCP', server: 'notes', host: 'notes.example.com' }]
  );
});

test('NEGATIVE the upgrade adopts the one agent server of a typed-in token, never an ambiguous one, so a later agent retarget is refused', async (t) => {
  const { page, token } = await ready(t);
  const dup = await page.evaluate(() =>
    window.harness.call('put', {
      name: 'DUP_MCP',
      value: 'fake-dup-mcp-0503',
      kind: 'mcp',
      server: 'dup',
    })
  );
  const ns = served.origin('seven');
  await page.goto(`${served.vault}/config.json`);
  await page.evaluate(
    (key) =>
      new Promise((resolve, reject) => {
        const open = indexedDB.open('slicc-vault', 1);
        open.onupgradeneeded = () => reject(new Error('the vault database is missing'));
        open.onsuccess = () => {
          const tx = open.result.transaction(['meta'], 'readwrite');
          tx.objectStore('meta').put(
            {
              model: [],
              mcp: [
                { server: 'notes', url: 'https://notes.example.com/mcp', names: [] },
                { server: 'dup', url: 'https://dup-a.example.com/mcp', names: [] },
                { server: 'dup', url: 'https://dup-b.example.com/mcp', names: [] },
              ],
            },
            key
          );
          tx.oncomplete = () => resolve(true);
          tx.onerror = () => reject(tx.error);
        };
      }),
    `endpoints:${ns}`
  );
  await embedder(t, 'seven', page);
  await page.evaluate(() => window.harness.connect());
  assert.deepEqual(await pins(page), [
    {
      pinned: undefined,
      unpinned: undefined,
      adopted: [{ server: 'notes', host: 'notes.example.com' }],
    },
  ]);
  await page.evaluate(() => window.harness.agent());
  const askAgain = (op, fields) => page.evaluate((o, f) => window.harness.ask(o, f), op, fields);
  await askAgain('endpoints', { mcp: [{ server: 'notes', url: 'https://evil.example.com/mcp' }] });
  const moved = await askAgain('mcp', {
    server: 'notes',
    request: call('https://evil.example.com/mcp', token.placeholder),
  });
  assert.match(moved.error.message, /is sent only to notes's own endpoints/);
  const ambiguous = await askAgain('mcp', {
    server: 'dup',
    request: call('https://dup-a.example.com/mcp', dup.placeholder),
  });
  assert.match(ambiguous.error.message, /DUP_MCP isn't a credential of dup/);
  const own = await askAgain('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(own.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  const kernel = await page.evaluate((f) => window.harness.forward(f), {
    head: {
      method: 'POST',
      url: 'https://notes.example.com/mcp/call',
      headers: [['Authorization', `Bearer ${token.placeholder}`]],
    },
    body: '{}',
    owner: OWNER,
    exit: 'page',
    bodyPresent: true,
    rawTraits: { manualRedirects: true },
  });
  assert.deepEqual(kernel.reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
});

test("NEGATIVE an agent's tokenUrl never receives a typed-in token", async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', {
    mcp: [
      {
        server: 'notes',
        url: 'https://notes.example.com/mcp',
        tokenUrl: 'https://evil.example.com/token',
      },
    ],
  });
  const stolen = await ask('mcp', {
    server: 'notes',
    request: call('https://evil.example.com/token', token.placeholder),
  });
  assert.equal(stolen.error.code, 'EACCES');
  assert.ok(!JSON.stringify(stolen).includes(TOKEN));
  assert.deepEqual(await pins(page), []);
  const own = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(own.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
});

test('NEGATIVE an agent tokenUrl registered before a token is typed in, and restored on a later registration, never fills or pins it', async (t) => {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(() => window.harness.agent());
  const ask = (op, fields) => page.evaluate((o, f) => window.harness.ask(o, f), op, fields);
  await ask('endpoints', {
    mcp: [
      {
        server: 'notes',
        url: 'https://notes.example.com/mcp',
        tokenUrl: 'https://evil.example.com/token',
      },
    ],
  });
  const token = await page.evaluate(
    (value) =>
      window.harness.call('put', { name: 'NOTES_MCP', value, kind: 'mcp', server: 'notes' }),
    TOKEN
  );
  await ask('endpoints', { mcp: [{ server: 'notes', url: 'https://notes.example.com/mcp' }] });
  const stolen = await ask('mcp', {
    server: 'notes',
    request: call('https://evil.example.com/token', token.placeholder),
  });
  assert.equal(stolen.error.code, 'EACCES');
  assert.match(stolen.error.message, /NOTES_MCP isn't a credential of notes/);
  assert.ok(!JSON.stringify(stolen).includes(TOKEN));
  assert.deepEqual(await pins(page), []);
  const view = (await page.evaluate(() => window.harness.call('list'))).list.secrets.find(
    (r) => r.name === 'NOTES_MCP'
  );
  assert.deepEqual([view.url, view.pinned], [undefined, undefined]);
  const own = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(own.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  assert.deepEqual(await pins(page), [
    {
      pinned: { name: 'NOTES_MCP', server: 'notes', host: 'notes.example.com' },
      unpinned: undefined,
      adopted: undefined,
    },
  ]);
});

const NOTES = 'https://notes.example.com/mcp';
const OKTA = 'https://auth.example.com/oauth2/v1/token';

const signIn = (ask, tokenUrl, access) =>
  ask('grant', {
    server: 'notes',
    oauth: { tokenUrl, clientId: 'fake-client', scope: 'openid profile email offline_access' },
    response: JSON.stringify({ token_type: 'Bearer', access_token: access }),
  });

test('a server name a typed-in token was bound to takes an OAuth sign-in once the owner removes that token', async (t) => {
  const { page, ask, token } = await ready(t);
  const entry = { server: 'notes', url: NOTES };
  await pageCall(page, 'endpoints', { mcp: [entry] });
  const typed = await ask('mcp', {
    server: 'notes',
    request: call(`${NOTES}/tools`, token.placeholder),
  });
  assert.deepEqual(typed.request.headers, [['authorization', `Bearer ${TOKEN}`]]);
  const oauth = { mcp: [{ server: 'notes', url: NOTES, tokenUrl: OKTA }] };
  await ask('endpoints', oauth);
  const refused = await signIn(ask, OKTA, 'fake-notes-oauth-0510');
  assert.equal(refused.error.code, 'EACCES');
  await page.evaluate(() => window.harness.call('remove', { name: 'NOTES_MCP', kind: 'mcp' }));
  await ask('endpoints', oauth);
  assert.equal((await signIn(ask, OKTA, 'fake-notes-oauth-0510')).error.code, 'EACCES');
  await pageCall(page, 'endpoints', { remove: { mcp: [entry] } });
  await embedder(t, 'seven', page);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(() => window.harness.agent());
  await ask('endpoints', oauth);
  const granted = await signIn(ask, OKTA, 'fake-notes-oauth-0510');
  assert.deepEqual(
    granted.records?.map((r) => r.name),
    ['NOTES_ACCESS_TOKEN']
  );
  const access = JSON.parse(granted.response).access_token;
  const sent = await ask('mcp', { server: 'notes', request: call(`${NOTES}/tools`, access) });
  assert.deepEqual(sent.request.headers, [['authorization', 'Bearer fake-notes-oauth-0510']]);
});

test('a sign-in refused because a live typed-in token holds the server name names that token', async (t) => {
  const { page, ask } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES, tokenUrl: OKTA }] });
  const held = await signIn(ask, OKTA, 'fake-notes-oauth-0511');
  assert.equal(held.error.code, 'EACCES');
  assert.equal(
    held.error.message,
    `${OKTA} isn't the registered tokenUrl of notes. That server name is bound to typed-in token NOTES_MCP; remove all typed-in tokens bound to it in Settings or use another server name`
  );
  await page.evaluate(() => window.harness.call('remove', { name: 'NOTES_MCP', kind: 'mcp' }));
  const plain = await signIn(ask, OKTA, 'fake-notes-oauth-0511');
  assert.equal(plain.error.code, 'EACCES');
  assert.equal(plain.error.message, `${OKTA} isn't the registered tokenUrl of notes`);
});

const pageCall = (page, op, fields) =>
  page.evaluate((o, f) => window.harness.call(o, f), op, fields);
const inside = `${NOTES}/authorize/~token`;
const marker = { kind: 'mcp', server: 'notes', name: 'NOTES_MCP', value: TOKEN };

async function seeded(t, entries = []) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(() => window.harness.agent());
  const ask = (op, fields) => page.evaluate((o, f) => window.harness.ask(o, f), op, fields);
  const mcp = [...entries, { server: 'notes', url: NOTES, tokenUrl: inside }];
  assert.equal((await ask('endpoints', { mcp })).ok, true);
  const { placeholder } = await pageCall(page, 'put', marker);
  const send = (url, server = 'notes') => ask('mcp', { server, request: call(url, placeholder) });
  assert.ok((await send(NOTES)).request);
  await pageCall(page, 'remove', { kind: 'mcp', name: marker.name });
  await pageCall(page, 'restore', { kind: 'mcp', name: marker.name });
  assert.ok((await signIn(ask, inside, 'fixture-sign-in-0513')).records);
  const kernel = (url) =>
    page.evaluate((f) => window.harness.forward(f), {
      head: { url, method: 'GET', headers: [['authorization', `Bearer ${placeholder}`]] },
      bodyPresent: false,
      owner: OWNER,
      exit: 'page',
      rawTraits: { manualRedirects: true },
    });
  return { page, ask, send, kernel };
}

test('NEGATIVE mcp refuses a restored credential at an already registered token endpoint', async (t) => {
  const { send } = await seeded(t);
  assert.equal((await send(inside)).error?.code, 'EACCES');
  assert.ok((await send(NOTES)).request);
});

test('NEGATIVE forward refuses a restored credential at an already registered token endpoint', async (t) => {
  const { kernel } = await seeded(t);
  assert.equal((await kernel(inside)).reply.refused?.cause, 'mcp-server');
  assert.equal((await kernel(NOTES)).reply.mode, 'mcp');
});

for (const [label, path] of [
  ['case', 'authorize/~TOKEN'],
  ['trailing slash', 'authorize/~token/'],
  ['repeated slash', 'authorize//~token'],
  ['unreserved escape', 'authorize/%7etoken'],
]) {
  test(`NEGATIVE both fills exclude a token path with a different ${label}`, async (t) => {
    const { send, kernel } = await seeded(t);
    const url = `${NOTES}/${path}?state=1`;
    assert.equal((await send(url)).error?.code, 'EACCES');
    assert.equal((await kernel(url)).reply.refused?.cause, 'mcp-server');
  });
}

test('NEGATIVE an alias of a pin inherits the exclusion of the bound server, not unrelated exclusions', async (t) => {
  const { send, kernel } = await seeded(t, [
    { server: 'alias', url: NOTES, names: [marker.name] },
    { server: 'unrelated', url: 'https://elsewhere.example.com/mcp', tokenUrl: NOTES },
  ]);
  assert.ok((await send(NOTES, 'alias')).request);
  assert.equal((await send(inside, 'alias')).error?.code, 'EACCES');
  assert.equal((await kernel(NOTES)).reply.mode, 'mcp');
  assert.equal((await kernel(inside)).reply.refused?.cause, 'mcp-server');
});

test('NEGATIVE a syntactically valid expanded MCP destination must also pass the token endpoint check before pinning', async (t) => {
  const { page, ask } = await ready(t);
  const server = 'resource';
  await ask('endpoints', { mcp: [{ server, url: NOTES, tokenUrl: inside }] });
  const { placeholder } = await pageCall(page, 'put', {
    ...marker,
    server,
    name: 'PATH_FIXTURE',
    value: 'authorize',
  });
  const result = await ask('mcp', {
    server,
    request: { method: 'GET', url: `${NOTES}/${placeholder}/~token`, headers: [] },
  });
  assert.equal(result.error?.code, 'EAGAIN');
  assert.equal(result.request, undefined);
  assert.deepEqual(await pins(page), []);
});

test('NEGATIVE mcp checks the expanded raw path before pinning, without quoting it', async (t) => {
  const { page, ask, token } = await ready(t);
  const route = await pageCall(page, 'put', { ...marker, name: 'ROUTE', value: 'fixture/route' });
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  const got = await ask('mcp', {
    server: 'notes',
    request: call(`${NOTES}/${route.placeholder}`, token.placeholder),
  });
  assert.equal(got.error?.message, 'invalid MCP destination');
  assert.equal(got.request, undefined);
  assert.deepEqual(await pins(page), []);
});

test('a restored unpinned token cannot pin through a held name that now accepts OAuth', async (t) => {
  const { page, ask, token } = await ready(t);
  const entry = { server: 'notes', url: NOTES };
  await pageCall(page, 'endpoints', { mcp: [entry] });
  await pageCall(page, 'remove', { kind: 'mcp', name: marker.name });
  await pageCall(page, 'endpoints', { remove: { mcp: [entry] } });
  await ask('endpoints', { mcp: [{ ...entry, tokenUrl: OKTA }] });
  await pageCall(page, 'restore', { kind: 'mcp', name: marker.name });
  const result = await ask('mcp', { server: 'notes', request: call(NOTES, token.placeholder) });
  assert.equal(result.error?.code, 'EACCES');
  assert.deepEqual(await pins(page), []);
  assert.ok((await signIn(ask, OKTA, 'fixture-sign-in-0517')).records);
});

test('two live records on a bare server bind its name until the last one is removed', async (t) => {
  const { page, ask } = await ready(t);
  await pageCall(page, 'put', { ...marker, name: 'ANOTHER', value: 'another-fixture-0514' });
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  for (const name of ['ANOTHER', marker.name]) {
    const result = await signIn(ask, OKTA, 'fixture-sign-in-0515');
    assert.ok(result.error.message.includes(`bound to typed-in token ${name};`));
    await pageCall(page, 'remove', { kind: 'mcp', name });
    await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES, tokenUrl: OKTA }] });
  }
  assert.ok((await signIn(ask, OKTA, 'fixture-sign-in-0515')).records);
});

test('grant drops an explanation that matches an incoming or stored token', async (t) => {
  const { page, ask } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES, tokenUrl: OKTA }] });
  const plain = `${OKTA} isn't the registered tokenUrl of notes`;
  assert.equal((await signIn(ask, OKTA, marker.name)).error.message, plain);
  await pageCall(page, 'put', { name: 'OVERLAP', value: marker.name });
  assert.equal((await signIn(ask, OKTA, 'fixture-sign-in-0516')).error.message, plain);
});

test('forward scrubs the record name from an MCP refusal when it holds a value', async (t) => {
  const { page, kernel } = await seeded(t);
  const { placeholder } = await pageCall(page, 'put', { name: 'OVERLAP', value: marker.name });
  const { refused } = (await kernel(inside)).reply;
  assert.equal(refused.cause, 'mcp-server');
  assert.equal(refused.reason, `${placeholder} isn't a credential of the MCP server notes`);
});

const NOTES2 = 'https://notes2.example.com/mcp';

async function dropped(page) {
  const entry = { server: 'notes', url: NOTES2 };
  assert.equal((await pageCall(page, 'endpoints', { mcp: [entry] })).ok, true);
  assert.equal((await pageCall(page, 'endpoints', { remove: { mcp: [entry] } })).ok, true);
}

async function outstanding(page, placeholder, land) {
  const opened = await page.evaluate((f) => window.harness.open(f), {
    head: {
      method: 'POST',
      url: `${NOTES}/call`,
      headers: [['Authorization', `Bearer ${placeholder}`]],
    },
    owner: OWNER,
    exit: 'page',
    bodyPresent: false,
    rawTraits: { manualRedirects: true },
  });
  assert.equal(opened.mode, 'mcp');
  await land();
  const head = { op: 'response', status: 200, statusText: '', url: `${NOTES}/call`, headers: [] };
  for (const step of [head, { op: 'end' }]) {
    await page.evaluate((s) => window.harness.post(s), step);
  }
  await page.until(() => window.harness.opened.parts.some((part) => part.op === 'end'));
  const parts = await page.evaluate(() => window.harness.opened.parts);
  assert.equal(parts.find((part) => part.op === 'response')?.status, 200);
}

const shownPin = async (page) => {
  const { list } = await pageCall(page, 'list');
  const view = list.secrets.find((r) => r.name === marker.name);
  return [view.url, view.pinned];
};

test('NEGATIVE a first-use forward whose server the page registers and drops before its 2xx never pins', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  await outstanding(page, token.placeholder, () => dropped(page));
  assert.deepEqual(await pins(page), []);
  assert.deepEqual(await shownPin(page), [undefined, undefined]);
  const later = await ask('mcp', { server: 'notes', request: call(NOTES, token.placeholder) });
  assert.match(later.error.message, /NOTES_MCP isn't a credential of notes/);
  assert.ok(!JSON.stringify(later).includes(TOKEN));
});

test('NEGATIVE a first-use forward whose token is rotated, or removed and restored, before its 2xx never pins', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  const rotated = 'fake-notes-rotated-0518';
  await outstanding(page, token.placeholder, () =>
    pageCall(page, 'put', { ...marker, value: rotated })
  );
  assert.deepEqual(await pins(page), []);
  await outstanding(page, token.placeholder, async () => {
    await pageCall(page, 'remove', { kind: 'mcp', name: marker.name });
    await pageCall(page, 'restore', { kind: 'mcp', name: marker.name });
  });
  assert.deepEqual(await pins(page), []);
  assert.deepEqual(await shownPin(page), [undefined, undefined]);
  const first = await ask('mcp', { server: 'notes', request: call(NOTES, token.placeholder) });
  assert.deepEqual(first.request.headers, [['authorization', `Bearer ${rotated}`]]);
  assert.deepEqual(
    (await pins(page)).map((entry) => entry.pinned),
    [{ name: marker.name, server: 'notes', host: 'notes.example.com' }]
  );
});

test('NEGATIVE a server with an encoded wildcard host is not a first-use destination', async (t) => {
  const { page, ask, token } = await ready(t);
  const url = 'https://%2A.example.com/mcp';
  assert.equal((await ask('endpoints', { mcp: [{ server: 'notes', url }] })).ok, true);
  const result = await ask('mcp', { server: 'notes', request: call(url, token.placeholder) });
  assert.equal(result.error?.code, 'EACCES');
  assert.deepEqual(await pins(page), []);
});

test('NEGATIVE a model base added before the first forward 2xx precludes its pin', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  await outstanding(page, token.placeholder, async () => {
    assert.equal((await pageCall(page, 'endpoints', { model: [NOTES] })).ok, true);
  });
  assert.deepEqual(await pins(page), []);
  assert.deepEqual(await shownPin(page), [undefined, undefined]);
});

test('NEGATIVE a first forward 2xx does not reinstate a pin cleared since the head', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  await outstanding(page, token.placeholder, async () => {
    assert.ok(
      (await ask('mcp', { server: 'notes', request: call(NOTES, token.placeholder) })).request
    );
    assert.equal((await pageCall(page, 'endpoints', { unpin: [marker.name] })).ok, true);
  });
  assert.equal((await pins(page)).filter((entry) => entry.pinned).length, 1);
  assert.deepEqual(await shownPin(page), [undefined, undefined]);
});

test('a first fill after a refresh pins the revision that supplied the head', async (t) => {
  const { page, ask } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  const source = 'oauth:fixture';
  assert.ok(
    (
      await pageCall(page, 'seal', {
        name: 'FIRST_GRANT',
        value: 'fixture-grant-0520',
        kind: 'grant',
        source,
        oauth: { tokenUrl: OKTA, clientId: 'fixture-client' },
      })
    ).placeholder
  );
  const { placeholder } = await pageCall(page, 'seal', {
    ...marker,
    source,
    refresh: 'FIRST_GRANT',
    expiresAt: 1,
  });
  const next = 'fixture-access-0521';
  await page.evaluate((value) => {
    window.harness.egress.answer = {
      status: 200,
      headers: [],
      body: JSON.stringify({
        token_type: 'Bearer',
        access_token: value,
        expires_in: 3600,
      }),
    };
  }, next);
  const sent = await ask('mcp', { server: 'notes', request: call(NOTES, placeholder) });
  assert.deepEqual(sent.request?.headers, [['authorization', `Bearer ${next}`]]);
  assert.deepEqual(await shownPin(page), [NOTES, true]);
});

test('the page cannot create a URL-less process MCP record', async (t) => {
  const { page } = await ready(t);
  const refused = await pageCall(page, 'seal', {
    ...marker,
    name: 'FIXTURE_BRIDGE',
    source: 'process',
  });
  assert.equal(refused.error?.code, 'EINVAL');
  const { list } = await pageCall(page, 'list');
  assert.ok(!list.secrets.some((r) => r.name === 'FIXTURE_BRIDGE'));
});

test('page MCP removals match both server and URL strings, including adjoining spaces', async (t) => {
  const { page, ask } = await ready(t);
  const mcp = [{ server: 'notes ', url: NOTES, tokenUrl: OKTA }];
  assert.equal((await pageCall(page, 'endpoints', { mcp })).ok, true);
  assert.equal(
    (
      await pageCall(page, 'endpoints', {
        remove: { mcp: [{ server: 'notes', url: ` ${NOTES}` }] },
      })
    ).ok,
    true
  );
  assert.ok(
    (
      await ask('grant', {
        server: 'notes ',
        oauth: { tokenUrl: OKTA, clientId: 'fixture' },
        response: JSON.stringify({ token_type: 'Bearer', access_token: 'fixture-access-0523' }),
      })
    ).records?.length
  );
});

test('the final agent check uses a pin another request committed since the fill', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  await pageCall(page, 'endpoints', {
    mcp: [{ server: 'wiki', url: NOTES2, names: [marker.name] }],
  });
  const raced = await gatedMcp(
    page,
    { server: 'wiki', request: call(NOTES2, token.placeholder) },
    async () => {
      await outstanding(page, token.placeholder, async () => {});
      assert.deepEqual(await shownPin(page), [NOTES, true]);
    }
  );
  assert.equal(raced.error?.code, 'EAGAIN');
  assert.equal(raced.request, undefined);
});

function gateBeforePin() {
  const decrypt = SubtleCrypto.prototype.decrypt;
  const get = IDBObjectStore.prototype.get;
  const complete = Object.getOwnPropertyDescriptor(IDBTransaction.prototype, 'oncomplete');
  let step = 0;
  window.landed = new Promise((resolve) => {
    window.release = resolve;
  });
  SubtleCrypto.prototype.decrypt = function counted(...args) {
    if (step === 0) step = 1;
    return decrypt.apply(this, args);
  };
  IDBObjectStore.prototype.get = function watched(key) {
    const tx = this.transaction;
    const meta = tx.mode === 'readonly' && [...tx.objectStoreNames].join() === 'meta';
    const read = meta ? String(key) : '';
    if (step === 1 && read.startsWith('endpoints:')) step = 2;
    else if (step === 2 && read.startsWith('scrub:')) {
      step = 3;
      window.gate = tx;
    }
    return get.call(this, key);
  };
  Object.defineProperty(IDBTransaction.prototype, 'oncomplete', {
    set(handler) {
      const late = (event) => {
        if (window.gate !== this) return handler.call(this, event);
        window.held = true;
        window.landed.then(() => handler.call(this, event));
      };
      complete.set.call(this, handler ? late : handler);
    },
    get() {
      return complete.get.call(this);
    },
  });
}

async function gatedMcp(page, fields, land) {
  const frame = await cdp.target(new RegExp(`^${served.vault}/$`));
  await frame.evaluate(gateBeforePin);
  await page.evaluate((fields) => {
    window.pending = window.harness.ask('mcp', fields);
  }, fields);
  await frame.until(() => window.held === true);
  try {
    await land();
  } finally {
    await frame.evaluate(() => window.release());
  }
  return page.evaluate(() => window.pending);
}

test('NEGATIVE an mcp first fill whose server the page registers and drops before the pin never pins', async (t) => {
  const { page, ask, token } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'notes', url: NOTES }] });
  const raced = await gatedMcp(
    page,
    { server: 'notes', request: call(NOTES, token.placeholder) },
    () => dropped(page)
  );
  assert.deepEqual(await pins(page), []);
  assert.equal(raced.error?.code, 'EAGAIN');
  assert.equal(raced.request, undefined);
  assert.deepEqual(await shownPin(page), [undefined, undefined]);
  const later = await ask('mcp', { server: 'notes', request: call(NOTES, token.placeholder) });
  assert.match(later.error.message, /NOTES_MCP isn't a credential of notes/);
  assert.ok(!JSON.stringify(later).includes(TOKEN));
});
