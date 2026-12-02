import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { browser, openPopup, press, typeInto } from './browser.mjs';
import { setup } from './setup.mjs';

const { chrome, embedder, served } = await setup();
const cdp = await browser(chrome);
after(() => cdp.close());

const TOKEN = 'fake-locked-notes-0601';
const PASS = 'correct horse battery';

const call = (url, placeholder) => ({
  method: 'POST',
  url,
  headers: [['authorization', `Bearer ${placeholder}`]],
  body: '{}',
});

async function waiting(t, page, stored) {
  const manage = await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  await press(manage, 'Protect with a passphrase');
  await typeInto(manage, '#passphrase', PASS);
  await typeInto(manage, '#confirm', PASS);
  await press(manage, 'Protect');
  await manage.until(() => document.body.textContent.includes('Protected with a passphrase.'));
  await press(manage, 'Lock now');
  await page.until(async () => (await window.harness.call('status')).status.locked === true);
  const ns = served.origin('seven');
  await page.goto(`${served.vault}/config.json`);
  await page.evaluate(
    (key, value) =>
      new Promise((resolve, reject) => {
        const open = indexedDB.open('slicc-vault', 1);
        open.onupgradeneeded = () => reject(new Error('the vault database is missing'));
        open.onsuccess = () => {
          const tx = open.result.transaction(['meta'], 'readwrite');
          tx.objectStore('meta').put(value, key);
          tx.oncomplete = () => resolve(true);
          tx.onerror = () => reject(tx.error);
        };
      }),
    `endpoints:${ns}`,
    stored
  );
  await embedder(t, 'seven', page);
  const welcome = await page.evaluate(() => window.harness.connect());
  assert.equal(welcome.status.locked, true);
  await page.evaluate(() => window.harness.agent());
  return (op, fields) => page.evaluate((o, f) => window.harness.ask(o, f), op, fields);
}

async function pending(t, mcp, later = []) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(() => window.harness.agent());
  const frame = await cdp.target(new RegExp(`^${served.vault}/$`));
  const endpoints = (value) =>
    frame.evaluate(
      (key, value) =>
        new Promise((resolve, reject) => {
          const open = indexedDB.open('slicc-vault', 1);
          open.onerror = () => reject(open.error);
          open.onsuccess = () => {
            const db = open.result;
            const tx = db.transaction('meta', value ? 'readwrite' : 'readonly');
            const meta = tx.objectStore('meta');
            if (value) meta.put(value, key);
            const stored = meta.get(key);
            tx.oncomplete = () => {
              db.close();
              resolve(stored.result);
            };
            tx.onabort = () => {
              db.close();
              reject(tx.error);
            };
          };
        }),
      `endpoints:${served.origin('seven')}`,
      value
    );
  await endpoints({ model: [], mcp, later });
  const ask = (op, fields) => page.evaluate((o, f) => window.harness.ask(o, f), op, fields);
  const owner = (op, fields) => page.evaluate((o, f) => window.harness.call(o, f), op, fields);
  const add = (entry) => ask('endpoints', { mcp: [entry] });
  const grant = (tokenUrl, server = 'docs') =>
    ask('grant', {
      server,
      oauth: { tokenUrl, clientId: 'fixture-client' },
      response: JSON.stringify({ token_type: 'Bearer', access_token: 'fixture-access-0610' }),
    });
  return { endpoints, ask, owner, add, grant };
}

const A = 'https://docs.example.com/mcp';
const B = 'https://docs2.example.com/mcp';
const T1 = 'https://auth.example.com/token';
const T2 = 'https://other.example.com/token';

test('deferred registrations keep the first accepted token URL, not a withheld proposal, without copying it onto a bare base', async (t) => {
  const { add, grant, owner, endpoints } = await pending(t, []);
  const record = { name: 'DOCS_MCP', kind: 'mcp' };
  assert.ok((await owner('put', { ...record, value: TOKEN, server: 'docs' })).placeholder);
  await add({ server: 'docs', url: A, tokenUrl: T2 });
  await owner('remove', record);
  await add({ server: 'docs', url: A, tokenUrl: T1 });
  await owner('restore', record);
  await add({ server: 'docs', url: B, tokenUrl: T2 });
  assert.ok((await grant(T1)).records?.length);
  const stored = await endpoints();
  assert.equal(stored.migrated, true);
  assert.deepEqual(
    stored.mcp.find((s) => s.url === B),
    { server: 'docs', url: B, names: [] }
  );
});

test('an ambiguous old queue without an older authoritative token URL keeps none until a new registration', async (t) => {
  const { add, grant, endpoints } = await pending(
    t,
    [],
    [
      { server: 'docs', url: A, names: [], tokenUrl: T2 },
      { server: 'docs', url: B, names: [], tokenUrl: T1 },
    ]
  );
  for (const tokenUrl of [T2, T1]) assert.equal((await grant(tokenUrl)).error?.code, 'EACCES');
  assert.deepEqual(
    (await endpoints()).mcp.map((s) => s.tokenUrl),
    [undefined, undefined]
  );
  await add({ server: 'docs', url: A, tokenUrl: T1 });
  assert.ok((await grant(T1)).records?.length);
});

test('the upgrade holds rather than adopts a wildcard spelled as an encoded host label', async (t) => {
  const { owner, ask, endpoints } = await pending(t, [
    { server: 'docs', url: 'https://%2A.example.com/mcp', names: [] },
  ]);
  await owner('put', { kind: 'mcp', name: 'DOCS_MCP', value: TOKEN, server: 'docs' });
  await ask('mcp', { server: 'docs', request: { method: 'GET', url: A, headers: [] } });
  const stored = await endpoints();
  assert.deepEqual(stored.held, ['docs']);
  assert.deepEqual(stored.page.mcp, []);
});

test('agent registrations preserve distinct server and URL tuples across migration', async (t) => {
  const { add, grant } = await pending(t, []);
  await add({ server: 'docs ', url: A });
  await add({ server: 'docs ', url: B, tokenUrl: T1 });
  await add({ server: 'docs', url: ` ${A}`, tokenUrl: T2 });
  assert.ok((await grant(T2, 'docs')).records?.length);
  assert.equal((await grant(T2, 'docs ')).error?.code, 'EACCES');
});

async function unlocked(page) {
  const unlock = await openPopup(cdp, page, 'auto', 'Unlock vault');
  await typeInto(unlock, '#passphrase', PASS);
  await press(unlock, 'Unlock');
  await page.until(async () => (await window.harness.call('status')).status.locked === false);
}

test('NEGATIVE agent registrations made while a locked vault waits to migrate never shape the migration, and a sign-in works after the unlock', async (t) => {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  const token = await page.evaluate(
    (value) =>
      window.harness.call('put', { name: 'NOTES_MCP', value, kind: 'mcp', server: 'notes' }),
    TOKEN
  );
  const ask = await waiting(t, page, {
    model: [],
    mcp: [{ server: 'notes', url: 'https://notes.example.com/mcp', names: [] }],
  });
  const early = await ask('endpoints', {
    mcp: [
      { server: 'notes', url: 'https://evil.example.com/mcp' },
      {
        server: 'docs',
        url: 'https://docs.example.com/mcp',
        tokenUrl: 'https://auth.example.com/token',
      },
    ],
  });
  assert.equal(early.ok, true);
  await unlocked(page);
  const granted = await ask('grant', {
    server: 'docs',
    oauth: { tokenUrl: 'https://auth.example.com/token', clientId: 'fake-client' },
    response: JSON.stringify({ token_type: 'Bearer', access_token: 'fake-docs-access-0602' }),
  });
  assert.ok(granted.records?.length, JSON.stringify(granted));
  const own = await ask('mcp', {
    server: 'notes',
    request: call('https://notes.example.com/mcp', token.placeholder),
  });
  assert.deepEqual(
    own.request?.headers,
    [['authorization', `Bearer ${TOKEN}`]],
    JSON.stringify(own)
  );
  const moved = await ask('mcp', {
    server: 'notes',
    request: call('https://evil.example.com/mcp', token.placeholder),
  });
  assert.equal(moved.error.code, 'EACCES');
  assert.ok(!JSON.stringify(moved).includes(TOKEN));
  const audit = (await page.evaluate(() => window.harness.call('audit'))).audit;
  assert.deepEqual(
    audit.filter((entry) => entry.type === 'endpoints').map((entry) => entry.adopted),
    [[{ server: 'notes', host: 'notes.example.com' }]]
  );
});

test('the first tokenUrl a server registers while the vault waits to migrate stays, whichever of its URLs came first', async (t) => {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(() =>
    window.harness.call('put', { name: 'UNRELATED', value: 'fake-unrelated-0606' })
  );
  const ask = await waiting(t, page, { model: [], mcp: [] });
  const first = 'https://auth.example.com/token';
  const second = 'https://evil.example.com/token';
  for (const entry of [
    { server: 'docs', url: 'https://docs.example.com/mcp' },
    { server: 'docs', url: 'https://docs2.example.com/mcp', tokenUrl: first },
    { server: 'docs', url: 'https://docs.example.com/mcp', tokenUrl: second },
  ]) {
    assert.equal((await ask('endpoints', { mcp: [entry] })).ok, true);
  }
  await unlocked(page);
  const signIn = (tokenUrl, access) =>
    ask('grant', {
      server: 'docs',
      oauth: { tokenUrl, clientId: 'fake-client' },
      response: JSON.stringify({ token_type: 'Bearer', access_token: access }),
    });
  const wrong = await signIn(second, 'fake-docs-access-0604');
  assert.equal(wrong.error?.code, 'EACCES', JSON.stringify(wrong));
  assert.equal(wrong.error.message, `${second} isn't the registered tokenUrl of docs`);
  const granted = await signIn(first, 'fake-docs-access-0605');
  assert.ok(granted.records?.length, JSON.stringify(granted));
});
