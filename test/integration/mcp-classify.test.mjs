import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { attest, CONFIG, config, missing, POLICY } from './attest.mjs';
import { browser, openPopup, press, typeInto } from './browser.mjs';
import { setup } from './setup.mjs';

const { chrome, embedder, served } = await setup();
const cdp = await browser(chrome);
after(() => cdp.close());

const VALUE = 'fake-classify-value-0801';
const OWNER = { pid: 9, ppid: 1, uid: 1000, gid: 1000, tag: 'cone', users: 'enforce' };
const SERVER = 'https://notes.example.com/mcp';
const ELSEWHERE = 'https://api.example.com/v1/items';
const MARK = 'fake-marker-0802';
const AMBIGUOUS =
  'the URL has an ambiguous path or cannot be read, on an origin that hosts an MCP server';
const UNCERTAIN = 'the URL is near an MCP server the vault knows, but not under a registered one';

async function ready(t) {
  const page = await embedder(t);
  const welcome = await page.evaluate(() => window.harness.connect());
  const secret = await page.evaluate(
    (value) => window.harness.sealed({ v: 1, op: 'seal', name: 'TOKEN_A', value }),
    VALUE
  );
  const text = config({ TOKEN_A: secret.placeholder }, [
    { secret: 'TOKEN_A', domain: 'api.example.com' },
  ]);
  const accepted = await page.evaluate(
    (list) => window.harness.policy(list),
    [attest(CONFIG, text)]
  );
  assert.equal(accepted.accepted, true);
  await page.evaluate(() => window.harness.agent());
  const set = await page.evaluate(
    (url) => window.harness.ask('endpoints', { mcp: [{ server: 'notes', url }] }),
    SERVER
  );
  assert.equal(set.ok, true);
  return { page, welcome };
}

const classify = (page, fields) => page.evaluate((f) => window.harness.call('classify', f), fields);

const of = async (page, url) => {
  const { v, id, op, ...rest } = await classify(page, { url });
  assert.deepEqual([v, typeof id, op], [1, 'number', 'classify']);
  return rest;
};

function plain(url) {
  return {
    head: { method: 'POST', url, headers: [['X-Req', '1']] },
    owner: OWNER,
    exit: 'page',
    bodyPresent: false,
    rawTraits: { manualRedirects: true },
  };
}

const forward = (page, url) => page.evaluate((f) => window.harness.forward(f), plain(url));

const audited = async (page) => (await page.evaluate(() => window.harness.call('audit'))).audit;

function stored(frame, key, value) {
  return frame.evaluate(
    (k, v) =>
      new Promise((resolve, reject) => {
        const open = indexedDB.open('slicc-vault', 1);
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const db = open.result;
          const tx = db.transaction('meta', v ? 'readwrite' : 'readonly');
          const meta = tx.objectStore('meta');
          if (v) meta.put(v, k);
          const got = meta.get(k);
          tx.oncomplete = () => {
            db.close();
            resolve(got.result);
          };
          tx.onabort = () => {
            db.close();
            reject(tx.error);
          };
        };
      }),
    key,
    value
  );
}

function destination(raw) {
  return raw.split(/[?#]/)[0].replace(/^([a-z][a-z0-9+.-]*:[/\\]*)[^/\\]*@/i, '$1');
}

const verdict = (reply) => {
  if (reply.unmatched) return 'unmatched';
  if (reply.scope !== 'conservative') return reply.scope;
  return `conservative ${reply.cause ?? reply.refused.cause}`;
};

test('status names mcpClassify beside mcpScrub', async (t) => {
  const { page, welcome } = await ready(t);
  assert.equal(welcome.status.capabilities.mcpClassify, 1);
  assert.equal(welcome.status.capabilities.mcpScrub, 2);
  const { status } = await page.evaluate(() => window.harness.call('status'));
  assert.equal(status.capabilities.mcpClassify, 1);
  const pushed = await page.evaluate(
    () => window.harness.events.findLast((event) => event.event === 'status').status
  );
  assert.equal(pushed.capabilities.mcpClassify, 1);
});

test('classify answers unmatched for a destination near no stored server', async (t) => {
  const { page } = await ready(t);
  for (const url of [
    `${ELSEWHERE}/${MARK}`,
    'https://notes.example.com/other',
    'https://notes.example.com/',
    `https://api.example.com/%2e%2e/${MARK}`,
  ]) {
    const reply = await classify(page, { url });
    assert.deepEqual(reply, { v: 1, id: reply.id, op: 'classify', unmatched: true }, url);
    assert.ok(!JSON.stringify(reply).includes(MARK));
  }
});

test('classify answers registered under a registered server', async (t) => {
  const { page } = await ready(t);
  for (const url of [
    `${SERVER}/call`,
    SERVER,
    'HTTPS://NOTES.EXAMPLE.COM/mcp/call',
    'https://notes.example.com:8443/mcp/call',
  ]) {
    const reply = await classify(page, { url });
    assert.deepEqual(reply, { v: 1, id: reply.id, op: 'classify', scope: 'registered' }, url);
  }
});

test('classify answers conservative path-ambiguous on an origin that hosts a server', async (t) => {
  const { page } = await ready(t);
  for (const url of [
    `${SERVER}/%2e%2e/${MARK}`,
    `${SERVER}/a/../call`,
    'https://notes.example.com/other/%2F',
    'https://notes.example.com/a\\b',
    'https://notes.example.com:99999/mcp/call',
  ]) {
    assert.deepEqual(
      await of(page, url),
      { scope: 'conservative', cause: 'path-ambiguous', reason: AMBIGUOUS },
      url
    );
  }
});

test('classify answers conservative mcp-scope-uncertain near a server, outside a registered one', async (t) => {
  const { page } = await ready(t);
  for (const url of [
    `https://notes.example.com/MCP/${MARK}`,
    'https://notes.example.com/%6Dcp/call',
    'https://notes.example.com/%6dCP',
  ]) {
    assert.deepEqual(
      await of(page, url),
      { scope: 'conservative', cause: 'mcp-scope-uncertain', reason: UNCERTAIN },
      url
    );
  }
});

test('classify answers while the vault is locked', async (t) => {
  const { page } = await ready(t);
  const manage = await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  await press(manage, 'Protect with a passphrase');
  await typeInto(manage, '#passphrase', 'fake classify passphrase');
  await typeInto(manage, '#confirm', 'fake classify passphrase');
  await press(manage, 'Protect');
  await manage.until(() => document.body.textContent.includes('Protected with a passphrase.'));
  await press(manage, 'Lock now');
  await page.until(async () => (await window.harness.call('status')).status.locked === true);
  assert.deepEqual(await of(page, `${SERVER}/call`), { scope: 'registered' });
  assert.deepEqual(await of(page, ELSEWHERE), { unmatched: true });
  assert.equal((await of(page, 'https://notes.example.com/MCP/call')).cause, 'mcp-scope-uncertain');
});

test('classify answers while the policy is paused', async (t) => {
  const { page } = await ready(t);
  await page.evaluate((list) => window.harness.policy(list), [missing(POLICY)]);
  assert.deepEqual(await of(page, `${SERVER}/call`), { scope: 'registered' });
  assert.deepEqual(await of(page, ELSEWHERE), { unmatched: true });
});

test('classify refuses a query, a fragment, userinfo or another field, and echoes none of it', async (t) => {
  const { page } = await ready(t);
  const bare = 'classify takes a url without a query, a fragment or userinfo';
  const only = "classify takes only url, the request's scheme, host, port and path";
  for (const [fields, message] of [
    [{ url: `${SERVER}/call?k=${MARK}` }, bare],
    [{ url: `${SERVER}/call#${MARK}` }, bare],
    [{ url: `https://${MARK}:pw@notes.example.com/mcp/call` }, bare],
    [{ url: `https://${MARK}@notes.example.com/mcp/call` }, bare],
    [{ url: 'https://@notes.example.com/mcp/call' }, bare],
    [{ url: `https:\\\\${MARK}@notes.example.com/mcp/call` }, bare],
    [{ url: `${SERVER}/call`, owner: OWNER }, only],
    [{ url: `${SERVER}/call`, head: { url: `${SERVER}/${MARK}` } }, only],
    [{ url: 42 }, only],
    [{}, only],
  ]) {
    const reply = await classify(page, fields);
    assert.deepEqual(reply.error, { code: 'EINVAL', message }, JSON.stringify(fields));
    assert.ok(!JSON.stringify(reply).includes(MARK));
  }
});

test('classify writes nothing, and leaves a pending upgrade pending', async (t) => {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(
    (value) => window.harness.sealed({ v: 1, op: 'seal', name: 'TOKEN_A', value }),
    VALUE
  );
  const frame = await cdp.target(new RegExp(`^${served.vault}/$`));
  const key = `endpoints:${served.origin('seven')}`;
  const endpoints = {
    model: [],
    mcp: [{ server: 'notes', url: SERVER, names: [] }],
    later: [{ server: 'wiki', url: 'https://wiki.example.com/mcp', names: [] }],
  };
  await stored(frame, key, endpoints);
  const before = await audited(page);
  const list = await page.evaluate(() => window.harness.call('list'));
  assert.deepEqual(await of(page, `${SERVER}/call`), { scope: 'registered' });
  assert.deepEqual(await of(page, ELSEWHERE), { unmatched: true });
  assert.equal((await of(page, 'https://wiki.example.com/mcp/call')).scope, 'conservative');
  assert.equal((await of(page, `${SERVER}/%2e%2e/call`)).cause, 'path-ambiguous');
  assert.deepEqual(await stored(frame, key), endpoints);
  assert.deepEqual(await audited(page), before);
  assert.deepEqual((await page.evaluate(() => window.harness.call('list'))).list, list.list);
});

test('after a registered classify, a registration removed meanwhile leaves forward nothing to send plain', async (t) => {
  const { page } = await ready(t);
  const docs = { server: 'docs', url: 'https://docs.example.com/mcp' };
  const wiki = { server: 'wiki', url: 'https://notes.example.com/MCP/wiki' };
  const set = await page.evaluate((mcp) => window.harness.call('endpoints', { mcp }), [docs, wiki]);
  assert.equal(set.ok, true);
  const urls = [`${docs.url}/call`, `${wiki.url}/call`];
  for (const url of urls) assert.deepEqual(await of(page, url), { scope: 'registered' }, url);
  const before = await audited(page);
  const removed = await page.evaluate(
    (mcp) => window.harness.call('endpoints', { remove: { mcp } }),
    [docs, wiki]
  );
  assert.equal(removed.ok, true);
  const gone = await forward(page, urls[0]);
  const near = await forward(page, urls[1]);
  for (const { reply, parts } of [gone, near]) {
    assert.deepEqual([reply.mode, reply.needsBody, reply.head], [undefined, undefined, undefined]);
    assert.deepEqual(parts, []);
  }
  assert.equal(gone.reply.unmatched, true);
  assert.deepEqual(near.reply.refused, {
    status: 403,
    reason: UNCERTAIN,
    cause: 'mcp-scope-uncertain',
  });
  assert.equal(near.reply.scope, 'conservative');
  assert.deepEqual(await audited(page), before);
});

test('classify of the destination and forward of the request agree on every URL', async (t) => {
  const { page } = await ready(t);
  const table = [
    [`${SERVER}/call?q=1#f`, 'registered'],
    ['https://user:pw@notes.example.com/mcp/call?x=1', 'registered'],
    ['https://notes.example.com:8443/mcp/call', 'registered'],
    ['HTTPS://NOTES.EXAMPLE.COM/mcp/call', 'registered'],
    [`${SERVER}?x=1`, 'registered'],
    ['https://notes.example.com/MCP/call?x=1', 'conservative mcp-scope-uncertain'],
    ['https://notes.example.com/%6dcp/call#f', 'conservative mcp-scope-uncertain'],
    [`${SERVER}/%2e%2e/admin?x=1`, 'conservative path-ambiguous'],
    [`${SERVER}/a/../call`, 'conservative path-ambiguous'],
    ['https://notes.example.com/a\\b', 'conservative path-ambiguous'],
    ['https://u@notes.example.com:99999/mcp/call', 'conservative path-ambiguous'],
    ['https://notes.example.com/other?to=/mcp/call', 'unmatched'],
    ['https://notes.example.com/', 'unmatched'],
    [`${ELSEWHERE}#mcp`, 'unmatched'],
    ['https://api.example.com/%2e%2e/admin', 'unmatched'],
    ['https://registry.example.com/@scope/name', 'unmatched'],
  ];
  for (const [url, want] of table) {
    const asked = await of(page, destination(url));
    const { reply } = await forward(page, url);
    assert.deepEqual([verdict(asked), verdict(reply)], [want, want], url);
    if (asked.reason) assert.equal(asked.reason, reply.refused.reason, url);
  }
});
