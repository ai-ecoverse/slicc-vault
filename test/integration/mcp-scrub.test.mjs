import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { attest, CONFIG, config, missing, POLICY } from './attest.mjs';
import { browser, openPopup, press, typeInto } from './browser.mjs';
import { setup } from './setup.mjs';

const { chrome, embedder, served } = await setup();
const cdp = await browser(chrome);
after(() => cdp.close());

const VALUE = 'fake-scrub-only-value-0701';
const OWNER = { pid: 9, ppid: 1, uid: 1000, gid: 1000, tag: 'cone', users: 'enforce' };
const MANUAL = { manualRedirects: true };
const SERVER = 'https://notes.example.com/mcp';
const ELSEWHERE = 'https://api.example.com/v1/items';
const MARK = 'fake-marker-0702';

async function ready(t) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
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
  const ask = (op, fields) => page.evaluate((o, f) => window.harness.ask(o, f), op, fields);
  assert.equal((await ask('endpoints', { mcp: [{ server: 'notes', url: SERVER }] })).ok, true);
  return { page, ask, a: secret.placeholder };
}

function plain(url, fields = {}) {
  return {
    head: { method: 'POST', url, headers: [['X-Echo', `v=${VALUE}`]] },
    owner: OWNER,
    exit: 'page',
    bodyPresent: false,
    rawTraits: MANUAL,
    ...fields,
  };
}

function send(page, fields, response = null) {
  return page.evaluate(
    async (f, r) => {
      const { reply, ...rest } = await window.harness.forward(f, r);
      const { body, ...shown } = reply;
      const decoded = body === undefined ? {} : { body: new TextDecoder().decode(body) };
      return { ...rest, reply: shown, ...decoded };
    },
    fields,
    response
  );
}

const audited = async (page) => (await page.evaluate(() => window.harness.call('audit'))).audit;
const used = async (page) => (await audited(page)).filter((entry) => entry.type === 'mcp');

const scoped = (reply) => [reply.scope, reply.refused?.status, reply.refused?.cause];
const HEAD = 'head must be { method, url, headers: [name, value][] }';
const FAILED = 'the vault could not handle this call';

const refusal = (cause, reason, status) => ({ status, reason, cause });

async function bothSides(page, fields) {
  const elsewhere = await send(page, { ...fields, head: { ...fields.head, url: ELSEWHERE } });
  const registered = await send(page, {
    ...fields,
    head: { ...fields.head, url: `${SERVER}/call` },
  });
  assert.deepEqual(elsewhere.reply, {
    v: 1,
    id: elsewhere.reply.id,
    op: 'forward',
    unmatched: true,
  });
  assert.equal(registered.reply.scope, 'registered');
  assert.equal(registered.reply.error, undefined);
  assert.deepEqual([...elsewhere.parts, ...registered.parts], []);
  return registered.reply;
}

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

async function pending(t, endpoints) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(
    (value) => window.harness.sealed({ v: 1, op: 'seal', name: 'TOKEN_A', value }),
    VALUE
  );
  const frame = await cdp.target(new RegExp(`^${served.vault}/$`));
  const key = `endpoints:${served.origin('seven')}`;
  await stored(frame, key, endpoints);
  return { page, read: () => stored(frame, key) };
}

test('a registered call without a placeholder is scrub-only, its response scrubbed, audited without a value', async (t) => {
  const { page, a } = await ready(t);
  const fields = plain(`${SERVER}/call`, { bodyPresent: true, body: `{"q":"${VALUE}"}` });
  const response = {
    head: { status: 200, statusText: 'OK', url: `${SERVER}/call`, headers: [['x-echo', VALUE]] },
    chunks: [`{"echo":"${VALUE.slice(0, 9)}`, `${VALUE.slice(9)}"}`],
  };
  const { reply, body, parts } = await send(page, fields, response);
  assert.deepEqual(reply, {
    v: 1,
    id: reply.id,
    op: 'forward',
    mode: 'mcp',
    head: { method: 'POST', url: `${SERVER}/call`, headers: [['X-Echo', `v=${a}`]] },
    bodyComplete: true,
    scrubOnly: true,
    scope: 'registered',
  });
  assert.equal(body, `{"q":"${a}"}`);
  assert.deepEqual(parts.find((part) => part.op === 'response').headers, [['x-echo', a]]);
  const text = parts
    .filter((part) => part.op === 'body')
    .map((part) => part.text)
    .join('');
  assert.equal(text, `{"echo":"${a}"}`);
  const [entry] = await used(page);
  const { seq: _seq, id: _id, at, ...rest } = entry;
  assert.ok(at > 0);
  assert.deepEqual(rest, { type: 'mcp', server: 'notes', uid: 1000, tag: 'cone', scrubOnly: true });
  const list = (await page.evaluate(() => window.harness.call('list'))).list;
  assert.equal(list.secrets.find((s) => s.name === 'TOKEN_A').usedAt, undefined);
});

test('a registered call with a body gets needsBody first, then scrub-only', async (t) => {
  const { page, a } = await ready(t);
  const first = await send(page, plain(`${SERVER}/call`, { bodyPresent: true }));
  assert.deepEqual([first.reply.needsBody, first.reply.scope], [true, 'registered']);
  assert.equal(first.body, undefined);
  assert.deepEqual(await used(page), []);
  const second = await send(page, plain(`${SERVER}/call`, { bodyPresent: true, body: VALUE }));
  assert.deepEqual([second.reply.mode, second.reply.scrubOnly], ['mcp', true]);
  assert.equal(second.body, a);
  assert.equal((await used(page)).length, 1);
});

test('a kernel loopback server counts as registered', async (t) => {
  const { page, ask } = await ready(t);
  await ask('endpoints', { mcp: [{ server: 'kern', url: 'http://8081.kernel.localhost/mcp' }] });
  const { reply } = await send(page, plain('http://8081.kernel.localhost/mcp/call'));
  assert.deepEqual([reply.mode, reply.scope], ['mcp', 'registered']);
  assert.equal((await used(page))[0].server, 'kern');
});

test('an unregistered destination, or the same origin outside the server path, is unmatched', async (t) => {
  const { page } = await ready(t);
  for (const url of [ELSEWHERE, 'https://notes.example.com/other', 'https://notes.example.com/']) {
    const { reply, parts } = await send(page, plain(url));
    assert.deepEqual(reply, { v: 1, id: reply.id, op: 'forward', unmatched: true }, url);
    assert.deepEqual(parts, []);
  }
  assert.deepEqual(await used(page), []);
});

test('a body sent with an unmatched call is never read', async (t) => {
  const { page } = await ready(t);
  const { reply } = await send(page, plain(ELSEWHERE, { bodyPresent: true, body: 42 }));
  assert.equal(reply.unmatched, true);
  const registered = await send(page, plain(`${SERVER}/call`, { bodyPresent: true, body: 42 }));
  assert.deepEqual(registered.reply.refused, {
    status: 400,
    reason: 'body must be bytes or a string',
    cause: 'request-invalid',
  });
  assert.equal(registered.reply.scope, 'registered');
});

test('an unmatched reply and a conservative refusal carry nothing from the request', async (t) => {
  const { page } = await ready(t);
  const marked = (url) => ({
    ...plain(url, { bodyPresent: true, body: `{"m":"${MARK}"}` }),
    head: { method: 'POST', url, headers: [['X-Mark', MARK]] },
  });
  const unmatched = await send(page, marked(`${ELSEWHERE}/${MARK}?q=${MARK}`));
  const variant = await send(page, marked(`https://notes.example.com/MCP/${MARK}?q=${MARK}`));
  const ambiguous = await send(page, marked(`${SERVER}/%2e%2e/${MARK}`));
  assert.equal(unmatched.reply.unmatched, true);
  assert.deepEqual(scoped(variant.reply), ['conservative', 403, 'mcp-scope-uncertain']);
  assert.deepEqual(scoped(ambiguous.reply), ['conservative', 403, 'path-ambiguous']);
  for (const { reply } of [unmatched, variant, ambiguous]) {
    const text = JSON.stringify(reply);
    assert.ok(!text.includes(MARK) && !text.includes('example.com') && !text.includes(VALUE));
  }
});

test('case and percent variants under the server path are refused conservatively, unaudited', async (t) => {
  const { page } = await ready(t);
  for (const url of [
    'https://notes.example.com/MCP/call',
    'https://notes.example.com/%6Dcp/call',
    'https://notes.example.com/%6dCP',
  ]) {
    const { reply, parts } = await send(page, plain(url));
    assert.deepEqual(scoped(reply), ['conservative', 403, 'mcp-scope-uncertain'], url);
    assert.equal(reply.mode, undefined);
    assert.deepEqual(parts, []);
  }
  assert.deepEqual(await used(page), []);
});

test('an ambiguous path or an unparsable URL on an origin that hosts a server is refused', async (t) => {
  const { page } = await ready(t);
  for (const url of [
    `${SERVER}/%2e%2e/admin`,
    `${SERVER}/a/../call`,
    'https://notes.example.com/other/%2F',
    'https://notes.example.com/a\\b',
    'https://notes.example.com:99999/mcp/call',
  ]) {
    const { reply } = await send(page, plain(url));
    assert.deepEqual(scoped(reply), ['conservative', 403, 'path-ambiguous'], url);
  }
  const elsewhere = await send(page, plain(`${ELSEWHERE}/%2e%2e/admin`));
  assert.equal(elsewhere.reply.unmatched, true);
  assert.deepEqual(await used(page), []);
});

test('an agent entry the page shadows is refused conservatively, unaudited', async (t) => {
  const { page } = await ready(t);
  const set = await page.evaluate(() =>
    window.harness.call('endpoints', {
      mcp: [{ server: 'notes', url: 'https://notes2.example.com/mcp' }],
    })
  );
  assert.equal(set.ok, true);
  const { reply } = await send(page, plain(`${SERVER}/call`));
  assert.deepEqual(scoped(reply), ['conservative', 403, 'mcp-scope-uncertain']);
  const page2 = await send(page, plain('https://notes2.example.com/mcp/call'));
  assert.deepEqual([page2.reply.scope, page2.reply.scrubOnly], ['registered', true]);
  assert.equal((await used(page)).length, 1);
});

test('an entry kept aside before the upgrade is refused conservatively, without running the upgrade', async (t) => {
  const later = 'https://wiki.example.com/mcp';
  const { page, read } = await pending(t, {
    model: [],
    mcp: [{ server: 'notes', url: SERVER, names: [] }],
    later: [{ server: 'wiki', url: later, names: [] }],
  });
  const { reply } = await send(page, plain(`${later}/call`));
  assert.deepEqual(scoped(reply), ['conservative', 403, 'mcp-scope-uncertain']);
  const before = await read();
  assert.equal(before.migrated, undefined);
  assert.deepEqual(before.later, [{ server: 'wiki', url: later, names: [] }]);
  assert.deepEqual(await used(page), []);
});

test('unmatched writes nothing, and leaves a pending upgrade pending', async (t) => {
  const { page, read } = await pending(t, {
    model: [],
    mcp: [{ server: 'notes', url: SERVER, names: [] }],
  });
  const before = await audited(page);
  const { reply } = await send(page, plain(ELSEWHERE));
  assert.equal(reply.unmatched, true);
  assert.equal((await read()).migrated, undefined);
  assert.deepEqual(await audited(page), before);
  const registered = await send(page, plain(`${SERVER}/call`));
  assert.equal(registered.reply.scrubOnly, true);
  assert.equal((await read()).migrated, true);
});

test('a locked vault answers unmatched elsewhere and refuses a registered call', async (t) => {
  const { page } = await ready(t);
  const manage = await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  await press(manage, 'Protect with a passphrase');
  await typeInto(manage, '#passphrase', 'fake scrub passphrase');
  await typeInto(manage, '#confirm', 'fake scrub passphrase');
  await press(manage, 'Protect');
  await manage.until(() => document.body.textContent.includes('Protected with a passphrase.'));
  await press(manage, 'Lock now');
  await page.until(async () => (await window.harness.call('status')).status.locked === true);
  const elsewhere = await send(page, plain(ELSEWHERE));
  assert.equal(elsewhere.reply.unmatched, true);
  const { reply } = await send(page, plain(`${SERVER}/call`));
  assert.deepEqual(scoped(reply), ['registered', 403, 'vault-locked']);
  assert.deepEqual(await used(page), []);
});

test('a paused policy answers unmatched elsewhere and refuses a registered call', async (t) => {
  const { page } = await ready(t);
  await page.evaluate((list) => window.harness.policy(list), [missing(POLICY)]);
  const elsewhere = await send(page, plain(ELSEWHERE));
  assert.equal(elsewhere.reply.unmatched, true);
  const { reply } = await send(page, plain(`${SERVER}/call`));
  assert.deepEqual(scoped(reply), ['registered', 403, 'policy-paused']);
  assert.equal(reply.refused.reason, 'policy file missing: paused');
});

test('an exit with encoded bodies is refused for a registered call', async (t) => {
  const { page } = await ready(t);
  const fields = plain(`${SERVER}/call`, {
    rawTraits: { manualRedirects: true, encodedBodies: true },
  });
  const { reply } = await send(page, fields);
  assert.deepEqual(scoped(reply), ['registered', 502, 'exit-encoded-bodies']);
});

test('an exit that follows redirects is refused for a registered call', async (t) => {
  const { page } = await ready(t);
  for (const rawTraits of [{}, { manualRedirects: false }, { manualRedirects: 'true' }]) {
    const { reply } = await send(page, plain(`${SERVER}/call`, { rawTraits }));
    assert.deepEqual(scoped(reply), ['registered', 403, 'exit-follows-redirects']);
  }
  assert.deepEqual(await used(page), []);
});

test('a stored value in the URL or a header name refuses a registered call', async (t) => {
  const { page } = await ready(t);
  const inUrl = await send(page, plain(`${SERVER}/call?k=${VALUE}`));
  assert.deepEqual(scoped(inUrl.reply), ['registered', 403, 'value-in-url']);
  const named = plain(`${SERVER}/call`);
  named.head.headers = [[`x-${VALUE}`, 'v']];
  const inName = await send(page, named);
  assert.deepEqual(scoped(inName.reply), ['registered', 403, 'value-in-url']);
  assert.ok(!JSON.stringify([inUrl, inName]).includes(VALUE));
  assert.deepEqual(await used(page), []);
});

test('a registration through one vault frame is seen by the next forward through another', async (t) => {
  const { page } = await ready(t);
  await page.evaluate(() => window.harness.twin());
  const url = 'https://docs.example.com/mcp/call';
  assert.equal((await send(page, plain(url))).reply.unmatched, true);
  const set = await page.evaluate(() =>
    window.harness.call(
      'endpoints',
      { mcp: [{ server: 'docs', url: 'https://docs.example.com/mcp' }] },
      [],
      window.harness.twins[0]
    )
  );
  assert.equal(set.ok, true);
  const { reply } = await send(page, plain(url));
  assert.deepEqual([reply.scope, reply.scrubOnly], ['registered', true]);
});

test('a request that carries a placeholder is handled as before', async (t) => {
  const { page, a } = await ready(t);
  const mcp = await page.evaluate(
    (value) =>
      window.harness.call('put', { name: 'NOTES_MCP', value, kind: 'mcp', server: 'notes' }),
    'fake-notes-token-0703'
  );
  const credential = plain(`${SERVER}/call`);
  credential.head.headers = [['Authorization', `Bearer ${mcp.placeholder}`]];
  const filled = await send(page, credential);
  assert.deepEqual(filled.reply.head.headers, [['Authorization', 'Bearer fake-notes-token-0703']]);
  assert.deepEqual([filled.reply.scrubOnly, filled.reply.scope], [undefined, undefined]);
  const secret = plain(ELSEWHERE);
  secret.head.headers = [['Authorization', `Bearer ${a}`]];
  const injected = await send(page, secret);
  assert.deepEqual([injected.reply.mode, injected.reply.scope], ['secret', undefined]);
  const off = await send(page, plain(`${SERVER}/call`, { owner: { ...OWNER, users: 'off' } }));
  assert.deepEqual(off.reply.refused?.cause, 'users-off');
  assert.equal(off.reply.scope, undefined);
});

test('a request carrying a retired placeholder to a registered server is refused as before', async (t) => {
  const { page } = await ready(t);
  const loopback = 'http://8082.kernel.localhost/mcp';
  const bridge = await page.evaluate(
    (url) =>
      window.harness.sealed(
        {
          v: 1,
          op: 'seal',
          name: 'NOTES_MCP',
          value: 'fake-bridge-0704',
          kind: 'mcp',
          server: 'notes',
          url,
        },
        { ...window.harness.stamp, uid: 1001, tag: 'scoop' }
      ),
    loopback
  );
  const put = await page.evaluate(
    (value) =>
      window.harness.call('put', { name: 'NOTES_MCP', value, kind: 'mcp', server: 'notes' }),
    'fake-notes-token-0705'
  );
  assert.notEqual(put.placeholder, bridge.placeholder);
  for (const placeholder of [bridge.placeholder, `fnox_proxy_${'0'.repeat(24)}`]) {
    const fields = plain(`${SERVER}/call`, { bodyPresent: true, body: '{}' });
    fields.head.headers = [['Authorization', `Bearer ${placeholder}`]];
    const { reply, parts } = await send(page, fields);
    assert.deepEqual(reply.refused, {
      status: 403,
      reason: 'the request carries no placeholder of this vault',
      cause: 'no-placeholder',
    });
    assert.deepEqual([reply.scope, reply.scrubOnly, reply.mode], [undefined, undefined, undefined]);
    assert.deepEqual(parts, []);
  }
  assert.deepEqual(await used(page), []);
});

test('status names mcpScrub 2', async (t) => {
  const page = await embedder(t);
  const welcome = await page.evaluate(() => window.harness.connect());
  assert.equal(welcome.status.capabilities.mcpScrub, 2);
  const { status } = await page.evaluate(() => window.harness.call('status'));
  assert.equal(status.capabilities.mcpScrub, 2);
});

test('M-SEARCH is unmatched to an unregistered URL and a scoped refusal to a registered one', async (t) => {
  const { page } = await ready(t);
  const fields = plain(ELSEWHERE);
  fields.head.method = 'M-SEARCH';
  const reply = await bothSides(page, fields);
  assert.deepEqual(reply.refused, refusal('request-invalid', HEAD, 400));
  assert.deepEqual(await used(page), []);
});

test('a malformed exit or stamp is unmatched unregistered and a scoped refusal registered', async (t) => {
  const { page } = await ready(t);
  const exit = await bothSides(page, plain(ELSEWHERE, { exit: 'device:bad id' }));
  assert.deepEqual(
    exit.refused,
    refusal('request-invalid', 'exit must be page, proxy, tailscale or device:<id>', 400)
  );
  const stamp = await bothSides(page, plain(ELSEWHERE, { owner: { users: 'enforce' } }));
  assert.deepEqual(
    stamp.refused,
    refusal('request-invalid', 'the request carries no valid kernel stamp', 400)
  );
  assert.deepEqual(await used(page), []);
});

test('an unavailable scrub is unmatched unregistered and scrub-unavailable registered', async (t) => {
  const { page } = await ready(t);
  const frame = await cdp.target(new RegExp(`^${served.vault}/$`));
  await frame.evaluate(() => {
    SubtleCrypto.prototype.decrypt = async () => {
      throw new DOMException('fake decrypt failure', 'OperationError');
    };
  });
  const removed = await page.evaluate(() => window.harness.call('remove', { name: 'TOKEN_A' }));
  assert.equal(removed.state, 'removed');
  const reply = await bothSides(page, plain(ELSEWHERE));
  assert.deepEqual(
    reply.refused,
    refusal(
      'scrub-unavailable',
      "the vault can't scrub this call: its values are over its size limit or don't compile",
      503
    )
  );
  assert.deepEqual(await used(page), []);
});

test('a failed transaction after a registered match is vault-error, never an error envelope', async (t) => {
  const { page } = await ready(t);
  const frame = await cdp.target(new RegExp(`^${served.vault}/$`));
  await frame.evaluate(() => {
    const open = IDBDatabase.prototype.transaction;
    IDBDatabase.prototype.transaction = function failing(stores, mode, ...rest) {
      if (mode === 'readwrite' && [stores].flat().includes('audit')) {
        throw new DOMException('fake transaction failure', 'InvalidStateError');
      }
      return open.call(this, stores, mode, ...rest);
    };
  });
  const reply = await bothSides(page, plain(ELSEWHERE));
  assert.deepEqual(reply.refused, refusal('vault-error', FAILED, 503));
  assert.ok(!JSON.stringify(reply).includes('fake transaction failure'));
});

test('a body over 32 MiB on a registered call is refused with its scope', async (t) => {
  const { page } = await ready(t);
  const { reply } = await page.evaluate(
    (f) => window.harness.forward({ ...f, body: new Uint8Array(32 * 1024 * 1024 + 1) }),
    plain(`${SERVER}/call`, { bodyPresent: true })
  );
  assert.equal(reply.scope, 'registered');
  assert.deepEqual(
    reply.refused,
    refusal('body-too-large', 'request bodies are at most 32 MiB', 413)
  );
  assert.deepEqual(await used(page), []);
});

test('a malformed URL or headers is an error with no scope', async (t) => {
  const { page } = await ready(t);
  for (const head of [
    { method: 'POST', url: 42, headers: [] },
    { method: 'POST', url: `${SERVER}/call`, headers: [['X-Only']] },
    { method: 'POST', url: `${SERVER}/call`, headers: 'x' },
  ]) {
    const { reply } = await send(page, { ...plain(`${SERVER}/call`), head });
    assert.deepEqual(reply.error, { code: 'EINVAL', message: HEAD }, JSON.stringify(head));
    assert.equal(reply.scope, undefined);
  }
});
