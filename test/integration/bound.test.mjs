import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { attest, CONFIG, POLICY } from './attest.mjs';
import { browser } from './browser.mjs';
import { setup } from './setup.mjs';

const { chrome, embedder } = await setup();
const cdp = await browser(chrome);
after(() => cdp.close());

const TOKEN = 'tk_boundtoken0000ntfy1000';
const EXEC = 'fake-bound-exec-0002';
const MAIL = 'fake-bound-mail-0003';
const SHOWN = 'fake-bound-shown-0004';
const as = (uid, pid = 40, ppid = 1) => ({
  pid,
  ppid,
  uid,
  gid: uid,
  tag: 'cone',
  users: 'enforce',
});
const URL_JSON = 'https://ntfy.sliccy.ai/alerts/json';

const RULES = `
[[proxy.rules]]
secret = "NTFY_TOKEN_U1000"
domain = "ntfy.sliccy.ai"
methods = ["GET", "POST", "PUT"]
paths = ["/*", "/*/json"]

[[proxy.rules]]
secret = "MAIL_PASS"
domain = "smtp.example.com"
protocol = "smtp"
position = "auth-plain"
port = 587
`;

const seal = (page, name, value, fields = {}) =>
  page.evaluate(
    (n, v, f) => window.harness.call('seal', { name: n, value: v, source: 'settings', ...f }),
    name,
    value,
    fields
  );

const sealed = (page, req, stamp) =>
  page.evaluate((r, s) => window.harness.sealed({ v: 1, ...r }, s), req, stamp);

async function ready(t) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  const placeholders = {};
  for (const [name, value] of [
    ['NTFY_TOKEN_U1000', TOKEN],
    ['EXEC_KEY', EXEC],
    ['MAIL_PASS', MAIL],
  ]) {
    const reply = await seal(page, name, value, { uids: [1000] });
    assert.match(reply.placeholder, /^fnox_proxy_[0-9a-f]{24}$/, JSON.stringify(reply));
    placeholders[name] = reply.placeholder;
  }
  const secrets = Object.entries(placeholders)
    .map(([name, placeholder]) => `${name} = { provider = "seven", value = "${placeholder}" }`)
    .join('\n');
  const files = [
    attest(CONFIG, `[secrets]\n${secrets}\n${RULES}`),
    attest(POLICY, '[exec]\nEXEC_KEY = true\n\n[exits]\nNTFY_TOKEN_U1000 = ["page"]\n'),
  ];
  const reply = await page.evaluate((list) => window.harness.policy(list), files);
  assert.equal(reply.accepted, true, JSON.stringify(reply));
  return { page, placeholders };
}

function forward(page, placeholder, owner) {
  return page.evaluate((f) => window.harness.forward(f), {
    head: { method: 'GET', url: URL_JSON, headers: [['Authorization', `Bearer ${placeholder}`]] },
    owner,
    exit: 'page',
    bodyPresent: false,
    rawTraits: { manualRedirects: true },
  });
}

test('a page seal binds a secret to uids, and list shows them', async (t) => {
  const { page, placeholders } = await ready(t);
  const { list } = await page.evaluate(() => window.harness.call('list'));
  const shown = Object.fromEntries(list.secrets.map((s) => [s.name, s.uids]));
  assert.deepEqual(shown, { EXEC_KEY: [1000], MAIL_PASS: [1000], NTFY_TOKEN_U1000: [1000] });
  const again = await seal(page, 'NTFY_TOKEN_U1000', 'tk_boundtoken0000ntfy2000');
  assert.equal(again.placeholder, placeholders.NTFY_TOKEN_U1000);
  const kept = (await page.evaluate(() => window.harness.call('list'))).list.secrets;
  assert.deepEqual(kept.find((s) => s.name === 'NTFY_TOKEN_U1000').uids, [1000]);
  for (const uids of [[], [-1], ['1000'], 1000]) {
    const bad = await seal(page, 'NTFY_TOKEN_U1000', TOKEN, { uids });
    assert.equal(bad.error?.code, 'EINVAL', JSON.stringify(uids));
  }
  const kind = await seal(page, 'A_MODEL', 'fake-model-key-0005', {
    kind: 'model',
    provider: 'openai',
    uids: [1000],
  });
  assert.equal(kind.error?.code, 'EINVAL');
});

test('forward fills a bound secret only for its uid; another uid and root are refused', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const mine = await forward(page, p, as(1000));
  assert.deepEqual(mine.reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
  for (const uid of [1001, 0]) {
    const { reply, parts } = await forward(page, p, as(uid));
    assert.deepEqual(reply.refused, {
      status: 403,
      reason: 'NTFY_TOKEN_U1000 is bound to uid 1000',
      cause: 'record-uid',
    });
    assert.deepEqual(parts, []);
  }
  const { audit } = await page.evaluate(() => window.harness.call('audit', { limit: 20 }));
  const fills = audit.filter((e) => e.type === 'forward');
  assert.deepEqual(
    fills.map((e) => [e.name, e.uid]),
    [['NTFY_TOKEN_U1000', 1000]]
  );
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  assert.equal(seen.split(TOKEN).length, 2, 'the value appears only in the one filled head');
});

test('the test op gives the uid verdict', async (t) => {
  const { page } = await ready(t);
  const probe = (uid) =>
    sealed(page, { op: 'test', name: 'NTFY_TOKEN_U1000', url: URL_JSON, method: 'GET' }, as(uid));
  assert.deepEqual((await probe(1000)).verdict, 'inject');
  for (const uid of [1001, 0]) {
    const verdict = await probe(uid);
    assert.deepEqual(
      [verdict.verdict, verdict.reason, verdict.cause],
      ['refuse', 'NTFY_TOKEN_U1000 is bound to uid 1000', 'record-uid']
    );
  }
});

test('exec hands a bound secret only to its uid, for the ticket and for the child', async (t) => {
  const { page } = await ready(t);
  const ask = { names: ['EXEC_KEY'], path: '/usr/bin/npm', argv: ['npm', 'publish'], cwd: '/w' };
  const materialize = (uid) => sealed(page, { op: 'materialize', ...ask }, as(uid));
  const consume = (ticket, stamp) =>
    page.evaluate((f) => window.harness.call('materializeConsume', f), {
      ticket,
      stamp,
      path: ask.path,
      resolved: ask.path,
      argv: ask.argv,
      cwd: ask.cwd,
      interpreters: [],
      trusted: true,
    });
  const mine = await materialize(1000);
  assert.deepEqual(mine.real, { EXEC_KEY: true });
  assert.deepEqual((await consume(mine.ticket, as(1000, 41, 40))).values, { EXEC_KEY: EXEC });
  for (const uid of [1001, 0]) {
    const refused = await materialize(uid);
    assert.deepEqual(refused.error, {
      code: 'EACCES',
      message: 'EXEC_KEY is bound to uid 1000',
      cause: 'record-uid',
    });
  }
  const again = await materialize(1000);
  const child = await consume(again.ticket, as(1001, 41, 40));
  assert.deepEqual(child.error, {
    code: 'EACCES',
    message: 'ticket refused: EXEC_KEY is bound to uid 1000',
    cause: 'record-uid',
  });
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  assert.equal(seen.split(EXEC).length, 2, 'the value reached only the one bound child');
});

test("shell grants skip another uid's bound secrets, which stay refused when named", async (t) => {
  const { page } = await ready(t);
  const theirs = await seal(page, 'THEIRS_KEY', 'fake-bound-theirs-0008', { uids: [1001] });
  assert.match(theirs.placeholder, /^fnox_proxy_/, JSON.stringify(theirs));
  const extra = '[exec]\nEXEC_KEY = { shell = true }\nTHEIRS_KEY = { shell = true }\n';
  const set = await page.evaluate((list) => window.harness.policy(list), [attest(POLICY, extra)]);
  assert.equal(set.accepted, true, JSON.stringify(set));
  const ask = { shellGrants: true, path: '/bin/sh', argv: ['sh', '-c', 'deploy'], cwd: '/w' };
  const shell = (uid, names) =>
    sealed(page, { op: 'materialize', ...ask, ...(names ? { names } : {}) }, as(uid));
  assert.deepEqual((await shell(1000)).real, { EXEC_KEY: true });
  assert.deepEqual((await shell(1001)).real, { THEIRS_KEY: true });
  assert.deepEqual((await shell(1000, ['THEIRS_KEY'])).error, {
    code: 'EACCES',
    message: 'THEIRS_KEY is bound to uid 1001',
    cause: 'record-uid',
  });
});

test('a session gets a bound secret only for its uid', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.MAIL_PASS;
  const session = (uid, n) =>
    page.evaluate((f) => window.harness.call('sessionMaterialize', f), {
      stamp: as(uid),
      session: `bound-session-${process.pid}-${n}-0000`,
      host: 'smtp.example.com',
      port: 587,
      protocol: 'smtp',
      position: 'auth-plain',
      verified: true,
      handshakeAt: Date.now(),
      exit: 'page',
      placeholders: [p],
    });
  assert.deepEqual((await session(1000, 1)).values, { [p]: MAIL });
  for (const [n, uid] of [
    [2, 1001],
    [3, 0],
  ]) {
    const refused = await session(uid, n);
    assert.deepEqual(refused.error, {
      code: 'EACCES',
      message: 'session refused: MAIL_PASS is bound to uid 1000',
      cause: 'record-uid',
    });
  }
});

test("another uid's program can't re-seal a bound name; root can, and the binding stays", async (t) => {
  const { page, placeholders } = await ready(t);
  const write = (uid) =>
    sealed(
      page,
      { op: 'seal', name: 'NTFY_TOKEN_U1000', value: 'tk_rootsealed000ntfy3000' },
      as(uid)
    );
  assert.deepEqual((await write(1001)).error, {
    code: 'EACCES',
    message: 'NTFY_TOKEN_U1000 is bound to uid 1000',
    cause: 'record-uid',
  });
  assert.equal((await write(1000)).error.code, 'EEXIST');
  assert.equal((await write(0)).placeholder, placeholders.NTFY_TOKEN_U1000);
  assert.equal((await write(1001)).error.cause, 'record-uid');
  const { list } = await page.evaluate(() => window.harness.call('list'));
  assert.deepEqual(list.secrets.find((s) => s.name === 'NTFY_TOKEN_U1000').uids, [1000]);
});

const PASSPHRASE = 'fake bound backup passphrase';

const exported = (page) =>
  page.evaluate(async (passphrase) => {
    const reply = await window.harness.call('export', { passphrase });
    return btoa(String.fromCharCode(...reply.bundle));
  }, PASSPHRASE);

const imported = (page, bundle, names) =>
  page.evaluate(
    (b, passphrase, list) =>
      window.harness.call('import', {
        kind: 'bundle',
        bytes: Uint8Array.from(atob(b), (c) => c.charCodeAt(0)),
        password: passphrase,
        pick: list.map((name) => ({ name, kind: 'secret' })),
      }),
    bundle,
    PASSPHRASE,
    names
  );

const uidsOf = async (page, name) =>
  (await page.evaluate(() => window.harness.call('list'))).list.secrets.find((s) => s.name === name)
    .uids;

const shared = {};

test('an import keeps the binding of a name it replaces', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const bundle = await exported(page);
  shared.bundle = bundle;
  shared.placeholder = p;
  await seal(page, 'NTFY_TOKEN_U1000', TOKEN, { uids: [1001] });
  const over = await imported(page, bundle, ['NTFY_TOKEN_U1000']);
  assert.deepEqual([over.imported.length, over.skipped], [1, []], JSON.stringify(over));
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1001]);
  const old = await forward(page, p, as(1000));
  assert.equal(old.reply.refused?.cause, 'record-uid', JSON.stringify(old.reply));
  const now = await forward(page, p, as(1001));
  assert.deepEqual(now.reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
});

test("an import binds a name it creates to the backup's uids", async (t) => {
  assert.ok(shared.bundle, 'the backup from the test before');
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  const made = await imported(page, shared.bundle, ['NTFY_TOKEN_U1000']);
  assert.deepEqual([made.imported.length, made.skipped], [1, []], JSON.stringify(made));
  assert.equal(made.imported[0].placeholder, shared.placeholder);
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1000]);
});

test('a bound secret a root program re-sealed restores from its backup over itself', async (t) => {
  const { page, placeholders } = await ready(t);
  const value = 'tk_rootsealed000ntfy4000';
  const root = await sealed(page, { op: 'seal', name: 'NTFY_TOKEN_U1000', value }, as(0));
  assert.equal(root.placeholder, placeholders.NTFY_TOKEN_U1000);
  const bundle = await exported(page);
  const again = await imported(page, bundle, ['NTFY_TOKEN_U1000']);
  assert.deepEqual([again.imported.length, again.skipped], [1, []], JSON.stringify(again));
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1000]);
  const mine = await forward(page, placeholders.NTFY_TOKEN_U1000, as(1000));
  assert.deepEqual(mine.reply.head.headers, [['Authorization', `Bearer ${value}`]]);
});

test("a cone can't take a bound name over with a kernel OAuth grant", async (t) => {
  const { page, placeholders } = await ready(t);
  const value = 'tk_rootsealed000ntfy5000';
  await sealed(page, { op: 'seal', name: 'NTFY_TOKEN_U1000', value }, as(0));
  const grant = await page.evaluate(
    (req, stamp) => window.harness.call('sealed', { req, stamp, kernelOAuth: 1 }),
    {
      v: 1,
      op: 'oauthGrant',
      name: 'NTFY_TOKEN_U1000',
      provider: 'example',
      account: 'default',
      accessToken: 'fake-bound-oauth-0006',
      oauth: {
        tokenUrl: 'https://idp.example.invalid/token',
        clientId: 'fake-public-client',
        authMethod: 'none',
      },
    },
    { ...as(1001), groups: [27] }
  );
  assert.equal(grant.reply.error?.code, 'EEXIST', JSON.stringify(grant.reply));
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1000]);
  const mine = await forward(page, placeholders.NTFY_TOKEN_U1000, as(1000));
  assert.deepEqual(mine.reply.head.headers, [['Authorization', `Bearer ${value}`]]);
});

const requester = {
  kind: 'user',
  name: 'lars',
  exe: '/usr/bin/fnox',
  argv: ['fnox', 'get', 'SHOWN_KEY'],
  cwd: '/home/lars',
  tty: '/dev/pts/0',
  stdin: 'tty',
};

test('an ask reveals or replaces a bound secret only for its uid, also when it is re-bound before Allow', async (t) => {
  const { page } = await ready(t);
  const { placeholder } = await seal(page, 'SHOWN_KEY', SHOWN, { uids: [1000] });
  const ask = { op: 'ask', name: 'SHOWN_KEY', reveal: true, requester };
  const other = await sealed(page, ask, as(1001));
  assert.deepEqual(other.error, {
    code: 'EACCES',
    message: 'SHOWN_KEY is bound to uid 1000',
    cause: 'record-uid',
  });
  const plain = await sealed(page, { op: 'ask', name: 'SHOWN_KEY', requester }, as(1001));
  assert.equal(plain.placeholder, placeholder);
  const replace = await sealed(
    page,
    { op: 'ask', name: 'SHOWN_KEY', replace: true, requester },
    as(1001)
  );
  assert.deepEqual(replace.error, {
    code: 'EACCES',
    message: 'SHOWN_KEY is bound to uid 1000',
    cause: 'record-uid',
  });
  const status = await page.evaluate(() => window.harness.call('status'));
  assert.deepEqual(status.status.waiting, []);
  const id = await page.evaluate((r, s) => window.harness.hold({ v: 1, ...r }, s), ask, as(1000));
  const asked = await page.until(
    (call) => window.harness.events.find((e) => e.event === 'asked' && e.call === call),
    id
  );
  await seal(page, 'SHOWN_KEY', SHOWN, { uids: [1001] });
  await page.evaluate((request) => window.harness.value(request), asked.request);
  const frame = await cdp.target(/\/value\.html$/);
  await frame.until(() =>
    [...document.querySelectorAll('button')].some((b) => b.textContent === 'Allow' && !b.disabled)
  );
  await frame.evaluate(() => {
    [...document.querySelectorAll('button')].find((b) => b.textContent === 'Allow').click();
  });
  const answer = await page.until((call) => window.harness.replies[call], id);
  assert.deepEqual(answer.error, {
    code: 'EACCES',
    message: 'SHOWN_KEY is bound to uid 1001',
    cause: 'record-uid',
  });
  const { audit } = await page.evaluate(() => window.harness.call('audit', { limit: 20 }));
  assert.equal(
    audit.some((e) => e.type === 'reveal'),
    false
  );
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  assert.ok(!seen.includes(SHOWN));
});

const TYPED = 'tk_typedreplace000ntfy6000';

async function replacing(page, uid) {
  const ask = { op: 'ask', name: 'NTFY_TOKEN_U1000', replace: true, requester };
  const id = await page.evaluate((r, s) => window.harness.hold({ v: 1, ...r }, s), ask, as(uid));
  const asked = await page.until(
    (call) => window.harness.events.find((e) => e.event === 'asked' && e.call === call),
    id
  );
  return { id, request: asked.request };
}

async function saved(page, { id, request }, value) {
  await page.evaluate((r) => window.harness.value(r), request);
  const frame = await cdp.target(/\/value\.html$/);
  await frame.until(() => document.querySelector('input') !== null);
  await frame.evaluate((v) => {
    const input = document.querySelector('input');
    input.value = v;
    input.dispatchEvent(new Event('input'));
  }, value);
  await frame.until(() =>
    [...document.querySelectorAll('button')].some((b) => b.textContent === 'Save' && !b.disabled)
  );
  await frame.evaluate(() => {
    [...document.querySelectorAll('button')].find((b) => b.textContent === 'Save').click();
  });
  return page.until((call) => window.harness.replies[call], id);
}

test('a replace ask saves a new value over a bound secret for its uid', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const answer = await saved(page, await replacing(page, 1000), TYPED);
  assert.deepEqual([answer.state, answer.placeholder], ['done', p], JSON.stringify(answer));
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1000]);
  const mine = await forward(page, p, as(1000));
  assert.deepEqual(mine.reply.head.headers, [['Authorization', `Bearer ${TYPED}`]]);
});

test('a replace ask re-bound to another uid before Save leaves the value and answers record-uid', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const asked = await replacing(page, 1000);
  await seal(page, 'NTFY_TOKEN_U1000', TOKEN, { uids: [1001] });
  const answer = await saved(page, asked, TYPED);
  const message = 'NTFY_TOKEN_U1000 is bound to uid 1001';
  assert.deepEqual(answer, { v: 1, error: { code: 'EACCES', message, cause: 'record-uid' } });
  const told = await page.until(() => window.harness.valueEvents.find((e) => e.event === 'error'));
  assert.deepEqual([told.code, told.message], ['EACCES', message]);
  const gone = await page.until(() => window.harness.valueEvents.find((e) => e.event === 'gone'));
  assert.deepEqual([gone.request, gone.state], [asked.request, 'done']);
  const status = await page.evaluate(() => window.harness.call('status'));
  assert.deepEqual(status.status.waiting, []);
  const { audit } = await page.evaluate(() => window.harness.call('audit', { limit: 20 }));
  assert.equal(
    audit.some((e) => e.request === asked.request),
    false
  );
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1001]);
  const kept = await forward(page, p, as(1001));
  assert.deepEqual(kept.reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  assert.ok(!seen.includes(TYPED));
});

const asking = (page, name, uid) => sealed(page, { op: 'request', kind: 'value', name }, as(uid));

const answering = (page, name, value, request) =>
  page.evaluate((f) => window.harness.call('put', f), { name, value, request });

const followed = (page, id, uid) => sealed(page, { op: 'status', id }, as(uid));

test('a value request for a name bound to other uids is refused when it opens', async (t) => {
  const { page, placeholders } = await ready(t);
  for (const uid of [1001, 0]) {
    const refused = await asking(page, 'NTFY_TOKEN_U1000', uid);
    assert.deepEqual(
      refused,
      {
        v: 1,
        error: {
          code: 'EACCES',
          message: 'NTFY_TOKEN_U1000 is bound to uid 1000',
          cause: 'record-uid',
        },
      },
      JSON.stringify(uid)
    );
  }
  const status = await page.evaluate(() => window.harness.call('status'));
  assert.deepEqual(status.status.waiting, []);
  const mine = await forward(page, placeholders.NTFY_TOKEN_U1000, as(1000));
  assert.deepEqual(mine.reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
});

test('a value request re-bound to another uid before Save leaves the value and answers record-uid', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const asked = await asking(page, 'NTFY_TOKEN_U1000', 1000);
  assert.equal(asked.state, 'pending', JSON.stringify(asked));
  await seal(page, 'NTFY_TOKEN_U1000', TOKEN, { uids: [1001] });
  const error = {
    code: 'EACCES',
    message: 'NTFY_TOKEN_U1000 is bound to uid 1001',
    cause: 'record-uid',
  };
  const put = await answering(page, 'NTFY_TOKEN_U1000', TYPED, asked.id);
  assert.deepEqual(put.error, error, JSON.stringify(put));
  assert.deepEqual(await followed(page, asked.id, 1000), { v: 1, error });
  const status = await page.evaluate(() => window.harness.call('status'));
  assert.deepEqual(status.status.waiting, []);
  const { audit } = await page.evaluate(() => window.harness.call('audit', { limit: 20 }));
  assert.equal(
    audit.some((e) => e.request === asked.id),
    false
  );
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1001]);
  const kept = await forward(page, p, as(1001));
  assert.deepEqual(kept.reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  assert.ok(!seen.includes(TYPED));
});

test('a value request saves over a bound secret for its uid, and one for an unbound name works', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const mine = await asking(page, 'NTFY_TOKEN_U1000', 1000);
  assert.equal(mine.state, 'pending', JSON.stringify(mine));
  const put = await answering(page, 'NTFY_TOKEN_U1000', TYPED, mine.id);
  assert.equal(put.placeholder, p, JSON.stringify(put));
  const done = await followed(page, mine.id, 1000);
  assert.deepEqual([done.state, done.placeholder], ['done', p], JSON.stringify(done));
  assert.deepEqual(await uidsOf(page, 'NTFY_TOKEN_U1000'), [1000]);
  const filled = await forward(page, p, as(1000));
  assert.deepEqual(filled.reply.head.headers, [['Authorization', `Bearer ${TYPED}`]]);
  const free = await seal(page, 'FREE_KEY', 'fake-unbound-kept-0010');
  const theirs = await asking(page, 'FREE_KEY', 1001);
  assert.equal(theirs.state, 'pending', JSON.stringify(theirs));
  const made = await answering(page, 'FREE_KEY', 'fake-unbound-typed-0009', theirs.id);
  assert.equal(made.placeholder, free.placeholder, JSON.stringify(made));
  const ended = await followed(page, theirs.id, 1001);
  assert.deepEqual([ended.state, ended.placeholder], ['done', free.placeholder]);
  assert.equal(await uidsOf(page, 'FREE_KEY'), undefined);
});
