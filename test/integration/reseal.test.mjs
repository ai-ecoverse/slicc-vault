import assert from 'node:assert/strict';
import { test } from 'node:test';
import { attest, CONFIG, POLICY } from './attest.mjs';
import { setup } from './setup.mjs';

const { embedder } = await setup();

const V1 = 'tk_resealfirst000ntfy0001';
const V2 = 'tk_resealsecond00ntfy0002';
const V3 = 'tk_resealthird000ntfy0003';
const OWNER = { pid: 9, ppid: 1, uid: 1000, gid: 1000, tag: 'cone', users: 'enforce' };
const URL_JSON = 'https://ntfy.sliccy.ai/alerts/json';

const seal = (page, value, fields = {}) =>
  page.evaluate(
    (v, f) =>
      window.harness.call('seal', { name: 'NTFY_TOKEN_U1000', value: v, source: 'settings', ...f }),
    value,
    fields
  );

async function ready(t) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  await page.evaluate(() => window.harness.agent());
  const first = await seal(page, V1, { uids: [1000] });
  assert.match(first.placeholder, /^fnox_proxy_[0-9a-f]{24}$/, JSON.stringify(first));
  const text = `[secrets]
NTFY_TOKEN_U1000 = { provider = "seven", value = "${first.placeholder}" }

[[proxy.rules]]
secret = "NTFY_TOKEN_U1000"
domain = "ntfy.sliccy.ai"
scheme = "bearer"
methods = ["GET", "POST", "PUT"]
paths = ["/*", "/*/json"]
`;
  const files = [attest(CONFIG, text), attest(POLICY, '[exits]\nNTFY_TOKEN_U1000 = ["page"]\n')];
  const reply = await page.evaluate((list) => window.harness.policy(list), files);
  assert.equal(reply.accepted, true, JSON.stringify(reply));
  return { page, placeholder: first.placeholder };
}

const redact = (page, texts) =>
  page.evaluate((list) => window.harness.ask('redact', { texts: list }), texts);

function stream(page, placeholder, chunks) {
  return page.evaluate(
    (f, r) => window.harness.forward(f, r),
    {
      head: { method: 'GET', url: URL_JSON, headers: [['Authorization', `Bearer ${placeholder}`]] },
      owner: OWNER,
      exit: 'page',
      bodyPresent: false,
      rawTraits: { manualRedirects: true },
    },
    {
      head: { status: 200, statusText: 'OK', url: URL_JSON, headers: [] },
      chunks,
    }
  );
}

const body = (parts) =>
  parts
    .filter((part) => part.op === 'body')
    .map((part) => part.text)
    .join('');

test('re-sealing keeps the placeholder, fills the new value and keeps the old one scrubbed', async (t) => {
  const { page, placeholder: p } = await ready(t);
  const second = await seal(page, V2);
  assert.deepEqual([second.placeholder, second.state], [p, 'active']);
  const { reply, parts } = await stream(page, p, [
    `{"old":"${V1.slice(0, 12)}`,
    `${V1.slice(12)}","new":"tk_reseal`,
    `second00ntfy0002"}\n`,
  ]);
  assert.deepEqual(reply.head.headers, [['Authorization', `Bearer ${V2}`]]);
  assert.equal(body(parts), `{"old":"${p}","new":"${p}"}\n`);
  assert.equal(parts.at(-1).op, 'end');
  const red = await redact(page, [`${V1} ${V2}`, JSON.stringify({ token: V1 })]);
  assert.deepEqual(red.texts, [`${p} ${p}`, JSON.stringify({ token: p })]);
  const { list } = await page.evaluate(() => window.harness.call('list'));
  assert.deepEqual(list.secrets[0].uids, [1000]);
  const { audit } = await page.evaluate(() => window.harness.call('audit', { limit: 20 }));
  assert.deepEqual(
    audit.filter((e) => e.type === 'seal').map((e) => [e.name, e.rotated]),
    [
      ['NTFY_TOKEN_U1000', true],
      ['NTFY_TOKEN_U1000', false],
    ]
  );
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  assert.ok(!seen.includes(V1));
});

test('the next re-seal drops the oldest value from the scrubber and keeps the one it replaced', async (t) => {
  const { page, placeholder: p } = await ready(t);
  await seal(page, V2);
  const third = await seal(page, V3);
  assert.equal(third.placeholder, p);
  const red = await redact(page, [V1, V2, V3]);
  assert.deepEqual(red.texts, [V1, p, p]);
  const { parts } = await stream(page, p, [`${V2.slice(0, 5)}`, `${V2.slice(5)} ${V3}\n`]);
  assert.equal(body(parts), `${p} ${p}\n`);
});
