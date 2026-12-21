import assert from 'node:assert/strict';
import { test } from 'node:test';
import { attest, CONFIG, POLICY } from './attest.mjs';
import { setup } from './setup.mjs';

const { embedder } = await setup();

const TOKEN = 'tk_schemetoken000ntfy0001';
const LOOSE = 'fake-scheme-loose-0002';
const OWNER = { pid: 9, ppid: 1, uid: 1000, gid: 1000, tag: 'cone', users: 'enforce' };

const RULES = `
[[proxy.rules]]
secret = "NTFY_TOKEN_U1000"
domain = "ntfy.sliccy.ai"
header = "authorization"
scheme = "bearer"
methods = ["GET", "POST", "PUT"]
paths = ["/", "/*", "/*/json", "/*/sse", "/*/raw", "/*/auth"]

[[proxy.rules]]
secret = "LOOSE"
domain = "api.example.com"
`;

function configText(placeholders, rules) {
  const secrets = Object.entries(placeholders)
    .map(([name, placeholder]) => `${name} = { provider = "seven", value = "${placeholder}" }`)
    .join('\n');
  return `[secrets]\n${secrets}\n${rules}`;
}

async function ready(t) {
  const page = await embedder(t);
  await page.evaluate(() => window.harness.connect());
  const placeholders = {};
  for (const [name, value] of [
    ['NTFY_TOKEN_U1000', TOKEN],
    ['LOOSE', LOOSE],
  ]) {
    const reply = await page.evaluate(
      (n, v) => window.harness.call('seal', { name: n, value: v, source: 'settings' }),
      name,
      value
    );
    assert.match(reply.placeholder, /^fnox_proxy_[0-9a-f]{24}$/, JSON.stringify(reply));
    placeholders[name] = reply.placeholder;
  }
  const files = [
    attest(CONFIG, configText(placeholders, RULES)),
    attest(POLICY, '[exits]\nNTFY_TOKEN_U1000 = ["page"]\n'),
  ];
  const reply = await page.evaluate((list) => window.harness.policy(list), files);
  assert.equal(reply.accepted, true, JSON.stringify(reply));
  assert.deepEqual(reply.warnings, []);
  return { page, placeholders };
}

function send(page, url, headers, method = 'GET', response = null) {
  return page.evaluate(
    (f, r) => window.harness.forward(f, r),
    {
      head: { method, url, headers },
      owner: OWNER,
      exit: 'page',
      bodyPresent: false,
      rawTraits: { manualRedirects: true },
    },
    response
  );
}

test('a bearer rule fills exactly Bearer <placeholder> on the ntfy client paths', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const { list } = await page.evaluate(() => window.harness.call('list'));
  const shown = list.secrets.find((s) => s.name === 'NTFY_TOKEN_U1000');
  assert.equal(shown.state, 'active');
  assert.deepEqual(
    shown.rules.map((r) => r.scheme),
    ['bearer']
  );
  for (const [method, url] of [
    ['GET', 'https://ntfy.sliccy.ai/alerts/json'],
    ['GET', 'https://ntfy.sliccy.ai/alerts,builds/json?since=10m'],
    ['POST', 'https://ntfy.sliccy.ai/alerts'],
    ['PUT', 'https://ntfy.sliccy.ai/alerts'],
    ['GET', 'https://ntfy.sliccy.ai/alerts/auth'],
  ]) {
    const { reply } = await send(page, url, [['Authorization', `Bearer ${p}`]], method);
    assert.deepEqual(
      reply.head?.headers,
      [['Authorization', `Bearer ${TOKEN}`]],
      `${method} ${url}: ${JSON.stringify(reply)}`
    );
  }
});

test('a bearer rule refuses Basic and every other form, and placeholders outside the header', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const url = 'https://ntfy.sliccy.ai/alerts';
  const bearer = ['Authorization', `Bearer ${p}`];
  const cases = [
    [url, [['Authorization', `Basic ${btoa(`user:${p}`)}`]], 'rule-scheme'],
    [url, [['Authorization', `Basic ${btoa(`${p}:x`)}`]], 'rule-scheme'],
    [url, [['Authorization', `bearer ${p}`]], 'rule-scheme'],
    [url, [['Authorization', `Bearer  ${p}`]], 'rule-scheme'],
    [url, [['Authorization', `token ${p}`]], 'rule-scheme'],
    [url, [['Authorization', p]], 'rule-scheme'],
    [url, [bearer, ['X-Title', p]], 'rule-request'],
    [url, [bearer, ['X-Message', `hello ${p}`]], 'rule-request'],
    [url, [bearer, ['X-Tags', p]], 'rule-request'],
    [`${url}?title=${p}`, [bearer], 'placeholder-in-url'],
    [`https://ntfy.sliccy.ai/${p}`, [bearer], 'placeholder-in-url'],
    ['https://ntfy.sliccy.ai/api/hooks', [bearer], 'rule-request'],
    ['https://ntfy.sliccy.ai/alerts/json/x', [bearer], 'rule-request'],
    ['https://other.sliccy.ai/alerts', [bearer], 'rule-domain'],
  ];
  for (const [at, headers, cause] of cases) {
    const { reply, parts } = await send(page, at, headers, 'POST');
    assert.equal(
      reply.refused?.cause,
      cause,
      `${at} ${JSON.stringify(headers)}: ${JSON.stringify(reply)}`
    );
    assert.equal(reply.refused.status, 403);
    assert.deepEqual(parts, []);
  }
  const wrapped = await send(page, `${url}?auth=${encodeURIComponent(btoa(`Bearer ${p}`))}`, []);
  assert.equal(wrapped.reply.unmatched, true, JSON.stringify(wrapped.reply));
  const scheme = await send(page, url, [['Authorization', `Basic ${btoa(`user:${p}`)}`]]);
  assert.equal(
    scheme.reply.refused.reason,
    'NTFY_TOKEN_U1000 goes in authorization only as Bearer <placeholder>'
  );
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  assert.ok(!seen.includes(TOKEN));
});

test('a rule without scheme still decodes Basic', async (t) => {
  const { page, placeholders } = await ready(t);
  const q = placeholders.LOOSE;
  const basic = (text) => [['Authorization', `Basic ${btoa(text)}`]];
  const { reply } = await send(page, 'https://api.example.com/v1', basic(`user:${q}`));
  assert.deepEqual(reply.head.headers, basic(`user:${LOOSE}`));
  const token = await send(page, 'https://api.example.com/v1', [['Authorization', `token ${q}`]]);
  assert.deepEqual(token.reply.head.headers, [['Authorization', `token ${LOOSE}`]]);
});

test('an echoed token comes back as its placeholder, split across chunks and encoded', async (t) => {
  const { page, placeholders } = await ready(t);
  const p = placeholders.NTFY_TOKEN_U1000;
  const cut = (text, at) => [text.slice(0, at), text.slice(at)];
  const json = `{"event":"message","message":"${TOKEN}"}\n`;
  const response = {
    head: {
      status: 200,
      statusText: 'OK',
      url: 'https://ntfy.sliccy.ai/alerts/json',
      headers: [
        ['content-type', 'application/x-ndjson'],
        ['x-echo', `Bearer ${TOKEN}`],
      ],
    },
    chunks: [
      '{"event":"open"}\n',
      ...cut(json, 40),
      ...cut(`{"event":"keepalive","b64":"${btoa(TOKEN)}"}\n`, 33),
      'tk_scheme',
      'token000',
      `ntfy0001 ${TOKEN}\n`,
    ],
  };
  const { reply, parts } = await send(
    page,
    'https://ntfy.sliccy.ai/alerts/json',
    [['Authorization', `Bearer ${p}`]],
    'GET',
    response
  );
  assert.deepEqual(reply.head.headers, [['Authorization', `Bearer ${TOKEN}`]]);
  const head = parts.find((part) => part.op === 'response');
  assert.deepEqual(head.headers, [
    ['content-type', 'application/x-ndjson'],
    ['x-echo', `Bearer ${p}`],
  ]);
  const body = parts
    .filter((part) => part.op === 'body')
    .map((part) => part.text)
    .join('');
  assert.equal(
    body,
    `{"event":"open"}\n{"event":"message","message":"${p}"}\n{"event":"keepalive","b64":"[redacted:NTFY_TOKEN_U1000]"}\n${p} ${p}\n`
  );
  assert.equal(parts.at(-1).op, 'end');
  assert.ok(!JSON.stringify(parts).includes(TOKEN));
});

test('scheme must be "bearer" on a rule without a protocol, and a scheme change is audited', async (t) => {
  const { page, placeholders } = await ready(t);
  const bad = `
[[proxy.rules]]
secret = "LOOSE"
domain = "api.example.com"
scheme = "basic"

[[proxy.rules]]
secret = "LOOSE"
domain = "api.example.com"
scheme = "bearer"
protocol = "http1"
port = 8443
`;
  const text = configText(placeholders, `${RULES}${bad}`);
  const reply = await page.evaluate((list) => window.harness.policy(list), [attest(CONFIG, text)]);
  assert.equal(reply.accepted, true);
  assert.deepEqual(reply.files[0].warnings, [
    'proxy rule 3: scheme can only be "bearer", on a rule without a protocol',
    'proxy rule 4: scheme can only be "bearer", on a rule without a protocol',
  ]);
  const plain = RULES.replace('scheme = "bearer"\n', '');
  await page.evaluate(
    (list) => window.harness.policy(list),
    [attest(CONFIG, configText(placeholders, plain))]
  );
  const { audit } = await page.evaluate(() => window.harness.call('audit', { limit: 1 }));
  assert.deepEqual(
    audit[0].changes.map((c) => [c.secret, c.change, c.rule.scheme ?? null]),
    [
      ['NTFY_TOKEN_U1000', 'added', null],
      ['NTFY_TOKEN_U1000', 'removed', 'bearer'],
    ]
  );
  const { reply: basic } = await send(page, 'https://ntfy.sliccy.ai/alerts', [
    ['Authorization', `Basic ${btoa(`user:${placeholders.NTFY_TOKEN_U1000}`)}`],
  ]);
  assert.deepEqual(basic.head.headers, [['Authorization', `Basic ${btoa(`user:${TOKEN}`)}`]]);
});
