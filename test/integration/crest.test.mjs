import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { browser, click, openPopup, press, typeInto } from './browser.mjs';
import { setup } from './setup.mjs';

const { chrome, embedder, served } = await setup();
const cdp = await browser(chrome);
after(() => cdp.close());

const VALUE = 'crest-value-kept-across-launches';
const PASS = 'correct horse battery';
const UNSAVED = 'the vault could not save this on the device; it goes when Crest quits';
const EXPIRED = 'This window was idle too long: close it and open it again from SLICC';
const UNANSWERED = "SLICC's vault didn't answer: keep SLICC open and try again";

function fakeCrest() {
  if (window.webkit) return;
  const flag = (name) => localStorage.getItem(`crest-${name}`);
  const framed = self !== top;
  if (flag('offered') !== '1') return;
  const clock = Date.now;
  Date.now = () => clock() + Number(flag('later'));
  if (!framed) {
    const open = indexedDB.open.bind(indexedDB);
    indexedDB.open = (name, version) => open(`popup:${name}`, version);
    window.BroadcastChannel = class {
      postMessage() {}
      close() {}
    };
    if (flag('popup') !== '1') return;
  }
  if (framed && flag('null-open') === '1') {
    const opening = window.open.bind(window);
    window.open = (...args) => {
      opening(...args);
      return null;
    };
  }
  const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const unhex = (text) => Uint8Array.from(text.match(/../g), (pair) => Number.parseInt(pair, 16));
  const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  const text = (data) => {
    let out = '';
    for (const byte of new Uint8Array(data)) out += String.fromCharCode(byte);
    return btoa(out);
  };
  if (!localStorage.getItem('crest-key')) {
    localStorage.setItem('crest-key', hex(crypto.getRandomValues(new Uint8Array(32))));
    localStorage.setItem('crest-key-id', hex(crypto.getRandomValues(new Uint8Array(16))));
  }
  const note = (what) =>
    localStorage.setItem('crest-calls', `${localStorage.getItem('crest-calls') ?? ''} ${what}`);
  const happened = (what) => localStorage.setItem(`crest-${what}:${crypto.randomUUID()}`, '');
  if (framed) {
    const opening = window.open.bind(window);
    window.open = (...args) => {
      note('window.open');
      return opening(...args);
    };
  }
  const raw = localStorage.getItem('crest-key');
  const forms = [raw, text(unhex(raw))];
  const key = crypto.subtle.importKey('raw', unhex(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const bound = (ad) =>
    new Uint8Array([...new TextEncoder().encode('fake-crest/1\0'), ...bytes(ad)]);
  const read = () => JSON.parse(localStorage.getItem('crest-store') ?? '{}');
  const write = (entries) => localStorage.setItem('crest-store', JSON.stringify(entries));
  const answers = {
    get: ({ key: name }) => read()[name] ?? null,
    list: () => Object.keys(read()).sort(),
    put: ({ key: name, value }) => {
      write({ ...read(), [name]: value });
      return true;
    },
    delete: ({ key: name }) => {
      const { [name]: _, ...kept } = read();
      write(kept);
      return true;
    },
    update: ({ entries }) => {
      const next = read();
      for (const [name, value] of Object.entries(entries)) {
        if (value === null) delete next[name];
        else next[name] = value;
      }
      write(next);
      return true;
    },
    keyEnsure: () => localStorage.getItem('crest-key-id'),
    seal: async ({ value, ad }) => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const params = { name: 'AES-GCM', iv, additionalData: bound(ad) };
      const sealed = new Uint8Array(await crypto.subtle.encrypt(params, await key, bytes(value)));
      return text(new Uint8Array([...iv, ...sealed]));
    },
    open: async ({ value, ad }) => {
      const all = bytes(value);
      const params = { name: 'AES-GCM', iv: all.slice(0, 12), additionalData: bound(ad) };
      try {
        return text(await crypto.subtle.decrypt(params, await key, all.slice(12)));
      } catch {
        throw new Error('EINVAL');
      }
    },
  };
  const old = ['get', 'put', 'delete', 'list'];
  const postMessage = async (call) => {
    note(call.op);
    if (flag('refuse') === '1') throw new Error('EACCES');
    if (flag('old') === '1' && !old.includes(call.op)) throw new Error('EINVAL');
    if (!framed && flag('slow-popup') && call.op === 'get') {
      await new Promise((resolve) => setTimeout(resolve, Number(flag('slow-popup'))));
    }
    if (framed && flag('hold') === call.op) {
      note('held');
      while (flag('hold') === call.op) await new Promise((resolve) => setTimeout(resolve, 50));
    }
    if (call.op === 'get' && flag('odd') === call.key) return undefined;
    if (flag('fail') === call.op) throw new Error('EIO');
    if (flag('fail-once') === call.op) {
      localStorage.removeItem('crest-fail-once');
      throw new Error('EIO');
    }
    const written = call.op === 'update' ? Object.entries(call.entries) : [];
    const refusing = flag('fail-reply');
    if (written.some(([name, value]) => name.startsWith('opener:') && value !== null)) {
      if (refusing === 'once') localStorage.removeItem('crest-fail-reply');
      happened(refusing ? 'unreplied' : 'replied');
      if (refusing) throw new Error('EIO');
    }
    if (written.some(([name]) => name.startsWith('records:'))) happened('records');
    const answer = await answers[call.op](call);
    if (forms.some((form) => JSON.stringify(answer ?? null).includes(form))) {
      localStorage.setItem('crest-leaked', call.op);
    }
    return answer;
  };
  window.webkit = { messageHandlers: { crestVaultStore: { postMessage } } };
}

served.state.prelude = `(${fakeCrest})();`;

async function atVault(page, work, ...args) {
  await page.goto(`${served.vault}/config.json`);
  return page.evaluate(work, ...args);
}

function offer(flags) {
  for (const [name, value] of Object.entries(flags)) {
    if (value === null) localStorage.removeItem(`crest-${name}`);
    else localStorage.setItem(`crest-${name}`, value);
  }
}

async function reopen(t, page) {
  await embedder(t, 'seven', page);
  await page.evaluate(() => window.harness.connect());
}

async function launch(t, flags = { offered: '1' }) {
  const page = await chrome.page(t);
  await atVault(page, offer, flags);
  await reopen(t, page);
  return page;
}

function quit() {
  return new Promise((resolve, reject) => {
    const deleting = indexedDB.deleteDatabase('slicc-vault');
    deleting.onsuccess = resolve;
    deleting.onerror = () => reject(deleting.error);
    deleting.onblocked = resolve;
  });
}

async function relaunch(t, page) {
  await atVault(page, quit);
  await reopen(t, page);
}

const store = () => JSON.parse(localStorage.getItem('crest-store') ?? '{}');
const put = (name, value) => window.harness.call('put', { name, value });
const placeholder = (name) => window.harness.sealed({ v: 1, op: 'placeholder', name });
const status = async () => (await window.harness.call('status')).status;

async function redacted(page, value) {
  await page.evaluate(() => window.harness.agent());
  const reply = await page.evaluate(
    (text) => window.harness.ask('redact', { texts: [text] }),
    value
  );
  return reply.texts?.[0];
}

function dump() {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open('slicc-vault');
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const db = opening.result;
      const tx = db.transaction(['meta', 'records'], 'readonly');
      const meta = tx.objectStore('meta').getAll();
      const records = tx.objectStore('records').getAll();
      tx.oncomplete = () => {
        const text = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
        const shown = (key, item) => {
          if (item instanceof ArrayBuffer) return text(item);
          if (ArrayBuffer.isView(item)) return text(item.buffer.slice(item.byteOffset));
          return item;
        };
        resolve(JSON.stringify({ meta: meta.result, records: records.result }, shown));
        db.close();
      };
    };
  });
}

function opensUnderCrest(name) {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open('slicc-vault');
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const db = opening.result;
      const all = db.transaction('records', 'readonly').objectStore('records').getAll();
      all.onsuccess = async () => {
        db.close();
        const record = all.result.find((item) => item.name === name);
        const unhex = (text) =>
          Uint8Array.from(text.match(/../g), (pair) => Number.parseInt(pair, 16));
        const raw = unhex(localStorage.getItem('crest-key'));
        const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
        const label = `slicc-vault/1\0${record.ns}\0${record.kind}\0${record.name}`;
        const encoder = new TextEncoder();
        const ad = new Uint8Array([...encoder.encode('fake-crest/1\0'), ...encoder.encode(label)]);
        const params = { name: 'AES-GCM', iv: record.sealed.iv, additionalData: ad };
        crypto.subtle.decrypt(params, key, record.sealed.data).then(
          (plain) => resolve(new TextDecoder().decode(plain)),
          () => resolve(null)
        );
      };
    };
  });
}

const mailbox = () =>
  Object.keys(JSON.parse(localStorage.getItem('crest-store') ?? '{}')).filter((name) =>
    /^(intent|popup|opener):/.test(name)
  );

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const events = () => {
  const counts = { unreplied: 0, replied: 0, records: 0 };
  for (const name of Object.keys(localStorage)) {
    const event = /^crest-(\w+):/.exec(name)?.[1];
    if (event) counts[event] = (counts[event] ?? 0) + 1;
  }
  return counts;
};
const since = (before, after) =>
  Object.fromEntries(Object.keys(after).map((name) => [name, after[name] - before[name]]));
const showing = (text) =>
  document.body.textContent.includes(text) &&
  [...document.querySelectorAll('.error')].every((line) => line.textContent === '');

async function protect(page) {
  const manage = await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  await press(manage, 'Protect with a passphrase');
  await typeInto(manage, '#passphrase', PASS);
  await typeInto(manage, '#confirm', PASS);
  await press(manage, 'Protect');
  await manage.until(() => document.body.textContent.includes('Protected with a passphrase.'));
  await page.until(async () => (await window.harness.call('status')).status.lock === 'passphrase');
  return manage;
}

test('a value and its settings come back after Crest quits, twice, sealed under its key', async (t) => {
  const page = await launch(t);
  const made = await page.evaluate(put, 'KEPT_TOKEN', VALUE);
  assert.match(made.placeholder, /^fnox_proxy_/);
  await page.evaluate(() => window.harness.call('dismissBackupReminder'));
  assert.equal(await atVault(page, opensUnderCrest, 'KEPT_TOKEN'), VALUE);
  for (let launches = 0; launches < 2; launches++) {
    await relaunch(t, page);
    const looked = await page.evaluate(placeholder, 'KEPT_TOKEN');
    assert.equal(looked.placeholder, made.placeholder);
    const now = await page.evaluate(status);
    assert.equal(now.lock, 'auto');
    assert.equal(now.locked, false);
    assert.equal(now.backupReminder, 'dismissed');
    assert.equal(await redacted(page, `token ${VALUE}`), `token ${made.placeholder}`);
  }
  const entries = await atVault(page, store);
  const names = Object.keys(entries);
  assert.ok(names.includes('key'));
  assert.ok(names.includes('meta:keys'));
  assert.ok(names.some((name) => name.startsWith('records:') && name.includes('KEPT_TOKEN')));
  assert.ok(names.some((name) => name.startsWith('meta:backup:')));
  assert.ok(!names.some((name) => name.startsWith('dek:')));
  for (const [name, value] of Object.entries(entries)) {
    if (name === 'key') continue;
    assert.doesNotMatch(atob(value), /KEPT_TOKEN|fnox_proxy_|"mode"/);
  }
});

test('NEGATIVE the data key never reaches the page, the store, IndexedDB or a reply', async (t) => {
  const page = await launch(t);
  await page.evaluate(put, 'QUIET_TOKEN', VALUE);
  await relaunch(t, page);
  await page.evaluate(put, 'LATER_TOKEN', VALUE);
  assert.equal(await page.evaluate(() => typeof window.webkit), 'undefined');
  const seen = await page.evaluate(() => JSON.stringify(window.harness.seen));
  const found = await atVault(page, async () => ({
    raw: localStorage.getItem('crest-key'),
    store: localStorage.getItem('crest-store'),
    leaked: localStorage.getItem('crest-leaked'),
  }));
  const local = await page.evaluate(dump);
  const forms = [found.raw, Buffer.from(found.raw, 'hex').toString('base64')];
  for (const form of forms) {
    for (const place of [seen, found.store, local]) assert.equal(place.includes(form), false);
  }
  assert.equal(found.leaked, null);
  assert.ok(!Object.keys(JSON.parse(found.store)).some((name) => name.startsWith('dek:')));
  assert.ok(!local.includes('dek:'));
});

for (const [name, flags] of [
  ['an older Crest without keyEnsure', { offered: '1', old: '1' }],
  ['a Crest that refuses the frame', { offered: '1', refuse: '1' }],
  ['a browser without the handler', { offered: null }],
]) {
  test(`NEGATIVE ${name} keeps the vault in memory, as before`, async (t) => {
    const page = await launch(t, flags);
    const made = await page.evaluate(put, 'PLAIN_TOKEN', VALUE);
    assert.match(made.placeholder, /^fnox_proxy_/);
    assert.deepEqual(await atVault(page, store), {});
    const calls = await page.evaluate(() => localStorage.getItem('crest-calls') ?? '');
    assert.doesNotMatch(calls, /put|update|seal/);
    await relaunch(t, page);
    const looked = await page.evaluate(placeholder, 'PLAIN_TOKEN');
    assert.equal(looked.placeholder, undefined);
    assert.deepEqual(await atVault(page, store), {});
  });
}

test('NEGATIVE records made after a failed first read survive a later read that succeeds', async (t) => {
  const page = await launch(t);
  await page.evaluate(put, 'DURABLE', VALUE);
  const before = await atVault(page, store);
  await page.evaluate(quit);
  await page.evaluate(offer, { 'fail-once': 'list' });
  await reopen(t, page);
  const made = await page.evaluate(put, 'MEANWHILE', VALUE);
  assert.match(made.placeholder, /^fnox_proxy_/);
  await reopen(t, page);
  const kept = await page.evaluate(placeholder, 'MEANWHILE');
  assert.equal(kept.placeholder, made.placeholder);
  assert.deepEqual(await atVault(page, store), before);
});

test('NEGATIVE settings made after a failed first read survive a later read that succeeds', async (t) => {
  const page = await launch(t);
  await page.evaluate(put, 'DURABLE', VALUE);
  await atVault(page, quit);
  await page.evaluate(offer, { 'fail-once': 'list' });
  await reopen(t, page);
  await page.evaluate(() => window.harness.call('dismissBackupReminder'));
  await reopen(t, page);
  assert.equal((await page.evaluate(status)).backupReminder, 'dismissed');
  assert.match((await page.evaluate(placeholder, 'DURABLE')).placeholder, /^fnox_proxy_/);
  const entries = await atVault(page, store);
  assert.ok(Object.keys(entries).some((name) => name.startsWith('meta:backup:')));
  await relaunch(t, page);
  assert.equal((await page.evaluate(status)).backupReminder, 'dismissed');
});

test('NEGATIVE records in IndexedDB outlive a key Crest failed to make once', async (t) => {
  const page = await launch(t, { offered: null });
  const made = await page.evaluate(put, 'WAITING', VALUE);
  await atVault(page, offer, { offered: '1', 'fail-once': 'keyEnsure' });
  await reopen(t, page);
  assert.equal((await page.evaluate(placeholder, 'WAITING')).placeholder, made.placeholder);
  assert.deepEqual(await atVault(page, store), {});
  await reopen(t, page);
  assert.equal((await page.evaluate(placeholder, 'WAITING')).placeholder, made.placeholder);
  const names = Object.keys(await atVault(page, store));
  assert.ok(names.some((name) => name.includes('WAITING')));
  await relaunch(t, page);
  assert.equal((await page.evaluate(placeholder, 'WAITING')).placeholder, made.placeholder);
  assert.equal(await redacted(page, VALUE), made.placeholder);
});

test('NEGATIVE an answer to the key read that is no value leaves the store alone', async (t) => {
  const page = await launch(t);
  const made = await page.evaluate(put, 'MARKED', VALUE);
  const before = await atVault(page, store);
  await page.evaluate(quit);
  await page.evaluate(offer, { odd: 'key' });
  await reopen(t, page);
  assert.equal((await page.evaluate(placeholder, 'MARKED')).placeholder, undefined);
  assert.match((await page.evaluate(put, 'UNMARKED', VALUE)).placeholder, /^fnox_proxy_/);
  assert.deepEqual(await atVault(page, store), before);
  await page.evaluate(offer, { odd: null });
  await relaunch(t, page);
  assert.equal((await page.evaluate(placeholder, 'MARKED')).placeholder, made.placeholder);
});

test('NEGATIVE a record made while another tab moves the vault to Crest moves with it', async (t) => {
  const page = await launch(t, { offered: '1', 'fail-once': 'list' });
  const first = await page.evaluate(put, 'FIRST_TOKEN', 'first-value-kept-4711');
  const other = await page.tab();
  await atVault(other, offer, { hold: 'list', calls: null });
  const moving = reopen(t, other);
  const side = await page.tab();
  await atVault(side, () => true);
  await side.until(() => (localStorage.getItem('crest-calls') ?? '').includes('held'));
  const meanwhile = await page.evaluate(put, 'MEANWHILE_TOKEN', 'meanwhile-value-kept-0815');
  assert.match(meanwhile.placeholder, /^fnox_proxy_/);
  await side.evaluate(offer, { hold: null });
  await moving;
  assert.equal(await redacted(other, 'meanwhile-value-kept-0815'), meanwhile.placeholder);
  assert.equal(await redacted(other, 'first-value-kept-4711'), first.placeholder);
  await atVault(other, () => true);
  await relaunch(t, page);
  assert.equal(await redacted(page, 'meanwhile-value-kept-0815'), meanwhile.placeholder);
  assert.equal(await redacted(page, 'first-value-kept-4711'), first.placeholder);
});

test('a write Crest refused answers EAGAIN, holds for the run and lands with the next start', async (t) => {
  const page = await launch(t);
  await atVault(page, offer, { 'fail-once': 'update' });
  await reopen(t, page);
  const refused = await page.evaluate(put, 'RETRIED', VALUE);
  assert.equal(refused.error?.code, 'EAGAIN');
  assert.equal(refused.error?.message, UNSAVED);
  const held = await page.evaluate(placeholder, 'RETRIED');
  assert.match(held.placeholder, /^fnox_proxy_/);
  assert.ok(!Object.keys(await atVault(page, store)).some((name) => name.includes('RETRIED')));
  await reopen(t, page);
  assert.ok(Object.keys(await atVault(page, store)).some((name) => name.includes('RETRIED')));
  await relaunch(t, page);
  assert.equal((await page.evaluate(placeholder, 'RETRIED')).placeholder, held.placeholder);
});

test('NEGATIVE a protected vault in IndexedDB is never replaced by what the store holds', async (t) => {
  const page = await launch(t, { offered: null });
  const made = await page.evaluate(put, 'LOCKED', VALUE);
  await protect(page);
  const planted = { key: 'f'.repeat(32), 'meta:keys': 'AAAA' };
  await atVault(
    page,
    (entries) => {
      localStorage.setItem('crest-offered', '1');
      localStorage.setItem('crest-store', JSON.stringify(entries));
    },
    planted
  );
  await reopen(t, page);
  assert.equal((await page.evaluate(status)).lock, 'passphrase');
  assert.equal((await page.evaluate(placeholder, 'LOCKED')).placeholder, made.placeholder);
  assert.deepEqual(await atVault(page, store), planted);
});

test('the audit log, requests, sessions and the counts behind [exec] limits end with the run', async (t) => {
  const page = await launch(t);
  const made = await page.evaluate(put, 'COUNTED', VALUE);
  const { audit } = await page.evaluate(() => window.harness.call('audit'));
  assert.ok(audit.length > 0);
  const opened = await page.evaluate(() => window.harness.call('enter', { name: 'TYPED_LATER' }));
  assert.match(opened.request, /^req_/);
  const names = Object.keys(await atVault(page, store));
  assert.ok(!names.some((name) => /^meta:(sessions|announced|crest)/.test(name)));
  assert.ok(!names.some((name) => /audit|requests|intents/.test(name)));
  await relaunch(t, page);
  assert.equal((await page.evaluate(placeholder, 'COUNTED')).placeholder, made.placeholder);
  const after = await page.evaluate(() => window.harness.call('audit'));
  assert.deepEqual(after.audit, []);
  const cancelled = await page.evaluate(
    (request) => window.harness.call('cancel', { request }),
    opened.request
  );
  assert.equal(cancelled.error?.code, 'ENOENT');
});

test('the lock popup protects, locks and unlocks the vault through Crest', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1' });
  const made = await page.evaluate(put, 'GUARDED', VALUE);
  const manage = await protect(page);
  await press(manage, 'Lock now');
  await page.until(async () => (await window.harness.call('status')).status.locked === true);
  await manage.until(() => document.querySelector('main h1').textContent === 'Unlock the vault');
  await typeInto(manage, '#passphrase', PASS);
  await press(manage, 'Unlock');
  await page.until(async () => (await window.harness.call('status')).status.locked === false);
  await manage.until(() => document.body.textContent.includes('Protected with a passphrase.'));
  assert.equal(await atVault(page, opensUnderCrest, 'GUARDED'), null);
  await relaunch(t, page);
  const locked = await page.evaluate(status);
  assert.deepEqual([locked.lock, locked.locked], ['passphrase', true]);
  const unlock = await openPopup(cdp, page, 'auto', 'Unlock vault');
  await typeInto(unlock, '#passphrase', 'wrong passphrase');
  await press(unlock, 'Unlock');
  await unlock.until(
    () =>
      document.querySelector('.error').textContent === "That passphrase doesn't unlock this vault."
  );
  assert.equal((await page.evaluate(status)).locked, true);
  await typeInto(unlock, '#passphrase', PASS);
  await press(unlock, 'Unlock');
  await page.until(async () => (await window.harness.call('status')).status.locked === false);
  await page.until(() =>
    window.harness.buttonEvents.some((e) => e.event === 'popup' && e.state === 'done')
  );
  assert.equal((await page.evaluate(placeholder, 'GUARDED')).placeholder, made.placeholder);
  assert.equal(await redacted(page, VALUE), made.placeholder);
  await page.evaluate(sleep, 1000);
  assert.deepEqual(await atVault(page, mailbox), []);
  const held = await page.evaluate(
    () =>
      new Promise((resolve) => {
        const opening = indexedDB.open('popup:slicc-vault');
        opening.onsuccess = () => {
          const db = opening.result;
          const count = db.transaction('records').objectStore('records').count();
          count.onsuccess = () => resolve(count.result);
        };
      })
  );
  assert.equal(held, 0);
});

test('removing the protection in the popup goes back to the key Crest holds', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1' });
  const made = await page.evaluate(put, 'UNGUARDED', VALUE);
  const manage = await protect(page);
  await press(manage, 'Remove protection');
  await manage.until(() => document.querySelector('main h1').textContent === 'Remove protection?');
  await press(manage, 'Remove protection');
  await page.until(async () => (await window.harness.call('status')).status.lock === 'auto');
  assert.equal(await atVault(page, opensUnderCrest, 'UNGUARDED'), VALUE);
  await relaunch(t, page);
  const now = await page.evaluate(status);
  assert.deepEqual([now.lock, now.locked], ['auto', false]);
  assert.equal(await redacted(page, VALUE), made.placeholder);
});

test('removing a protection set while Crest could not be read lets a later start keep the vault', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1', fail: 'list' });
  const made = await page.evaluate(put, 'UNADOPTED', VALUE);
  const manage = await protect(page);
  await press(manage, 'Remove protection');
  await manage.until(() => document.querySelector('main h1').textContent === 'Remove protection?');
  await press(manage, 'Remove protection');
  await page.until(async () => (await window.harness.call('status')).status.lock === 'auto');
  assert.ok(!Object.keys(await manage.evaluate(store)).some((name) => name.includes('UNADOPTED')));
  await manage.evaluate(offer, { fail: null });
  await reopen(t, page);
  assert.ok(Object.keys(await atVault(page, store)).some((name) => name.includes('UNADOPTED')));
  await relaunch(t, page);
  const now = await page.evaluate(status);
  assert.deepEqual([now.lock, now.locked], ['auto', false]);
  assert.equal(await redacted(page, VALUE), made.placeholder);
});

test('the lock popup keeps its hand-off while it is used, and says at once when it sat too long', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1' });
  await page.evaluate(put, 'LINGERING', VALUE);
  const manage = await protect(page);
  const later = (minutes) => manage.evaluate(offer, { later: String(minutes * 60000) });
  await later(9);
  await press(manage, 'Lock now');
  await page.until(async () => (await window.harness.call('status')).status.locked === true);
  await manage.until(() => document.querySelector('main h1').textContent === 'Unlock the vault');
  await later(18);
  await typeInto(manage, '#passphrase', PASS);
  await press(manage, 'Unlock');
  await page.until(async () => (await window.harness.call('status')).status.locked === false);
  await manage.until(() => document.body.textContent.includes('Protected with a passphrase.'));
  await later(29);
  const asked = Date.now();
  await press(manage, 'Lock now');
  await manage.until(
    (text) => [...document.querySelectorAll('.error')].some((line) => line.textContent === text),
    EXPIRED
  );
  assert.ok(Date.now() - asked < 10000);
  assert.equal((await page.evaluate(status)).locked, false);
});

test('a reply Crest failed to write once still reaches the lock popup, and each order runs once', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1' });
  const made = await page.evaluate(put, 'ANSWERED', VALUE);
  const manage = await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  const refused = async (label, text) => {
    const before = await manage.evaluate(events);
    await manage.evaluate(offer, { 'fail-reply': 'once' });
    await press(manage, label);
    await manage.until(showing, text);
    await manage.evaluate(sleep, 1000);
    const { unreplied, replied, records } = since(before, await manage.evaluate(events));
    assert.deepEqual([unreplied, replied], [1, 1]);
    return records;
  };
  await press(manage, 'Protect with a passphrase');
  await typeInto(manage, '#passphrase', PASS);
  await typeInto(manage, '#confirm', PASS);
  assert.equal(await refused('Protect', 'Protected with a passphrase.'), 1);
  assert.equal((await page.evaluate(status)).lock, 'passphrase');
  assert.equal(await refused('Lock now', 'The vault is locked with a passphrase.'), 0);
  assert.equal((await page.evaluate(status)).locked, true);
  await typeInto(manage, '#passphrase', PASS);
  await press(manage, 'Unlock');
  await manage.until(() => document.body.textContent.includes('Protected with a passphrase.'));
  await press(manage, 'Remove protection');
  await manage.until(() => document.querySelector('main h1').textContent === 'Remove protection?');
  assert.equal(
    await refused('Remove protection', 'The vault unlocks by itself on this device.'),
    1
  );
  const now = await page.evaluate(status);
  assert.deepEqual([now.lock, now.locked], ['auto', false]);
  assert.equal(await redacted(page, VALUE), made.placeholder);
});

test('NEGATIVE a reply Crest keeps refusing is dropped once the lock popup stops waiting for it', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1' });
  await page.evaluate(put, 'UNHEARD', VALUE);
  const manage = await protect(page);
  const before = await manage.evaluate(events);
  await manage.evaluate(offer, { 'fail-reply': 'always' });
  await press(manage, 'Lock now');
  await page.until(async () => (await window.harness.call('status')).status.locked === true);
  await manage.until(() =>
    Object.keys(localStorage).some((name) => name.startsWith('crest-unreplied:'))
  );
  await manage.evaluate(offer, { later: '31000' });
  await manage.until(
    (text) => [...document.querySelectorAll('.error')].some((line) => line.textContent === text),
    UNANSWERED
  );
  await manage.evaluate(sleep, 1000);
  const dropped = await manage.evaluate(events);
  await manage.evaluate(sleep, 2000);
  assert.deepEqual(await manage.evaluate(events), dropped);
  assert.equal(since(before, dropped).replied, 0);
  await manage.evaluate(offer, { 'fail-reply': null });
  await press(manage, 'Lock now');
  await manage.until(showing, 'The vault is locked with a passphrase.');
  await manage.evaluate(sleep, 1000);
  assert.equal(since(dropped, await manage.evaluate(events)).replied, 1);
});

test('a passkey with PRF protects and unlocks the vault through Crest', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1' });
  const made = await page.evaluate(put, 'PASSKEYED', VALUE);
  const manage = await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  await manage.send('WebAuthn.enable', { enableUI: false });
  await manage.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      hasPrf: true,
      automaticPresenceSimulation: true,
    },
  });
  await press(manage, 'Protect with a passkey');
  await manage.until(() => document.body.textContent.includes('Protected with a passkey.'));
  await page.until(async () => (await window.harness.call('status')).status.lock === 'passkey');
  await press(manage, 'Lock now');
  await page.until(async () => (await window.harness.call('status')).status.locked === true);
  await press(manage, 'Unlock with passkey');
  await page.until(async () => (await window.harness.call('status')).status.locked === false);
  assert.equal(await redacted(page, VALUE), made.placeholder);
});

test('NEGATIVE a popup Crest gives no handler finds nothing to do', async (t) => {
  const page = await launch(t, { offered: '1', popup: null });
  await page.evaluate(() => window.harness.button({ intent: { kind: 'protect' } }));
  await page.until(() =>
    window.harness.buttonEvents.some((e) => e.event === 'label' && e.label === 'Vault lock')
  );
  await page.until(() => document.getElementById('button')?.width > 0);
  await click(page, '#button');
  const popup = await cdp.target(/\/popup\.html#[0-9a-f]{32}$/);
  await popup.until(() => document.querySelector('main h1')?.textContent === 'Nothing to do here');
  assert.ok(
    !(await page.evaluate(() => window.harness.buttonEvents)).some((e) => e.state === 'opened')
  );
  assert.equal((await atVault(page, mailbox)).length, 1);
});

test('NEGATIVE the lock button opens its window before it waits on Crest', async (t) => {
  const page = await launch(t, { offered: '1', popup: '1' });
  await atVault(page, () => localStorage.removeItem('crest-calls'));
  await reopen(t, page);
  await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  const calls = (await atVault(page, () => localStorage.getItem('crest-calls'))).trim().split(' ');
  const opened = calls.indexOf('window.open');
  assert.ok(opened >= 0);
  assert.ok(calls.slice(opened + 1).includes('update'));
  assert.ok(!calls.slice(calls.lastIndexOf('list') + 1, opened).includes('update'));
});

test('NEGATIVE a lock window Crest opens without a handle to it, and late, is not reported blocked', async (t) => {
  const page = await launch(t, {
    offered: '1',
    popup: '1',
    'null-open': '1',
    'slow-popup': '3500',
  });
  const manage = await openPopup(cdp, page, { kind: 'protect' }, 'Vault lock');
  await manage.until(() => document.querySelector('main h1').textContent === 'Vault lock');
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 4000)));
  const states = await page.evaluate(() =>
    window.harness.buttonEvents.filter((e) => e.event === 'popup').map((e) => e.state)
  );
  assert.ok(states.includes('opened'));
  assert.ok(!states.includes('blocked'));
});
