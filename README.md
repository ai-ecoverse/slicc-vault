# slicc-vault

slicc-vault keeps SLICC's secrets away from the model. It is a small static site on its own origin, `vault.sliccy.ai`, that holds the sealed secrets, OAuth tokens and model and MCP credentials of SLICC seven. Programs and the agent only ever see placeholders like `fnox_proxy_0123456789abcdef01234567`. The vault puts the real value in at the last moment, only where an attested policy allows it, and scrubs every value out of what comes back.

## Why a separate origin

seven's origin runs the agent worker, its tools and the kernel's programs. The vault lives on another origin, so its IndexedDB, its keys and its stored values are out of their reach. seven reaches the vault only through `postMessage` ports, and the vault decides what each port may do. A value crosses into seven's page only in transit, for one of a few narrow purposes. The vault has no network stack either. It fetches only its own `config.json` and `embedders.json`, and [slicc-bios](https://github.com/ai-ecoverse/slicc-bios#vault) sends every request the vault prepares.

What you can rely on:
- **No value ever reaches the model.** Only a few ops hand a value to the page, each for one narrow purpose ([The embedding API](#the-embedding-api-core-frame)).
- **Only root sets the rules.** They come from two root-owned files that the kernel attests ([Policy](#policy)). No program, agent or page op can write them.
- **A secret never goes to a model or MCP endpoint.** A model or MCP credential goes only to the URLs of its own provider or server ([Model and MCP endpoints](#model-and-mcp-endpoints)).
- **Programs' uses are audited.** Each value filled into a program's request, exec, TLS session or answered ask adds an audit entry, which never holds the value.
- **Values are encrypted at rest** under a non-extractable key. A passkey or passphrase lock is optional ([Storage and keys](#storage-and-keys)).

The design is `secrets-tokens-design.md` (revision 4) in slicc-agent-plan. The `§` numbers below refer to it.

## How it fits together

| who | what it does with the vault |
|---|---|
| [slicc-bios](https://github.com/ai-ecoverse/slicc-bios#vault) | embeds the core frame as a hidden iframe on a `page` port, relays the kernel's `/dev/sealed` requests, forwards program requests through its exits, and sends the vault's refresh requests |
| [slicc-spectrum](https://github.com/ai-ecoverse/slicc-spectrum#slicc-secrets) | shows Settings › Secrets, the lock button ([`<slicc-vault-button>`](https://github.com/ai-ecoverse/slicc-spectrum#slicc-vault-button)) and the value frame of an ask ([`<slicc-vault-value>`](https://github.com/ai-ecoverse/slicc-spectrum#slicc-vault-value)) |
| [slicc-agent](https://github.com/ai-ecoverse/slicc-agent#credentials) | gets an `agent` port. It redacts tool output and has its model and MCP requests prepared there |
| [slicc-kernel](https://github.com/ai-ecoverse/slicc-kernel) | attests the policy files, serves `/dev/sealed`, and redeems `fnox exec` tickets and TLS session secrets |
| [fnox](https://github.com/ai-ecoverse/fnox) | the secret manager programs use: `fnox exec` and the proxy rules of `/etc/fnox/config.toml` |
| [slicc-jerk](https://github.com/ai-ecoverse/slicc-jerk) | signs in to services and keeps the tokens here through `/dev/sealed` ([Kernel OAuth refresh](#kernel-oauth-refresh)) |
| [slicc-scrub](https://github.com/ai-ecoverse/slicc-scrub) | the scrubber that replaces values in output |

## Using it

Load `https://vault.sliccy.ai/` in an iframe and, after `load`, hand it a port:

```js
const { port1: port, port2 } = new MessageChannel();
iframe.contentWindow.postMessage({ type: 'slicc-vault', v: 1, op: 'hello', role: 'page', sudoGid }, 'https://vault.sliccy.ai', [port2]);
port.onmessage = ({ data }) => console.log(data);
port.postMessage({ v: 1, id: 1, op: 'put', name: 'GITHUB_TOKEN', value: token });
```

The reply is `{ v: 1, id: 1, op: 'put', name: 'GITHUB_TOKEN', placeholder: 'fnox_proxy_…', state: 'inert' }`. The secret becomes `active` once `/etc/fnox/config.toml` names the placeholder in a rule. From then on a program that sends `Authorization: Bearer fnox_proxy_…` to that host gets the real token filled in, and the response comes back scrubbed. Only origins in the vault's embedder list get any answer.

The TypeScript types are on npm:

```sh
npm install @ai-ecoverse/slicc-vault
```

The package exports only types ([Types for bios and spectrum](#types-for-bios-and-spectrum)). It also ships the built site as `dist/site` and its headers as `dist/headers.json`, for a host that serves the vault itself.

## Develop

```sh
npm install
npm run build      # dist/site, dist/headers.json and dist/types
npm run lint
npm test           # Chromium integration tests
npm start          # vault on http://vault.sliccy.localhost:8790, a test embedder on seven.sliccy.localhost
```

- **Integration tests** (`test/integration/`) run the built vault on a local server that sends the production headers, at `http://vault.sliccy.localhost:<port>`, with test embedders on `seven.`, `preview.` and `evil.sliccy.localhost`. Chromium treats `*.sliccy.localhost` as one site and a secure context, so the embedded frame gets the same first-party storage it gets under `sliccy.ai`. They use [slicc-shared-web's CDP harness](https://github.com/ai-ecoverse/slicc-shared-web#integration-test-harness), plus a second CDP session for popups and the virtual WebAuthn authenticator. They collect no browser coverage (nothing reads it, and with `coverage: []` the harness attaches nothing); `SLICC_COVERAGE=1 npm test` turns it on locally.
- `kernel.test.mjs` runs exec tickets end to end against the real kernel (`@ai-ecoverse/slicc-kernel/node` with wasm-bash and wasm-coreutils, test dependencies only). Its `/dev/sealed` hook relays to the built vault, so `materialize`, the spawn with `SLICC_SEALED_TICKET`, the kernel's `materializeConsume`, the value swap and S2's scrubbing of the child's output all run as in seven, and with users `off` nothing is revealed.
- **Unit tests** stay in the gitignored `test/unit/` (`npm run test:unit`). The pre-commit hook requires them to cover every changed line of `src/`, a gate separate from browser coverage.
- The Biome, TypeScript, lefthook and Renovate configuration comes from [slicc-shared-web](https://github.com/ai-ecoverse/slicc-shared-web). There are no comments in any file.
- Releases and deploys: [Release and deploy](#release-and-deploy).

## Where to go next

- How seven wires the vault into the page: [slicc-bios › Vault](https://github.com/ai-ecoverse/slicc-bios#vault).
- The Settings UI: [slicc-spectrum › `<slicc-secrets>`](https://github.com/ai-ecoverse/slicc-spectrum#slicc-secrets).
- How the agent uses credentials: [slicc-agent › Credentials](https://github.com/ai-ecoverse/slicc-agent#credentials).
- Attestation of the policy files: [slicc-kernel › `kernel.attest(path)`](https://github.com/ai-ecoverse/slicc-kernel#kernelattestpath-and-kernelwatchpaths-onchange).
- The CI pipeline: [slicc-shared-web › Pipeline](https://github.com/ai-ecoverse/slicc-shared-web#pipeline).

---

## Reference

This part is the exact contract of what is built. A name in parentheses, such as (Policy), points to a section of it.

**No network stack.** The vault fetches nothing but its own `config.json` and `embedders.json`. bios sends every request the vault prepares.

### Documents and hosting

`npm run build` writes a flat static tree to `dist/site/`:

| file | what it is |
|---|---|
| `index.html`, `frame.js` | the core frame. bios embeds it as a hidden iframe and talks to it over a `MessagePort` |
| `button.html`, `button.js` | the lock button. A popup opens only from a click inside a vault document, so bios and spectrum embed this wherever the lock is offered |
| `value.html`, `value.js` | the value frame. spectrum shows it inside an `ask`'s dialog: the user types a value or allows a reveal there, never in seven's page |
| `popup.html`, `popup.js` | the vault window, a top-level `vault.sliccy.ai` document, used only for the passkey or passphrase lock |
| `vault.css`, `fonts/` | Spectrum 2 from the CSS-only `@spectrum-css` packages, and Adobe Clean |
| `config.json` | `{ version, embedders }`. `embedders` is `vault.sliccy.ai`'s fallback list, `["https://seven.sliccy.ai"]` |

**Bundles** hold this repo's code, `@ai-ecoverse/slicc-scrub` and `@ai-ecoverse/jerk-oauth` (exact-pinned, for token refresh). jerk-oauth's wasm is inlined into a separate chunk under `chunks/` (about 970 KB) that loads only on the first refresh or MCP `grant`. The only third-party code is for KeePass imports: `kdbxweb` (with `@xmldom/xmldom` and `fflate`) and `hash-wasm`'s argon2, exact-pinned and bundled into another chunk under `chunks/` that the core frame loads only when a KeePass import starts. All wasm is inlined, never fetched.

**Headers.** The sliccy-ai Worker serves the tree from the network on every load, never from OPFS, with:
- `Content-Security-Policy`: `default-src 'none'`; `script-src 'self' 'wasm-unsafe-eval'`; `style-src 'self'`; `img-src 'self' data:`; `font-src 'self'`; `connect-src 'self' https: http://localhost:* http://127.0.0.1:*`; `worker-src 'self'`; `manifest-src 'self'`; `base-uri 'none'`; `form-action 'none'`; and `frame-ancestors` set to the embedder sources, space-separated (an empty list is `'none'`). On `vault.sliccy.ai` those are `https://seven.sliccy.ai` and `https://www.sliccy.ai`;
- `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: same-site`, `Cross-Origin-Opener-Policy: same-origin`;
- `Origin-Agent-Cluster: ?1`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-cache` with an ETag on each stored object, and `Cache-Control: no-store` on the HTML documents (`/`, `index.html`, `button.html`, `value.html`, `popup.html`), `config.json` and `embedders.json`;
- content types `application/wasm`, `font/woff2`, `text/javascript; charset=utf-8`, `text/css; charset=utf-8`, `application/json` and `text/html; charset=utf-8` for `.wasm`, `.woff2`, `.js`, `.css`, `.json` and `.html`, `application/json` for a linked source map (`.map`), and `text/plain; charset=utf-8` for linked legal text (`.txt`, including `.LEGAL.txt`).

The Worker also sends `Strict-Transport-Security: max-age=31536000`, the stored object's `ETag` (not on `/embedders.json`) and `x-sliccy-ai-version`. The local server doesn't. Cloudflare adds its own edge headers. The bullets above are the vault contract.

**The package** ships the tree as `dist/site` and the header table as `dist/headers.json`. `exports` stays types-only (`dist/types/contract.d.ts`): a consumer serves the files in `dist/site` from the installed package and answers `GET /embedders.json` itself, since that file isn't in the tree. `scripts/headers.mjs` writes `dist/headers.json` at build, and `test/integration/serve.mjs` reads the same module, so the package and the tests share one table. Each path class (`documents`, `scripts`, `css`, `maps`, `text`, `fonts`, `wasm`, `config.json`, `embedders.json`) records the CSP (with the `frame-ancestors` shape above), COOP, COEP, CORP, `cache-control`, `x-content-type-options`, `referrer-policy`, `origin-agent-cluster` and the content type. Its `embedders` object is the `/embedders.json` body, `{ "embedders": [...] }`; its `config` object is the `config.json` shape, `{ version, embedders }`; `productionOnly` holds the Worker-only headers above.

**Embedders.** `GET /embedders.json`, answered by the Worker, returns `{ "embedders": [...] }`, the same sources as `frame-ancestors` (on `vault.sliccy.ai`, the same two origins). A source is `http://` or `https://` plus a host, optionally `:port` or `:*`, matched exactly. The vault reads it at start and accepts only those origins. When it's missing or malformed, only `vault.sliccy.ai` falls back to `config.json`; every other host (`vault-preview.sliccy.ai`, branch previews, local) gets no embedders, so it fails closed.

**Back/forward cache.** Every vault document reads `config.json` and `embedders.json` at start, and a `no-store` document that fetched a `no-store` response is never restored. `index.html`, `button.html` and `value.html` also add an `unload` listener, which keeps the embedder's page out of the cache in a browser that still honours it (Chrome 158 doesn't). All four documents reload on a `pageshow` with `persisted`. `bfcache.test.mjs` proves `index.html` is never restored and a vault frame is never shown from the cache.

**Capture handle.** A vault document that is the top-level document (`popup.html`, or `index.html`, `button.html` or `value.html` opened as a tab) calls `navigator.mediaDevices.setCaptureHandleConfig({ handle: 'slicc-vault', exposeOrigin: true, permittedOrigins })` at start, so seven sees the handle and refuses to capture a vault tab. `permittedOrigins` is the embedders it loaded that are valid exact origins, serialized (a `:*` or invalid source is left out; none gives an empty list, never `'*'`). A framed document, or a browser without the API, sets none.

**Hosts.** `main` is served at `vault.sliccy.ai`, every other branch at `vault-<label>.sliccy.ai` (Release and deploy). seven embeds only `vault.sliccy.ai`.

### Storage and keys

Everything lives in the vault origin's IndexedDB, database `slicc-vault`, version 1:

| store | key | holds |
|---|---|---|
| `meta` | `"keys"` | the key state below |
| `records` | `[ns, kind, name]`, unique index on `placeholder` | records |
| `requests` | `id` | requests that wait for a human |
| `audit` | `seq` (auto-increment) | the audit log, per namespace |
| `intents` | `nonce` | hand-offs from a button to the popup, valid for 10 minutes |

**The data key** is one AES-GCM 256 key. Each record's value is encrypted under it with a fresh 12-byte IV and the additional data `slicc-vault/1 NUL ns NUL kind NUL name`, so a ciphertext can't move to another record.

**The key state** is one of:
- `auto` (the default): the data key is stored as a **non-extractable** `CryptoKey`. Every vault document loads it at start, so there's never a prompt.
- `passkey`: the data key is stored only wrapped (AES-GCM) under a key-encryption key from **WebAuthn PRF**. The RP id is the vault's host, the PRF input a random 32-byte salt, and the KEK is HKDF-SHA-256 over the PRF output with that salt and the info `slicc-vault/kek/1`.
- `passphrase`: the same, with the KEK from PBKDF2-SHA-256, 600,000 iterations, over a random 16-byte salt.

**Locking:**
- While protected, a document starts locked and asks the other open vault documents (over the origin's `BroadcastChannel` `slicc-vault`) for the unwrapped key. Unlocking in the popup unwraps the key as non-extractable and hands it to every open vault document the same way.
- `Lock now` drops the key from every document, and so does closing every vault document.
- **Protecting** makes a new data key, re-encrypts every record under it and stores it wrapped, in one transaction; if a record changed meanwhile it fails with `EAGAIN` and changes nothing. **Removing protection** stores the current key as non-extractable again.
- Every data key has an id, stored with it. A seal checks that id in the transaction that writes the record, so a value encrypted under a key replaced meanwhile is refused with `EAGAIN`, never stored unreadable.
- While locked, `seal` answers `EACCES` with a message starting `vault is locked`. Ops that need no value (`placeholder`, `list`, `status`, ...) still work.

### Records

```
{ ns, kind: "secret" | "grant" | "model" | "mcp", name, placeholder, sealed: { iv, data },
  source, createdAt, updatedAt, usedAt?, expiresAt?, refresh?, oauth?, provider?, server?, settings?, url?, sealedBy?, removedAt?, removedWith?, lease? }
```

- **`ns`** is the embedder's origin (Namespaces).
- **`name`** matches `^[A-Za-z_][A-Za-z0-9_]*$`, at most 128 characters.
- **A value** is at least 8 bytes of UTF-8, without CR, LF or NUL, and holds no placeholder. A shorter one is `EINVAL` "values shorter than 8 bytes can't be protected from the model", since the scrubber couldn't tell it from ordinary output.
- **Size cap:** a namespace's values, of every kind and state (those a rotation replaced, and removed ones until purged), total at most 128 KiB of UTF-8. A seal, `put`, import, sign-in or token refresh that would pass it is `EINVAL` "the values of this vault may total at most 128 KiB, removed ones until they are purged", checked in the writing transaction, and changes nothing (Scrub state).
- **`placeholder`** is `fnox_proxy_` plus 24 lower-case hex characters from `crypto.getRandomValues`, unique across the whole vault and stable for the record's life. All placeholders have the same length, so none contains another.
- **Bindings:** `provider` (a `model` record's pi-ai provider id, required, `^[a-z0-9][a-z0-9._-]{0,63}$`), `server` (an `mcp` record's MCP server name, optional) and `settings` (non-secret `NAME = text` pairs for a `model` or `mcp` record, at most 16, each at most 256 characters, e.g. `AWS_REGION`) bind a record to what may use it. A reseal without them keeps the stored ones; one with them rebinds. A new `model` record without a provider is `EINVAL` "a model record needs its provider". In `list`, a grant shows the `server` or `provider` of the live tokens of its `source` that name it as their `refresh` when they all agree (none when they don't, whatever the grant stored), for display and lookup only; nothing is copied onto the grant.
- **`source`** is `settings` (entered in spectrum), `process`, `jerk:<provider>@<device>`, `oauth:<provider>` or `import:<kind>`.
- **`lease`** (`{ id, node }`, J1 leases only) is in Tokens and refresh.
- **`state`** is computed, never stored: `removed` when `removedAt` is set, `active` when the accepted policy has a rule for the record (Policy), otherwise `inert`.
- **Removing** sets `removedAt`. A removed record keeps its placeholder, can be restored with `restore`, and is deleted for good 30 days later. Sealing a removed name brings it back with a new value and the same placeholder.
- **A token's grant** follows it. Removing a token also removes the grant its `refresh` names, in the same transaction, when the grant has the token's own `source` and no other live token of that source names it; the vault records the token as the grant's `removedWith` (`<kind>\u0000<name>`). Restoring the token restores that grant only when this token's removal took it and it's still within the 30 days, and clears `removedWith`. The one `remove` or `restore` audit entry names it as `grant`.
- Removing a removed record, or restoring a live one, succeeds and changes nothing: its 30 days don't restart and nothing is audited.
- **Times** are epoch milliseconds everywhere.

### Backup reminder

`status.exportedAt` is the time of the namespace's last successful `export`, or `null`. `status.backupReminder` is `due` once the namespace holds a `secret` record and has never exported, `dismissed` after `dismissBackupReminder`, and `null` otherwise.

### Policy

The rules come only from two root-owned kernel files. bios reads them with the kernel's page-only `kernel.attest(path)` (KS-7) at boot and whenever either file changes, and passes the results through unchanged:

```js
port.postMessage({ v: 1, id, op: 'policy', files: [await kernel.attest('/etc/fnox/config.toml'), await kernel.attest('/etc/slicc/secrets-policy.toml')] });
```

**An attestation** is exactly `{ path, bytes, uid, gid, mode, ino, mtimeMs, sha256, users, onRootFs, parents }`, nothing more or less:

| field | format |
|---|---|
| `path` | the canonical absolute path the kernel read (it refuses symlinks and mount points) |
| `bytes` | the file's bytes, a `Uint8Array`, read in the same step as the stats |
| `uid`, `gid`, `mode` | integers; `mode` includes the type bits (`0o100644`) |
| `ino`, `mtimeMs` | numbers |
| `sha256` | 64 lower-case hex characters |
| `users` | the kernel's users mode: `off`, `report` or `enforce` |
| `onRootFs` | true only on the root file system, under no mount |
| `parents` | every directory from `/` down to the file's, each exactly `{ path, uid, gid, mode }` |

The vault trusts a file only when:
- `path` is `/etc/fnox/config.toml` or `/etc/slicc/secrets-policy.toml`, and the object has exactly the fields above in those formats;
- the SHA-256 the vault computes over `bytes` equals `sha256` (the field alone is never trusted);
- `uid` is 0, and `mode` is a regular file with `mode & 0o022` of 0;
- `parents` lists exactly the directories above `path`, in order from `/`, each with uid 0, a directory type and `mode & 0o022` of 0;
- `onRootFs` is true, and `users` is `enforce`;
- `bytes` is UTF-8 and parses.

Otherwise the vault keeps the policy it last accepted for that file, so the rules it would have changed stay as they were (new ones stay inert), and warns, e.g. `rules not trusted: /etc/fnox/config.toml: kernel users must be enforce`. The reply is `{ accepted, files: [{ path, sha256, accepted, warnings, absent?, paused? }], rules: [{ secret, domain, header, methods, paths, protocol?, position?, port? }], warnings }`, with `rules` the rules now in effect. `status.policy` repeats `files` from the last `policy` call, so Settings can show why rules aren't trusted.

**A missing file** is attested as exactly `{ path, absent: true, users, onRootFs, parents }`, with no other field. The vault trusts it only when `path` is one of the two files, `absent` is exactly `true`, `onRootFs` is true, `users` is `enforce`, and `parents` lists exactly the directories above `path` by the rules above (a list that stops above a missing directory isn't trusted). Anything else with `absent` is untrusted: the last accepted policy, or a pause, stays as it was.

**A pause.** A trusted missing file clears that file's accepted policy and pauses it. While either file is paused, `forward` of a secret, `materialize`, `materializeConsume`, `sessionMaterialize`, `sessionAnchors` and the `test` verdict refuse with `policy file missing: paused` (`EACCES`, or a `403` from `forward`) and `cause: 'policy-paused'`, so deleting `secrets-policy.toml` never falls back to permissive defaults. `forward` of an `mcp` record uses no rule and goes on. The pause is stored with the accepted policy and ends when a trusted attestation of that file with `bytes` arrives. Until then, every `policy` reply's `files` and `status.policy` show the file with `absent: true` and `paused: true`, whether or not the call named it.

**The KS-7 conformance fixtures** are `test/integration/fixtures/attest/*.json`: `{ description, trusted, reason?, attestation }`, with `bytes` as base64, written by `make.mjs` next to them. `good-*` must be trusted, and every `bad-*` refused with a warning containing `reason`. The vault's tests run them through the `policy` op; the kernel's tests can check that `kernel.attest` produces the good shape.

**`/etc/fnox/config.toml`**, the injection policy, read the way fnox reads it:
- `[secrets]`: entries whose `provider` (or the file's `default_provider`) is `seven`, and whose `value` is a placeholder.
- **A dropped entry:** a seven entry without a placeholder `value` is dropped with a warning ("NAME: its value isn't a vault placeholder"), with every rule naming it. The accepted policy keeps why, by name: `no-value`, `not-a-placeholder`, `no-entry` (a rule names a secret with no `[secrets]` entry) or `wrong-placeholder` (the entry's placeholder isn't its record's own). Such a `secret` record is `inert` and shows the reason as `configEntry` in `/dev/sealed` `list` and `status`. A `forward`, `test` or `sessionMaterialize` refused for want of a rule then says "NAME's [secrets] entry in /etc/fnox/config.toml needs value = "PLACEHOLDER"" with `cause: 'config-entry'`, PLACEHOLDER being the record's own, never a value. This is read from the accepted policy and changes no rule, warning or audit `changes`. A policy accepted before 1.27.0 gains `no-value`, `not-a-placeholder` and `no-entry` only once its file changes.
- `[[proxy.rules]]`: `secret` (a seven entry of `[secrets]`), `domain` (one exact host, lower-cased), `header` (lower-cased, default `authorization`), `methods` (upper-cased; empty means any) and `paths` (each starting with `/`; empty means any). A rule that breaks any of this is dropped with a warning; the rest of the file still counts. Rules are numbered from 1 in file order, dropped ones included; a `session` audit entry names its rule by that number.
- **Session rules** (§3.19) add `protocol` and `port` (an integer from 1 to 65535). Only `sessionMaterialize` uses them, never `forward`; a rule without `protocol` is used only by `forward`.
  - `protocol = "http1"`: `header`, `methods` and `paths` as above; the position is the header. A `position` is a warning.
  - `protocol = "smtp"` with `position = "auth-plain"` or `"auth-login"`, or `protocol = "pg"` with `position = "password-cleartext"` or `"scram-sha-256"` (each only where a rule names it): no `header`, `methods` or `paths` (a warning otherwise); `header` reads `''`.
  - **Trust anchors** (§3.19.6), on any session rule: `anchors` (base64 DER certificates, each starting with a SEQUENCE and at most 8 KB), `pins` (base64 SHA-256 of a public key, 32 bytes) and `roots` (a boolean), at most 8 anchors and 8 pins. A rule with anchors or pins accepts only sessions the kernel verified against them, never the public roots, unless it says `roots = true`. A rule without them accepts the public roots, and `roots = false` there is a warning. The vault checks only their format; the kernel checks that an anchor is a CA (CA:true and keyCertSign) and the chain. Like every rule, they come only from the attested root-owned file, so only an approved `sudo` write sets them.
  - `port`, `position`, `anchors`, `pins` or `roots` without `protocol`, another `protocol`, or a missing or wrong `port`, `position`, `anchors`, `pins` or `roots` is a warning, and the rule is dropped.
- A `secret` record is `active` when the file's `[secrets]` entry of its name holds the record's own placeholder and at least one rule names it. A placeholder from another vault or an old record activates nothing.
- Nothing else in the file counts: no imports, profiles or other providers.

**`/etc/slicc/secrets-policy.toml`**, read by the vault only:

```toml
[exec]
NPM_TOKEN = true
GITHUB_TOKEN = { argv = [["/usr/bin/gh", "release", "upload"]] }
OPENAI_API_KEY = { shell = true }

[exits]
NPM_TOKEN = ["page", "device:7d1e4b0a9c2f5e83"]

[limits]
materialize_per_minute = 10
materialize_per_day = 200
shell_per_day = 5000

[reveal]
agent = false
```

- `[exec]`: `false` is off, `true` is `exec: 'any'`, exactly `{ argv = [[…]] }` is `'argv'` (each prefix an absolute program path), and exactly `{ shell = true }` is `'shell'`. Anything else, a table with other or extra keys included, is a warning, and `exec` stays `false` (Exec).
- `[exits]` is **optional**: a secret without a line may use every exit; a line restricts it to the exits listed (`page`, `proxy`, `tailscale`, `device:<id>`). `<id>` is the device's `DeviceId`, the stable id of its link certificate (a tray's 64 hex characters, or `local:…` for a CLI linked on the same computer), never its display name: one or more of `A-Z`, `a-z`, `0-9`, `.`, `_`, `:` and `-`. An entry is compared exactly with the `exit` bios sends. Unknown names are dropped from the line with a warning, which leaves it narrower, never wider.
- `[limits]` overrides the defaults above with positive integers.
- `[reveal]` has one key, `agent` (default `true`): `false` refuses every `ask` with `reveal` from the agent (Asks). Any other key, and a non-boolean `agent` (which keeps `true`), is a warning. A change is audited as `{ kind: 'reveal', field: 'agent', from, to }`.

**Storage and audit.** Accepted policy is kept per namespace in IndexedDB and loaded when an embedder says hello. Each `policy` call reads, merges and writes it in one transaction, so two pages can't undo each other's update. Each file is audited once per SHA-256 and verdict (the vault remembers the last 64 per file) as a `policy` entry with `accepted`, any `warning`, and its `changes` against the previously accepted file: rules `added` or `removed`, `exec` modes, `exits` lines and `limits`. A pause and its end are always audited; the entry that starts one has `absent: true` and `sha256: null`. Any change to the accepted policy, or a new audit entry, pushes `changed` with `secrets`, `exits` and `audit`, and the namespace's other vault documents reload the policy.

### Scrub state

`scrub { needed, version, ready }` tells bios and the agent whether output must pass the vault's scrubber before it reaches the model. It's per namespace:
- `needed` is false only when the namespace holds no plaintext at all: no record of any kind or state, removed ones included until purged.
- `version` counts every change to the namespace's set of values: each seal, rotation, removal, restore and purge.
- `ready` is false only when values exist, the vault is locked, and this frame has no compiled scrubber for the namespace (a reload with the lock on, before unlock). The scrubber ([slicc-scrub](https://github.com/ai-ecoverse/slicc-scrub), over every value of the namespace, of every kind and state) is compiled whenever the frame holds the key and the values changed, and kept in memory for the frame's life, so locking stops value use but never scrubbing.
- **The cap:** a scrub is compiled over at most 128 KiB of UTF-8 values: the namespace's values, those a rotation replaced included, plus in a widened scrub the values a response or stream keeps. The scrubber takes about 4 MB of memory per KiB of values, and a response or stream holds two (four while it widens), so the vault never compiles more, and refuses a write that would pass it (Records).
- **Failing closed:** for a namespace past the cap, or whose scrub fails to compile, `ready` is false; `redactStream` and `forward` answer `EAGAIN` (The agent's ops, Forward); `redact`, `model` and `mcp` answer `EINVAL` "the vault could not handle this request"; and an agent error whose message it would scrub keeps its code with the message "the vault can't scrub this answer: its values are over its size limit". The page still gets its `welcome`, pushes and `status`, and `list` answers as when locked with no scrubber (names and states, without provider, server, URL, settings or endpoint payloads), so the owner can remove values until they are purged.

It's in `status`, in `placeholders` replies and in every `placeholders` push. After `put`, `seal` and the kernel OAuth mutations, the push with the new pair goes out **before** the reply.

### Namespaces

Every record, request, audit entry and scrub version belongs to the origin that embeds the vault. The core frame takes it from the hello's `event.origin`; the button and the value frame from `location.ancestorOrigins[0]` (or the first message's origin when the browser hides ancestors). So a branch preview of bios gets its own empty vault and never sees seven's records. The popup shows the namespace of the button that opened it. The lock is one per vault.

### The embedding API (core frame)

The embedder (bios) loads `https://vault.sliccy.ai/` in an iframe and, after `load`, posts a hello carrying a port:

```js
iframe.contentWindow.postMessage({ type: 'slicc-vault', v: 1, op: 'hello', role: 'page', sudoGid }, 'https://vault.sliccy.ai', [port2]);
```

- The frame answers only a message from its own parent window, from an allowed origin, matching `location.ancestorOrigins[0]` when the browser exposes it. Anything else gets no answer at all.
- On `port2` it answers `{ v: 1, op: 'welcome', role, status }`, or `{ v: 1, op: 'refused', error }` for another protocol version or an unknown role.
- Everything after that goes over the port, with the namespace and role fixed by the hello. Requests are `{ v: 1, id, op, ...fields }`; replies are `{ v: 1, id, op, ...fields }` or `{ v: 1, id, error: { code, message, cause? } }`. Each port is answered in order (FIFO), except a `sealed` `ask` that waits for a human: the port goes on with later ops, and the ask is answered when it ends (`/dev/sealed`, the vault side).
- **Roles:** `page` (the default) is bios and spectrum; bios may hand spectrum a page port of its own, or relay, with the same messages. `agent` is the port bios hands the agent worker. It may use only `redact`, `redactStream`, `push`, `idle`, `end`, `drop`, `endpoints`, `model`, `mcp`, `records`, `grant` and `refresh` (anything else is `EACCES`), and gets no events (The agent's ops).
- **Values:** only these put a value into the page: `forward` (inside the head it returns, where an accepted rule allows it), `materializeConsume` (for an `[exec]` grant), `sessionMaterialize` (for a session rule, to the kernel's TLS writer, §3.19), `egress` (a refresh request) and a `sealed` `ask` with `reveal` (the reply to the program, after the user typed the value or allowed it in the value frame, in transit to the kernel only). On the agent port only `model` and `mcp` do: their prepared request carries the provider's or server's credential in its headers or URL, only for that provider's or server's own URLs, for the agent worker's transport to send at once. It must never be logged, stored, retried from storage or shown. No other op, event or reply carries a value, and no value ever reaches the model. The other way, a value comes from the page only with `put`, `seal` and a relayed `sealed` `oauthGrant`; `enter` has the user type it in the value frame, so the page never holds it.

**Capabilities.** `status.capabilities` is `{ forward: 1, leases: 1, kernelOAuth: 1, streamWiden: 1, mcpScrub: 2, mcpClassify: 1 }`, in every `status` (the welcome's, the `status` reply and the `status` event):
- `forward: 1`: every credentialed `forward` needs a manual exit, an MCP one a complete scrubbed body, its response is scrubbed, and a trusted missing policy file revokes. Without it, bios must not forward.
- `leases: 1`: `seal` keeps a J1 lease's `lease` and `forgetLease` purges it (Tokens and refresh). Without it, bios must not send `lease`.
- `kernelOAuth: 1`: this vault supports Kernel OAuth refresh. The end-to-end device probe also requires bios's outer assertion (Kernel OAuth refresh).
- `streamWiden: 1`: an agent stream's scrub is widened when the vault's values change, rather than the stream ended (The agent's ops). Without it, the agent's next `push`, `idle` or `end` after a change answers `EAGAIN`.
- `mcpScrub: 2`: `forward` classifies a request of an `enforce` owner that carries no placeholder, answering `unmatched` or with a `scope`, scrubs one to a registered MCP server without filling anything in, and gives every outcome after a registered match `scope: 'registered'` (Forward). bios requires 2: `mcpScrub: 1` (1.31.0) is the earlier contract, whose errors carry no scope, and bios must not use it. Without it, bios has no nonmatch for such a request.
- `mcpClassify: 1`: the page op `classify` answers that classification from the destination alone (Forward, Classifying first). It is separate from `mcpScrub` and never implied by it; a vault without it has no `classify`.

| op (page role) | fields | reply |
|---|---|---|
| `sealed` | `req` (the `/dev/sealed` request object, or its JSON text), `stamp` (the kernel's `{ pid, ppid, uid, gid, tag, users, groups?, user? }`), `kernelOAuth?: 1` (bios's transport assertion, Kernel OAuth refresh) | `{ reply }`, the §3.7 reply (`/dev/sealed`, the vault side) |
| `status` | — | `{ status: { version, protocol, capabilities, origin, locked, lock, scrub, waiting, exportedAt, backupReminder, policy } }` |
| `placeholders` | — | `{ placeholders, scrub }`: every placeholder of a record that isn't removed, active and inert, sorted |
| `list` | — | `{ list: { secrets, mcp, refused, audit, auditMore, exits } }` for Settings › Secrets. `mcp` is `[{ name, server, state }]`, sorted by name: the `mcp` records bound to a server that can be used now, not removed and `ready` or `refreshing` (expired with a refresh source). Left out: an expired one with no refresh source or a dead grant, a bridge token (source `process`), one with no `server`, one whose `mcp:<server>` is longer than a request's 128-character `provider`, one whose name or server holds a value, and every record while the vault is locked before its first unlock |
| `audit` | `before?` (a `seq`), `limit?` (1–1000, default 100) | `{ audit, more, next? }`, newest first; pass `next` as `before` for the next page |
| `put` | `name`, `value`, `kind?` (`secret`, the default, `model` or `mcp`), `provider?`, `server?`, `settings?`, `request?` | `{ name, placeholder, state }`. A value typed in Settings (Settings › Accounts puts model keys as `kind: 'model'` with their `provider`), source `settings`. On an existing name it's a rotation that keeps the placeholder, except over a `process` record that isn't a `secret`, which gets a new one (`/dev/sealed` `seal`). Without `value`, for an existing `model` or `mcp` record, it updates only `provider`, `server` or `settings` (a new Cloudflare account id, say), keeping value and placeholder (`ENOENT` without such a live record), audited as `seal` with `rebound: true`; a new `server` clears a first-use pin, and a new `provider` drops the record's custom base URLs. With `request`, it answers that value request, which must still be pending and ask for `name`, and the record must be a `secret` (else `EINVAL`, nothing stored), so its `/dev/sealed` `status` becomes `done` |
| `seal` | `name`, `value`, `source`, `kind?` (default `secret`), `expiresAt?`, `refresh?`, `oauth?`, `provider?`, `server?`, `settings?`, `request?`, `jerk?`, `lease?` | `{ name, placeholder, state }`. bios's, for J1 leases and sign-in tokens (Tokens and refresh). An `mcp` record with source `process` is `EINVAL`: only a program seals a bridge token, with its URL (Model and MCP endpoints) |
| `answer` | `request`, `state` (`progress` or `done`), `progress?` (≤ 200), `exit?`, `user?`, `scopes?`, `message?` (≤ 500), `rows?`, `placeholder?` | `{ state }`. Answers a `jerk` or `unseal` request, or a sign-in that failed (for `oauth` and `jerk-seal`, `done` needs a nonzero `exit`, since only `seal` completes them). Fields merge into the request, and `status` returns them. `rows` (for `jop: "list"`) are `{ provider, name?, env, device?, signedIn?, user?, scopes? }`, any other field dropped, so no token can pass. For a `jop: "status"` answered `done` with `exit` 0, the vault adds the placeholder of the provider's own `oauth:<provider>` or `jerk:<provider>@…` record; a `placeholder` given by bios must be one of those records of the provider |
| `refresh` | `name` | `{ state: 'refreshed', expiresAt? }` or `{ state: 'requested' }` (Tokens and refresh) |
| `remove`, `restore` | `name`, `kind?` (default `secret`) | `{ name, placeholder, state }`. A record removed more than 30 days ago can't be restored (`ENOENT`) |
| `enter` | `name`, `kind?` (`secret`, the default, `model` or `mcp`), `provider?`, `server?`, `settings?`, `replace?` (default false) | `{ request }`: a request for the user to type that record's value in the value frame, so it never passes through the page. `name`, `kind` and the binding are checked as for `put`, here and not at Save; a new `model` record needs its `provider`. A live record of that name and kind is `EEXIST` "NAME already holds a value; replace it instead" unless `replace` is true, checked again at Save. It works while locked (the frame unlocks first). It belongs to the page: no uid, not in `status.waiting` or the one-per-uid limit, invisible to `/dev/sealed` `status` and `cancel`, and answered by no page op. It expires after 300 s and ends with `cancel`, which pushes `cancelled` with `kind: 'enter'` |
| `cancel` | `request`, `reason?` | `{ state }`; the request's `/dev/sealed` `status` becomes `cancelled`, or `withdrawn` with `reason: 'withdrawn'` (bios, when the program that asked went away). A request still pending pushes `cancelled` first |
| `forgetLease` | `provider`, `lease`, `node` (strings, else `EINVAL`) | `{ forgotten }`: purges the J1 lease sealed with that `lease` (Tokens and refresh) |
| `lock` | — | `{}`; drops the key everywhere when the lock is on |
| `dismissBackupReminder` | — | `{ backupReminder }`; the reminder becomes `dismissed` for this namespace |
| `policy` | `files` | the attested policy files (Policy) |
| `endpoints` | `model?`: https base URLs, or `{ name, url }`, a custom base URL for the `model` record `name`; `mcp?`: as the agent's; `remove?`: `{ model?: (url \| { name, url })[], mcp?: { server, url }[] }`; `unpin?`: names of `mcp` records to unpin (needs the vault unlocked) | `{ ok: true }`, with `insecure: true` when a `{ name, url }` is `http:` on a private network or the tailnet, so the key would cross the network unencrypted (Settings says so). The user's own registrations, trusted (Model and MCP endpoints). The whole request is checked first and applied in one transaction, so an `EINVAL` anywhere changes nothing; any other field is `EINVAL`. `remove` takes back the page's own entries, never the agent's; removing the model record drops its custom URLs too. A `{ name, url }` needs a live `model` record of that name, and a plain URL without `*` or `{…}` and not under a page-registered MCP server, `https:` on 443 or a local `http:` one (Model and MCP endpoints), else `EINVAL` |
| `forward` | `head`, `bodyPresent`, `body?`, `owner`, `exit`, `rawTraits`, `streamCredit?`, with a `MessagePort` transferred alongside | `{ mode, head, bodyComplete?, body?, scrubOnly?, scope? }`, `{ needsBody: true, scope? }`, `{ unmatched: true }` or `{ refused, scope? }` (Forward) |
| `classify` | `url` | `{ unmatched: true }`, `{ scope: 'registered' }` or `{ scope: 'conservative', cause, reason }`, from the destination alone (Forward, Classifying first) |
| `materializeConsume` | `ticket`, `stamp`, `path`, `resolved`, `argv`, `cwd`, `interpreters`, `trusted` | the values for the child's environment (Exec) |
| `sessionMaterialize` | `stamp`, `session`, `host`, `port`, `protocol`, `position`, `verified`, `handshakeAt`, `exit`, `verifiedBy?`, `anchor?`, then `placeholders` (and `head` for http1) at every position but `scram-sha-256`, which takes `scram` and no `placeholders` | `{ values }` for a kernel-verified TLS session (Sessions) |
| `sessionAnchors` | `stamp`, `session`, `host`, `port`, `protocol`, `exit` | `{ anchors, pins }` (Sessions) |
| `import` | `kind`, `bytes`, `password?`, `pick?` | Import and export |
| `export` | `passphrase` | `{ bundle, count }` (Import and export) |
| anything else | | `ENOTSUP` |

`put` and `seal` need the vault unlocked (`forgetLease` doesn't), and answer `EACCES` with a message starting `vault is locked` otherwise.

**Events** on page ports:
- `{ v: 1, event: 'status', status }` whenever requests, records, the scrub state or the lock change;
- `{ v: 1, event: 'placeholders', placeholders, scrub }` whenever either changes;
- `{ v: 1, event: 'changed', parts }`, `parts` among `secrets`, `audit` and `exits`, so a view knows what to reload;
- `{ v: 1, event: 'refresh', name, source, expiresAt }` when a J1 lease is due (Tokens and refresh);
- `{ v: 1, event: 'egress', request }`, with a `MessagePort`, when the vault needs bios to send a request it built (Tokens and refresh);
- `{ v: 1, event: 'cancelled', request, kind, state }`, `state` `cancelled`, `withdrawn` or `expired`, when a request ends without an answer, to the page ports of every vault document of the namespace, before the `status` event that drops it from `waiting`. A request that leaves `waiting` without it was answered;
- `{ v: 1, event: 'asked', call, request }`, only on the port that sent the `sealed` `ask`, once its request is stored and before any `status` event shows it; `call` is that `sealed` op's `id`, so bios can withdraw it.

**Errors** use errno names: `EINVAL`, `ENOENT`, `EACCES`, `EEXIST`, `EAGAIN`, `ETIMEDOUT`, `ENOTCONN`, and `ENOTSUP` for ops this version doesn't have.

**`cause`** is the machine-readable reason for a refusal; match on it, never on `message`.
- `policy-paused`: the policy is paused (Policy); the vault may well be unlocked. `forward` (in `refused`), `materialize`, `materializeConsume`, `sessionMaterialize`, `sessionAnchors` (in `error`) and `test` (beside `verdict`) can return it, with `EACCES` or status `403` and `policy file missing: paused`.
- Every refusal of `forward` and `test` has a `cause`, one per check, so a caller can tell the user what was refused without the `reason`, which names records and hosts: `no-placeholder`, `url-invalid`, `placeholder-in-url`, `placeholder-in-header-name`, `url-credentials`, `insecure-destination` (not https on port 443), `path-ambiguous` (also an unparseable URL on an origin that hosts an MCP server), `exit-encoded-bodies`, `exit-follows-redirects`, `record-removed`, `record-kind` (a secret sent where a model or MCP credential goes, or the reverse), `record-expired`, `vault-locked`, `no-rule`, `config-entry` (no rule because the secret's `[secrets]` entry was dropped or names another placeholder; Policy), `rule-domain`, `rule-request` (method, path or header), `rule-exit` (`secrets-policy.toml`), `placeholder-repeated`, `mcp-server` (the record isn't a credential of the MCP server at that URL), `value-overlaps`, `basic-invalid`, `basic-user`, `header-unsafe`, `users-off`, `endpoint-protected` (a secret sent to a model or MCP endpoint), `endpoint-model` (an MCP credential sent to a model endpoint), `mcp-body-framing` (`bodyPresent` missing or contradicted), `value-in-url` (a stored value in the method, the URL or a header name of a scrub-only call), `request-invalid`, `body-too-large`, `scrub-unavailable` and `vault-error` (a registered call without a placeholder; Forward), `mcp-scope-uncertain` (a URL near a stored MCP server that the vault doesn't place under a registered one; Forward) and `changed` (the endpoints changed meanwhile).
- `sessionMaterialize` also returns `config-entry`. Other ops' refusals have no `cause`, a locked vault's included.
- `status.policy[]` says which file to restore: its entries `{ path, sha256, accepted, warnings, absent?: true, paused?: true }`, in page `status` replies and events, name the missing file in `path`.

### `/dev/sealed`, the vault side

bios relays each kernel request unchanged as the `sealed` op, with the kernel's stamp. The vault answers `{ v: 1, ...fields }` or `{ v: 1, error: { code, message, cause? } }`. A request over 64 KiB, one that isn't a single JSON object, one with `v` other than 1, an unknown `op`, and a missing or malformed stamp are `EINVAL`.

| op | fields | reply |
|---|---|---|
| `seal` | `name`, `value`, and for an MCP bridge `kind: "mcp"`, `server`, `url` | `{ placeholder, state }`. A new name creates a `process` record. An existing one is rotated and keeps its placeholder, but only when its value came from a process; a value from Settings, jerk, OAuth or an import is replaced only by uid 0, and anyone else gets `EEXIST`. **A bridge token** (§3.16.3, e.g. mcpcat's `--bearer`) is an `mcp` record bound to `server` and `url`, which must be a kernel-loopback URL (`http://<port>.kernel.localhost/…`, never 9222; anything else is `EACCES`). It records the sealing uid; resealing it, even after removal, is allowed only for a `process` `mcp` record sealed by the same uid, or by uid 0, and anything else, a user-entered record included, is `EEXIST`. Any write that isn't a process's over a `process` record of a kind other than `secret` (a page `put` or `seal`, a sign-in, an import) makes it an ordinary record, without the URL, under a new placeholder, so whoever sealed it keeps no placeholder of the new value. A `secret` keeps its placeholder, which every uid can read and the rules name |
| `placeholder` | `name`, `server?` | `{ placeholder, state }` of the `secret` record, including `removed`; `ENOENT` when there's no record. For root, `server` changes the answer and `name` is optional (Root and `mcp` records, below) |
| `list` | — | `{ secrets: [{ name, placeholder, state, exec, rules, configEntry?, expiresAt? }] }`: `secret` records that aren't removed, with their rules and `[exec]` mode, and `configEntry` (`no-value`, `not-a-placeholder`, `wrong-placeholder` or `no-entry`) when the record is `inert` because of its `[secrets]` entry (Policy) |
| `test` | `name`, `url`, `method?` (`GET`), `header?` (`authorization`), `exit?` (`page`) | `{ verdict: 'inject' \| 'refuse', reason, cause? }`: the injector's verdict for `Bearer <placeholder>` in that header, without sending anything, with the refusal's `cause` (see `cause`); `ENOENT` for an unknown name |
| `request` | `kind: "value"`, `name`, `prompt?` (≤ 200 characters) | `{ state: "pending", id }` |
| `request` | `kind: "oauth"`, `provider`, `oauth` (an object) | the same |
| `request` | `kind: "jerk-seal"`, `provider` | the same |
| `request` | `kind: "jerk"`, `jop` (`list`, `status`, `create`), `provider?` (needed but for `list`), `scope?`, `params?` (an object) | the same, or `{ state: 'done', id, exit: 2, message }` for a J2 refusal |
| `request` | `kind: "unseal"`, `provider` | the same, or the J2 refusal |
| `status` | `id` | `{ state }`, with `placeholder` and `record` once `done` (and `configEntry` as in `list`), `jerk` for a sign-in or lease that reported it, and the latest `answer` fields (`progress`, `exit`, `user`, `scopes`, `message`, `rows`, `placeholder`). A `jerk` `status` of `mcp:<server>` is decided below (Root and `mcp` records) |
| `ask` | `name`, `prompt?` (≤ 200 characters), `reveal?`, `replace?` (booleans, default false), `requester` | held until the human answers: `{ state: "done", placeholder, record, value? }`, `{ state: "cancelled" \| "withdrawn" \| "expired" }` or an error (Asks, below) |
| `cancel` | `id` | `{ state }`: `cancelled`, or the state it had already reached |
| `materialize` | `names` (or `shellGrants: true`), `path`, `argv`, `cwd`, `interpreter?` | `{ ticket, expiresAt, real: { NAME: true \| false } }` (Exec) |

- **Requests** expire 300 s after they're made. Each uid has at most one pending request per namespace that waits for a human (`value`, `ask`, `oauth`, `jerk-seal`, and `jerk` with `jop: "create"`); a second is `EAGAIN`. `status` and `cancel` see only the caller's own requests (uid 0 sees all); others get `ENOENT`. Only requests that wait for a human show in `status.waiting`.
- **Who answers:** a value request, the page's `put` with its `request` id; an `ask`, only the value frame, never a page op (`put`, `seal` and `answer` refuse it with `EINVAL`); a sign-in or lease (`oauth`, `jerk-seal`), `seal` with `request` (Tokens and refresh); every other kind, the page's `answer`. `cancel` ends any of them and pushes `{ v: 1, event: 'cancelled', request, kind, state: 'cancelled' }` to the page, which passes it on to J1 where it can.
- **J-8's jerk requests** (§3.7.1): the vault only keeps their state; bios learns of them from the relay and answers. `jop: "create"` and `unseal` are for root and cones only (J2): the stamp must have `users: 'enforce'`, and either uid 0 or the `sudo` group among its `groups`. bios names that group's gid as `sudoGid` in its hello; a page hello without it clears the namespace's gid. A stamp without `groups`, a vault without `sudoGid`, or any other mode refuses: the request is `done` with `exit: 2` at once, before bios sees anything. The tag is kept for audit and display only.
- **Root and `mcp` records.** The placeholder of an `mcp` record a process didn't seal is for root only, since a process holding one can call that server through `forward` past a role's tool limits. Whoever seals a bridge token holds its placeholder. Root is a stamp with uid 0 and `users: 'enforce'`, not `mayManage`'s `sudo` group: a process a human approved (sudo, standing approvals included), or the judge the owner delegated sudo to (slicc-agent's `sudo.approver = agent`; the default is `user`, a person). A cone or scoop isn't root, nor is any uid under another mode. Root is the owner and sudoers decides who gets root, so root may use every Settings `mcp` record, by server, `forward` of an `mcp` placeholder checks no uid or tag, and the vault adds no narrower per-program or per-server rule ([slicc-bios#1272](https://github.com/ai-ecoverse/slicc-bios/issues/1272)). Records match as kind `mcp`, source other than `process`, with `server` equal to the name given.
  - `placeholder` with `server`, for root: only a usable `mcp` record bound to that server answers, as in `list.mcp` (live, `ready` or `refreshing`, name and server holding no value, so none while locked before the first unlock), with `{ placeholder, state, kind: 'mcp' }`. With a `name`, it's the record of that name, else `ENOENT` "no record named NAME"; a `secret` of that name or a removed record never answers. Without a `name`, it's the server's one record: `EINVAL` "several mcp records are bound to SERVER; ask for one by name" for more than one, `ENOENT` for none. A record's name is never derived from its server's. Names in these refusals are scrubbed over every value.
  - Every other caller, and root without `server`, gets the `secret` answer, without `kind`: a wrong server, a removed record, a bridge token and a record with no `server` give the reply without `server`, the same as for no record. A `seal` under a taken name still answers `EEXIST`.
  - `status` of a `done` `jerk` `status` request for `mcp:<server>` with no placeholder from a `secret` record: when both the request's stored stamp and the caller are root, bios answered exit 0, and exactly one usable record (the rule of `list.mcp`) is bound to that server, the reply adds its `placeholder` and `record`. Several usable ones are `EINVAL` for root ("several mcp records are bound to SERVER; ask for one by name"), as for the agent's `refresh`. When both are root and a record is usable but bios didn't answer exit 0, bios's reply stands. Every other reader, and any reader with no usable record, gets `{ state: 'done', exit: 3, message: "no token for mcp:<server> in seven's vault: run jerk mcp:<server> create" }`, whatever bios answered. The page and bios never see this rule: bios answers from `list.mcp` before the caller is checked.
  - Neither reply carries a value, and no read of a placeholder is audited; each use is, as `mcp` (Model and MCP endpoints). Where the value goes is Which MCP credential goes where (§3.16.1, Model and MCP endpoints).

**Asks.** `ask` is how a program (fnox, `sealed ask`) asks the user for a secret and waits in one call. The kernel adds the caller's stamp and `requester` (`{ exe, argv, cwd, tty, stdin }`, which a program can't set); bios adds `requester.kind` (`agent` for an agent connection's process, `user` for a terminal's), `name` (the stamp's user, or `uid <n>`) and `where` (the terminal's title or the agent's name), and relays it without a timeout.
- **The requester** must be `{ kind, name, where?, exe, argv, cwd, tty, stdin }`: `kind` `agent` or `user`; `name` and `where` strings, control characters stripped, cut to 128; `exe` and `cwd` absolute paths; `argv` a list of strings; `tty` a path or `null`; `stdin` `tty`, `none`, `pipe` or `file`. Anything else, a non-boolean `reveal` or `replace`, and a `kind` other than `agent` when the stamp's `tag` is `agent` are `EINVAL`. The caller is the op's `stamp`.
- **At once:** with a live `secret` of that name and neither `reveal` nor `replace`, the reply is `{ state: "done", placeholder, record }` at once, with no dialog and no request.
- **Mode:** otherwise it's a request of kind `ask`, in `mode` `reveal` when a live `secret` of that name exists, `reveal` is true and `replace` isn't, and `enter` otherwise. It shows in `status.waiting` as `{ id, kind: "ask", name, prompt?, mode, reveal, replace, requester, uid, tag, createdAt, expiresAt }`, counts toward the one request per uid (`EAGAIN`) and expires after 300 s. `prompt` is untrusted text.
- **`[reveal] agent = false`** refuses every ask with `reveal: true` from a `requester.kind` of `agent`, `enter` included, with `EACCES` before any request; while that file is paused, with `policy file missing: paused` and `cause: 'policy-paused'`. The default is `true`: the user is asked each time. It's checked again before a value goes out.
- **The answer** comes from the value frame. In `enter`, the typed value is sealed as a `secret` with source `settings` (a rotation that keeps the placeholder over an existing record, so `replace` sets a new value), audited as `seal` with `request`. In `reveal`, it's one click on **Allow**. The held reply is then `{ state: "done", placeholder, record }`, and with `reveal` also `value`: in `enter` the value just typed (`EAGAIN` if the record was sealed again meanwhile), in `reveal` the stored one. A reply with a value waits up to 10 s for the key while locked (`EACCES` `vault is locked` after that) and adds a `reveal` audit entry `{ name, uid, tag, exe, argv, cwd, requester, request }`, with `exe` and `cwd` scrubbed, `argv` joined with spaces, scrubbed and cut to 200 characters, and `requester` its `kind`. A record removed meanwhile is `ENOENT`.
- **The holder:** only the core frame that received an ask can reply to it. It holds a Web Lock for its life and stores its id in the request. When no live frame holds an ask's lock (its frame reloaded, closed or crashed), the ask is settled as `withdrawn`, with `cancelled` pushed with `state: 'withdrawn'`, at every page hello before the welcome, and before any new `ask` or `request` is stored, so the uid isn't held up.
- **Otherwise** the held reply is `{ state: "cancelled" }` (the user denied, or page `cancel`), `{ state: "withdrawn" }` (`cancel` with `reason: 'withdrawn'`, when the program exited or closed the descriptor; nobody reads it) or `{ state: "expired" }` after 300 s, when the holding core frame also pushes `cancelled` with `state: 'expired'`.
- The reply isn't scrubbed: the value goes to the kernel, which hands it to the program that asked. It never goes to the agent: every text the agent gets passes `redact`, and the value is always sealed in the vault.

### Tokens and refresh

The vault has no network stack, so sign-ins run in seven's page (route (b), §3.11) and the vault keeps only the results.

**A sign-in's tokens.** bios runs the sign-in and the code exchange and hands the results to `seal`, keeping no copy:
- the refresh token as `{ kind: 'grant', name, value, source: 'oauth:<provider>', oauth: { tokenUrl, clientId, scope?, resource? } }`. A grant is never injected and never exported. `tokenUrl` must be `https:` without userinfo: any `@` in the authority refuses (`user:pw@`, `user@`, an empty `:@`, also when hidden by whitespace or backslashes the URL parser normalises). A `resource` must be an `https:` URL (or `http:` on 127.0.0.1, localhost or [::1]) without userinfo or fragment;
- the access token as `{ name, value, source: 'oauth:<provider>', expiresAt, refresh: '<grant name>' }`. A grant name needs an `oauth:` source and `jerk-seal` a `jerk:` one (`EINVAL`), and a refresh uses the grant only when its source is the token's own (else the grant is missing);
- with `request` (only for a `secret`: the id of a pending `oauth` request for the provider of `oauth:<provider>`, or a `jerk-seal` request for the provider of `jerk:<provider>@…`) and `jerk` (`{ exit, user?, scopes?, expires_at? }`), `seal` also answers that request, in the transaction that stores the record (a request that ended meanwhile is `EINVAL`, and nothing is stored): its `/dev/sealed` `status` becomes `done`, with `jerk`, the record's `placeholder` and `record` state.

**A J1 lease** is `{ name, value, source: 'jerk:<provider>@<device>', expiresAt, refresh: 'jerk-seal', lease? }`.
- `lease` is `{ id, node }`: the host's lease id and the per-process `node` id of the link that created it (from that link's HELLO). Only a `secret` of a `jerk:` source takes one; both fields are 1–128 characters without control characters, no other field is allowed, and neither may hold a stored value or the value being sealed, else `EINVAL`, whose message never carries them. It is metadata, kept with the record, never encrypted: a `seal` of the record (a lease refresh) replaces it, and one without `lease` clears it. No reply, event, audit entry or export bundle carries it: not `list`, `records`, `audit`, `status`, a `/dev/sealed` or agent op, nor an error.
- `forgetLease { provider, lease, node }` is for when the host revokes a lease (bios's `jerk-revoked` notice from the link whose HELLO named `node`). Every `secret`, live or removed, of source `jerk:<provider>@…` whose `lease` has exactly that `id` and `node` is purged at once, record and ciphertext, with no 30 days to restore. The placeholders and scrub version change, `changed` is pushed as for `remove`, each purge is audited as a `remove` of its name (`uid` and `tag` null, nothing of the lease), and it answers `{ forgotten: true }`. Anything else (another node, id or provider, a record without `lease`, an `oauth:`, `settings`, `process` or `import:` record, or one already gone) answers `{ forgotten: false }` and changes nothing, the same for every reason. It needs no key, so it works while locked.
- Every `forgetLease`, matched or not, also records the revocation, so a renewal in flight is refused when it lands. The namespace's meta keeps the SHA-256 of `[provider, lease, node]` (never the strings) with the time, for 7 days, at most 256 (the oldest dropped; a repeat moves to the newest). A `seal` whose `lease` matches one, for the provider of its `jerk:<provider>@…` source, is `EACCES` "this lease was revoked", checked in the transaction that would store it, and stores nothing. A seal without `lease` or with another lease is unaffected. The list is never shown, exported or audited.

**When a token is due** (5 minutes before `expiresAt`). The core frame checks once a minute, and right after a page says hello, for every connected namespace and for `secret`, `model` and `mcp` records alike; `refresh { name }` asks at once.
- A page `refresh { name }` of a kernel-managed record is `EACCES` `managed OAuth records are not refreshed here` and doesn't call the IdP, decided on the read the refresh uses (a record that becomes managed meanwhile isn't refreshed by it). The sweep still refreshes a due managed token.
- Vault frames of the same storage (several tabs) take a Web Lock per refresh source, so one frame at a time sends a grant to its IdP. A frame that finds the token changed while it waited (refreshed or sealed again) sends nothing and answers with the stored token's `{ state: 'refreshed', expiresAt? }`.
- A `jerk-seal` token is announced with the `refresh` event once per `expiresAt` (kept in IndexedDB, so across frames), and again every 10 minutes while it stays unsealed, and bios runs J1 `seal` again (`{ state: 'requested' }`).
- **An OAuth token** is refreshed in the vault with jerk-oauth. `refreshTokenRequestBytes` builds `POST <tokenUrl, serialized>` with `grant_type=refresh_token`, the refresh token, `client_id` and any `scope` and `resource` (form-encoded), from a byte buffer it zeroes. The vault hands it to bios with the `egress` event, which goes to the page port of the namespace that connected last. bios sends it through its exits and posts `{ status, headers, body }` (or `{ error }`) on the event's port within 30 s. A port that doesn't answer in time (`ETIMEDOUT`), closed or not, keeps its ops and events but gets no more `egress`; the next refresh goes to the page port before it. Without a connected page it's `ENOTCONN`.
- **The response** is checked with the vault's own rules and then jerk-oauth's `parseRefreshResponse` (with the clock as whole seconds; a clock that isn't a safe integer is `EACCES: refresh failed: the vault's clock is invalid`). The vault reads `access_token`, `expires_in` and any new `refresh_token`, checks them as values, and rotates the records in one transaction with the `refresh` audit entry, keeping their placeholders. If the token or its grant was changed, removed or restored during the round trip, nothing is written and it answers `EAGAIN`. It answers `{ state: 'refreshed', expiresAt? }`, without `expiresAt` when the token has none.
- **Response rules:** an `expires_in` of 0 makes the token due at once; one that isn't a whole number from 0 to ten years is `EACCES: refresh failed: the IdP returned an invalid expires_in`, and so is a `refresh_token` present but not a string, or a `token_type` missing or not `Bearer` in any case. `access_token`, `refresh_token`, `token_type` or `expires_in` given twice is `EACCES: refresh failed: the IdP returned NAME twice`. A response carrying `error` fails even with a token. One without `expires_in` leaves the new token without an expiry, so it isn't refreshed again until a new one is sealed.
- **Failures:** a refused refresh is `EACCES: refresh failed: <the IdP's error code>`, scrubbed; a code that isn't 1–128 characters of RFC 6749's error charset reads "the IdP sent an unreadable error", and `error_description` is never shown. Any other response jerk-oauth refuses is `EACCES: refresh failed: the IdP response is invalid`. MCP `grant` responses are parsed the same way.
- `egress` carries the refresh token to the page in transit only; the response goes back to the vault, never to the kernel.

### Kernel OAuth refresh

`capabilities`, `oauthGrant`, `oauthStatus`, `oauthRefresh` and `oauthRemove` are `/dev/sealed` operations, not privileged page seals or agent operations. bios relays them as `{ op: 'sealed', req, stamp, kernelOAuth: 1 }`: `stamp` is the kernel's writer-based caller, and `kernelOAuth` is a trusted **outer** assertion that bios implements the safe reply and scrub-completion contract. It is not authorization, and no nested marker, stamp, source or kind substitutes for it. The request stays one JSON object of at most 64 KiB, with `v: 1`.

**Capability probe:** `{ v: 1, op: 'capabilities' }` returns `{ v: 1, capabilities: { kernelOAuth: 1 } }` only with the outer assertion, otherwise `{ v: 1, capabilities: {} }`. The other four operations refuse without it with `ENOTSUP`. Page `status.capabilities.kernelOAuth` describes vault support only. An old kernel or vault may reject the unknown probe with `EINVAL`, which means unsupported only while probing. Malformed replies and an offline vault never establish support. Eligible public-client sign-ins probe before exchanging tokens and never silently downgrade to access-only storage.

**Registration:**

```json
{
  "v": 1,
  "op": "oauthGrant",
  "name": "EXAMPLE_TOKEN",
  "provider": "example",
  "account": "default",
  "accessToken": "fake-access-token",
  "refreshToken": "fake-refresh-token",
  "tokenType": "Bearer",
  "expiresAt": 1800003600000,
  "oauth": {
    "tokenUrl": "https://auth.example.invalid/token",
    "clientId": "example-public-client",
    "authMethod": "none",
    "scope": "read",
    "resource": "https://api.example.invalid/"
  }
}
```

- **Fields:** `name`, `provider`, `account`, `accessToken`, `oauth.tokenUrl`, `oauth.clientId` and `oauth.authMethod` are required; `refreshToken`, `tokenType`, `expiresAt`, `oauth.scope` and `oauth.resource` are optional. Values obey the value rules (Records). `tokenType` defaults to Bearer, compared ASCII case-insensitively without trimming. `expiresAt` is a nonnegative safe-integer **epoch millisecond** value at most ten years ahead (315,360,000 seconds); jerk converts its epoch seconds with checked multiplication. An absent expiry is unknown, not infinite validity, and doesn't prevent a forced refresh when a grant exists. An absent refresh token creates a managed non-refreshable record and removes any previous owned grant atomically.
- **V1 supports only standard form-POST refresh with `authMethod: 'none'`.** Confidential auth, a supplied `clientSecret` or `client_secret`, reserved `auth`, captured `fields` and unsupported token types are `ENOTSUP`, never echoed. Other unknown fields at every level are `EINVAL`. There are no caller-selected grant names, references, record kinds, ownership fields, headers or refresh templates. A client secret is never plaintext OAuth metadata: V1 creates no client-secret record and supports neither `client_secret_post`, Basic, assertions nor mTLS refresh.
- **Names:** `name` keeps the environment-name syntax and 128-character maximum. `provider` is the exact non-MCP jerk ID, `^[a-z0-9][a-z0-9-]{0,127}$` (the model-provider validator is unchanged). `account` is the nonempty exact jerk account selector (user, workspace, otherwise `default`), at most 256 characters without C0/C1 controls; it is not an attested human identity. Public metadata may contain neither incoming tokens nor stored values. Access and refresh values can't overlap in a protected form, and refreshed values are checked against the stored binding too.
- **Records:** registration creates a `secret` access record and, when supplied, a private `grant`, source `oauth:kernel`, in one `sealAll` transaction. Private `kernelOAuth` metadata on both reciprocally binds the owning access name, uid, provider, account, a random identity and the canonical OAuth configuration. The vault picks the private grant name independently of the public name's length. Source equality alone never permits reuse. All revisions, ownership, key generation, links, ciphertext and audit entries commit together or not at all. An authorized replacement of the access record retires its private grant in the same transaction; a generic seal can't overwrite the private grant. Model/MCP binding and pasted-key restoration are unchanged.
- **Who may:** creation, status, forced refresh and removal require enforced users and the root-or-cone management check. A non-root manager may change only their own managed record; root may manage another uid's same identity. Non-root can't replace a Settings, import or page-OAuth secret. An existing managed provider/account or immutable binding mismatch is `EEXIST`, even for root and on restorable tombstones: use another public name. The immutable fields are the canonical HTTPS token URL, client ID, auth method and resource. Token URLs reject userinfo, fragments, whitespace, backslashes and ambiguous paths; `resource` keeps the HTTPS/loopback-HTTP rules without userinfo or fragments (Tokens and refresh). Scope may change only with fresh credentials at registration. No model/MCP credentials or endpoint registrations can be created here.

**Status, forced refresh and removal** each take exactly `{ v: 1, op, name, provider, account }`, `op` being `oauthStatus`, `oauthRefresh` or `oauthRemove`, with the same enforced-users and root-or-cone check. A caller who isn't root and whose uid isn't the record's `kernelOAuth.uid` gets `ENOENT` `OAuth record not found`, the same as for a name that isn't a managed record, and forced refresh refreshes nothing. The owner and root keep every other reply, including `EEXIST` for a provider or account mismatch.
- Status does no network I/O and keeps secret-placeholder visibility.
- Forced refresh takes no replacement OAuth configuration. It uses the existing refresher and bios `egress`, with one attempt, shares a concurrently admitted successful refresh, and re-reads current status. It is `ENOTSUP` without a refresh source, and `EACCES` with cause `oauth-reauth-required` for a dead, missing or invalid expected grant.
- Removal soft-deletes access and owned grant atomically, works while locked, and succeeds again for its tombstone. It keeps the 30-day retention and isn't upstream provider revocation. Its only success is `{ v: 1, removed: true }`.

Registration, status and refresh success is exactly:

```json
{ "v": 1, "placeholder": "fnox_proxy_0123456789abcdef01234567", "state": "ready", "expiresAt": 1800003600000, "refreshable": true }
```

- `expiresAt` is always epoch milliseconds or `null`; while locked, an expiry that can't be checked with the current scrubber is withheld as `null`. `refreshable` describes a structurally live private grant, not network reachability.
- States: `ready` (unexpired or unknown expiry), `refreshing` (expired with a usable grant, not proof of active I/O), `expired` (expired without a grant), `reauth-required` (an expected grant is dead, missing or invalid), `removed`, and `locked` (no usability promise).
- No response includes a refresh placeholder, raw credential, OAuth configuration or provider response. The access placeholder stays stable through rotation and same-identity reauthentication.

**Errors** are exactly `{ v: 1, error: { code, message, cause? } }`. Codes: `EINVAL`, `ENOENT`, `EEXIST`, `EACCES`, `EAGAIN`, `ENOTSUP`, `ENOTCONN`, `ETIMEDOUT`, `EIO`; optional causes `vault-locked`, `oauth-reauth-required`, `oauth-refresh-failed`. Messages are fixed, never provider or exception text. `ENOENT` means absent or not managed; a managed identity mismatch is `EEXIST`, not permission to fall back. Kernel and bios must validate `v: 1`, exact keys, placeholder grammar, state, safe-integer-or-null expiry and boolean refreshability, and generate their own fixed errors. An unknown code or cause, incompatible version or unexpected response field is a fixed `EIO`, never version-normalized success.

**Lifecycle and deadlines:**
- The four operations have a 40-second vault budget from receipt, FIFO queue and commit included, with at most five seconds waiting for the per-grant Web Lock. The kernel allows 45 seconds for them; the capability probe keeps the ordinary 10-second kernel deadline. bios egress stays 25 seconds and vault egress 30 seconds. A timed-out operation can't commit later.
- Registration snapshots the record on admission and checks its revision in the writing transaction. Drop, reauthentication, lock or re-key invalidates an in-flight refresh's commit.
- `invalid_grant` atomically marks the private grant dead and expires access at once, so ordinary forward, exec and session expiry checks refuse it; no refresh is sent until reauthentication. A transient failure keeps the grant. The stored endpoint is sent exactly, with manual redirects, through a capable exit, and never replayed after a transport failure.
- Cancellation isn't rollback: a kernel close or withdrawal discards the local reply but doesn't abort the vault, so a commit can precede the loss of its reply. Discard transient token buffers; never replay them or automatically delete a possibly newer credential. The next command reconciles with exact-identity `oauthStatus`. Keep local removal references until removal is confirmed.
- The vault publishes the new scrub pair before successful mutation replies. bios must get the current `placeholders`/scrub pair and propagate it to workers before releasing success for `oauthGrant`, `oauthRefresh` or `oauthRemove`; failed propagation returns unavailable or timeout, never success.

**Discovery and migration:**
- Device `placeholder` and `list` add `oauthManaged: true` only to managed access records, tombstones visible through `placeholder` included. The marker is not authority and carries no grant identity; it keeps an older transport from treating a managed record as a legacy secret.
- jerk keeps nonempty env, then per-env-name vault lookup, then legacy status/CLI/config precedence. Confirmed managed records need authoritative readiness for both get and create's already-signed-in check: no stale-cache success or fallback around a locked, offline, removed, dead or malformed state. A normal get refreshes within 300,000 ms; `--refresh` forces a refresh of the same managed record, never an unrelated one behind an env override. Local references hold only identity, name and placeholder. Old kernel sign-ins discarded refresh tokens and need one reauthentication; access tokens can't recover them.
- Implicit/access-only capture, multi-field capture and client-credentials reminting keep their non-refresh paths, and captured fields can't be combined with managed refresh. Confidential interactive legacy sign-in stays access-only, with an explicit warning before sign-in; confidential refresh stays unsupported. Kernel `refresh_env` can't refresh outside the vault. Native jerk behaviour is unchanged. Deploy compatible vault, kernel and bios support before enabling the managed jerk path; dependency pins must reference published releases, not local fixture versions.

### Import and export

Spectrum's Settings › Secrets reads the file and the password, and bios hands them over. Both need the vault unlocked. Like every page op, `export` trusts the page: under rev 4 seven's page is trusted with values in transit (§8), and a compromised seven origin is out of scope.

**`export { passphrase }`** returns `{ bundle: Uint8Array, count }`, a backup of the namespace's `secret`, `model` and `mcp` records that aren't removed. Grants aren't included; they need a fresh sign-in. The passphrase needs at least 12 characters. The bundle is UTF-8 JSON:

```json
{ "format": "slicc-vault-bundle", "v": 1,
  "kdf": { "name": "PBKDF2", "hash": "SHA-256", "iterations": 600000, "salt": "<base64url>" },
  "cipher": { "name": "AES-GCM", "iv": "<base64url>" },
  "data": "<base64url>" }
```

`data` is AES-GCM 256 (additional data `slicc-vault-bundle`) over `{ "records": [{ name, kind, value, placeholder, source, createdAt, expiresAt? }] }`. A successful export sets `status.exportedAt`.

**`import { kind, bytes, password?, pick? }`** runs in two steps:
- Without `pick` it answers `{ stage: 'pick', candidates: [{ name, kind, exists, suggestedRules?, refused? }] }` for the human to choose from; `refused` says why a candidate can't be imported.
- With `pick` (each candidate as `{ name, kind }`, or for kind `secret` just its name) it seals the picked ones and answers `{ stage: 'done', imported: [{ name, placeholder, state }], skipped }`. `skipped` lists picked names refused or not in the file, and `reasons` maps each to a short reason ("not a valid name", "values shorter than 8 bytes can't be protected from the model", "it isn't in the file", …), never a value or part of one. `outcomes` lists every picked candidate as `{ name, kind?, imported, reason? }`, telling apart two candidates of the same name and different kinds (`kind` is absent only for a name not in the file). Each record is stored in its own transaction, which also reserves a bundle's placeholder, so it lands whole or not at all; one that can't be stored (its placeholder taken meanwhile, the vault re-keyed) goes to `skipped`, and the rest still import.

| `kind` | `password` | what becomes a candidate |
|---|---|---|
| `bundle` | the export passphrase | each record, with its kind, source (`import:bundle` when it isn't a valid source), expiry, `provider`, `server`, `settings` and **placeholder**, so the policy files still match. Refused: a `model` record without a provider ("a model record needs its provider"); an `mcp` record of source `process`, a bridge token whose URL the bundle doesn't hold ("a program's mcp record is bound to its kernel-loopback URL"); a placeholder another record of the namespace uses ("this app already has this secret under another name") or another embedder of this vault uses ("another app that uses this vault already has this secret; use it there, or add it here by hand"); a name whose record here has another placeholder ("this app already has a different secret with this name") |
| `keepass` | the master password (KDBX 3 or 4, as kdbxweb reads them; Argon2 through hash-wasm) | each entry with a password, named after its title (upper-cased, other characters as `_`, a leading digit prefixed with `_`; a name taken by an earlier entry gets `_2`, `_3`, …), source `import:keepass` |
| `six` | — | each `NAME=value` line of six's `secrets.env` (`export` and quotes allowed), source `import:six`. `NAME_DOMAINS` becomes `suggestedRules`: a `[[proxy.rules]]` stanza per exact domain, for the human to add with `sudo`, and a note for each wildcard, which isn't carried over |

Values are checked as at `put` (Records). An existing name is rotated, keeping its placeholder. A candidate whose name and kind belong to a kernel-managed record, live or restorable, is refused with "the record belongs to an OAuth sign-in", checked again in the transaction that would store it; that record and its grant stay. A wrong password or passphrase is `EACCES`.

### Exec

`fnox exec` (§3.5) asks for a one-shot ticket, and the kernel redeems it when it execs the child.

**`materialize`** (a `/dev/sealed` op) takes `names`, `path` (the absolute program fnox will exec), `argv` (exact, `argv[0]` included), `cwd`, and optionally `interpreter`: fnox's claim of the absolute shebang or binfmt interpreter of `path`, omitted for a native program. It's only a claim; the kernel's chain at consume decides. `shellGrants: true` (`fnox exec --shell-grants`) adds every `shell = true` secret to `names`, which may then be omitted. While the caller's stamp doesn't say `users: 'enforce'`, it's `EACCES` "kernel users must be enforce" in every `[exec]` mode, `shell` included (§3.16.2): with users off, every process is effectively root and the stamp proves nothing.
- Each name must be a `secret` record (`ENOENT` otherwise) that hasn't expired (`EACCES: NAME expired; refreshing`). `real` says which will get their value: removed records and secrets without an `[exec]` grant stay `false` and keep their placeholder.
- **`true`** (exec `any`): `EACCES` when `path` or `interpreter` is, by basename, a shell (`sh`, `bash`, `dash`, `zsh`, `fish`, `busybox`, `jsh`), an interpreter (`python*`, `node`, `deno`, `bun`, `perl`, `ruby`, `php`, `lua`, `wasmer`, `awk` and `gawk`/`mawk`/`nawk`, `sed`, `tclsh`, `expect`, `R`, `Rscript`, `irb`) or an env dumper or wrapper (`env`, `printenv`, `xargs`, `sudo`, `su`, `nohup`, `timeout`, `time`, `nice`, `strace`).
- **`{ argv = [[…]] }`**: `real` only when `[path, ...argv[1..]]` starts with one of the listed prefixes. A listed shell or interpreter is allowed.
- **`{ shell = true }`**: always `real`, with no program refusal.
- **Limits,** per secret and uid, counted from the audit log: `materialize_per_minute` (10) and `materialize_per_day` (200), and for shell grants `shell_per_day` (5,000, no per-minute limit). Over a limit is `EAGAIN: materialize limit for NAME (10/min)`.
- A locked vault answers `EACCES` (`vault is locked`).
- Each real name is audited as `materialize { name, exec, path, argv, argvSha256, cwd, pid, ppid, uid, tag, ticket, consumed: false }`: `argv` joined with spaces, scrubbed and cut to 200 characters; `argvSha256` the SHA-256 of each argument followed by a NUL byte.
- The reply never carries a value. The ticket is 32 hex characters and expires after 30 s.

**`materializeConsume`** (a page op, from bios for the kernel at exec) takes `{ ticket, stamp, path, resolved, argv, cwd, interpreters, trusted }`, all from the kernel and relayed unchanged:
- `stamp` is the exec'ing process.
- `resolved` is the kernel-normalised file that actually runs: `path` with every symlink resolved.
- `interpreters` is the absolute, symlink-resolved shebang/binfmt chain the kernel resolved for `path`, empty for a native binary. A plain `#!/usr/bin/env X` (or `env -S`) is reported as the resolved `X`; `env` with any other option or a `NAME=value` assignment is reported as `env` itself.
- `trusted` is true when the program and every chain entry are root-owned regular files, not group- or other-writable, under root-owned, non-writable parents (the attestation rule). Under users `off` it's always false, and the consume is refused anyway.

The vault burns the ticket, then requires that:
- `stamp.users` is `enforce` (else "kernel users must be enforce"), the ticket is unexpired and from this namespace, `stamp.ppid` is the pid that asked, and `path`, `argv` (element by element) and `cwd` are exactly the ones it was issued for;
- `resolved` is an absolute path (missing or malformed refuses), `interpreters` a list of absolute paths and `trusted` a boolean; a claimed `interpreter` equals `interpreters[0]` (without a claim, the kernel's chain is taken as it is);
- each real name is still granted by the policy as stored now (reloaded at materialize and at consume): a removed grant, or an `{ argv }` grant that no longer lists the command, refuses;
- under that name's mode, the chain passes:
  - `true`: no entry of `path`, `resolved` and `interpreters` is on the refusal list (so neither a `#!/usr/bin/env node` script nor a symlink `/tmp/l → /bin/bash` passes), and `trusted` is true ("the program or its interpreter can be changed by a non-root user" otherwise), so a renamed copy of a shell, owned by its non-root maker, doesn't pass either;
  - `{ argv }`: the listed program is `path`, and when `path` is a link to a refused program the rule must also list that `resolved` program by its real path ("list it in [exec] by its real path"), so a listed `/tmp/l` repointed to `/bin/bash` refuses. Whatever chain the kernel resolved for it is allowed (a rule for `npm publish` allows `/usr/bin/npm`'s `node`), but when `resolved` or the chain is a refused program and `trusted` is false it refuses ("the program or its interpreter can be changed by a non-root user"), and `env` and the other wrappers in the chain always refuse;
  - `{ shell = true }`: any program and chain, the explicit exception;
- no real record has expired meanwhile.

Any failure is `EACCES: ticket refused: …`, and the ticket stays burned. The exception is a policy that is paused or changes before the values go out: the vault checks that in the transaction that marks the entries `consumed`, refuses with `policy file missing: paused` or `ticket refused: the policy changed meanwhile`, releases nothing, and keeps the ticket for its 30 s. Otherwise it answers `{ values: { NAME: value }, placeholders: { NAME: placeholder } }` for the names that were real and still exist, and marks their audit entries `consumed`. The kernel swaps each env var whose value is exactly one of those placeholders, and compiles its own scrubber over these values for the child's output (S2).

### Forward

bios's exit router asks the vault to inject a request the kernel forwarded (an owner-bearing request that carries a placeholder), then sends it itself. With `mcpScrub: 2` it also asks about every request of an `enforce` owner that carries none (Requests without a placeholder), and with `mcpClassify` it asks `classify` first (Classifying first):

```js
const channel = new MessageChannel();
port.postMessage({ v: 1, id, op: 'forward', head, bodyPresent, owner, exit, rawTraits, streamCredit }, [channel.port2]);
```

- `head` is `{ method, url, headers: [name, value][] }`; `owner` the kernel's `{ pid, ppid, uid, gid, tag, users, groups?, user? }` (`users` must be `enforce`, else nothing is injected); `exit` the exit bios chose (`page`, `proxy`, `tailscale` or `device:<id>`, with the device's `DeviceId`); `rawTraits` that exit's `{ manualRedirects?, encodedBodies? }`; `bodyPresent` whether the request has a body, sent on every `forward`. `body` (bytes or a string) is read only for MCP requests (below); every other body stays in bios, because bodies are never injected.
- **The reply** says which `mode` the vault chose; bios never guesses it:
  - `{ mode: 'secret', head }`: the same head with the values filled in. It has no body, whatever bios sent.
  - `{ mode: 'mcp', head, bodyComplete: true, body? }`: the same, with `body` the complete request body scrubbed over every value (a JSON body stays valid JSON, as in `model` and `mcp`), the only bytes bios may send. With `bodyPresent: false` there's no `body` field; with `bodyPresent: true` there always is, an empty `Uint8Array` for an empty body.
  - `{ needsBody: true }`: an MCP request with `bodyPresent: true` and no `body`. Nothing else happened: no head, no `mcp` audit entry, no `usedAt`, no pin (like any `forward`, it may run the one-time upgrade of legacy endpoints, with its `endpoints` audit entry). bios collects the complete body and calls `forward` again, with a new `MessageChannel`.
  - `{ refused: { status, reason, cause } }`: `403` with a one-line reason and its `cause` (see `cause`; `policy-paused` when the policy is paused); `400` for an MCP request whose `bodyPresent` isn't a boolean ("an MCP request must say whether it has a body") or is `false` with a `body`; `502` for an exit with encoded bodies; and for a registered call without a placeholder also `413` and `503` (below). A refused request must not be sent anywhere, except a conservative one (`scope: 'conservative'`), which is left to bios's own policy (Requests without a placeholder).
  - Malformed fields, and an MCP body above 32 MiB, are `EINVAL`.
  - A namespace whose values pass the scrub cap, or whose scrub can't be compiled, is `EAGAIN` ("the vault's values changed; send the request again") (Scrub state). A registered call without a placeholder answers neither: it is refused with its `scope` (below).
  - `{ unmatched: true }`, and `scope` beside `mode`, `needsBody` or `refused`, answer only a request without a placeholder (below).
- **The port:** on every reply but a `mode` one, the vault closes the transferred port.
- **The response** comes back over `channel.port1`, scrubbed. bios posts `{ op: 'response', status, statusText, url, redirected?, headers }`, then any number of `{ op: 'body', chunk: Uint8Array }`, then `{ op: 'end' }` or `{ op: 'error', message }`. The vault answers with the same messages, with `statusText`, `url`, every header name and value, the body and the error scrubbed over every value of the namespace. A value in its raw form comes back as its placeholder, any other form as `[redacted:NAME]`. The body is scrubbed as a stream; after 250 ms without input, a held tail shorter than 16 bytes is let through.
- **When the vault's values change** (a value sealed, rotated, removed or restored, a token refreshed, or a removed record purged, in any vault document), the response's scrub is widened, not the response cancelled:
  - For each message from bios, and for the idle timer, in order, the vault reads the scrub version and sends what follows from that message inside the same read transaction, so no write can commit between the check and the send.
  - If the version moved, it compiles the namespace's values at the new version together with every value the response's scrub held, which it keeps (a rotated-out token, a removed or purged value), and checks again the same way. When it moved again meanwhile, the next scrub is compiled over that one, so it holds every value of every scrub tried.
  - Once a check holds, in that same transaction it swaps the stream over: the held tail (every byte not yet sent) is scrubbed again from its first byte by the widened scrub, then what follows from that message. So every byte sent after a change is scrubbed over every value held then and since the response began, a value straddling the swap is matched as one piece, and nothing derived from that message goes out before the swap.
  - A response keeps at most 256 values the namespace no longer holds, and its widened scrub holds at most 128 KiB of UTF-8 values, the namespace's and the kept ones together (Scrub state). Two responses widened from the same scrub to the same version share one widened scrub.
  - When the vault can't compile the new values (locked with no scrubber for that version, or compiling fails), a widened scrub would keep more than that, or the version moved again by each of 3 widened scrubs, the response is cancelled: nothing derived from that message goes out, any held tail is dropped, and the vault posts one `{ op: 'error', message: "the vault's values changed; send the request again" }` and closes the port. No credit follows, and bios cancels the send.
- **Flow control** is opt-in: with `streamCredit: true`, and only then, the vault follows the scrubbed output of each `{ op: 'body', chunk: Uint8Array }` with exactly one `{ op: 'credit', bytes }`, `bytes` being that chunk's `byteLength`, even when the output is empty because the scrub holds a tail back. Nothing else earns a credit: not the response head, an idle flush, `end`, `error`, or a chunk that isn't a `Uint8Array`.

**The injector**, fnox's proxy semantics:
- **Hosts** are compared lower-cased, without a trailing dot, in rules, the refusal list and MCP servers alike.
- **Refused before anything is sent:** an `owner` whose `users` isn't `enforce` ("kernel users must be enforce", §3.16.2; this covers kernel programs calling a registered MCP server, and the `/dev/sealed` `test` verdict, too); a placeholder in the URL or a header name; credentials in the URL; a scheme other than `https:` or a port other than 443 (except §3.16.3's kernel servers, Model and MCP endpoints); an ambiguous path (`.`/`..` segments, `\`, `%2e`, `%2f`, `%5c`, `%25`, checked on the raw URL); an exit with encoded bodies; no placeholder of this vault at all (for an `enforce` owner, one with nothing shaped like a placeholder is classified instead, below); a record that is removed, expired ("NAME expired; refreshing") or not a `secret`; a locked vault; no rule in `/etc/fnox/config.toml` whose exact domain, header, method and path allow it; a paused policy ("policy file missing: paused"); an exit the secret's `[exits]` line doesn't list; the same placeholder twice in one header value; any credential, `secret` or `mcp`, in any header, `authorization` included, on an exit whose raw `manualRedirects` isn't `true` ("NAME needs an exit that doesn't follow redirects"); a value that contains another stored value ("NAME's value contains another stored value"); CR, LF or NUL after substitution. The `/dev/sealed` `test` verdict goes through the same checks, on an exit it takes to be manual.
- **Paths** in rules are globs: `*` stays within a segment, `**` crosses segments, `?` is one character.
- **Injected:** each placeholder is replaced inside the rule's header value, so `Bearer …` and `token …` templates work. In `Authorization: Basic`, the credential is decoded, the user and password parts substituted (a substituted user may not contain `:`), and re-encoded. A Basic value that holds a placeholder but isn't valid base64 of UTF-8 is refused.
- **Audited:** each injection adds a `forward` audit entry `{ name, domain, method, path, rule, exit, uid, tag }`, all its text, the rule's included, scrubbed over every value before it's stored, and sets the record's `usedAt`. Never headers, bodies or values.

**Requests without a placeholder** (`mcpScrub: 2`). bios sends every kernel request of an `enforce` owner that carries no placeholder of this vault to `forward` too, before it sends anything, and the vault classifies it:
- **What crosses** before classification, without `classify` first, is the whole first `forward` message without `body`: `head` (the method, the full URL with its query, every header name and value), `bodyPresent`, `owner`, `exit` and `rawTraits`. bios sends the real head it would send, never a stripped or invented one: `forward` classifies no request without its head; the URL-only way is `classify` (Classifying first). A `body` sent with it anyway is ignored unless the scope is `registered` and the framing rules accept it; the body is asked for (`needsBody`) only after a registered match.
- **In order:** the vault first reads only what picks the path: `owner.users`, and `head.url` and `head.headers` (a string and a list of `[name, value]` strings, else `EINVAL` with no `scope`). An owner whose `users` isn't `enforce`, and a request that holds anything shaped like a placeholder (`fnox_proxy_` and 24 hex characters), current or retired, of this vault or not, in the URL, a header name or value or a Basic credential, take the path above, unchanged: every field is checked as for every `forward` (malformed ones are `EINVAL`), the owner is refused with `users-off`, and one of no live record is still refused with `no-placeholder` and is never scrub-only. Only then is it classified, from `head.url` alone, in one IndexedDB read of the namespace's MCP registrations, with no key, scrubber, policy or scrub version, so a locked vault, a paused policy and a namespace past the scrub cap classify alike; a failed read is an error with no `scope`. `unmatched` and `conservative` answer at once, before the method, stamp, exit or traits are checked, so any method (`M-SEARCH` too) to an unregistered URL is `unmatched`.
- **The stored servers** are every MCP server URL stored for the namespace, in any state: the page's, the agent's, an agent entry the page's own name shadows, one kept aside in `later` before the upgrade, and kernel loopback ones. An origin hosts one when scheme, host and port are the same, hosts lower-cased without trailing dots, a label with `*` matching any label. A URL the vault can't parse is on such an origin when its scheme and host, as written, are.
- **Three answers,** decided in this order:
  - **`scope: 'conservative'`, `path-ambiguous`**: on an origin that hosts a stored server, a raw path that is ambiguous (as for every `forward`, after dropping tabs and line breaks), or a URL that can't be parsed.
  - **`scope: 'registered'`**: the URL lies under a registered MCP server by the existing selection (Model and MCP endpoints, Kernel programs calling a registered MCP server: the same scheme, host and path prefix at any port, a page server winning over an agent one). Only this scope is scrub-only, gets `needsBody` or is audited, and bios infers a call to a registered MCP server only from it.
  - **`scope: 'conservative'`, `mcp-scope-uncertain`**: on an origin that hosts a stored server, a path under the path of one it hosts, compared by segments, lower-cased, with percent-encoded unreserved characters decoded, repeated slashes collapsed and a trailing slash ignored, a segment with `*` matching any one.
  - **`{ unmatched: true }`**, with no other field: anything else.
- **A conservative answer** is always a `403` refusal: never scrub-only, `needsBody` or audited, and neither a registered match nor a nonmatch (No nonmatch without a reply).
- **`unmatched` and `conservative` keep nothing:** no upgrade, audit entry, `usedAt`, pin or other state change, and nothing of the request is stored, logged, audited, cached or echoed. A conservative refusal's reason is fixed text that quotes no part of the URL or headers.
- **Linearization:** `unmatched` comes only from that read, which is its linearization point, and a `classify` answer only from its own read, which is its. A registration whose reply was delivered before bios sent the request or the `classify` is seen, in any vault frame of the storage, since every frame reads the same IndexedDB; one that commits after the read doesn't affect that call, even when bios sends after the registration's reply.
- **A registered call** checks every field as for every `forward`, the method included, and refuses a malformed one with `400` and `request-invalid`. It then runs the one-time upgrade of legacy endpoints and reads the registrations again (`changed` when they no longer select a server). It is then refused, each refusal with `scope: 'registered'`, for: a locked vault (`vault-locked`); a paused policy (`policy-paused`); credentials in the URL (`url-credentials`); a URL that isn't `https:` on 443 or the kernel loopback form (`insecure-destination`); a URL under a model endpoint (`endpoint-model`); an exit with encoded bodies (`502`, `exit-encoded-bodies`); an exit whose raw `manualRedirects` isn't `true` (`exit-follows-redirects`), so every hop of a redirect comes back to bios as a scrubbed 3xx and is classified again; the framing of MCP requests (`mcp-body-framing`, or `{ needsBody: true, scope: 'registered' }`); a `body` that isn't bytes or a string (`400`, `request-invalid`) or is above 32 MiB (`413`, `body-too-large`); the scrub (`503`, `scrub-unavailable`, where other requests get `EAGAIN`; `changed` when the scrub version moved since that read); a stored value, in any form the scrubber knows, in the method, the URL or a header name (`value-in-url`), since those can't be scrubbed safely; CR, LF or NUL in a header value (`header-unsafe`); anything unexpected, a failed read, upgrade or audit transaction included (`503`, `vault-error`). Every outcome after a registered match carries `scope: 'registered'` and is `mode`, `needsBody` or `refused`, never an error and never `unmatched`, and no reason quotes the request.
- **Otherwise the reply** is `{ mode: 'mcp', head, bodyComplete: true, body?, scrubOnly: true, scope: 'registered' }`: the method, URL and header names as sent, and each header value and the body (framed as for MCP requests) scrubbed over every value of the namespace, a JSON body staying valid JSON. No credential is filled in, nothing is pinned and no `usedAt` is set. bios sends exactly that head and body, once, on the exit it chose: no other egress and no replay. The response is scrubbed and widened as for every `forward`.
- **Audited:** in the transaction that writes the entry, the registrations, records, policy and scrub version are read again, and any change since the read after the upgrade refuses with `changed` and writes nothing. Otherwise it adds one `mcp` entry `{ server, uid, tag, scrubOnly: true }`, `server` the selected server's name, scrubbed, with nothing of the head, body, response or any value. The entry records that the vault processed the call, not that bytes were sent, and a reply that arrives after bios's own timeout is no send confirmation.
- **Reading the reply** (`mcpScrub: 2`): a reply with `scope: 'registered'` is a registered call, `unmatched` a definite nonmatch, and `scope: 'conservative'` conservative. Anything else, an error or a reply without `scope` that isn't `unmatched`, is no classification, so unknown. It comes only when `head.url` or `head.headers` is malformed, the owner isn't `enforce`, the request holds anything shaped like a placeholder (the path above), or the endpoints read fails.
- **No nonmatch without a reply:** the vault's only evidence of a definite nonmatch is `unmatched` to that very call, from `forward` or from a `classify` of its destination. A conservative answer, an unknown reply (Reading the reply), a timeout, no connected vault (at startup or after a reload, before the welcome, or a frame that crashed or disconnected) and a vault without `mcpScrub: 2` give neither a nonmatch nor a registered match. What bios does then is its own availability policy (the plain route it selected, [slicc-bios#1192](https://github.com/ai-ecoverse/slicc-bios/issues/1192)), not evidence from the vault. A call the vault has answered with `scope: 'registered'` (from `forward` or `classify`, `needsBody` included) is never sent plain and never replayed, whatever follows. The placeholder path above is unchanged.

**Classifying first** (`mcpClassify: 1`). bios asks about such a request with `classify { url }` before anything else, after its own `enforce` and no-placeholder checks, so ordinary HTTP never sends its headers to the vault:
- **`url`** is the request's scheme, host, optional port and raw path, nothing more: bios cuts the raw URL at the first `?` or `#` and drops any userinfo (the authority up to its last `@`), and doesn't normalize the path, which the ambiguity checks read as sent. A `url` that isn't a string or holds a `?`, a `#` or an `@` in its authority, and any field but `url`, are `EINVAL` with fixed text, and nothing more of it is read.
- **The answer** is the classification above, by the same classifier in the same one read and order, with no key, scrubber or policy, so it answers alike while locked, while paused and past the scrub cap: `{ unmatched: true }`, `{ scope: 'registered' }`, or `{ scope: 'conservative', cause, reason }`, `cause` being `path-ambiguous` or `mcp-scope-uncertain` with `forward`'s fixed reason. An error (a malformed `url`, or a failed endpoints read) is no classification, so unknown. `owner` is no input: it decides the destination's scope only.
- **It writes nothing:** no upgrade, audit entry, `usedAt`, pin or other state change, and it keeps, logs and echoes nothing of the `url`.
- **Then:** on `unmatched`, nothing else of the request is sent to the vault; on `conservative` or an unknown answer neither, and what bios does then is its own policy (No nonmatch without a reply). Only on `scope: 'registered'` does bios call `forward`, with the real head and without `body` until `needsBody`; `forward` classifies again and checks the owner as above, unchanged, so a caller that doesn't classify first stays correct. After a registered `classify`, every `forward` reply but `mode` or `needsBody`, `unmatched` and `conservative` from a registration removed meanwhile included, refuses that call: no plain send and no replay.
- **What crosses:** for `classify`, only that `url`; for a registered call's `forward`, the whole head, plus the body after `needsBody`.

### Sessions

**`sessionMaterialize`** (§3.19, a page op bios relays unchanged from the kernel) hands the kernel's TLS writer the secrets for one kernel-terminated TLS session (A2), for protocols `forward` can't carry: an http1 header on a kernel-made connection, SMTP AUTH, or pg's cleartext password or SCRAM-SHA-256. The kernel asks only after its own handshake verified the host (SNI, chain and hostname, whatever the caller's flags), never on a plaintext leg. It substitutes only at the position, uses each value once within 60 s, keeps it out of every process, fd, file, log and telemetry, and scrubs the session's read side (S2) for the values and their encodings. The vault picks the rules, so the kernel never parses `/etc/fnox/config.toml`.

```js
port.postMessage({ v: 1, id, op: 'sessionMaterialize', stamp, session, host, port: 587, protocol: 'smtp', position: 'auth-plain', verified: true, handshakeAt, exit, placeholders });
```

The fields are the kernel's session attestation:
- `stamp`: the kernel's stamp of the process that owns the socket; `users` must be `enforce` (else `EACCES` "kernel users must be enforce").
- `session`: the kernel's session id, 16 to 128 characters of `A-Z`, `a-z`, `0-9`, `_` and `-`.
- `host`: the name the kernel verified the leaf against, compared lower-cased without one trailing dot; `port`; `protocol` (`http1`, `smtp` or `pg`).
- `position`: `header:<name>` (lower-cased) for http1, else `auth-plain`, `auth-login`, `password-cleartext` or `scram-sha-256`.
- `verified`: the kernel's own verdict on the chain and the name; `handshakeAt`: when the handshake finished (epoch ms).
- `verifiedBy`: `roots` (the default; the kernel's bundled public roots) or `anchored` (a rule's anchors or pins), with `anchor`: base64 of the SHA-256 of the whole DER of the anchor that verified the chain, as `sessionAnchors` gave it, or the pin itself. `anchor` with `roots`, or a missing or malformed one with `anchored`, is `EINVAL`.
- `exit`: the exit the session leaves by (`page`, `proxy`, `tailscale` or `device:<id>`, with the device's `DeviceId`).
- `placeholders` (every position but `scram-sha-256`, which takes `scram` instead): 1 to 16 placeholders, every one found at the position, in one request. `head` (http1 only, required there): `{ method, path }`, the request line's method and target.
- A malformed field is `EINVAL`, and so is a `protocol` other than these or a `position` that isn't its protocol's; neither burns the session.

**The burn.** Once the fields check out, the vault burns the session in IndexedDB, in one transaction, so no vault frame of the namespace, now or after a reload, answers it again until 60 s after the later of the request and `handshakeAt`. Then it refuses the whole request with `EACCES` "session refused: …" when:
- the session already had a request, answered or refused: "this session already had its request";
- `verified` isn't true: "the kernel didn't verify the session's host";
- `handshakeAt` is in the future or more than 60 s ago: "the session is past its 60 s deadline";
- the vault is locked (`EACCES` "vault is locked: …"), at the start or by the point of release (below);
- for http1: an ambiguous path (as in Forward), or a URL under a model or MCP endpoint (Model and MCP endpoints).

**Each placeholder** gets its value only when it is a `secret` record's, holding the placeholder `[secrets]` names, neither removed nor expired, with a session rule of that secret whose `protocol`, `domain`, `port` and position are the session's (and, for http1, whose `methods` and `paths` allow `head`), and whose `[exits]` line, if any, lists `exit`. A session can carry several secrets this way, each by its own rule.

**The point of release.** Just before answering, the records, the accepted policy and the registered endpoints are read again, at a fresh clock, in the transaction that audits the values. A value whose record was removed, expired or rotated meanwhile, or whose rule or `[exits]` line no longer allows it, is withheld. A session past its deadline by then, or an http1 URL now under a registered endpoint, refuses the whole request. If the vault locked before that transaction, it writes nothing and refuses (`vault is locked`).

**The answer** is `{ values: { [placeholder]: value } }` for those, leaving the others out, so the kernel sends them as written. When none gets a value, it's `EACCES` with the first placeholder's reason: "NAME isn't a secret", "a placeholder of no record of this vault", "NAME's [secrets] entry in /etc/fnox/config.toml needs value = "PLACEHOLDER"" (with `cause: 'config-entry'`, Policy), "NAME's placeholder isn't the one /etc/fnox/config.toml names", "NAME was removed", "NAME expired", "no session rule in /etc/fnox/config.toml lets NAME be used", "no session rule lets NAME at PROTOCOL POSITION on HOST:PORT" (with " for METHOD PATH" for http1), "NAME isn't allowed on EXIT", or "the secret or its rule changed meanwhile". Each value handed out adds a `session` audit entry `{ name, session, domain, port, protocol, position, rule, verifiedBy, anchor?, exit, uid, tag }` and sets the record's `usedAt`. `rule` is the number of the rule that allowed it; `verifiedBy` and `anchor` say how the kernel trusted the session (`anchor` only when `anchored`: the anchor's DER SHA-256 or the pin, never a value; entries written before 1.12.1 have neither, which means unknown, never `roots`). It never includes the value. Stored values never hold CR, LF or NUL (Records), so a value can't break out of its position.

**`sessionAnchors`** (§3.19.6) is value-free. When the kernel's bundled roots fail a session only on trust (the leaf names the host and the chain is otherwise valid), it asks with `{ stamp, session, host, port, protocol, exit }` (checked as above; `users` must be `enforce`), and the vault answers `{ anchors, pins }`: every anchor and pin of the session rules for that `protocol`, `domain` and `port` whose secret's `[exits]` line, if any, lists `exit`, without duplicates, or empty lists. It burns nothing and needs no unlocked vault. The kernel then verifies the chain against those anchors only (never the program's `ca`), and asks `sessionMaterialize` with `verifiedBy: 'anchored'` and the `anchor` it used. A placeholder gets its value only by a rule that trusts the session: a rule with anchors or pins needs an `anchored` session whose `anchor` is one of that rule's own ("the anchor that verified the session isn't one of NAME's session rule" otherwise), or `roots = true` for a `roots` session ("NAME's session rule accepts only its anchors and pins, not public roots"); a rule without them takes a `roots` session only. So one rule's anchor never opens another rule's secret, and a pinned host can't fall back to a public CA.

**pg SCRAM-SHA-256** (`position: 'scram-sha-256'`, §3.19.5). The program's pg client computes its `ClientProof` from the password it holds, a placeholder, so the kernel can't see which one it used; the vault finds it from the proof. The request carries `scram: { clientFirstBare, serverFirst, clientFinalBare, proof }` and no `placeholders` (`EINVAL` otherwise; `scram` at any other position is `EINVAL` too):
- `clientFirstBare` is `n=<user>,r=<client nonce>` and `serverFirst` is `r=<nonce>,s=<salt>,i=<iterations>`, with no extensions; the server's nonce must extend the client's, and `i` must be 1 to 100000.
- `clientFinalBare` is `c=<base64>,r=<the server's nonce>`, without anything after. `c=` decodes to exactly one of: the GS2 header `n,,` (`biws`); `y,,` (`eSws`, the program supports binding but saw no `-PLUS`); or `p=tls-server-end-point,,` followed by binding data of a SHA-256, -384 or -512 digest's length (32, 48 or 64 bytes), when the kernel offered `SCRAM-SHA-256-PLUS`. The binding data is opaque: it's used only in the program's AuthMessage, exactly as sent, to match the placeholder's proof, and never returned, logged or audited. Any other `p=` type (`tls-unique`, `tls-exporter`), an authzid, another length, or a malformed or non-canonical `c=` (it must re-encode to itself) is `EINVAL` before the burn.
- `proof` is base64 of the program's 32-byte `ClientProof`. Each message is at most 1024 characters. Anything else is `EINVAL`, before the burn.

The candidates are the placeholders that would pass the per-placeholder checks above for this session (a live `secret` with a `scram-sha-256` session rule for this host and port, whose `[exits]` allow `exit`), never other records; more than 16 is `EACCES` "more than 16 session rules' placeholders to try for SCRAM", before any hashing. For each, the vault computes RFC 5802's `ClientProof` with the placeholder as the password (PBKDF2-SHA-256 over the salt and iterations, then the Client Key, Stored Key and signature over `clientFirstBare,serverFirst,clientFinalBare`) and compares it in constant time. Only placeholders are hashed, never values, so it reveals nothing the program doesn't hold. Exactly one match is handed out as above (re-checked at release, audited with `position: 'scram-sha-256'`); none is `EACCES` "no session rule's placeholder matches the SCRAM proof", and more than one is `EACCES` "more than one placeholder matches the SCRAM proof". The kernel computes the real proof from the value, checks the server's real `v=` before giving the program one made from the placeholder, never passes on a server `e=` derived from the value, and wipes the value and every derived key.

### Model and MCP endpoints

The vault never injects a secret into a model or MCP endpoint, whatever a rule says.

**The built-in list** is generated at build time (`scripts/endpoints.mjs`, into the gitignored `src/endpoints.json`) from every provider base URL in pi-ai's catalog (`@earendil-works/pi-ai`, pinned in `devDependencies` at the version slicc-agent runs), plus:
- `bedrock-runtime.*` and `bedrock-runtime-fips.*.amazonaws.com`;
- Vertex AI's global `aiplatform.googleapis.com` (`google-vertex`);
- Azure OpenAI, AI services and Cognitive Services' OpenAI path (`*.openai.azure.com`, `*.services.ai.azure.com`, `*.cognitiveservices.azure.com/openai`, so Speech, Translator and the other Cognitive Services stay usable by rules);
- Adobe's LLM proxy (`presto.aem.new`, and its earlier `adobe-llm-proxy.paolo-moz.workers.dev`, for the provider `adobe`);
- xAI's SuperGrok billing endpoint (`cli-chat-proxy.grok.com/v1/billing` for the provider `xai`, exactly that path and `GET` only, so slicc-agent can show the weekly allowance);
- model base URLs pi-ai has retired but that still serve models (`opencode.ai/zen`, `api.kimi.com/coding`, `token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1`, `token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1`): the refused set never shrinks when pi-ai drops a URL, though no key goes there.

Each entry is a host (`*` for one label) and a path prefix (`*` for one segment, from templated segments). An entry may instead be an exact path (`exact`) and name the only methods a key is filled for (`methods`): `model` fills under it only at exactly that path with one of those methods, while the refused set still takes its path as a prefix, for every method. The published package's `piAi` field in `package.json` names the pi-ai version the vault was built against, so slicc-agent can check that both run the same catalog; Renovate bumps it with the pin, labelled `pi-ai-lockstep` and never automerged.

**Tenants (V3):** a built-in wildcard named after a tenant setting is bound to the key's own record. `gateway.ai.cloudflare.com/v1/{CLOUDFLARE_ACCOUNT_ID}/{CLOUDFLARE_GATEWAY_ID}/…`, `api.cloudflare.com/client/v4/accounts/{CLOUDFLARE_ACCOUNT_ID}/ai…` and the Azure hosts `{AZURE_OPENAI_RESOURCE_NAME}.openai.azure.com`, `.services.ai.azure.com` and `.cognitiveservices.azure.com/openai` fill a key only where each label or segment equals the record's `settings` entry of that name (Azure's host label case-insensitively, Cloudflare's path segments exactly), when the record has one. A record without them still reaches any tenant on that vendor's domain; re-saving its `settings` binds it. Other wildcards (Bedrock's region, Vertex's location) aren't tenants and stay open.

**Registered endpoints** only ever add, per namespace, and who registers them decides what they do. MCP registrations and page removals match on the pair of `server` and `url` strings, whitespace included; matching one string isn't enough.
- **The page's `endpoints` op** (bios and spectrum, for what the user typed in Settings) adds model base URLs, a custom base URL for one model record as `{ name, url }` (an Azure APIM gateway or a Cloudflare gateway the owner typed for that account, say), and MCP servers. These are trusted and join the refused set. A `{ name, url }` is the only way a key reaches a URL outside the built-in list, and only that record's key: another record of the same provider never goes there. The vault stores the record's provider with it, and drops it when the record is removed.
- **The agent's `endpoints` op** adds MCP servers, which only say where the agent's own `mcp` credentials may go (below). Its model base URLs and `{ provider, url }` entries are kept as URLs only: they never let a key go anywhere and never refuse a secret rule. So a compromised agent worker can neither send a provider's key to a URL of its choosing nor make a user's secret rules inert by registering their host.
  - While a live typed-in `mcp` token (page-sealed and not removed) is bound to a server name by `server`, the vault stores no agent-supplied `tokenUrl` for that name: an agent entry keeps only the `tokenUrl` its server name and URL already had. Inert or expired records still bind; removed ones don't, even while restorable.
  - For an agent-only name, removing the last live typed-in record lets the next agent registration set the `tokenUrl` for OAuth. Removing a record doesn't remove a page registration, one adopted at upgrade included: the page must register the `tokenUrl` itself or remove all its entries for that name before the agent re-registers it. Restoring a typed-in token doesn't take that `tokenUrl` back: a typed-in token is never filled at a `tokenUrl` (below), and a held server name and the first-use pins stay as they are, so a restored token never pins to an agent URL where it couldn't before.
  - While the page has a server name registered, every agent entry under that name is ignored, stored or new: the agent can't add to its `names`, set its `tokenUrl`, or register it at another URL.
- **Upgrade,** once per namespace, at the first hello the vault can scrub at, or before the first MCP credential is used after an unlock (a namespace that first registers anything after the upgrade has nothing to migrate):
  - the `{ provider, url }` entries earlier versions let an agent register are deleted, and never used meanwhile. Those a built-in base URL of that provider doesn't already cover (so not the Adobe proxy every agent registered) are listed as `purged: [{ provider, host }]`;
  - the agent-registered URLs of servers that typed-in `mcp` records are bound to (by `server`; removed but restorable tokens count) are **adopted** into the page's servers, listed as `adopted: [{ server, host }]`, so existing setups keep working and the agent can't retarget them. Only the server's one concrete agent URL is adopted, bare (no `names`, no `tokenUrl`). A name with zero or several URLs, a wildcard URL, or a URL overlapping a page custom model URL is held instead: nothing is adopted, and its tokens never pin on first use until the page registers the server. Concreteness is checked on the parsed host and path: a host `*` written as `%2A` or `＊` is still a wildcard;
  - adoption uses only the pre-upgrade registrations. Agent registrations arriving before migration are kept aside (`later`). For each name the first accepted `tokenUrl` stays, whichever base was registered first; a proposal withheld because of a live typed-in record doesn't count. When `later` is merged, a bare entry contributes no `tokenUrl` and doesn't inherit another base's, and an older `tokenUrl` in the retained registrations wins. Without one, an earlier release's queue with conflicting `tokenUrl`s has no recoverable order: none is kept, and the next eligible registration may set one;
  - one `endpoints` audit entry holds both lists, scrubbed and with hosts only (never paths or queries, where a value could hide); none is written when both are empty.
- **The refused set** is the built-in list and the page's registrations, never the agent's.
- **At policy parse:** a rule that can reach only refused URLs (its domain matches, and the endpoint has no path prefix or every path of the rule lies under it), and an `smtp` or `pg` session rule whose domain matches any endpoint's host, is dropped and listed in `list.refused` with the reason `NAME: host is a model or MCP endpoint; the vault never injects there`. Other rules on the same host stay.
- **At request time:** `forward` refuses any URL under the refused set, before rules: `403 host is a model or MCP endpoint; the vault never injects there`.

**Which MCP credential goes where (§3.16.1).** An `mcp` record is filled only on a server it belongs to, by where it came from:
- **Page-sealed** (stored `source` other than `oauth:mcp` or `process`, whichever op wrote it): on an `https:` URL under a page registration or the first-use pin below.
  - Neither `mcp` nor `forward` fills it at an effective `tokenUrl` of the selected server **or of the record's bound server**. This compares scheme, host, port and path, ignoring query and fragment; for this exclusion only, paths are lower-cased, percent-encoded unreserved characters decoded, repeated slashes collapsed and trailing slashes ignored. A rejected proposal, a shadowed registration or an unrelated server's token URL is no exclusion. When the selected entry reaches this check, `mcp` refuses as for a credential of the wrong server, and `forward` refuses with `mcp-server` and scrubs the reason (empty if it can't be scrubbed safely). Outside the base, `forward` need not select an MCP server at all, and `mcp` can refuse for want of a matching endpoint instead.
  - **Pinned on first use** (TOFU), until slicc-agent hands those URLs to the page: a record without a page server is pinned on the agent's `mcp` path at its first fill, or on a kernel `forward` at the first 2xx relayed through the vault. The pin is that agent server's URL (origin and path prefix), kept as the record's `url` and audited as `endpoints { pinned: { name, server, host } }` (`name` the record's); afterwards the agent's registrations for that server never count. An agent server URL with a wildcard in its parsed host or path never pins, so the token isn't filled there, and a pin to such a URL an earlier release wrote is never filled.
  - The transaction that writes the pin and its audit entry rereads the record and the endpoints. It must find the same placeholder, revision and unpin count, not removed, still unpinned and bound to that server; the name must have no page server and not be held; the agent entry must still be registered at that URL; and the server URL and the request URL (before and after expansion) must still be `https:` on 443 and under no built-in or page-registered model endpoint. Otherwise there's no pin or pin audit entry. This doesn't undo a relayed `forward`; `mcp` refuses a competing pin to a different URL and rechecks the destination before handing back the head.
  - A page registration for the server overrides the pin. Once the page has dropped its registration for a server, the server is held, so its tokens never pin to an agent URL again until the page registers it. The page's `endpoints { unpin: [name] }` clears a pin (audited as `endpoints { unpinned: { name, server, host } }`), so the next use pins again.
- **The agent's sign-ins** (`grant`, source `oauth:mcp`): on any registered `https:` URL of that server, since the agent already held the token.
- **Kernel bridge tokens** (§3.16.3, with their `url`): only on that URL, never pinned on first use. The page can't write a URL-less bridge token: `seal` with source `process`, and a metadata-only `put` that would leave a process MCP record without its URL, are `EINVAL`. A bundle import refuses the candidate, since the bundle has no bridge URL.
- **Never** on a kernel loopback URL unless it is a bridge token, and never under a built-in or page-registered model endpoint.

**Kernel programs calling a registered MCP server.** A `forward` that carries no `secret` placeholder and whose URL lies under a registered MCP server isn't refused but handled for that server only, a page server winning over an agent one on the same URL. Only `mcp` records bound to that server (by `server`, or listed in its `names`) and held as above are filled in; a `grant` or `model` placeholder is refused. A request that carries a `secret` placeholder is a secret request, whatever the agent registered: the refused set and the rules decide, so an agent's MCP registration can't make a user's rule inert, and a secret never goes over a kernel loopback `http:` URL ("credentials are sent only over https on port 443"). The reply is in `mode` `mcp` and carries `body`, the complete request body scrubbed over every value, which bios sends instead of its own copy; the response is scrubbed as in Forward; each call is audited as `mcp` with `server`, uid and tag. One that carries no placeholder at all is scrub-only: nothing is filled in (Forward, Requests without a placeholder).

**`http://<port>.kernel.localhost/<path>`** (port 1–65535, never 9222, no explicit port) is the one `http:` form an MCP server may have (§3.16.3). Everything else must be `https:` on 443.

**Local model servers.** A page `{ name, url }` may also be `http:`, for Ollama, LM Studio, llama.cpp or vLLM, on loopback (`127.0.0.0/8`, `[::1]`, `localhost`), the kernel loopback (as above), a private network (RFC 1918, `fc00::/7`, `*.local`) or the tailnet (`100.64.0.0/10`, `*.ts.net`), on any port but 9222 (the kernel loopback without one). An `http:` URL elsewhere, or registered by the agent, is never used. Its key is filled only at the same scheme, host and port, under its path, never at a path, as sent, with an encoded or literal dot-segment, `%2f`, `%5c`, `%25`, `\\`, a space, DEL or control character, or an encoded tab or line break. An `http:` request is refused (`EAGAIN`) if its registration is gone by the time it is prepared. It keeps MCP credentials off that scheme, host and port, and refuses no secret rule, since a secret never goes over `http:`. One on a private network or the tailnet makes the `endpoints` reply `insecure: true`.

**Owner changes and requests in flight.** As a last step before it hands back a prepared head (agent `model`/`mcp`) or a forwarded one (kernel `forward`, scrub-only included), the vault re-reads the endpoints, the records and the scrub version, so an owner change that has committed by then refuses it.
- For `model` and `mcp`, that check takes each filled record as that last read has it, its first-use pin included: a pin another request committed meanwhile refuses a head the pinned record may no longer go to (one for another server that lists it in `names`, say), and the pin this request wrote itself doesn't refuse its head.
- A `forward` runs the injector again on what it re-read, and writes its audit entry only if that gave the same head and nothing has changed since, in the audit's own transaction. A scrub version that moved at any point since the `forward` began refuses it too, so an MCP body is never scrubbed without a value held when it began.
- So a rule, exit, policy, record or endpoint change that has committed by then refuses it with `403 the endpoints changed meanwhile; send it again`, leaving no audit entry and no `usedAt`. Otherwise a request prepared before an owner change (the page removing, rotating, unpinning or re-registering something) may complete under the earlier state; the next request sees the change. A first-use pin never commits under the earlier state: it is written only under what its own transaction reads.
- This applies only to the owner's own changes: what the agent or a kernel program registers or sends never widens a binding, whatever the timing.

### The agent's ops

| op | fields | reply |
|---|---|---|
| `redact` | `texts`: strings and bytes | `{ texts, hits, version }`: each text scrubbed, in the same order, a string for a string and a `Uint8Array` for bytes; `hits` totals `{ name, form, count }` |
| `redactStream` | `stream` (an id) | `{ stream, idleMs, version }`; at most 64 streams per port (`EAGAIN`) |
| `push` | `stream`, `chunk` (bytes) | `{ chunk, version }`: what can be released, scrubbed, as a `Uint8Array` |
| `idle` | `stream` | `{ chunk, version }`: a held tail under 16 bytes, after `idleMs` without input |
| `end` | `stream` | `{ chunk, hits, version }`: the rest, and the stream is gone; `hits` totals every match the stream released |
| `drop` | `stream` | `{}` |
| `endpoints` | `model?`: https base URLs, or `{ provider, url }` (kept as its `url` only); `mcp?`: `{ server, url, names?, tokenUrl? }` or a URL string | `{ ok: true }`. Registrations only add: the first `tokenUrl` accepted for a server name stays, deferred registrations included, and the upgrade discards conflicting deferred values if no retained older registration settles the conflict. No new `tokenUrl` is stored while a live typed-in token is bound to the name. New entries re-check the policy and push `changed`. An agent's registrations never let a model key go anywhere and never refuse a secret rule (Model and MCP endpoints) |
| `model` | `provider?`, `request`: `{ method, url, headers: [name, value][], body?: string \| bytes }` | `{ request, hits, version }`, the request prepared for the agent's transport (below) |
| `mcp` | `server`, `request` (the same shape) | `{ request, hits, version }` (below) |
| `records` | — | `{ records: [{ kind, name, placeholder, state, provider?, server?, expiresAt?, settings? }] }`: the namespace's `model` and `mcp` records that aren't removed, `state` being `ready`, `expired` or `refreshing` (expired with a refresh source), and `settings` scrubbed over every value. An entry whose name holds a value is dropped; so is a record whose name, provider or server holds one, and an `expiresAt` whose digits are a value. Never a value, a `secret` or a `grant`. The records are read and scrubbed under one scrub version (retried, then `EAGAIN` while values keep changing); `EACCES` while locked before the first unlock |
| `grant` | `provider`, `name`, `response`, `settings?` for a model-provider sign-in (below), or `server`, `response` (the token endpoint's body, a string or bytes), `oauth` (`{ tokenUrl, clientId, scope?, resource? }`), `name?` (a record name; anything else is `EINVAL`) | `{ response, records: [{ kind, name, placeholder }], expiresAt? }`; an MCP sign-in requires an effective registered `tokenUrl`. A mismatch can name a live typed-in blocker (MCP OAuth, below) |
| `refresh` | `server` or `provider`, `name?` | `{ state: 'refreshed', expiresAt? }`: refreshes that server's or provider's token in the vault (Tokens and refresh). `expiresAt` is left out when its digits are a value before or after the refresh (the replaced and new token included), or when any other value changed while it ran. `ENOENT` when it has none, `EINVAL` when it has several and no `name` picks one |

**Preparing model and MCP requests (§3.12).** Every model and MCP request of the agent worker goes through `model` or `mcp`, with or without a credential; the response comes back to the worker directly.
- **The head carries no value:** checked with the scrubber from before and after any refresh or rotation during the request, a raw value (in any form the scrubber knows) in the method, the URL, a header name or a header value is `EACCES` ("the request head carries a value; send its placeholder instead"). The host of a fixed built-in endpoint (one without a `{…}` part, such as `api.business.githubcopilot.com`) is left out of that check, since it is the vault's own constant and a GitHub Copilot token spells its endpoint's host; the rest of the URL and every templated host are checked.
- **The body** (a string or bytes, at most 32 MiB of UTF-8) is scrubbed over every value of the namespace (S4) with both of those scrubbers, so neither a token refreshed for this request nor a value rotated meanwhile slips through, and keeps its type; placeholders in it are left alone.
  - A JSON body (a string, or UTF-8 bytes, that `JSON.parse` reads) stays valid JSON, so a match never cuts one of its escapes: each string, names included, is scrubbed decoded and written back with `JSON.stringify` only when that changed it, and everything else is kept byte for byte. A match left across tokens or in a number turns the smallest string, number or container holding it into a JSON string of its scrubbed text; if a form of a value were still left after that, the whole body is scrubbed as text.
  - The walk takes any depth, and finds each such match from where the scrubbed body first differs, so it scans the body about twice. A JSON body of more than 200,000 strings, numbers and containers is scrubbed as text, and so is one whose walk would scan more than 4 times its length plus 1 MiB, so the scrub stays linear in the body.
- **The URL** must be `https:`; for `mcp` it may be the kernel loopback `http://<port>.kernel.localhost/…` (port 9222 refused) under that server's own loopback registration, and for `model` it may be under a page `{ name, url }` that is a local `http:` one (Model and MCP endpoints). Anything else is `EACCES` ("model and MCP requests go out over https only").
- **The credential goes in by placeholder.** The worker sets a provider's API key (or `mcp.json`'s `${NAME}`) to the record's placeholder from `records`, and the vault replaces it with the value **only in the headers and the URL** (URL-encoded there), never in the body.
  - Every placeholder of the namespace in the headers or URL must belong to the target, else `EACCES` ("NAME isn't a credential of TARGET; secrets are never sent to model or MCP endpoints"): for `model`, a `model` record of that `provider`; for `mcp`, an `mcp` record bound to that `server` or listed in its `names` (a typed-in one never at a `tokenUrl` of that server), or a bridge token sealed by a program only when the server's registration has exactly its `url` and the request is under that `url` itself (never at the server's `tokenUrl`).
  - A `secret` or `grant` is never filled in, nor a credential whose value contains or equals another record's value in any form the scrubber knows except a 16-character fragment (`EACCES`).
  - Every string in the replies of `model`/`mcp` (outside the prepared head), `records`, `grant` and `refresh`, and every error message that names caller or record data, is scrubbed over every value; an error message whose replacement still matches a value is empty. A number whose digits are a value is left out.
- **Its own URLs only.** `model` fills a key only under that provider's built-in base URL (pi-ai's catalog; at an exact or method-restricted entry only at that path with those methods) or a `{ name, url }` the page registered for that very record (never the agent; same scheme and port, and never at an ambiguous path as `forward` refuses it). `mcp` fills only under that server's registered URL (same scheme and port) or at exactly its `tokenUrl`, by the rules of Model and MCP endpoints (a page-sealed credential under its page registration or by TOFU, subject to the token-endpoint exclusions; a bridge token only at its loopback URL).
  - `mcp` refuses ambiguous raw paths as `forward` does. If a credential filled into the URL path contains `/`, `\` or `%`, the expanded path contains `%2F`, `%5C` or `%25`, so `mcp` refuses with "invalid MCP destination"; kernel `forward` checks only the URL as sent. When placeholders change the URL, `mcp` checks both the template and the fully expanded destination against every filled record before pinning and again before releasing the head. A refusal never quotes the expanded destination.
  - Elsewhere a filled placeholder is `EACCES` ("NAME is sent only to TARGET's own endpoints"). A request without such a placeholder needs no credential binding: subject to those URL checks it is only scrubbed, so OAuth discovery and client registration work.
- **`provider` is optional:** without it, the provider is that of the single `model` placeholder in the headers and URL; with none or several, nothing is filled.
- **An expired record** with a refresh source is refreshed first, once per prepared request however often its placeholder appears, through `egress` (`EACCES` "NAME expired; refreshing" if that fails); one without is `EACCES` "NAME expired". A removed record is `EACCES`. A vault locked before its first unlock is `EACCES` ("unlock the vault to continue").
- **Consistency:** if the namespace's values change while a request is prepared by more than the one change each of its own refreshes makes, it's `EAGAIN` ("prepare the request again"), and a credential that a refresh rebinds to another provider or server is `EACCES`. `grant`'s kept fields have the returned tokens replaced by their placeholders directly, and its record names and `expiresAt` are scrubbed against a value stored meanwhile.
- **The reply carries the value,** in `request.headers` or `request.url`, for the worker's transport to send at once. It is never logged, stored, retried from storage or shown; after a 401 the worker calls `refresh` once and prepares the request again.

**MCP OAuth (`grant`).** The worker registers the server with its `tokenUrl`, sends the code exchange through `mcp` (to exactly `tokenUrl`, with no credential), and hands the token endpoint's body to `grant`, holding it only in transit.
- `oauth.tokenUrl` must be `https:` (`EINVAL` otherwise, like the rest of `oauth`) and the server's registered `tokenUrl`, else `EACCES` "TOKENURL isn't the registered tokenUrl of SERVER". If SERVER has an agent entry but no page registration or effective `tokenUrl`, and a live typed-in record is bound to it, the message is "TOKENURL isn't the registered tokenUrl of SERVER. That server name is bound to typed-in token NAME; remove all typed-in tokens bound to it in Settings or use another server name", NAME being the first live blocker by name (the current state, not an earlier registration attempt). The finished message, NAME included, is checked against stored values and the incoming response tokens: a match drops the explanation, and if the plain message isn't safe either, or the response tokens can't be checked, the message is empty.
- A server or record name that holds a stored value or one of the returned tokens, in any encoded form, is `EINVAL`. The body is checked as for a refresh (an object with a string `access_token`, no `error`, `token_type` Bearer if present, a valid `expires_in`), and every token must be a valid value (`EINVAL` otherwise), before anything is stored.
- The access token is sealed as an `mcp` record bound to `server`, named `name` or `<SERVER>_ACCESS_TOKEN` (upper-cased, other characters as `_`, `MCP_` before a leading digit), with source `oauth:mcp` and `expiresAt` from `expires_in`. A `refresh_token` is sealed as a `grant` named `<name>_GRANT` with `oauth` and the same `server`, and becomes the token's refresh source. A live `<name>_GRANT` that isn't this token's own (a sign-in's, say) is `EEXIST`, checked in the writing transaction; a re-grant without a `refresh_token` removes the token's old grant unless another live credential shares it.
- Both records are written in one transaction, so `grant` stores all or nothing. A `grant` whose access-token name is already bound to another server is `EEXIST`, checked in the same transaction. The reply's `response` is JSON, a string or bytes like the input, with only `access_token` and `refresh_token` (as their placeholders), any string `token_type`, a numeric `expires_in` that isn't a stored value, and string `scope` scrubbed over every value; every other field, `id_token` included, is dropped.

**Model-provider sign-ins (`grant { provider }`, §3.12.1).** For the subscription sign-ins `xai`, `kimi-coding`, `openai-codex` and `github-copilot`, the worker runs the device-code flow and hands the vault the final token response as `grant { provider, name, response, settings? }`, `name` being the account's record name. The worker holds that response only in memory and never logs, stores, licks or transcribes it.
- **The token endpoint and client id come from the vault's own table** (`src/providers.ts`, from pi-ai's OAuth modules and checked against the installed pi-ai by a test): `https://auth.x.ai/oauth2/token`, `https://auth.kimi.com/api/oauth/token`, `https://auth.openai.com/oauth/token`. A `server` or `oauth` in the request is `EINVAL`, and any other provider is `ENOTSUP`.
- **GitHub Copilot exchanges instead of refreshing.** Its response holds the short-lived Copilot token as `access_token` and the GitHub token as `refresh_token`. The grant of a `github-copilot` sign-in (source `oauth:github-copilot`, endpoint `https://api.github.com/copilot_internal/v2/token`) is sent through `egress` as `GET` that endpoint with `authorization: Bearer <GitHub token>`, `accept: application/json` and the `editor-version`, `editor-plugin-version` and `copilot-integration-id` pi-ai sends, and no body. A 2xx answer's `token` and whole-second `expires_at` are read as `{ access_token, token_type: 'Bearer', expires_in }`, the expiry five minutes early (never below 0), then checked like any refresh response. Any other 2xx answer is `refresh failed: invalid_copilot_token`, a 401 is `invalid_grant` (GitHub revoked the token: the grant is dead), and any other status is `refresh failed: status <status>`. The key fills at `https://api.individual.githubcopilot.com` (pi-ai's catalog) and at `https://api.business.githubcopilot.com` and `https://api.enterprise.githubcopilot.com`, where Copilot Business and Enterprise send their seats.
- **The response** is checked like an MCP grant's, except that a missing `token_type` is taken as `Bearer` (none of these providers' clients reads it); one present and not `Bearer` is still refused.
- **The records:** the access token becomes a `model` record of `provider`, source `oauth:<provider>`, with its `expiresAt`; the refresh token, if any, a `grant` record `<name>_GRANT` that refreshes through `egress` as usual. Both are written in one transaction. The reply is `{ records: [{ kind, name, placeholder }], expiresAt? }`.
- **Its name and settings** (its own or, without any, those it inherits from the name's record, removed or not, checked in the writing transaction, which is `EAGAIN` if a value was sealed meanwhile) may hold neither a returned token nor a stored value (`EINVAL`). `<name>_GRANT` must be free or this record's own grant, checked in the transaction that writes them (`EEXIST`); a removed grant still counts as another credential's while that removed credential can be restored. Over an earlier OAuth key whose grant has another name, that grant is removed unless shared. `response` is a string or bytes (any `ArrayBufferView`).
- **Under an existing name:** a record of another provider, even a removed one, is `EEXIST`. An earlier sign-in of the same provider is rotated, keeping its placeholder; if the new response has no `refresh_token`, the old grant is removed with it unless another live credential still refreshes from it. A key the user pasted (any source but `oauth:`), live or removed within the 30 days it can be restored (one removed longer ago is gone, whatever its provider), is kept restorable: the sign-in replaces it (same placeholder), and `restore` of that name brings the pasted key back with its own source, settings, expiry and refresh link, and removes the sign-in's grant (unless shared). `list` marks such a record `replaced: true`. The stashed key stays encrypted under the vault key (re-sealed when the lock changes), is scrubbed like any value, and is what `export` writes for that name, with the pasted key's own settings and expiry.
- **Remove** of the `model` record removes its grant too; `restore` restores both (for a record without a pasted key underneath).
- **Refresh failures:** the provider refusing the refresh is `EACCES "refresh failed: <code>"`. After `invalid_grant` the grant is dead (not asked again), `records` shows the key `expired`, and it isn't filled any more (`EACCES` "NAME expired; sign in again"), whatever its `expiresAt`, until a new sign-in. A network failure (`ENOTCONN`, `ETIMEDOUT`) keeps it `refreshing`.

**Bytes** are any `ArrayBufferView` (`Uint8Array`, `Int8Array`, `DataView`, a `Float32Array`, a Node `Buffer`), read as exactly its own bytes from `byteOffset` for `byteLength`, never the rest of its buffer. Anything else, a bare `ArrayBuffer` included, is `EINVAL` ("chunk must be bytes", or "texts must be a list of strings and bytes").

**Streams.** A stream is compiled against the namespace's values when it opens; when they pass the scrub cap (Scrub state) or can't be compiled, `redactStream` answers `EAGAIN` ("the vault's values changed; open the stream again and push from its start") and no stream opens. When the values change while it's open, its scrub is widened exactly as a `forward` response's is (Forward: the same triggers, compile over the kept values, swap in one transaction, limits of 256 kept values and 128 KiB, shared widened scrubs, and 3 tries), not the stream ended. The differences:
- `push`, `idle` and `end` run in the order they arrive, and each reads the scrub version and scrubs inside the same read transaction.
- At the swap, the held tail is every byte pushed and not yet returned. It is scrubbed again from its first byte, then that op's own bytes, and the reply's `chunk` is both in that order, so the agent just keeps pushing, never replaying input.
- Where a response would be cancelled, that op answers `EAGAIN` with the message above: nothing derived from it is returned, any held tail is dropped, and the stream is gone.
- `redactStream`'s `version` is the scrub version the stream opened at; each `push`, `idle` and `end` replies with the version its `chunk` was scrubbed at, the vault's current one (the same until a change, the newer one from the swap on). Every open stream is widened on its own next op after each change, so a change costs each open stream one compile, of up to the namespace's values plus what it keeps.

`redact` and `redactStream` need a compiled scrubber: with the lock on, before the first unlock since the frame loaded, they answer `EACCES` ("unlock the vault to continue"). They never return a value: matches are replaced, everything else passes through.

### The button (`button.html`)

A popup needs a click inside a vault document, so this button is the way into the lock popup. The embedder loads `https://vault.sliccy.ai/button.html` in an iframe and, after `load`, posts:

```js
frame.contentWindow.postMessage({ type: 'slicc-vault', v: 1, op: 'button', button: config }, 'https://vault.sliccy.ai');
```

**`config`** (`ButtonConfig` in the types):

| field | values | default |
|---|---|---|
| `intent` | `{ kind: 'unlock' }`, `{ kind: 'protect' }`, or `"auto"` | `"auto"` |
| `label` | text instead of the default label | per intent |
| `size` | `s`, `m`, `l` (24, 32 and 40 px high) | `m` |
| `variant` | `accent`, `primary`, `secondary` | `secondary` |
| `treatment` | `fill`, `outline` | `fill` |
| `quiet`, `disabled` | booleans | `false` |
| `scale` | `medium`, `large` | `medium` |
| `theme` | `light`, `dark` | the system's colour scheme |
| `dir`, `lang` | `ltr`/`rtl`, a language tag | `ltr`, `en` |

- **Sending `op: 'button'` again updates the same button in place.** The frame doesn't reload, and only the fields given apply on top of the defaults.
- `{ op: 'focus' }` moves keyboard focus into the button.
- `unlock` is labelled `Unlock vault`, and `protect` (set up or remove the lock) `Vault lock`. `"auto"` shows `Unlock vault` while the vault is locked, and otherwise no button at all (size 0×0).
- The background is transparent, and the button sits inside a 2 px inset so its focus ring isn't clipped. Pass `theme` to match the page: Chrome paints an iframe opaque when its colour scheme differs from the embedder's, so the frame takes the scheme of `theme`, and the browser default without it.

**Events** to the embedder, all `{ type: 'slicc-vault', v: 1, event, ... }`:
- `ready`, once;
- `size { width, height, inset }`, on every change, so the embedder sizes the iframe to it;
- `label { label }`, on every change, for the iframe's `title`;
- `focus { direction: 'next' | 'previous' }`, when Tab or Shift+Tab leaves the button;
- `popup { intent, state }`, `state` being `opened`, `done`, `cancelled`, `closed` (the window closed without an answer) or `blocked` (the browser blocked the window).

### The value frame (`value.html`)

The user answers an `ask`, or types the value of a page `enter`, inside this frame, so neither seven's page nor spectrum ever sees a typed value or can click Allow for the user. bios embeds it like the button (no sandbox, so Unlock can open the popup) and, after `load`, posts:

```js
frame.contentWindow.postMessage({ type: 'slicc-vault', v: 1, op: 'value', request, config: { theme, dir, lang, scale } }, 'https://vault.sliccy.ai');
```

- **The request** is read by its id in the frame's namespace (Namespaces). Sending `op: 'value'` again updates the same frame in place (`config` as for the button: `theme`, `dir`, `lang`, `scale`), and another `request` starts over. `{ op: 'focus' }` focuses its first control.
- **It shows,** per `mode` (a page `enter` request is always `enter`): for `enter`, a masked field labelled `Value for NAME` (`Replace the value of NAME` with `replace`), checked as you type by the rules of Records (at least 8 bytes, no CR, LF or NUL, no placeholder), and **Save** (Enter in the field saves too); for `reveal`, `EXE gets the plaintext of NAME` and **Allow**, a negative button. While the vault is locked it shows `Unlock the vault to continue.` and **Unlock**, which opens the popup for `unlock`, and then the above.
- **Save and Allow stay disabled for 500 ms** each time they appear, so a click meant for something else can't land on them. Neither has an "always".
- **Save** seals the value as Asks describe, or for a page `enter` as a record of its `kind` and binding with source `settings` (a rotation that keeps the placeholder over a live one), then empties the field and drops the value. **Allow** marks the request allowed, and is refused while locked. For an ask no core frame holds (Asks), both seal and allow nothing: the ask is withdrawn and the frame ends with `gone`. A seal answers an `ask`, `value` or `enter` request only when it is the record of the kind (`secret` but for `enter`) and name asked for, with source `settings` (`EINVAL` otherwise). Either then shows nothing more. A refused seal leaves the value in the field and says why.
- The background is transparent; the content sits inside a 2 px inset and takes the width it's given.

**Events** to the embedder, all `{ type: 'slicc-vault', v: 1, event, ... }`:
- `ready`, once;
- `size { width, height, inset }`, on every change;
- `focus { direction: 'next' | 'previous' }`, when Tab or Shift+Tab leaves the frame;
- `escape`, on Esc (not while composing): the embedder treats it as Deny;
- `done { request, state: 'sealed', name, placeholder, record }` (the sealed record's name, placeholder and state) or `done { request, state: 'allowed' }`, when the user answered here, after the vault documents were told of the change;
- `gone { request, state }`, when the request ended elsewhere (cancelled, withdrawn, expired or answered in another frame);
- `error { code, message }`: `ENOENT` for a request this namespace doesn't hold or that isn't an ask, or why a seal or Allow failed. Never a value.

### The popup (`popup.html`)

The button writes its intent to `intents` under a random 128-bit nonce and opens `/popup.html#<nonce>` in a 460×680 window. The popup claims that intent and shows the namespace it was opened for; without a valid nonce it shows only "Nothing to do here". It asks the browser to make the vault's storage persistent.

| intent | what the popup does |
|---|---|
| `unlock` | unlocks with the passkey or passphrase, then closes |
| `protect` | while unlocked: **Protect with a passkey** (WebAuthn PRF), **Protect with a passphrase**, or, once protected, **Lock now** and **Remove protection** |

- A locked vault asks to be unlocked first, whatever the intent.
- A wrong passphrase or passkey says so ("That passphrase doesn't unlock this vault."), and a wrong passphrase is cleared from the field.
- A new passphrase needs at least 12 characters, typed twice. The popup says what's missing as you type, and **Protect** stays disabled until both fields pass.
- **Remove protection** asks first: "Remove protection? The vault will unlock by itself on this device."

### Types for bios and spectrum

The npm package `@ai-ecoverse/slicc-vault` exports only TypeScript types, built from `src/contract.ts` (`exports` stays that one types entry; `dist/site` and `dist/headers.json` ship beside it as files):
- the port API: `Hello`, `Greeting`, `Request`, `Reply`, `VaultEvent`, `Role`, and `ResponsePart` and `ResponseAck` for a `forward` port;
- the button (`ButtonConfig`, `ButtonMessage`, `ButtonEvent`), the value frame (`ValueConfig`, `ValueMessage`, `ValueEvent`) and the page's `enter` (`EnterOptions`, `EnterResult`);
- asks (`AskRequest`, `AskReply`, `Requester`, `AskMode`, `SudoStdin`) and the popup (`PopupIntent`, `PopupState`);
- the page's results (`SealResult`, `ImportResult`), and the data Settings shows (`SecretView`, `McpView`, `VaultStatus`, `ScrubState`, `PendingRequest`, `AuditEntry`, `ExitPolicyView`, `VaultList`);
- `Availability` (`connecting`, `waiting`, `locked`, `ready`), for bios to tell spectrum "waiting for the vault" and "unlock the vault to continue".

They mean:
- **`EpochMs`**: milliseconds since the epoch. **`DeviceId`**: the stable id of a linked device's link certificate, the same id bios uses for linked devices and trays, in `sourceDevice`, `device:<id>` exits (and `[exits]` lines) and `ExitPolicyView.devices[].device`; never a display name.
- **`Rule`**: as in Policy: `domain` an exact lower-case host, `header` a lower-case header name, **empty `methods` or `paths` meaning any**. A rule with `protocol` (`http1`, `smtp`, `pg`) is a session rule, with its `port`, its `position` for smtp and pg, and its trust anchors `anchors`, `pins` and `roots`; show it as "PROTOCOL on host:port".
- **`exec`**: `false` means the value is never revealed to a program; `any`, `argv` (with `execArgv`, the allowed argv prefixes) and `shell` are the `[exec]` modes under which `fnox exec` may hand it to a program.
- **`exits`** is present only when `/etc/slicc/secrets-policy.toml` restricts that secret; absent means every exit (`page`, `proxy`, `tailscale`, `device:<id>`).
- **`url` and `pinned` in `list`** (`mcp` records): the URL a credential is bound to, the full URL scrubbed over every value, and `pinned: true` when that binding is a first-use pin (§3.16.1) rather than a kernel bridge's. A page registration for the server overrides a pin, so compare it with the page's own registrations.
- **Bindings in `list`:** read under one scrub version (retried, then `EAGAIN`); `provider`, `server` and `settings` are scrubbed over every value (a setting whose name holds one is dropped), and left out while the vault is locked before its first unlock.
- **`kind`**: `secret` (a credential programs use through rules), **`grant`** (a sign-in's refresh token, never injected; show it as "Sign-in"), `model` (a model provider key), `mcp` (an MCP server credential). `provider` and `account` name the service and the signed-in account where one is known; a `model` record always has its `provider`, an `mcp` record may have its `server`, and either may carry non-secret `settings`.
- **Who did it:** `uid` and `tag` are the kernel stamp for entries a program or the agent caused (`/dev/sealed` seals, `forward`, `mcp`, `materialize`, `session`). Every entry from a page-role op (`put`, `seal`, `remove`, `restore`, `import`, `policy`) and from the vault itself (`refresh`, `endpoints`) has `uid: null, tag: null`, older entries included. Spectrum shows page ops as "by you", `refresh` and `endpoints` as "automatically", and `policy` entries with no "by …".
- **`AuditEntry`**:
  - `endpoints` is vault-originated: the upgrade's `purged` (show it as "Removed custom model URLs an agent set") and `adopted` ("Kept the MCP servers your tokens use"), a `pinned` MCP token ("pinned to <host>", with an Unpin action) and an `unpinned` one;
  - `forward` is a use of a value in a request, with the exit that carried it;
  - `mcp` is a kernel program's call to a registered MCP server (`scrubOnly: true`, with only `server`, `uid` and `tag`, for one that carried no credential);
  - `session` is a value handed to the kernel for a verified TLS session (show it as "Sent over PROTOCOL to host", with "trusted by public roots" or "trusted by its pinned anchor" from `verifiedBy`, and nothing when an older entry has no `verifiedBy`);
  - **`materialize` is shown as "Revealed to a program"**;
  - `reveal` (`AskRevealEntry`) is an `ask` whose value went to the program `exe`, with the `requester` kind;
  - a `seal` with `request` answered that request; `seal`, `remove`, `restore` and `policy` (with its `changes`) record changes;
  - every entry has a `seq` for paging.
- **`SessionTarget`**: a `sessionMaterialize` request's protocol, position and what goes with it: `placeholders` (and `head` for http1) for every position but `scram-sha-256`, which takes `scram` (a `ScramExchange`) and no `placeholders`.
- **`VaultList.mcp`** lists usable `mcp` records for bios's jerk `status`, without a placeholder or source (`list`); treat every entry as usable, whatever its `state`.
- **`ErrorCause`**: the machine-readable `cause` on `VaultError`, on `ForwardResult`'s `refused` and on `TestVerdict` (the `/dev/sealed` `test` reply): `policy-paused`, and on `forward` and `test` one per check (see `cause`). **`ConfigEntry`** is why a `[secrets]` entry left its record `inert`, the `configEntry` of `/dev/sealed` `list` and `status` (Policy).
- **`VaultList.refused`** lists rules the vault dropped because they name a model or MCP endpoint.
- **`PendingRequest.prompt`** is untrusted, agent-written text of at most 200 characters.
- **`PendingRequest` of kind `ask`** also has `mode`, `reveal`, `replace` and `requester`. `requester` came from the kernel and bios, so it can be shown as trusted, unlike `prompt`.
- **`ExitPolicyView`** is read-only: the secrets `/etc/slicc/secrets-policy.toml` restricts to certain exits.

### Release and deploy

- **CI** is one caller workflow, `ci.yml`, that runs [slicc-shared-web's `pipeline.yml`](https://github.com/ai-ecoverse/slicc-shared-web#pipeline) at the same tag as the `@ai-ecoverse/slicc-shared-web` devDependency, with `secrets: inherit`, on pull requests, on the merge queue (`merge_group`) and on `main`. It lints everywhere. On pull requests and in the merge queue it runs the integration tests (`test/integration/*.test.mjs`, split by timings across the pipeline's shards, Chrome for Testing from `slicc-cdp install-browser`, headed on Xvfb). On pull requests it runs a Claude and a Codex review. On `main` it runs semantic-release, with no tests. `ci / integration` and `ci / review` are the checks to require.
- **Node:** the release job runs on Node `>=26.13.0 <27` (the pipeline's `release-node-version`) and every other job on Node 26 (`node-version`), because the integration tests run slicc-kernel, which needs Node 26.
- **Concurrency:** a pull request's runs share one concurrency group, keyed by its number, so a newer push cancels its older run. A run on `main` or in the merge queue that has started is never cancelled, not even by a late run of a pull request just merged. GitHub keeps at most one pending run per group, so a newer push to `main` replaces a pending one that hasn't started; the newer run releases everything since the last tag, so no release is lost.
- **Runners:** the pipeline picks its own (its self-hosted pool, a hosted runner for a fork's pull request and for the release). No workflow names a self-hosted runner label, and a pull request from a fork gets no review. `ci.yml` is the only workflow, so nothing deploys outside the pipeline. `workflows.test.mjs` keeps all of this so.
- **Releases** run only on a push to `main`, in the pipeline's release job, in the `production` environment. semantic-release tags a version from the conventional commits and publishes the package to npm with trusted publishing, which names `ci.yml` (`fledgling.workflow`; `npm run trust` registers it). The published files are `dist/types`, `dist/site` and `dist/headers.json`; `exports` stays the types entry.
- **Production deploy:** when semantic-release tags a new version, the pipeline's `after-release` command (in `ci.yml`) builds with that version and publishes `dist/site/` to `vault.sliccy.ai` from the `production` environment. A push to `main` that releases nothing deploys nothing.
- **Dependencies:** the packages of ours that the site bundles (`@ai-ecoverse/slicc-scrub` and `@ai-ecoverse/jerk-oauth`) are `dependencies`, which Renovate's `config:recommended` commits as `fix(deps)`, so each bump releases and deploys; every other bump is `chore(deps)` and waits for the next release. `dependencies.test.mjs` keeps `dependencies` to exactly the packages of ours that `src/` imports.
- **Previews:** every pull request publishes its branch to `vault-<label>.sliccy.ai` through the pipeline's `deploy` input (in `ci.yml`), in the `staging` environment. It builds with `VAULT_VERSION=0.0.0-$GITHUB_SHA` and writes the published URL to `$GITHUB_OUTPUT` as `url`, so the tests and reviewers get it as `STAGING_URL`. The publish route takes the label from the pull request token's `head_ref`, the branch. A branch without a pull request publishes nothing, and a preview publishes nothing to npm and makes no tag or release; the merge queue deploys nothing. The preview needs no secret, so `deploy-secrets` is unset, which since slicc-shared-web v2.11.2 hands the `deploy` command no secret at all.
- **Publishing:** both deploys use GitHub's OIDC token against sliccy-ai's `/api/publish` route (`edge/publish.mjs`), with no stored secret. `edge/publish.mjs` ends with the verdict line `publish: PASS <url> <sha>`, and both fail without it, so a script that exits without publishing can't read as a pass. It runs as the main module also through a symlinked checkout or workspace (both sides of that check are real paths). A `manifest` answer without an `https://` URL fails the publish.
