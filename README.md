# slicc-vault

![Sliccy, a felt ice-cream cone, gets a numbered ticket at a cloakroom full of keys](https://raw.githubusercontent.com/ai-ecoverse/slicc-vault/main/docs/hero.webp)

slicc-vault keeps SLICC's secrets away from the model. It is a small static site on its own origin, `vault.sliccy.ai`, that holds the sealed secrets, OAuth tokens and model and MCP credentials of SLICC seven. Programs and the agent only ever see placeholders like `fnox_proxy_0123456789abcdef01234567`. The vault puts the real value in at the last moment, only where a root-owned policy allows it, and scrubs every value out of what comes back.

## Why a separate origin

seven's origin runs the agent worker, its tools and the kernel's programs. The vault lives on another origin, so its IndexedDB, its keys and its stored values are out of their reach. seven talks to the vault only through `postMessage` ports, and the vault decides what each port may do. A value crosses into seven's page only in transit, for one of a few narrow purposes.

The vault has no network stack either. It fetches only its own `config.json` and `embedders.json`. [slicc-bios](https://github.com/ai-ecoverse/slicc-bios#vault) sends every request the vault prepares.

## What you can rely on

- **No secret value ever reaches the model provider.** Everything the agent reads passes the vault's scrubber first, and a secret is never filled into a model or MCP endpoint, whatever a rule says.
- **The vault runs on its own origin.** Nothing on seven's origin can read its storage or keys.
- **Only root sets the rules.** They come from two root-owned files the kernel attests (see [Policy](#policy)). No program, agent or page op can write them.
- **Model and MCP credentials go only to their own provider or server.** A model key is filled in only for that provider's URLs, an MCP token only for its own server.
- **Programs' uses are audited.** Each value filled in for a program adds an audit entry, which never holds the value.
- **Values are encrypted at rest** under a non-extractable key. You can add a passkey or passphrase lock (see [Locking](#locking)).
- **Optional features are flagged.** `status.capabilities` names the optional features this vault has. Check a flag before you use its feature.

## How it fits together

| who | what it does with the vault |
|---|---|
| [slicc-bios](https://github.com/ai-ecoverse/slicc-bios#vault) | embeds the core frame as a hidden iframe, relays the kernel's `/dev/sealed` requests, forwards program requests through its exits and sends the vault's refresh requests |
| [slicc-spectrum](https://github.com/ai-ecoverse/slicc-spectrum#ui) | shows Settings › Secrets, the lock button and the value frame of an ask |
| [slicc-agent](https://github.com/ai-ecoverse/slicc-agent#use) | gets an `agent` port: it redacts tool output there and has its model and MCP requests prepared there |
| [slicc-kernel](https://github.com/ai-ecoverse/slicc-kernel#api) | attests the policy files, serves `/dev/sealed`, and redeems `fnox exec` tickets and TLS session secrets |
| [fnox](https://github.com/ai-ecoverse/fnox#get-started) | the secret manager programs use: `fnox exec` and the proxy rules of `/etc/fnox/config.toml` |
| [slicc-jerk](https://github.com/ai-ecoverse/slicc-jerk#how-it-works) | signs in to services and keeps the tokens here through `/dev/sealed` |
| [slicc-scrub](https://github.com/ai-ecoverse/slicc-scrub) | the scrubber that replaces values in output |

## Install

The TypeScript types for embedding the vault are on npm:

```sh
npm install @ai-ecoverse/slicc-vault
```

The package exports only types, `dist/types/contract.d.ts`, built from [`src/contract.ts`](src/contract.ts): the port API, the button, the value frame, asks and what Settings shows. It also ships the built site as `dist/site` and its headers as `dist/headers.json`, for a host that serves the vault itself.

## Using it

Load `https://vault.sliccy.ai/` in an iframe and, after `load`, hand it a port:

```js
const { port1: port, port2 } = new MessageChannel();
iframe.contentWindow.postMessage({ type: 'slicc-vault', v: 1, op: 'hello', role: 'page', sudoGid }, 'https://vault.sliccy.ai', [port2]);
port.onmessage = ({ data }) => console.log(data);
port.postMessage({ v: 1, id: 1, op: 'put', name: 'GITHUB_TOKEN', value: token });
```

The vault answers `{ v: 1, op: 'welcome', role, status }`, then `{ v: 1, id: 1, op: 'put', name: 'GITHUB_TOKEN', placeholder: 'fnox_proxy_…', state: 'inert' }`. The secret becomes `active` once `/etc/fnox/config.toml` names its placeholder in a rule. From then on a program that sends `Authorization: Bearer fnox_proxy_…` to that host gets the real token filled in, and the response comes back scrubbed.

- **Who gets an answer:** only a parent window whose origin is in the vault's embedder list.
- **Namespaces:** every record, request and audit entry belongs to the embedding origin, so a branch preview of bios gets its own empty vault.
- **Errors** are `{ v: 1, id, error: { code, message, cause? } }` with errno names. Match on `cause`, never on `message`.
- **Roles:** `page` (the default) is bios and spectrum. `agent` is the agent worker's port: it can scrub text and streams, and prepare, sign in and refresh its own model and MCP credentials, nothing more.

The page ops people use most:

| op | what it does |
|---|---|
| `status` | lock state, scrub state, pending requests, capabilities and the policy verdict |
| `list` | what Settings › Secrets shows: records, rules, exits and recent audit entries |
| `put` | stores a value typed in Settings, as a `secret`, `model` key or `mcp` credential |
| `enter` | asks the user to type a value in the value frame, so it never passes through the page |
| `seal` | stores a value bios got itself, such as a token it minted. `uids: [1000]` binds a secret to those kernel users (see [How a value reaches a program](#how-a-value-reaches-a-program)). Re-sealing a name keeps its placeholder, and the value it replaces stays scrubbed until the next re-seal |
| `remove`, `restore` | removes a record (kept 30 days, then deleted) or brings it back |
| `policy` | hands the vault the attested policy files |
| `import`, `export` | moves records in and out (see [Import and export](#import-and-export)) |
| `lock` | drops the key everywhere while a lock is set |
| `audit` | pages through the audit log, newest first |

The exact shapes of every op, reply and event are the published types. The behaviour behind them is pinned by the integration tests in [`test/integration/`](test/integration).

## Documents and hosting

`npm run build` writes a flat static tree to `dist/site/`:

| file | what it is |
|---|---|
| `index.html` | the core frame, embedded by bios as a hidden iframe |
| `button.html` | the lock button. A popup opens only from a click inside a vault document, so bios and spectrum embed this wherever the lock is offered |
| `value.html` | the value frame. spectrum shows it inside an ask's dialog, so the user types a value or allows a reveal there, never in seven's page |
| `popup.html` | the vault window, used only to set up or unlock the passkey or passphrase lock |
| `config.json` | the version and `vault.sliccy.ai`'s fallback embedder list |

The bundles hold this repo's code, slicc-scrub and jerk-oauth, plus a KeePass reader that loads only for an import. All wasm is inlined, never fetched.

- **Headers.** A strict Content-Security-Policy, cross-origin isolation, `no-store` on HTML and JSON, and `frame-ancestors` limited to the embedders. [`scripts/headers.mjs`](scripts/headers.mjs) is the one table the build, the package and the tests share.
- **Embedders.** `GET /embedders.json` lists the origins that may embed the vault: on `vault.sliccy.ai`, `https://seven.sliccy.ai` and `https://www.sliccy.ai`. If it's missing, only `vault.sliccy.ai` falls back to `config.json`; every other host fails closed.
- **Hosts.** [sliccy-ai](https://github.com/ai-ecoverse/sliccy-ai) serves the release of `main` at `vault.sliccy.ai` and every other branch at `vault-<label>.sliccy.ai`. seven embeds only `vault.sliccy.ai`.
- **No cached copies.** A vault document is never restored from the back/forward cache, and seven refuses to screen-capture a vault tab.

## Locking

Everything lives in the vault origin's IndexedDB, each value encrypted under one AES-GCM data key. How that key is kept is up to you:

| lock | how it works |
|---|---|
| none (the default) | the key is a non-extractable `CryptoKey`, loaded at start, so there's never a prompt |
| passkey | the key is stored only wrapped, under a key from your passkey (WebAuthn PRF) |
| passphrase | the same, under a passphrase of at least 12 characters |

You set the lock up and unlock it in the popup, which opens from the lock button. Unlocking in one place unlocks every open vault document; **Lock now**, or closing them all, locks them all. While locked, nothing can be sealed and no value is handed out, and the agent's scrubbing waits for the first unlock after a reload, so no unscrubbed output slips through.

In [Crest](https://github.com/ai-ecoverse/sliccy-browser) on iOS, the vault keeps what you store across launches in Crest's own store, sealed under a key that stays in the device's Keychain.

## Policy

The rules come only from two root-owned files in the kernel. bios reads them with [`kernel.attest(path)`](https://github.com/ai-ecoverse/slicc-kernel#api) at boot and whenever either changes, and passes the results on unchanged:

```js
port.postMessage({ v: 1, id, op: 'policy', files: [await kernel.attest('/etc/fnox/config.toml'), await kernel.attest('/etc/slicc/secrets-policy.toml')] });
```

The vault trusts a file only when the kernel enforces users and the file and every directory above it are root-owned, not writable by group or others, on the root file system, with a hash the vault checks itself. An untrusted file changes nothing: the last accepted policy stays, and the reply says why, e.g. `rules not trusted: /etc/fnox/config.toml: kernel users must be enforce`. Deleting a trusted file pauses its rules until it's back.

**`/etc/fnox/config.toml`** says where a secret may be sent, read the way fnox reads it:

```toml
[secrets]
GITHUB_TOKEN = { provider = "seven", value = "fnox_proxy_0123456789abcdef01234567" }

[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
header = "authorization"
methods = ["GET", "POST"]
paths = ["/repos/**"]
```

- A secret is `active` when its `[secrets]` entry holds the record's own placeholder and a rule names it; until then it's `inert`.
- A rule names one exact host. `header` defaults to `authorization`; empty `methods` or `paths` mean any. In paths, `*` stays within a segment and `**` crosses segments. A broken rule is dropped with a warning; the rest still counts.
- `scheme = "bearer"` fills the header only when its value is exactly `Bearer <placeholder>`. A Basic credential or any other form is refused with `rule-scheme`.
- **Session rules** add `protocol` (`http1`, `smtp` or `pg`), `port` and, for smtp and pg, a `position` such as `auth-plain` or `scram-sha-256`. `anchors`, `pins` and `roots` say which certificates the session must be verified against.
- A rule that could reach only model or MCP endpoints is dropped.

**`/etc/slicc/secrets-policy.toml`** is read by the vault only:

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

| table | what it controls |
|---|---|
| `[exec]` | whether `fnox exec` may give a program the real value: `true` for any program but a shell or interpreter, `{ argv = [[…]] }` for the listed command prefixes, `{ shell = true }` for anything. Without a line, never |
| `[exits]` | optional: limits a secret to the exits listed (`page`, `proxy`, `tailscale`, `device:<id>`) |
| `[limits]` | how often exec may reveal a secret, per secret and user (defaults as above) |
| `[reveal]` | `agent = false` refuses every agent request to reveal a stored value. By default the user is asked each time |

Every accepted change is audited.

## How a value reaches a program

A program holds only the placeholder. The vault fills the value in at one of three points, each checked against the policy at that moment and audited, and never while the kernel isn't enforcing users:

- **Forward** (HTTP). bios hands the vault each kernel request that carries a placeholder. The vault matches `[[proxy.rules]]` and `[exits]`, fills the rule's header (`Bearer …`, `token …` and `Basic` all work), and scrubs the response. Anything else is a `403` with a one-line reason.
- **Exec** (`fnox exec`). fnox gets a 30-second ticket for the exact program, arguments and directory. When the kernel starts the child, the vault hands over the values only if the `[exec]` grant still allows that program, and for `true` only if no non-root user can change it.
- **Sessions** (TLS the kernel terminates: http1, SMTP and Postgres). Once per verified session, the vault hands the kernel's TLS writer the values its session rules allow.

A secret bios sealed with `uids` is bound to those kernel users. Forward, `test`, exec, sessions, a `value` request and an `ask` that reveals or replaces the value then work only for a caller with one of those uids; anyone else gets `record-uid`, root included. A program of another uid can't re-seal the name or take it over with a kernel OAuth grant. The binding stays on every re-seal and import, and `list` shows it as `uids`.

## `/dev/sealed`, the vault side

`/dev/sealed` is the kernel device programs such as fnox and jerk use to talk to the vault. bios relays each request unchanged, with the kernel's stamp of who asked, and the vault answers. No reply carries a value, except an `ask` the user allowed.

| op | what a program uses it for |
|---|---|
| `seal` | stores a value under a name and gets its placeholder. A program may rotate a value it sealed itself, never one typed in Settings or imported |
| `placeholder` | looks up a secret's placeholder |
| `list` | lists secrets with their rules and `[exec]` mode, and why an inert one is inert |
| `test` | asks whether a request to a URL would get the value, without sending anything |
| `request` | asks the user, in Settings, for a value or a sign-in |
| `ask` | asks the user for a secret and waits for the answer in one call (`fnox`, `sealed ask`) |
| `status`, `cancel` | follows or cancels one of the caller's own requests |
| `materialize` | gets an exec ticket (see [How a value reaches a program](#how-a-value-reaches-a-program)) |

**Asks.** The user answers an `ask` in the value frame inside seven's dialog, which names the program and whether an agent or a person is behind it: typing a new value (`enter`) or clicking **Allow** to hand a stored one to that program (`reveal`). **Save** and **Allow** stay disabled for half a second when they appear, and neither has an "always". A request waits at most 5 minutes, and each user has at most one waiting for a human.

## Tokens and refresh

The vault never sends anything itself, so sign-ins run in seven's page and the vault keeps only the results:

- **A sign-in** stores the access token as a `secret` with its expiry, and the refresh token as a `grant`, which is never filled into a request or exported.
- **Refresh** happens 5 minutes before expiry: the vault builds the request with [jerk-oauth](https://github.com/ai-ecoverse/slicc-jerk#how-it-works), bios sends it, and the vault checks and stores the answer. The placeholder stays the same, and only one vault tab refreshes a token at a time.
- **A failed refresh** reports the provider's error code, scrubbed. After `invalid_grant` the token needs a fresh sign-in.
- **jerk leases** from a linked device are sealed by bios and announced again when due; a revoked lease is purged at once. Removing a token removes its grant too.

## Kernel OAuth refresh

Programs on the kernel, such as [slicc-jerk](https://github.com/ai-ecoverse/slicc-jerk#how-it-works), can hand a whole public-client OAuth sign-in to the vault, which then owns refresh and rotation. These are `/dev/sealed` ops:

| op | what it does |
|---|---|
| `capabilities` | returns `{ "v": 1, "capabilities": { "kernelOAuth": 1 } }` when the vault and bios both support managed refresh, otherwise `{}` |
| `oauthGrant` | registers an access token, an optional refresh token and the OAuth settings, and answers with the access placeholder |
| `oauthStatus` | reports `ready`, `refreshing`, `expired`, `reauth-required`, `removed` or `locked`, without any network traffic |
| `oauthRefresh` | refreshes now |
| `oauthRemove` | removes the access token and its grant (kept 30 days, like every removal) |

A successful answer looks like:

```json
{ "v": 1, "placeholder": "fnox_proxy_0123456789abcdef01234567", "state": "ready", "expiresAt": 1800003600000, "refreshable": true }
```

- Only form-POST refresh for public clients (`authMethod: 'none'`) is supported; a client secret is refused, never echoed.
- It needs enforced users and root or a cone (the `sudo` group). A non-root user manages only their own sign-ins.
- No answer includes the refresh token, the OAuth settings or the provider's response. The access placeholder survives every refresh and re-sign-in.
- The probe needs bios to vouch for the transport too, so an old kernel, bios or vault never silently falls back to access-only sealing.

## Model and MCP credentials

The agent puts a record's placeholder where the API key goes and sends the request to its `agent` port. The vault fills the value into the headers or URL, only for that record's own provider or server, scrubs every value out of the body, and the worker sends it at once, never logging or storing it.

- **Model keys** are filled only under their provider's built-in base URLs (pi-ai's catalog) or a URL the user typed in Settings for that record, such as a gateway or a local Ollama server.
- **MCP credentials** go only to their own server: one registered in Settings, the URL a kernel bridge sealed it for, or the server it was first used on (pinned until you unpin it).
- **Sign-ins** for MCP servers and for `xai`, `kimi-coding`, `openai-codex` and `github-copilot` go straight to the vault and refresh like any token. An `openrouter` sign-in hands over the key OpenRouter minted for SLICC: it never expires, so it has nothing to refresh.
- **The agent can't widen anything:** its registrations never let a key go elsewhere or change what Settings set. A `secret` or `grant` is never filled into a model or MCP request.

## Import and export

Settings › Secrets reads the file and password; both need the vault unlocked.

- **Export** writes a backup of secrets, model keys and MCP credentials under a passphrase of at least 12 characters. Grants need a fresh sign-in instead. Until the first export, `status.backupReminder` reminds you.
- **Import** first lists the candidates, then seals the ones you pick. An existing name keeps its placeholder and its `uids`; a backup's `uids` bind only a name the import creates.

| kind | from |
|---|---|
| `bundle` | a vault export. Records keep their placeholders, so the policy files still match |
| `keepass` | a KeePass database (KDBX 3 or 4), one secret per entry with a password, named after its title |
| `six` | SLICC six's `secrets.env`. Its `NAME_DOMAINS` lines become suggested `[[proxy.rules]]` to add with `sudo` |

## Develop

```sh
npm install
npm run build      # dist/site, dist/headers.json and dist/types
npm run lint
npm test           # integration tests in Chromium
npm run test:unit  # unit tests, in the gitignored test/unit/
npm start          # the vault on http://vault.sliccy.localhost:8790 and a test embedder
```

- **Integration tests** in [`test/integration/`](test/integration) specify the vault's behaviour, one file per behaviour. They run the built vault behind the production headers with test embedders on `*.sliccy.localhost`, using [slicc-shared-web's harness](https://github.com/ai-ecoverse/slicc-shared-web#integration-test-harness); `kernel.test.mjs` runs exec end to end against the real slicc-kernel.
- **Unit tests** cover every changed line of `src/`; the pre-commit hook checks it.
- **CI** ([`ci.yml`](.github/workflows/ci.yml)) runs [slicc-shared-web's pipeline](https://github.com/ai-ecoverse/slicc-shared-web#pipeline): lint, integration tests, AI review and a `vault-<label>.sliccy.ai` preview on every pull request. A release from `main` publishes the package to npm and deploys `vault.sliccy.ai`.

## Where to go next

- How seven wires the vault into the page: [slicc-bios › Vault](https://github.com/ai-ecoverse/slicc-bios#vault).
- Settings › Secrets and the lock button: [slicc-spectrum › UI](https://github.com/ai-ecoverse/slicc-spectrum#ui).
- How the agent uses credentials: [slicc-agent › Use](https://github.com/ai-ecoverse/slicc-agent#use).
- Policy attestation: [slicc-kernel › API](https://github.com/ai-ecoverse/slicc-kernel#api).
