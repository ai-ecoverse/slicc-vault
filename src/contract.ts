export type Protocol = 1;
export type MessageType = 'slicc-vault';
export type EpochMs = number;
export type DeviceId = string;

export type RecordKind = 'secret' | 'grant' | 'model' | 'mcp';
export type RecordState = 'active' | 'inert' | 'removed';
export type RecordSource =
  'settings' | 'process' | `jerk:${string}@${DeviceId}` | `oauth:${string}` | `import:${string}`;
export type LockMode = 'auto' | 'passkey' | 'passphrase';
export type RequestKind = 'value' | 'oauth' | 'jerk-seal' | 'jerk' | 'unseal' | 'ask' | 'enter';
export type RequestState = 'pending' | 'done' | 'cancelled' | 'expired' | 'withdrawn';
export type AskMode = 'enter' | 'reveal';
export type SudoStdin = 'tty' | 'none' | 'pipe' | 'file';
export type ErrorCode =
  | 'EINVAL'
  | 'ENOENT'
  | 'EACCES'
  | 'EEXIST'
  | 'EAGAIN'
  | 'ETIMEDOUT'
  | 'ENOTCONN'
  | 'ENOTSUP'
  | 'EIO';
export type ExitName = 'page' | 'proxy' | 'tailscale' | `device:${DeviceId}`;
export type ExecMode = false | 'any' | 'argv' | 'shell';
export type Role = 'page' | 'agent';
export type ConfigEntry = 'no-value' | 'not-a-placeholder' | 'wrong-placeholder' | 'no-entry';

export interface Stamp {
  pid: number;
  ppid: number;
  uid: number;
  gid: number;
  tag: string | null;
  users?: string;
  groups?: number[];
}

export type ErrorCause =
  | 'policy-paused'
  | 'no-placeholder'
  | 'url-invalid'
  | 'placeholder-in-url'
  | 'placeholder-in-header-name'
  | 'url-credentials'
  | 'insecure-destination'
  | 'path-ambiguous'
  | 'exit-encoded-bodies'
  | 'record-removed'
  | 'record-kind'
  | 'record-expired'
  | 'vault-locked'
  | 'oauth-reauth-required'
  | 'oauth-refresh-failed'
  | 'no-rule'
  | 'config-entry'
  | 'rule-domain'
  | 'rule-request'
  | 'rule-exit'
  | 'rule-scheme'
  | 'record-uid'
  | 'placeholder-repeated'
  | 'mcp-server'
  | 'exit-follows-redirects'
  | 'value-overlaps'
  | 'basic-invalid'
  | 'basic-user'
  | 'header-unsafe'
  | 'users-off'
  | 'endpoint-protected'
  | 'endpoint-model'
  | 'mcp-body-framing'
  | 'value-in-url'
  | 'mcp-scope-uncertain'
  | 'request-invalid'
  | 'body-too-large'
  | 'scrub-unavailable'
  | 'vault-error'
  | 'changed';

export interface VaultError {
  code: ErrorCode;
  message: string;
  cause?: ErrorCause;
}

export type SessionProtocol = 'http1' | 'smtp' | 'pg';
export type SessionPosition = 'auth-plain' | 'auth-login' | 'password-cleartext' | 'scram-sha-256';

export interface ScramExchange {
  clientFirstBare: string;
  serverFirst: string;
  clientFinalBare: string;
  proof: string;
}

export type SessionTarget =
  | {
      protocol: 'http1';
      position: `header:${string}`;
      placeholders: string[];
      head: { method: string; path: string };
      scram?: never;
    }
  | {
      protocol: 'smtp';
      position: 'auth-plain' | 'auth-login';
      placeholders: string[];
      head?: never;
      scram?: never;
    }
  | {
      protocol: 'pg';
      position: 'password-cleartext';
      placeholders: string[];
      head?: never;
      scram?: never;
    }
  | {
      protocol: 'pg';
      position: 'scram-sha-256';
      scram: ScramExchange;
      placeholders?: never;
      head?: never;
    };

export interface Rule {
  domain: string;
  header: string;
  methods: string[];
  paths: string[];
  protocol?: SessionProtocol;
  position?: SessionPosition;
  port?: number;
  anchors?: string[];
  pins?: string[];
  roots?: boolean;
  scheme?: 'bearer';
}

export interface RefusedRule {
  secret: string;
  rule: Rule;
  reason: string;
}

export interface SecretView {
  name: string;
  kind: RecordKind;
  placeholder: string;
  state: RecordState;
  source: RecordSource;
  sourceDevice: DeviceId | null;
  provider?: string;
  account?: string;
  server?: string;
  url?: string;
  pinned?: true;
  replaced?: true;
  settings?: Record<string, string>;
  uids?: number[];
  domains: string[];
  rules: Rule[];
  exits?: ExitName[];
  exec: ExecMode;
  execArgv?: string[][];
  createdAt: EpochMs;
  usedAt?: EpochMs;
  expiresAt?: EpochMs;
  removedAt?: EpochMs;
}

export interface Requester {
  kind: 'agent' | 'user';
  name: string;
  where?: string;
  exe: string;
  argv: string[];
  cwd: string;
  tty: string | null;
  stdin: SudoStdin;
}

export interface PendingRequest {
  id: string;
  kind: RequestKind;
  name?: string;
  provider?: string;
  prompt?: string;
  mode?: AskMode;
  reveal?: boolean;
  replace?: boolean;
  requester?: Requester;
  uid: number;
  tag: string | null;
  createdAt: EpochMs;
  expiresAt: EpochMs;
}

export interface ScrubState {
  needed: boolean;
  version: number;
  ready: boolean;
}

export interface Capabilities {
  forward: 1;
  leases: 1;
  kernelOAuth: 1;
  streamWiden: 1;
  mcpScrub: 2;
  mcpClassify: 1;
}

export interface LeaseBinding {
  id: string;
  node: string;
}

export interface VaultStatus {
  version: string;
  protocol: Protocol;
  capabilities: Capabilities;
  origin: string;
  locked: boolean;
  lock: LockMode;
  scrub: ScrubState;
  waiting: PendingRequest[];
  exportedAt: EpochMs | null;
  backupReminder: BackupReminder;
  policy: PolicyFileState[];
}

export type BackupReminder = 'due' | 'dismissed' | null;

export type Availability = 'connecting' | 'waiting' | 'locked' | 'ready';

export type PolicyFile = '/etc/fnox/config.toml' | '/etc/slicc/secrets-policy.toml';

export type PolicyChange =
  | { kind: 'rule'; secret: string; rule: Rule; change: 'added' | 'removed' }
  | { kind: 'exec'; secret: string; from: ExecMode; to: ExecMode }
  | { kind: 'exits'; secret: string; from: ExitName[] | null; to: ExitName[] | null }
  | { kind: 'limits'; field: string; from: number; to: number }
  | { kind: 'reveal'; field: 'agent'; from: boolean; to: boolean };

interface AuditBase {
  seq: number;
  id: string;
  at: EpochMs;
  name: string;
  uid: number | null;
  tag: string | null;
}

export interface ForwardEntry extends AuditBase {
  type: 'forward';
  domain: string;
  method: string;
  path: string;
  rule: Rule;
  exit: ExitName;
}

export interface SessionEntry extends AuditBase {
  type: 'session';
  session: string;
  domain: string;
  port: number;
  protocol: SessionProtocol;
  position: string;
  rule: number;
  verifiedBy?: 'roots' | 'anchored';
  anchor?: string;
  exit: ExitName;
}

export interface McpEntry extends AuditBase {
  type: 'mcp';
  server: string;
  domain: string;
  method: string;
  path: string;
  exit: ExitName;
  scrubOnly?: never;
}

export interface McpScrubEntry {
  type: 'mcp';
  seq: number;
  id: string;
  at: EpochMs;
  uid: number;
  tag: string | null;
  server: string;
  scrubOnly: true;
}

export interface RevealEntry extends AuditBase {
  type: 'materialize';
  exec: ExecMode;
  path: string;
  argv: string;
  argvSha256: string;
  cwd: string;
  pid: number;
  ppid: number;
  ticket: string;
  consumed: boolean;
}

export interface SealEntry extends AuditBase {
  type: 'seal';
  source: RecordSource;
  rotated: boolean;
  rebound?: true;
  request?: string;
}

export interface AskRevealEntry extends AuditBase {
  type: 'reveal';
  uid: number;
  exe: string;
  argv: string;
  cwd: string;
  requester: 'agent' | 'user';
  request: string;
}

export interface RemoveEntry extends AuditBase {
  type: 'remove' | 'restore';
  grant?: string;
}

export interface PolicyEntry {
  type: 'policy';
  seq: number;
  id: string;
  at: EpochMs;
  uid: null;
  tag: null;
  file: PolicyFile;
  sha256: string | null;
  absent?: true;
  accepted: boolean;
  changes: PolicyChange[];
  warning?: string;
}

export interface EndpointsEntry {
  type: 'endpoints';
  seq: number;
  id: string;
  at: EpochMs;
  uid: null;
  tag: null;
  purged?: { provider: string; host: string }[];
  adopted?: { server: string; host: string }[];
  pinned?: { name: string; server: string; host: string };
  unpinned?: { name: string; server: string; host: string };
}

export type AuditEntry =
  | EndpointsEntry
  | ForwardEntry
  | SessionEntry
  | McpEntry
  | McpScrubEntry
  | RevealEntry
  | AskRevealEntry
  | SealEntry
  | RemoveEntry
  | RefreshEntry
  | PolicyEntry;

export interface RefreshEntry extends AuditBase {
  type: 'refresh';
  grant: string;
}

export interface RequestHead {
  method: string;
  url: string;
  headers: [string, string][];
}

export interface RawTraits {
  manualRedirects?: boolean;
  encodedBodies?: boolean;
}

export type ForwardScope = 'registered' | 'conservative';

export type ForwardResult =
  | { mode: 'secret'; head: RequestHead }
  | { mode: 'mcp'; head: RequestHead; bodyComplete: true; body?: Uint8Array }
  | {
      mode: 'mcp';
      head: RequestHead;
      bodyComplete: true;
      body?: Uint8Array;
      scrubOnly: true;
      scope: 'registered';
    }
  | { needsBody: true; scope?: 'registered' }
  | { unmatched: true }
  | {
      refused: { status: number; reason: string; cause: ErrorCause };
      scope?: ForwardScope;
    };

export type ClassifyResult =
  | { unmatched: true }
  | { scope: 'registered' }
  | { scope: 'conservative'; cause: 'path-ambiguous' | 'mcp-scope-uncertain'; reason: string };

export interface TestVerdict {
  verdict: 'inject' | 'refuse';
  reason: string;
  cause?: ErrorCause;
}

export type ResponsePart =
  | {
      op: 'response';
      status: number;
      statusText: string;
      url: string;
      redirected?: boolean;
      headers: [string, string][];
    }
  | { op: 'body'; chunk: Uint8Array }
  | { op: 'end' }
  | { op: 'error'; message: string };

export type ResponseAck = ResponsePart | { op: 'credit'; bytes: number };

export interface McpServerEntry {
  server: string;
  url: string;
  names?: string[];
  tokenUrl?: string;
}

export interface RecordBinding {
  provider?: string;
  server?: string;
  settings?: Record<string, string>;
}

export interface ModelEndpoint {
  provider: string;
  url: string;
}

export interface OutgoingRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body?: string | Uint8Array;
}

export interface AgentRecord {
  kind: 'model' | 'mcp';
  name: string;
  placeholder: string;
  state: 'ready' | 'expired' | 'refreshing';
  provider?: string;
  server?: string;
  expiresAt?: EpochMs;
  settings?: Record<string, string>;
}

export interface ScrubHit {
  name: string;
  form: string;
  count: number;
}

export interface AuditPage {
  audit: AuditEntry[];
  more: boolean;
  next?: number;
}

export interface ExitPolicyView {
  file: '/etc/slicc/secrets-policy.toml';
  sha256: string | null;
  restricted: { name: string; exits: ExitName[] }[];
}

export interface Attestation {
  path: string;
  bytes: Uint8Array;
  uid: number;
  gid: number;
  mode: number;
  ino: number;
  mtimeMs: EpochMs;
  sha256: string;
  users: string;
  onRootFs: boolean;
  parents: { path: string; uid: number; gid: number; mode: number }[];
}

export interface MissingPolicyFile {
  path: string;
  absent: true;
  users: string;
  onRootFs: boolean;
  parents: { path: string; uid: number; gid: number; mode: number }[];
}

export interface PolicyFileState {
  path: string;
  sha256: string | null;
  accepted: boolean;
  warnings: string[];
  absent?: true;
  paused?: true;
}

export interface PolicyResult {
  accepted: boolean;
  files: PolicyFileState[];
  rules: (Rule & { secret: string })[];
  warnings: string[];
}

export interface McpView {
  name: string;
  server: string;
  state: 'ready' | 'refreshing';
}

export interface VaultList {
  secrets: SecretView[];
  mcp: McpView[];
  refused: RefusedRule[];
  audit: AuditEntry[];
  auditMore: boolean;
  exits: ExitPolicyView;
}

export interface SealResult {
  name: string;
  placeholder: string;
  state: RecordState;
}

export type ImportKind = 'bundle' | 'keepass' | 'six';

export interface ImportCandidate {
  name: string;
  kind: RecordKind;
  exists: boolean;
  suggestedRules?: string;
  refused?: string;
}

export type ImportResult =
  | { stage: 'pick'; candidates: ImportCandidate[] }
  | {
      stage: 'done';
      imported: SealResult[];
      skipped: string[];
      reasons?: Record<string, string>;
      outcomes?: ImportOutcome[];
    };

export interface ImportOutcome {
  name: string;
  kind?: RecordKind;
  imported: boolean;
  reason?: string;
}

export type PopupIntent = { kind: 'unlock' } | { kind: 'protect' };

export type PopupState = 'opened' | 'done' | 'cancelled' | 'closed' | 'blocked';

export interface ButtonConfig {
  intent: PopupIntent | 'auto';
  label?: string;
  size?: 's' | 'm' | 'l';
  variant?: 'accent' | 'primary' | 'secondary';
  treatment?: 'fill' | 'outline';
  quiet?: boolean;
  scale?: 'medium' | 'large';
  theme?: 'light' | 'dark';
  dir?: 'ltr' | 'rtl';
  lang?: string;
  disabled?: boolean;
}

export type KernelOAuthState =
  'ready' | 'refreshing' | 'expired' | 'reauth-required' | 'removed' | 'locked';

export interface KernelOAuthConfig {
  tokenUrl: string;
  clientId: string;
  authMethod: 'none';
  scope?: string;
  resource?: string;
}

export interface KernelOAuthIdentity {
  name: string;
  provider: string;
  account: string;
}

export type KernelOAuthRequest =
  | { v: Protocol; op: 'capabilities' }
  | ({
      v: Protocol;
      op: 'oauthGrant';
      accessToken: string;
      refreshToken?: string;
      tokenType?: string;
      expiresAt?: EpochMs;
      oauth: KernelOAuthConfig;
    } & KernelOAuthIdentity)
  | ({ v: Protocol; op: 'oauthStatus' | 'oauthRefresh' | 'oauthRemove' } & KernelOAuthIdentity);

export interface KernelOAuthStatus {
  v: Protocol;
  placeholder: string;
  state: KernelOAuthState;
  expiresAt: EpochMs | null;
  refreshable: boolean;
}

export type KernelOAuthErrorCause =
  'vault-locked' | 'oauth-reauth-required' | 'oauth-refresh-failed';

export interface KernelOAuthError {
  code: ErrorCode;
  message: string;
  cause?: KernelOAuthErrorCause;
}

export interface KernelOAuthDiscovery {
  oauthManaged?: true;
}

export type KernelOAuthReply =
  | KernelOAuthStatus
  | { v: Protocol; capabilities: { kernelOAuth?: 1 } }
  | { v: Protocol; removed: true }
  | { v: Protocol; error: KernelOAuthError };

export type SealedRequest = { v: Protocol; op: string } & Record<string, unknown>;
export type SealedReply = { v: Protocol } & Record<string, unknown>;

export interface AskRequest {
  v: Protocol;
  op: 'ask';
  name: string;
  prompt?: string;
  reveal?: boolean;
  replace?: boolean;
  caller?: Stamp;
  requester: Requester;
}

export type AskReply =
  | { v: Protocol; state: 'done'; placeholder: string; record: RecordState; value?: string }
  | { v: Protocol; state: 'cancelled' | 'expired' | 'withdrawn' }
  | { v: Protocol; error: VaultError };

export type Op =
  | { op: 'sealed'; req: SealedRequest; stamp: Stamp; kernelOAuth?: 1 }
  | { op: 'status' }
  | { op: 'placeholders' }
  | { op: 'list' }
  | { op: 'audit'; before?: number; limit?: number }
  | ({
      op: 'put';
      name: string;
      value: string;
      kind?: 'secret' | 'model' | 'mcp';
      request?: string;
    } & RecordBinding)
  | ({
      op: 'put';
      name: string;
      value?: never;
      kind: 'model' | 'mcp';
      request?: never;
    } & RecordBinding)
  | { op: 'cancel'; request: string; reason?: 'withdrawn' }
  | ({ op: 'enter' } & EnterOptions)
  | { op: 'remove'; name: string; kind?: RecordKind }
  | { op: 'restore'; name: string; kind?: RecordKind }
  | ({
      op: 'seal';
      name: string;
      value: string;
      source: RecordSource;
      kind?: RecordKind;
      expiresAt?: EpochMs;
      refresh?: string;
      oauth?: OAuthConfig;
      request?: string;
      jerk?: JerkResult;
      lease?: LeaseBinding;
      uids?: number[];
    } & RecordBinding)
  | { op: 'forgetLease'; provider: string; lease: string; node: string }
  | { op: 'refresh'; name: string }
  | ({ op: 'answer'; request: string; state: 'progress' | 'done' } & RequestAnswer)
  | {
      op: 'import';
      kind: ImportKind;
      bytes: Uint8Array;
      password?: string;
      pick?: (string | { name: string; kind: RecordKind })[];
    }
  | { op: 'export'; passphrase: string }
  | { op: 'lock' }
  | { op: 'dismissBackupReminder' }
  | { op: 'policy'; files: (Attestation | MissingPolicyFile)[] }
  | {
      op: 'endpoints';
      model?: (string | { name: string; url: string })[];
      mcp?: (string | McpServerEntry)[];
      remove?: {
        model?: (string | { name: string; url: string })[];
        mcp?: { server: string; url: string }[];
      };
      unpin?: string[];
    }
  | {
      op: 'forward';
      head: RequestHead;
      bodyPresent: boolean;
      body?: Uint8Array | string;
      owner: Stamp;
      exit: ExitName;
      rawTraits: RawTraits;
      streamCredit?: boolean;
    }
  | { op: 'classify'; url: string }
  | {
      op: 'materializeConsume';
      ticket: string;
      stamp: Stamp;
      path: string;
      resolved: string;
      argv: string[];
      cwd: string;
      interpreters: string[];
      trusted: boolean;
    }
  | ({
      op: 'sessionMaterialize';
      stamp: Stamp;
      session: string;
      host: string;
      port: number;
      verified: boolean;
      handshakeAt: EpochMs;
      exit: ExitName;
    } & SessionTarget &
      ({ verifiedBy?: 'roots'; anchor?: never } | { verifiedBy: 'anchored'; anchor: string }))
  | {
      op: 'sessionAnchors';
      stamp: Stamp;
      session: string;
      host: string;
      port: number;
      protocol: SessionProtocol;
      exit: ExitName;
    };

export type AgentOp =
  | { op: 'redact'; texts: (string | Uint8Array)[] }
  | { op: 'redactStream'; stream: string }
  | { op: 'push'; stream: string; chunk: Uint8Array }
  | { op: 'idle'; stream: string }
  | { op: 'end'; stream: string }
  | { op: 'drop'; stream: string }
  | { op: 'endpoints'; model?: (string | ModelEndpoint)[]; mcp?: (string | McpServerEntry)[] }
  | { op: 'model'; provider?: string; request: OutgoingRequest }
  | { op: 'mcp'; server: string; request: OutgoingRequest }
  | { op: 'records' }
  | {
      op: 'grant';
      server: string;
      response: string | Uint8Array;
      oauth: OAuthConfig;
      name?: string;
    }
  | {
      op: 'grant';
      provider: 'xai' | 'kimi-coding' | 'openai-codex' | 'github-copilot' | 'openrouter';
      name: string;
      response: string | Uint8Array;
      settings?: Record<string, string>;
    }
  | { op: 'refresh'; server: string; name?: string }
  | { op: 'refresh'; provider: string; name?: string };

export type AgentReply =
  | { op: 'redact'; texts: (string | Uint8Array)[]; hits: ScrubHit[]; version: number }
  | { op: 'redactStream'; stream: string; idleMs: number; version: number }
  | { op: 'push' | 'idle'; chunk: Uint8Array; version: number }
  | { op: 'end'; chunk: Uint8Array; hits: ScrubHit[]; version: number }
  | { op: 'drop' }
  | { op: 'endpoints'; ok: true }
  | { op: 'model' | 'mcp'; request: OutgoingRequest; hits: ScrubHit[]; version: number }
  | { op: 'records'; records: AgentRecord[] }
  | {
      op: 'grant';
      response: string | Uint8Array;
      records: { kind: RecordKind; name: string; placeholder: string }[];
      expiresAt?: EpochMs;
    }
  | {
      op: 'grant';
      records: { kind: RecordKind; name: string; placeholder: string }[];
      expiresAt?: EpochMs;
    }
  | { op: 'refresh'; state: 'refreshed' | 'requested'; expiresAt?: EpochMs };

export type OpReply =
  | { op: 'sealed'; reply: SealedReply }
  | { op: 'status'; status: VaultStatus }
  | { op: 'placeholders'; placeholders: string[]; scrub: ScrubState }
  | { op: 'list'; list: VaultList }
  | ({ op: 'audit' } & AuditPage)
  | ({ op: 'put' | 'seal' | 'remove' | 'restore' } & SealResult)
  | { op: 'cancel'; state: RequestState }
  | ({ op: 'enter' } & EnterResult)
  | { op: 'forgetLease'; forgotten: boolean }
  | ({ op: 'import' } & ImportResult)
  | { op: 'export'; bundle: Uint8Array; count: number }
  | { op: 'lock' }
  | { op: 'dismissBackupReminder'; backupReminder: BackupReminder }
  | ({ op: 'policy' } & PolicyResult)
  | { op: 'endpoints'; ok: true; insecure?: true }
  | { op: 'refresh'; state: 'refreshed' | 'requested'; expiresAt?: EpochMs }
  | { op: 'answer'; state: RequestState }
  | ({ op: 'forward' } & ForwardResult)
  | ({ op: 'classify' } & ClassifyResult)
  | {
      op: 'materializeConsume';
      values: Record<string, string>;
      placeholders: Record<string, string>;
    }
  | { op: 'sessionMaterialize'; values: Record<string, string> }
  | { op: 'sessionAnchors'; anchors: string[]; pins: string[] };

export type Request = Op & { v: Protocol; id: number };

export type Reply =
  (OpReply & { v: Protocol; id: number }) | { v: Protocol; id: number; error: VaultError };

export type ChangedPart = 'secrets' | 'audit' | 'exits';

export type VaultEvent =
  | { v: Protocol; event: 'status'; status: VaultStatus }
  | { v: Protocol; event: 'placeholders'; placeholders: string[]; scrub: ScrubState }
  | { v: Protocol; event: 'changed'; parts: ChangedPart[] }
  | { v: Protocol; event: 'refresh'; name: string; source: RecordSource; expiresAt: EpochMs }
  | { v: Protocol; event: 'egress'; request: EgressRequest }
  | {
      v: Protocol;
      event: 'cancelled';
      request: string;
      kind: RequestKind;
      state: 'cancelled' | 'withdrawn' | 'expired';
    }
  | { v: Protocol; event: 'asked'; call: number; request: string };

export interface JerkRow {
  provider: string;
  name?: string;
  env: string[];
  device?: string;
  signedIn?: boolean;
  user?: string;
  scopes?: string[];
}

export interface RequestAnswer {
  progress?: string;
  exit?: number;
  user?: string;
  scopes?: string[];
  message?: string;
  rows?: JerkRow[];
  placeholder?: string;
}

export interface EgressRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body: string;
}

export type EgressAnswer =
  { status: number; headers: [string, string][]; body: Uint8Array | string } | { error: string };

export interface OAuthConfig {
  tokenUrl: string;
  clientId: string;
  scope?: string;
  resource?: string;
}

export interface JerkResult {
  exit: number;
  user?: string;
  scopes?: string[];
  expires_at?: string;
}

export interface Hello {
  type: MessageType;
  v: Protocol;
  op: 'hello';
  role?: Role;
  sudoGid?: number;
}

export type Greeting =
  | { v: Protocol; op: 'welcome'; role: Role; status: VaultStatus }
  | { v: Protocol; op: 'refused'; error: VaultError };

export type ButtonMessage =
  | { type: MessageType; v: Protocol; op: 'button'; button: ButtonConfig }
  | { type: MessageType; v: Protocol; op: 'focus' };

export type ButtonEvent = { type: MessageType; v: Protocol } & (
  | { event: 'ready' }
  | { event: 'size'; width: number; height: number; inset: number }
  | { event: 'label'; label: string }
  | { event: 'focus'; direction: 'next' | 'previous' }
  | { event: 'popup'; intent: PopupIntent; state: PopupState }
);

export interface EnterOptions extends RecordBinding {
  name: string;
  kind?: 'secret' | 'model' | 'mcp';
  replace?: boolean;
}

export interface EnterResult {
  request: string;
}

export interface ValueConfig {
  theme?: 'light' | 'dark';
  dir?: 'ltr' | 'rtl';
  lang?: string;
  scale?: 'medium' | 'large';
}

export type ValueMessage =
  | { type: MessageType; v: Protocol; op: 'value'; request: string; config?: ValueConfig }
  | { type: MessageType; v: Protocol; op: 'focus' };

export type ValueEvent = { type: MessageType; v: Protocol } & (
  | { event: 'ready' }
  | { event: 'size'; width: number; height: number; inset: number }
  | { event: 'focus'; direction: 'next' | 'previous' }
  | { event: 'escape' }
  | {
      event: 'done';
      request: string;
      state: 'sealed';
      name: string;
      placeholder: string;
      record: RecordState;
    }
  | { event: 'done'; request: string; state: 'allowed' }
  | { event: 'gone'; request: string; state: RequestState }
  | { event: 'error'; code: ErrorCode; message: string }
);
