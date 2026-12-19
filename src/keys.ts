import { random, text, utf8 } from './bytes.ts';

export const ITERATIONS = 600000;
const AES = { name: 'AES-GCM', length: 256 } as const;
const KEK_INFO = utf8('slicc-vault/kek/1');
const NONCE = 12;
export const HELD = 'crest';

export interface Sealed {
  iv: Uint8Array<ArrayBuffer>;
  data: ArrayBuffer;
}

export type Kek =
  | { kind: 'passphrase'; salt: Uint8Array<ArrayBuffer>; iterations: number }
  | { kind: 'passkey'; salt: Uint8Array<ArrayBuffer>; credential: string };

export interface Held {
  seal(
    plain: Uint8Array<ArrayBuffer>,
    ad: Uint8Array<ArrayBuffer>
  ): Promise<Uint8Array<ArrayBuffer>>;
  open(
    sealed: Uint8Array<ArrayBuffer>,
    ad: Uint8Array<ArrayBuffer>
  ): Promise<Uint8Array<ArrayBuffer>>;
}

export type DataKey = CryptoKey | Held;

export type Keys = (
  | { mode: 'auto'; dek: CryptoKey | typeof HELD }
  | { mode: Kek['kind']; wrapped: Sealed; kek: Kek }
) & { id: string };

export interface Dek {
  key: DataKey;
  id: string;
}

export function held(key: DataKey): key is Held {
  return 'seal' in key;
}

export function generate(extractable: boolean): Promise<CryptoKey> {
  return crypto.subtle.generateKey(AES, extractable, ['encrypt', 'decrypt']);
}

export async function fromPassphrase(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations = ITERATIONS
): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', utf8(passphrase), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base,
    AES,
    false,
    ['wrapKey', 'unwrapKey']
  );
}

export async function fromPrf(
  output: BufferSource,
  salt: Uint8Array<ArrayBuffer>
): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', output, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: KEK_INFO },
    base,
    AES,
    false,
    ['wrapKey', 'unwrapKey']
  );
}

export async function wrap(dek: CryptoKey, kek: CryptoKey): Promise<Sealed> {
  const iv = random(12);
  return { iv, data: await crypto.subtle.wrapKey('raw', dek, kek, { name: 'AES-GCM', iv }) };
}

export function unwrap(wrapped: Sealed, kek: CryptoKey, extractable = false): Promise<CryptoKey> {
  return crypto.subtle.unwrapKey(
    'raw',
    wrapped.data,
    kek,
    { name: 'AES-GCM', iv: wrapped.iv },
    AES,
    extractable,
    ['encrypt', 'decrypt']
  );
}

export async function encrypt(dek: DataKey, value: string, aad: string): Promise<Sealed> {
  if (held(dek)) {
    const sealed = await dek.seal(utf8(value), utf8(aad));
    return { iv: sealed.slice(0, NONCE), data: sealed.slice(NONCE).buffer };
  }
  const iv = random(12);
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(aad) },
    dek,
    utf8(value)
  );
  return { iv, data };
}

export async function decrypt(dek: DataKey, sealed: Sealed, aad: string): Promise<string> {
  if (held(dek)) {
    const joined = new Uint8Array(sealed.iv.byteLength + sealed.data.byteLength);
    joined.set(sealed.iv);
    joined.set(new Uint8Array(sealed.data), sealed.iv.byteLength);
    return text(await dek.open(joined, utf8(aad)));
  }
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: sealed.iv, additionalData: utf8(aad) },
    dek,
    sealed.data
  );
  return text(plain);
}
