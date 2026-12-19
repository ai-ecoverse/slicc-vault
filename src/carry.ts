import { random, utf8 } from './bytes.ts';

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const;
const AES = { name: 'AES-GCM', length: 256 } as const;

export interface Carried {
  from: JsonWebKey;
  iv: Uint8Array<ArrayBuffer>;
  data: ArrayBuffer;
}

export function pair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(ECDH, false, ['deriveKey']) as Promise<CryptoKeyPair>;
}

export function published(key: CryptoKey): Promise<JsonWebKey> {
  return crypto.subtle.exportKey('jwk', key);
}

async function between(own: CryptoKey, other: JsonWebKey, use: KeyUsage): Promise<CryptoKey> {
  const peer = await crypto.subtle.importKey('jwk', other, ECDH, false, []);
  return crypto.subtle.deriveKey({ name: 'ECDH', public: peer }, own, AES, false, [use]);
}

export async function carry(key: CryptoKey, to: JsonWebKey, label: string): Promise<Carried> {
  const own = await pair();
  const iv = random(12);
  const wrapping = await between(own.privateKey, to, 'wrapKey');
  const data = await crypto.subtle.wrapKey('raw', key, wrapping, {
    name: 'AES-GCM',
    iv,
    additionalData: utf8(label),
  });
  return { from: await published(own.publicKey), iv, data };
}

export async function received(
  carried: Carried,
  own: CryptoKey,
  label: string
): Promise<CryptoKey> {
  const wrapping = await between(own, carried.from, 'unwrapKey');
  return crypto.subtle.unwrapKey(
    'raw',
    carried.data,
    wrapping,
    { name: 'AES-GCM', iv: carried.iv, additionalData: utf8(label) },
    AES,
    false,
    ['encrypt', 'decrypt']
  );
}
