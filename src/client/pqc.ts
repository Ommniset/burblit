
import type { MLKEM768 } from '@oqs/liboqs-js';

/** Sizes in bytes, from the algorithm's own metadata. Asserted on first use. */
export const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
export const ML_KEM_768_SECRET_KEY_BYTES = 2400;
export const ML_KEM_768_CIPHERTEXT_BYTES = 1088;
export const ML_KEM_768_SHARED_SECRET_BYTES = 32;

export interface KemKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface Encapsulation {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
}

/** Produces an initialised ML-KEM-768 instance. */
export type MlKemFactory = () => Promise<MLKEM768>;

let factory: MlKemFactory | null = null;
let instance: Promise<MLKEM768> | null = null;

/**
 * Supplies the implementation. Called once, at the application's entry point
 * or at the start of a test run.
 */
export function useMlKemFactory(supplied: MlKemFactory): void {
  factory = supplied;
  instance = null;
}

/**
 * Resolves the shared instance, initialising it on first use.
 *
 * Memoised for the same reason `initSodium` is: the WebAssembly module must
 * be instantiated before any call, and several independent parts of the
 * client will need it.
 */
export function initMlKem(): Promise<MLKEM768> {
  if (factory === null) {
    throw new Error('No ML-KEM implementation supplied; call useMlKemFactory first');
  }
  if (instance === null) {
    instance = factory();
  }
  return instance;
}

/**
 * Releases the WebAssembly instance.
 *
 * Only required where instances would otherwise accumulate, such as between
 * test runs; the browser client holds one for the lifetime of the page.
 */
export async function releaseMlKem(): Promise<void> {
  if (instance === null) {
    return;
  }
  const kem = await instance;
  instance = null;
  kem.destroy();
}

export async function generateKemKeyPair(): Promise<KemKeyPair> {
  const kem = await initMlKem();
  return kem.generateKeyPair();
}

/**
 * Generates a shared secret and encapsulates it under the recipient's public
 * key. Performed by the initiating party.
 */
export async function encapsulate(publicKey: Uint8Array): Promise<Encapsulation> {
  if (publicKey.length !== ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Expected a ${ML_KEM_768_PUBLIC_KEY_BYTES}-byte ML-KEM public key, ` +
        `received ${publicKey.length}`
    );
  }
  const kem = await initMlKem();
  return kem.encapsulate(publicKey);
}

/**
 * Recovers the shared secret from a ciphertext. Performed by the responding
 * party, which holds the secret key.
 */
export async function decapsulate(
  ciphertext: Uint8Array,
  secretKey: Uint8Array
): Promise<Uint8Array> {
  if (ciphertext.length !== ML_KEM_768_CIPHERTEXT_BYTES) {
    throw new Error(
      `Expected a ${ML_KEM_768_CIPHERTEXT_BYTES}-byte ML-KEM ciphertext, ` +
        `received ${ciphertext.length}`
    );
  }
  const kem = await initMlKem();
  return kem.decapsulate(ciphertext, secretKey);
}

export async function verifyMlKemExchange(): Promise<{
  sharedSecret: Uint8Array;
  elapsedMs: number;
}> {
  const kem = await initMlKem();

  const started = performance.now();
  const { publicKey, secretKey } = kem.generateKeyPair();
  const { ciphertext, sharedSecret } = kem.encapsulate(publicKey);
  const recovered = kem.decapsulate(ciphertext, secretKey);
  const elapsedMs = performance.now() - started;

  if (
    publicKey.length !== ML_KEM_768_PUBLIC_KEY_BYTES ||
    secretKey.length !== ML_KEM_768_SECRET_KEY_BYTES ||
    ciphertext.length !== ML_KEM_768_CIPHERTEXT_BYTES ||
    sharedSecret.length !== ML_KEM_768_SHARED_SECRET_BYTES
  ) {
    throw new Error('ML-KEM-768 produced values of unexpected length');
  }

  if (
    recovered.length !== sharedSecret.length ||
    !sharedSecret.every((byte, index) => byte === recovered[index])
  ) {
    throw new Error('ML-KEM smoke test failed: the two parties derived different secrets');
  }

  return { sharedSecret, elapsedMs };
}
