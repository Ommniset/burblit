import {
  MAX_ONE_TIME_PREKEYS,
  type PrekeyBundle,
  type PublishKeysRequest,
  type PublishKeysResponse,
  type RegistryStatusResponse,
} from '../shared/protocol';
import { initSodium, sodium, toBase64, fromBase64 } from './crypto';
import { generateKemKeyPair, initMlKem, type KemKeyPair } from './pqc';

const DB_NAME = 'burblit';
const DB_VERSION = 1;
const STORE_NAME = 'identities';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface Identity {
  username: string;

  /** Ed25519. Published; converted to X25519 for Diffie-Hellman. */
  identityKeyPair: KeyPair;

  /** X25519. Rotated periodically in a production system; fixed here. */
  signedPrekeyPair: KeyPair;

  /** Detached Ed25519 signature over the signed prekey's public key. */
  signedPrekeySignature: Uint8Array;

  /**
   * One-time prekeys, indexed by the identifier the server assigned at
   * publication. The sender names an identifier in the handshake header, and
   * this map is what lets the recipient find the matching private key.
   */
  oneTimePrekeys: Record<number, KeyPair>;

  kemKeyPair?: KemKeyPair;

  /** Detached Ed25519 signature over the ML-KEM public key. */
  kemPrekeySignature?: Uint8Array;
}

// ---------------------------------------------------------------------------
// IndexedDB access
// ---------------------------------------------------------------------------

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(STORE_NAME)) {
        database.createObjectStore(STORE_NAME, { keyPath: 'username' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function readIdentity(username: string): Promise<Identity | null> {
  return openDatabase().then(
    (database) =>
      new Promise<Identity | null>((resolve, reject) => {
        const transaction = database.transaction(STORE_NAME, 'readonly');
        const request = transaction.objectStore(STORE_NAME).get(username);
        request.onsuccess = () => resolve((request.result as Identity | undefined) ?? null);
        request.onerror = () => reject(request.error);
        transaction.oncomplete = () => database.close();
      })
  );
}

function writeIdentity(identity: Identity): Promise<void> {
  return openDatabase().then(
    (database) =>
      new Promise<void>((resolve, reject) => {
        const transaction = database.transaction(STORE_NAME, 'readwrite');
        transaction.objectStore(STORE_NAME).put(identity);
        transaction.oncomplete = () => {
          database.close();
          resolve();
        };
        transaction.onerror = () => reject(transaction.error);
      })
  );
}

/** Discards stored material for a user, forcing regeneration on next connect. */
export function clearIdentity(username: string): Promise<void> {
  return openDatabase().then(
    (database) =>
      new Promise<void>((resolve, reject) => {
        const transaction = database.transaction(STORE_NAME, 'readwrite');
        transaction.objectStore(STORE_NAME).delete(username);
        transaction.oncomplete = () => {
          database.close();
          resolve();
        };
        transaction.onerror = () => reject(transaction.error);
      })
  );
}

// ---------------------------------------------------------------------------
// Curve conversion
// ---------------------------------------------------------------------------

export function identityPublicToX25519(ed25519PublicKey: Uint8Array): Uint8Array {
  return sodium.crypto_sign_ed25519_pk_to_curve25519(ed25519PublicKey);
}

export function identityPrivateToX25519(ed25519PrivateKey: Uint8Array): Uint8Array {
  return sodium.crypto_sign_ed25519_sk_to_curve25519(ed25519PrivateKey);
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

export function generateOneTimePrekeys(): KeyPair[] {
  const pairs: KeyPair[] = [];
  for (let i = 0; i < MAX_ONE_TIME_PREKEYS; i += 1) {
    pairs.push(sodium.crypto_box_keypair());
  }
  return pairs;
}

export function generateLongTermMaterial(): {
  identityKeyPair: KeyPair;
  signedPrekeyPair: KeyPair;
  signedPrekeySignature: Uint8Array;
} {
  const signing = sodium.crypto_sign_keypair();
  const identityKeyPair: KeyPair = {
    publicKey: signing.publicKey,
    privateKey: signing.privateKey,
  };

  const signedPrekeyPair = sodium.crypto_box_keypair();

  // The signature is what prevents the relay from substituting its own prekey
  // into a bundle it serves. A client that verifies it will not complete a
  // handshake against key material the claimed identity did not vouch for.
  const signedPrekeySignature = sodium.crypto_sign_detached(
    signedPrekeyPair.publicKey,
    identityKeyPair.privateKey
  );

  return { identityKeyPair, signedPrekeyPair, signedPrekeySignature };
}

/**
 * Generates the post-quantum prekey and signs it with the identity key.
 *
 * Kept separate from the classical material because it is asynchronous: the
 * WebAssembly module must be instantiated before a keypair can be produced.
 */
export async function generateKemMaterial(identityPrivateKey: Uint8Array): Promise<{
  kemKeyPair: KemKeyPair;
  kemPrekeySignature: Uint8Array;
}> {
  await initMlKem();
  const kemKeyPair = await generateKemKeyPair();

  return {
    kemKeyPair,
    kemPrekeySignature: sodium.crypto_sign_detached(kemKeyPair.publicKey, identityPrivateKey),
  };
}

// ---------------------------------------------------------------------------
// Registry interaction
// ---------------------------------------------------------------------------

async function registryStatus(username: string): Promise<RegistryStatusResponse | null> {
  const response = await fetch(`/keys/${encodeURIComponent(username)}/status`);
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`Registry status check failed with status ${response.status}`);
  }
  return (await response.json()) as RegistryStatusResponse;
}

async function publish(identity: Identity, oneTimePrekeyPairs: KeyPair[]): Promise<number[]> {
  const body: PublishKeysRequest = {
    username: identity.username,
    identityKey: toBase64(identity.identityKeyPair.publicKey),
    signedPrekey: toBase64(identity.signedPrekeyPair.publicKey),
    signedPrekeySignature: toBase64(identity.signedPrekeySignature),
    oneTimePrekeys: oneTimePrekeyPairs.map((pair) => toBase64(pair.publicKey)),
    kemPrekey: identity.kemKeyPair === undefined ? null : toBase64(identity.kemKeyPair.publicKey),
    kemPrekeySignature:
      identity.kemPrekeySignature === undefined ? null : toBase64(identity.kemPrekeySignature),
  };

  const response = await fetch('/keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    throw new Error(`Key publication rejected with status ${response.status}`);
  }

  const { oneTimePrekeyIds } = (await response.json()) as PublishKeysResponse;

  if (oneTimePrekeyIds.length !== oneTimePrekeyPairs.length) {
    throw new Error('Server returned an unexpected number of prekey identifiers');
  }

  return oneTimePrekeyIds;
}

function indexById(ids: number[], pairs: KeyPair[]): Record<number, KeyPair> {
  const indexed: Record<number, KeyPair> = {};
  ids.forEach((id, index) => {
    indexed[id] = pairs[index];
  });
  return indexed;
}


function canService(stored: Identity, status: RegistryStatusResponse | null): boolean {
  if (status === null) {
    return false;
  }
  if (status.identityKey !== toBase64(stored.identityKeyPair.publicKey)) {
    return false;
  }
  if (stored.kemKeyPair === undefined || stored.kemPrekeySignature === undefined) {
    return false;
  }
  if (status.kemPrekey !== toBase64(stored.kemKeyPair.publicKey)) {
    return false;
  }
  return status.availablePrekeyIds.every((id) => stored.oneTimePrekeys[id] !== undefined);
}


const inFlight = new Map<string, Promise<Identity>>();

export function loadOrCreateIdentity(username: string): Promise<Identity> {
  const existing = inFlight.get(username);
  if (existing !== undefined) {
    return existing;
  }

  const task = resolveIdentity(username);
  inFlight.set(
    username,
    task.finally(() => {
      inFlight.delete(username);
    })
  );
  return task;
}


async function resolveIdentity(username: string): Promise<Identity> {
  await initSodium();

  const stored = await readIdentity(username);

  if (stored !== null) {
    if (canService(stored, await registryStatus(username))) {
      return stored;
    }

    console.warn(`Registry diverged from stored material for ${username}; republishing`);

    // A record written before post-quantum support existed carries no KEM
    // keypair, so one is generated and signed by the existing identity key.
    // The identity itself is preserved.
    const repaired: Identity = { ...stored };
    if (repaired.kemKeyPair === undefined || repaired.kemPrekeySignature === undefined) {
      const kem = await generateKemMaterial(stored.identityKeyPair.privateKey);
      repaired.kemKeyPair = kem.kemKeyPair;
      repaired.kemPrekeySignature = kem.kemPrekeySignature;
    }

    const oneTimePrekeyPairs = generateOneTimePrekeys();
    const ids = await publish(repaired, oneTimePrekeyPairs);
    repaired.oneTimePrekeys = indexById(ids, oneTimePrekeyPairs);

    await writeIdentity(repaired);
    return repaired;
  }

  const { identityKeyPair, signedPrekeyPair, signedPrekeySignature } = generateLongTermMaterial();
  const { kemKeyPair, kemPrekeySignature } = await generateKemMaterial(
    identityKeyPair.privateKey
  );
  const oneTimePrekeyPairs = generateOneTimePrekeys();

  const identity: Identity = {
    username,
    identityKeyPair,
    signedPrekeyPair,
    signedPrekeySignature,
    oneTimePrekeys: {},
    kemKeyPair,
    kemPrekeySignature,
  };

  const ids = await publish(identity, oneTimePrekeyPairs);
  identity.oneTimePrekeys = indexById(ids, oneTimePrekeyPairs);

  // Stored only after a successful publication. Persisting first would leave
  // a client holding private keys whose public halves the registry never
  // received, and which no correspondent could ever use.
  await writeIdentity(identity);
  return identity;
}


export async function verifyBundle(bundle: PrekeyBundle): Promise<boolean> {
  await initSodium();
  try {
    const signedPrekeyValid = sodium.crypto_sign_verify_detached(
      fromBase64(bundle.signedPrekeySignature),
      fromBase64(bundle.signedPrekey),
      fromBase64(bundle.identityKey)
    );

    if (!signedPrekeyValid) {
      return false;
    }

    if (bundle.kemPrekey === null) {
      return true;
    }

    if (bundle.kemPrekeySignature === null) {
      return false;
    }

    return sodium.crypto_sign_verify_detached(
      fromBase64(bundle.kemPrekeySignature),
      fromBase64(bundle.kemPrekey),
      fromBase64(bundle.identityKey)
    );
  } catch {
    // Malformed base64 or a wrong-length key reaches here as an exception.
    return false;
  }
}
