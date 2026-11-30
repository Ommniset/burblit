

import sodium from 'libsodium-wrappers';

let ready: Promise<void> | null = null;

export function initSodium(): Promise<void> {
  if (ready === null) {
    ready = sodium.ready;
  }
  return ready;
}

export function toBase64(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.ORIGINAL);
}

export function fromBase64(text: string): Uint8Array {
  return sodium.from_base64(text, sodium.base64_variants.ORIGINAL);
}


export async function verifyX25519Exchange(): Promise<Uint8Array> {
  await initSodium();

  // crypto_box keypairs are X25519 keypairs.
  const alice = sodium.crypto_box_keypair();
  const bob = sodium.crypto_box_keypair();

  const aliceView = sodium.crypto_scalarmult(alice.privateKey, bob.publicKey);
  const bobView = sodium.crypto_scalarmult(bob.privateKey, alice.publicKey);

  if (!sodium.memcmp(aliceView, bobView)) {
    throw new Error('X25519 smoke test failed: the two parties derived different secrets');
  }

  return aliceView;
}

export { sodium };
