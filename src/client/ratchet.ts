
import { sodium } from './crypto';

/** Chain keys, root keys and message keys are all 32 bytes. */
export const KEY_BYTES = 32;

const MESSAGE_KEY_LABEL = 'Burblit-ratchet-message-key-v1';
const NEXT_CHAIN_KEY_LABEL = 'Burblit-ratchet-chain-next-v1';
const ROOT_KEY_LABEL = 'Burblit-ratchet-root-next-v1';
const ROOT_CHAIN_LABEL = 'Burblit-ratchet-root-chain-v1';

export interface ChainStep {
  /** Replaces the chain key that produced it. The old value must be discarded. */
  nextChainKey: Uint8Array;

  /** Encrypts exactly one message, and is deleted immediately afterwards. */
  messageKey: Uint8Array;
}

export interface RootStep {
  /** Replaces the root key that produced it. */
  nextRootKey: Uint8Array;

  /** Seeds a fresh symmetric chain for the new Diffie-Hellman ratchet step. */
  chainKey: Uint8Array;
}


export function advanceChain(chainKey: Uint8Array): ChainStep {
  return {
    messageKey: sodium.crypto_generichash(
      KEY_BYTES,
      sodium.from_string(MESSAGE_KEY_LABEL),
      chainKey
    ),
    nextChainKey: sodium.crypto_generichash(
      KEY_BYTES,
      sodium.from_string(NEXT_CHAIN_KEY_LABEL),
      chainKey
    ),
  };
}

export function advanceRoot(rootKey: Uint8Array, dhOutput: Uint8Array): RootStep {
  const nextRootKey = sodium.crypto_generichash(
    KEY_BYTES,
    concat(sodium.from_string(ROOT_KEY_LABEL), dhOutput),
    rootKey
  );

  const chainKey = sodium.crypto_generichash(
    KEY_BYTES,
    concat(sodium.from_string(ROOT_CHAIN_LABEL), dhOutput),
    rootKey
  );

  return { nextRootKey, chainKey };
}

function concat(left: Uint8Array, right: Uint8Array): Uint8Array {
  const combined = new Uint8Array(left.length + right.length);
  combined.set(left, 0);
  combined.set(right, left.length);
  return combined;
}

export function wipe(key: Uint8Array): void {
  key.fill(0);
}
