import type { PrekeyBundle } from './protocol';

/** Length of the root key, in bytes. Fixed by the ratchet, not by the agreement. */
export const ROOT_KEY_BYTES = 32;

export type AgreementMode = 'x25519' | 'hybrid';

export interface InitiationResult {
  rootKey: Uint8Array;
  header: Uint8Array;
}

export interface ResponseResult {
  rootKey: Uint8Array;
}

export interface KeyAgreement {
  /** Identifies the construction, for negotiation and for benchmarking. */
  readonly mode: AgreementMode;

  /**
   * Derives a root key as the initiating party, from the recipient's
   * published bundle. Returns the header that lets the recipient derive the
   * same value.
   */
  initiate(peerBundle: PrekeyBundle): Promise<InitiationResult>;

  /** Derives the same root key as the responding party, from the header. */
  respond(header: Uint8Array): Promise<ResponseResult>;
}
