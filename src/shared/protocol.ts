export const USERNAME_PATTERN = /^[a-zA-Z0-9_-]{3,20}$/;

/** Maximum length of a single message payload, in UTF-16 code units. */
export const MAX_TEXT_LENGTH = 4096;

export const MAX_PAYLOAD_LENGTH = 16 * 1024;

/** Maximum size of a single WebSocket frame, in bytes. Enforced by `ws`. */
export const MAX_MESSAGE_BYTES = 64 * 1024;

/** Standard base64 with optional padding. Key material travels as base64 text. */
export const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

/** Generous upper bound for any single encoded public key or signature. */
export const MAX_KEY_LENGTH = 512;

/** Size of a published one-time prekey batch. */
export const MAX_ONE_TIME_PREKEYS = 100;

/** Per-recipient cap on messages held for an offline user. */
export const MAX_PENDING_PER_RECIPIENT = 200;

/** Maximum accepted body size for the key publication endpoint. */
export const MAX_KEYS_BODY_BYTES = 128 * 1024;

/** ML-KEM-768 keys are far larger than elliptic-curve ones: 1184 bytes encodes to about 1580 characters. */
export const MAX_KEM_KEY_LENGTH = 4096;

// ---------------------------------------------------------------------------
// Client -> server (WebSocket)
// ---------------------------------------------------------------------------

export interface RegisterMessage {
  type: 'register';
  username: string;
}

export interface ChatMessage {
  type: 'chat';
  to: string;
  /** Plaintext today; ciphertext from day 7 onwards. */
  text: string;
  /** X3DH / ratchet header, opaque to the server. Absent until day 6. */
  header?: string;
}

export type ClientMessage = RegisterMessage | ChatMessage;

// ---------------------------------------------------------------------------
// Server -> client (WebSocket)
// ---------------------------------------------------------------------------

export interface InfoMessage {
  type: 'info';
  text: string;
}

export interface ErrorMessage {
  type: 'error';
  /** Machine-readable reason, e.g. `username_taken`, `rate_limit_exceeded`. */
  code: string;
  text: string;
}

export interface IncomingChatMessage {
  type: 'chat';
  /** Set by the server from connection state, never copied from the sender's frame. */
  from: string;
  text: string;
  header?: string;
}

export type ServerMessage = InfoMessage | ErrorMessage | IncomingChatMessage;

// ---------------------------------------------------------------------------
// Prekey registry (HTTP)
//
// Every field below is public key material. Private keys never leave the
// browser that generated them.
// ---------------------------------------------------------------------------

/** Body of `POST /keys`. All values base64-encoded. */
export interface PublishKeysRequest {
  username: string;
  identityKey: string;
  signedPrekey: string;
  /** Signature over the signed prekey, produced with the identity key. */
  signedPrekeySignature: string;
  oneTimePrekeys: string[];
    /** ML-KEM-768 public key, or null from a client without post-quantum support. */
  kemPrekey: string | null;
  kemPrekeySignature: string | null;
}

export interface PrekeyBundle {
  username: string;
  identityKey: string;
  signedPrekey: string;
  signedPrekeySignature: string;
  oneTimePrekey: string | null;
  oneTimePrekeyId: number | null;
    /** ML-KEM-768 public key, or null from a client without post-quantum support. */
  kemPrekey: string | null;
  kemPrekeySignature: string | null;
}

/** True when `value` is a plausible base64 encoding of key material. */
export function isKeyMaterial(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= MAX_KEY_LENGTH &&
    BASE64_PATTERN.test(value)
  );
}

export interface PublishKeysResponse {
  oneTimePrekeyIds: number[];
  kemPrekey: string | null;
}

export interface RegistryStatusResponse {
  identityKey: string;
  /** The published ML-KEM key, or null from a client without post-quantum support. */
  kemPrekey: string | null;
  availablePrekeyIds: number[];
}

/** True when `value` is a plausible base64 encoding of post-quantum key material. */
export function isKemKeyMaterial(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= MAX_KEM_KEY_LENGTH &&
    BASE64_PATTERN.test(value)
  );
}