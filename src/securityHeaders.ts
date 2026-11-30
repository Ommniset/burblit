import type { NextFunction, Request, Response } from 'express';

const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "font-src 'self'",
  // Nothing in this application embeds a plugin or another document, and
  // nothing posts a form, so each of these is closed off entirely.
  "object-src 'none'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'none'",
  // Prevents a `<base>` element injected into the document from redirecting
  // every relative URL, including the script tag, to an attacker's origin.
  "base-uri 'none'",
].join('; ');

export function securityHeaders(request: Request, response: Response, next: NextFunction): void {
  response.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);

  // Stops a browser from disregarding the declared Content-Type and guessing
  // from the bytes instead, which is how a file served as text can end up
  // being executed as script.
  response.setHeader('X-Content-Type-Options', 'nosniff');

  // The same instruction as frame-ancestors, for browsers that predate it.
  response.setHeader('X-Frame-Options', 'DENY');

  // Sends no referrer to another origin. This application has no outbound
  // links, but a username in a path should not become something a third
  // party learns if one is added later.
  response.setHeader('Referrer-Policy', 'no-referrer');

  // None of these device capabilities is used, and a policy that denies what
  // is unused costs nothing while removing it from the attack surface.
  response.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
  );

  // Strict-Transport-Security is meaningful only over TLS, and a browser
  // ignores it on a plaintext response. Setting it unconditionally would
  // suggest a protection the development configuration does not have.
  if (request.secure) {
    response.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  next();
}
