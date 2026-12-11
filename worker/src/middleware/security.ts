/**
 * Security middleware:
 * - Strict HTTP security headers (CSP, HSTS, X-Content-Type-Options, Referrer-Policy)
 * - Canonical Cloudflare Turnstile server-side siteverify (fail-closed)
 * - Cookie & CSRF token utilities
 */

import type { MarketplaceEnv } from '../env';

export const SESSION_COOKIE_NAME = 'abm_session';

export function applySecurityHeaders(response: Response, opts?: { isHtml?: boolean }): Response {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  if (opts?.isHtml) {
    headers.set(
      'Content-Security-Policy',
      [
        "default-src 'self'",
        "script-src 'self' https://challenges.cloudflare.com",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' https://avatars.githubusercontent.com https://github.com data:",
        "frame-src https://challenges.cloudflare.com",
        "connect-src 'self'",
        "font-src 'self' data:",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
      ].join('; '),
    );
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  return applySecurityHeaders(new Response(JSON.stringify(body), { status, headers }));
}

export function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse({ error: { code, message } }, status);
}

export function parseCookie(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function buildSessionCookie(token: string, maxAgeSec: number, secure = true): string {
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/marketplace',
    `Max-Age=${maxAgeSec}`,
  ];
  if (secure) attrs.push('Secure');
  return attrs.join('; ');
}

export function clearSessionCookie(secure = true): string {
  return buildSessionCookie('', 0, secure);
}

export interface TurnstileVerificationResult {
  readonly ok: boolean;
  readonly skipped?: boolean;
  readonly error?: string;
}

/**
 * Canonical Cloudflare Turnstile server-side verification.
 * Enforces `success === true`, `action === expectedAction`, and `hostname` in TURNSTILE_HOSTNAMES.
 * Fails closed whenever TURNSTILE_SECRET is configured.
 */
export async function verifyTurnstileToken(
  env: MarketplaceEnv,
  token: unknown,
  expectedAction: string,
  clientIp: string | null,
  fetchFn: typeof fetch = fetch,
): Promise<TurnstileVerificationResult> {
  if (!env.TURNSTILE_SECRET) {
    // Turnstile not yet provisioned in this environment
    return { ok: true, skipped: true };
  }

  const expectedHostnames = new Set(
    (env.TURNSTILE_HOSTNAMES || '')
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
  );

  if (typeof token !== 'string' || token.length === 0 || token.length > 2048 || expectedHostnames.size === 0) {
    return { ok: false, error: 'Missing or invalid Turnstile verification token' };
  }

  let result: { success?: boolean; action?: string; hostname?: string; 'error-codes'?: string[] };
  try {
    const form = new URLSearchParams({
      secret: env.TURNSTILE_SECRET,
      response: token,
    });
    if (clientIp) form.set('remoteip', clientIp);

    const res = await fetchFn('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      signal: AbortSignal.timeout(10_000),
      body: form,
    });
    if (!res.ok) {
      return { ok: false, error: `Turnstile siteverify returned HTTP ${res.status}` };
    }
    result = (await res.json()) as typeof result;
  } catch {
    return { ok: false, error: 'Turnstile verification service unavailable' };
  }

  if (
    result.success !== true ||
    result.action !== expectedAction ||
    !result.hostname ||
    !expectedHostnames.has(result.hostname.toLowerCase())
  ) {
    return { ok: false, error: 'Turnstile verification rejected' };
  }

  return { ok: true };
}
