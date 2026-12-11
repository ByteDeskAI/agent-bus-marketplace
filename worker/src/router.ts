/**
 * HTTP Router for agent-bus-marketplace mounted at https://agent-bus.helms.ai/marketplace*
 * Handles:
 * - Signed index & revocation distribution with Workers Cache + ETag / 304 Not Modified
 * - Content-addressed immutable R2 artifact mirroring with zero egress + privacy-preserving telemetry
 * - Public catalog, extension detail, and contributor profile APIs
 * - GitHub OAuth + HttpOnly session + CSRF protected contributor dashboard APIs
 * - Admin moderation console APIs
 * - GitHub App webhook ingestion
 * - React SPA fallback under /marketplace/*
 */

import type { TrustTier } from '../../shared/contracts';
import type { MarketplaceEnv } from './env';
import type { GitHubClient } from './github/client';
import {
  applySecurityHeaders,
  buildSessionCookie,
  clearSessionCookie,
  errorResponse,
  jsonResponse,
} from './middleware/security';
import { HttpError, MarketplaceFacade } from './services/marketplace-facade';
import {
  R2_INDEX_KEY,
  R2_INDEX_SIG_KEY,
  R2_REVOCATIONS_KEY,
  R2_REVOCATIONS_SIG_KEY,
} from './storage/index-publisher';

const SHA256_RE = /^[0-9a-f]{64}$/;

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  try {
    const parsed = (await request.json()) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpError(400, 'invalid_json', 'Request body must be a JSON object');
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(400, 'invalid_json', 'Request body must be valid JSON');
  }
}

async function serveCachedR2Text(
  request: Request,
  env: MarketplaceEnv,
  facade: MarketplaceFacade,
  r2Key: string,
  contentType: string,
  cacheControl: string,
  telemetryKind?: string,
  ctx?: ExecutionContext,
): Promise<Response> {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return errorResponse(405, 'method_not_allowed', 'Only GET and HEAD are supported');
  }

  // Ensure initial signed index/revocations exist even on a fresh empty bucket
  let obj = await env.ARTIFACTS.get(r2Key);
  if (!obj) {
    await facade.publisher.ensureBootstrapArtifacts();
    obj = await env.ARTIFACTS.get(r2Key);
  }
  if (!obj) {
    return errorResponse(404, 'not_found', 'Signed artifact is not available yet (signing key may not be configured).');
  }

  const etag = obj.customMetadata?.['etag'] || obj.httpEtag || `"${obj.etag}"`;
  const ifNoneMatch = request.headers.get('If-None-Match');
  if (telemetryKind) {
    facade.recordTelemetry(telemetryKind, 'index');
  }

  const normalizeEtag = (val: string) => val.trim().replace(/^W\//i, '');
  if (
    ifNoneMatch &&
    ifNoneMatch
      .split(',')
      .some((part) => part.trim() === '*' || normalizeEtag(part) === normalizeEtag(etag))
  ) {
    return applySecurityHeaders(
      new Response(null, {
        status: 304,
        headers: {
          ETag: etag,
          'Cache-Control': cacheControl,
          'Access-Control-Allow-Origin': '*',
        },
      }),
    );
  }

  const body = request.method === 'HEAD' ? null : await obj.text();
  const res = applySecurityHeaders(
    new Response(body, {
      status: 200,
      headers: {
        'Content-Type': contentType,
        'Cache-Control': cacheControl,
        ETag: etag,
        'Access-Control-Allow-Origin': '*',
      },
    }),
  );

  // Populate Cloudflare Workers edge cache asynchronously
  const cacheStorage = globalThis.caches as (CacheStorage & { default?: Cache }) | undefined;
  const cache = cacheStorage?.default;
  if (cache && request.method === 'GET' && ctx) {
    ctx.waitUntil(cache.put(new Request(request.url, { method: 'GET' }), res.clone()));
  }
  return res;
}

export async function handleMarketplaceRequest(
  request: Request,
  env: MarketplaceEnv,
  ctx?: ExecutionContext,
  deps?: { github?: GitHubClient },
): Promise<Response> {
  const url = new URL(request.url);
  const rawPath = url.pathname;
  // Normalize mounted prefix `/marketplace` so routes work both at `/marketplace/...` and root in local tests
  const relPath = rawPath === '/marketplace'
    ? '/'
    : rawPath.startsWith('/marketplace/')
      ? rawPath.slice('/marketplace'.length)
      : rawPath;

  const facade = new MarketplaceFacade(env, deps);
  const isSecure = url.protocol === 'https:';
  const clientIp = request.headers.get('CF-Connecting-IP');

  try {
    // --- 1. Signed Index & Revocations ---
    if (relPath === '/index.json') {
      return serveCachedR2Text(
        request,
        env,
        facade,
        R2_INDEX_KEY,
        'application/json; charset=utf-8',
        'public, max-age=60, s-maxage=300',
        'index_poll',
        ctx,
      );
    }
    if (relPath === '/index.json.sig') {
      return serveCachedR2Text(
        request,
        env,
        facade,
        R2_INDEX_SIG_KEY,
        'text/plain; charset=utf-8',
        'public, max-age=60, s-maxage=300',
        undefined,
        ctx,
      );
    }
    if (relPath === '/revocations.json') {
      return serveCachedR2Text(
        request,
        env,
        facade,
        R2_REVOCATIONS_KEY,
        'application/json; charset=utf-8',
        'public, max-age=30, s-maxage=120',
        'revocations_poll',
        ctx,
      );
    }
    if (relPath === '/revocations.json.sig') {
      return serveCachedR2Text(
        request,
        env,
        facade,
        R2_REVOCATIONS_SIG_KEY,
        'text/plain; charset=utf-8',
        'public, max-age=30, s-maxage=120',
        undefined,
        ctx,
      );
    }

    // --- 2. Content-Addressed Immutable R2 Artifact Mirror ---
    const artifactMatch = /^\/artifacts\/([0-9a-f]{64})\/([^/]+)$/.exec(relPath);
    if (artifactMatch && (request.method === 'GET' || request.method === 'HEAD')) {
      const sha = artifactMatch[1]!;
      const filename = decodeURIComponent(artifactMatch[2]!);
      if (!SHA256_RE.test(sha) || filename.includes('..') || filename.includes('/')) {
        return errorResponse(400, 'invalid_artifact', 'Invalid artifact path');
      }
      const r2Key = `artifacts/${sha}/${filename}`;
      const obj = await env.ARTIFACTS.get(r2Key);
      if (!obj) {
        return errorResponse(404, 'not_found', 'Artifact not found');
      }
      if (request.method === 'GET' && filename.endsWith('.tar.gz')) {
        const slug = obj.customMetadata?.['slug'] || 'unknown';
        const version = obj.customMetadata?.['version'] || '';
        facade.recordTelemetry('artifact_download', slug, version);
        const inc = facade.repo.incrementExtensionDownloads(sha);
        if (ctx) ctx.waitUntil(inc);
        else await inc;
      }
      const headers = new Headers({
        'Content-Type':
          obj.httpMetadata?.contentType ||
          (filename.endsWith('.json') ? 'application/json; charset=utf-8' : 'application/gzip'),
        'Cache-Control': 'public, max-age=31536000, immutable',
        ETag: `"${sha}"`,
        'Access-Control-Allow-Origin': '*',
      });
      return applySecurityHeaders(
        new Response(request.method === 'HEAD' ? null : obj.body, { status: 200, headers }),
      );
    }

    // --- 3. GitHub App Webhooks ---
    if (relPath === '/webhooks/github' && request.method === 'POST') {
      const result = await facade.handleGitHubWebhook(request, ctx);
      return jsonResponse(result, 200);
    }

    // --- 4. Public APIs ---
    if (relPath === '/api/health' && request.method === 'GET') {
      const meta = await facade.getMeta();
      return jsonResponse({ ok: true, service: 'agent-bus-marketplace', index_sequence: meta.index_sequence });
    }
    if (relPath === '/api/meta' && request.method === 'GET') {
      return jsonResponse(await facade.getMeta());
    }
    if (relPath === '/api/catalog' && request.method === 'GET') {
      const result = await facade.searchCatalog({
        q: url.searchParams.get('q') ?? undefined,
        category: url.searchParams.get('category') ?? undefined,
        runtime: url.searchParams.get('runtime') ?? undefined,
        tier: url.searchParams.get('tier') ?? undefined,
        capability: url.searchParams.get('capability') ?? undefined,
        sort: url.searchParams.get('sort') ?? undefined,
      });
      return jsonResponse(result);
    }

    const extDetailMatch = /^\/api\/extensions\/([^/]+)$/.exec(relPath);
    if (extDetailMatch && request.method === 'GET') {
      const slug = decodeURIComponent(extDetailMatch[1]!);
      return jsonResponse(await facade.getExtensionDetail(slug));
    }

    const extReleaseRunMatch = /^\/api\/extensions\/([^/]+)\/releases\/([^/]+)$/.exec(relPath);
    if (extReleaseRunMatch && request.method === 'GET') {
      const slug = decodeURIComponent(extReleaseRunMatch[1]!);
      const version = decodeURIComponent(extReleaseRunMatch[2]!);
      const run = await facade.repo.getLatestSecurityRunForExtension(slug, version);
      if (!run) throw new HttpError(404, 'not_found', 'Security report not found for this release');
      return jsonResponse({ security_run: run });
    }

    const contribMatch = /^\/api\/contributors\/([^/]+)$/.exec(relPath);
    if (contribMatch && request.method === 'GET') {
      const handle = decodeURIComponent(contribMatch[1]!);
      return jsonResponse(await facade.getContributorPublicProfile(handle));
    }

    // --- 5. Auth APIs ---
    if (relPath === '/api/auth/github' && request.method === 'GET') {
      const authUrl = await facade.startGitHubOAuth(url.searchParams.get('return_to'));
      return applySecurityHeaders(Response.redirect(authUrl, 302));
    }
    if (relPath === '/api/auth/callback' && request.method === 'GET') {
      const code = url.searchParams.get('code') || '';
      const state = url.searchParams.get('state') || '';
      if (!code || !state) {
        return errorResponse(400, 'invalid_callback', 'Missing code or state parameter');
      }
      const res = await facade.finishGitHubOAuth(code, state);
      const redirectHeaders = new Headers({
        Location: res.returnTo,
        'Set-Cookie': buildSessionCookie(res.sessionToken, 60 * 60 * 24 * 7, isSecure),
      });
      return applySecurityHeaders(new Response(null, { status: 302, headers: redirectHeaders }));
    }
    if (relPath === '/api/auth/me' && request.method === 'GET') {
      const auth = await facade.resolveAuth(request);
      if (!auth) {
        return jsonResponse({ authenticated: false, contributor: null, csrf_token: null });
      }
      return jsonResponse({
        authenticated: true,
        contributor: auth.contributor,
        csrf_token: auth.csrfToken,
      });
    }
    if (relPath === '/api/auth/logout' && request.method === 'POST') {
      await facade.logout(request);
      return jsonResponse(
        { ok: true },
        200,
        { 'Set-Cookie': clearSessionCookie(isSecure) },
      );
    }

    // --- 6. Authenticated Contributor Dashboard APIs ---
    if (relPath === '/api/profile' && request.method === 'PATCH') {
      const auth = await facade.requireAuth(request, true);
      const body = await readJsonBody(request);
      const updated = await facade.updateProfile(auth, body, clientIp);
      return jsonResponse({ contributor: updated });
    }
    if (relPath === '/api/repos' && request.method === 'GET') {
      const auth = await facade.requireAuth(request, false);
      const repos = await facade.repo.listLinkedReposByContributor(auth.contributor.id);
      return jsonResponse({ repos });
    }
    if (relPath === '/api/repos' && request.method === 'POST') {
      const auth = await facade.requireAuth(request, true);
      const body = await readJsonBody(request);
      const repo = await facade.linkRepository(auth, body, clientIp);
      return jsonResponse({ repo }, 201);
    }

    const repoItemMatch = /^\/api\/repos\/([^/]+)$/.exec(relPath);
    if (repoItemMatch && (request.method === 'PATCH' || request.method === 'DELETE')) {
      const auth = await facade.requireAuth(request, true);
      const repoId = decodeURIComponent(repoItemMatch[1]!);
      const existing = await facade.repo.getLinkedRepoById(repoId);
      if (!existing) throw new HttpError(404, 'not_found', 'Linked repository not found');
      if (existing.contributor_id !== auth.contributor.id && !auth.contributor.is_admin) {
        throw new HttpError(403, 'forbidden', 'You do not own this linked repository');
      }
      if (request.method === 'DELETE') {
        await facade.repo.deleteLinkedRepo(repoId);
        await facade.publisher.rebuildAndPublishIndex();
        return jsonResponse({ deleted: true });
      }
      const body = await readJsonBody(request);
      const updated = await facade.repo.updateLinkedRepoSettings(repoId, {
        ...(typeof body['category'] === 'string' ? { category: body['category'] } : {}),
        ...(typeof body['auto_publish_enabled'] === 'boolean'
          ? { auto_publish_enabled: body['auto_publish_enabled'] }
          : {}),
      });
      return jsonResponse({ repo: updated });
    }

    const repoScanMatch = /^\/api\/repos\/([^/]+)\/scan$/.exec(relPath);
    if (repoScanMatch && request.method === 'POST') {
      const auth = await facade.requireAuth(request, true);
      const repoId = decodeURIComponent(repoScanMatch[1]!);
      const existing = await facade.repo.getLinkedRepoById(repoId);
      if (!existing) throw new HttpError(404, 'not_found', 'Linked repository not found');
      if (existing.contributor_id !== auth.contributor.id && !auth.contributor.is_admin) {
        throw new HttpError(403, 'forbidden', 'You do not own this linked repository');
      }
      const body = await readJsonBody(request);
      const tag = typeof body['release_tag'] === 'string' ? body['release_tag'].trim() : '';
      if (!tag) throw new HttpError(400, 'invalid_input', 'release_tag is required');
      const result = await facade.triggerReleaseScan(existing, tag, ctx);
      return jsonResponse(result, 202);
    }

    if (relPath === '/api/runs' && request.method === 'GET') {
      const auth = await facade.requireAuth(request, false);
      const runs = await facade.repo.listSecurityRunsByContributor(auth.contributor.id);
      return jsonResponse({ runs });
    }

    // --- 7. Admin Moderation Console APIs ---
    if (relPath === '/api/admin/queue' && request.method === 'GET') {
      await facade.requireAdmin(request, false);
      const [pending, repos, revocations, audit] = await Promise.all([
        facade.repo.listPendingReleases(),
        facade.repo.listAllLinkedRepos(),
        facade.repo.listRevocations(),
        facade.repo.listAuditLog(100),
      ]);
      return jsonResponse({ pending_releases: pending, repos, revocations, audit_log: audit });
    }

    const approveMatch = /^\/api\/admin\/releases\/([^/]+)\/approve$/.exec(relPath);
    if (approveMatch && request.method === 'POST') {
      const auth = await facade.requireAdmin(request, true);
      const body = await readJsonBody(request);
      const note = typeof body['note'] === 'string' ? body['note'].trim() : '';
      return jsonResponse(await facade.approveRelease(auth, decodeURIComponent(approveMatch[1]!), note));
    }

    const rejectMatch = /^\/api\/admin\/releases\/([^/]+)\/reject$/.exec(relPath);
    if (rejectMatch && request.method === 'POST') {
      const auth = await facade.requireAdmin(request, true);
      const body = await readJsonBody(request);
      const note = typeof body['note'] === 'string' ? body['note'].trim() : '';
      return jsonResponse(await facade.rejectRelease(auth, decodeURIComponent(rejectMatch[1]!), note));
    }

    const tierMatch = /^\/api\/admin\/extensions\/([^/]+)\/tier$/.exec(relPath);
    if (tierMatch && request.method === 'POST') {
      const auth = await facade.requireAdmin(request, true);
      const body = await readJsonBody(request);
      const tier = String(body['trust_tier'] ?? '') as TrustTier;
      const featured = typeof body['featured'] === 'boolean' ? body['featured'] : undefined;
      return jsonResponse(await facade.updateTrustTier(auth, decodeURIComponent(tierMatch[1]!), tier, featured));
    }

    if (relPath === '/api/admin/revocations' && request.method === 'POST') {
      const auth = await facade.requireAdmin(request, true);
      const body = await readJsonBody(request);
      return jsonResponse(await facade.revokeRelease(auth, body), 201);
    }

    const suspendMatch = /^\/api\/admin\/repos\/([^/]+)\/suspend$/.exec(relPath);
    if (suspendMatch && request.method === 'POST') {
      const auth = await facade.requireAdmin(request, true);
      const body = await readJsonBody(request);
      const suspended = body['suspended'] !== false;
      const reason = typeof body['reason'] === 'string' ? body['reason'].trim() : '';
      return jsonResponse(await facade.suspendRepo(auth, decodeURIComponent(suspendMatch[1]!), suspended, reason));
    }

    if (relPath === '/api/admin/rebuild-index' && request.method === 'POST') {
      const auth = await facade.requireAdmin(request, true);
      const [idx, rev] = await Promise.all([
        facade.publisher.rebuildAndPublishIndex(),
        facade.publisher.rebuildAndPublishRevocations(),
      ]);
      await facade.repo.appendAuditLog({
        actor_handle: auth.contributor.handle,
        action: 'index.rebuilt',
        target_type: 'index',
        target_id: 'official',
        summary: `Manual signed index rebuild (index #${idx.sequence}, revocations #${rev.sequence})`,
      });
      return jsonResponse({ index_sequence: idx.sequence, revocations_sequence: rev.sequence });
    }

    if (relPath.startsWith('/api/') || relPath.startsWith('/webhooks/')) {
      return errorResponse(404, 'not_found', `Unknown endpoint ${relPath}`);
    }

    // --- 8. SPA Static Assets Fallback for /marketplace/* ---
    if (env.ASSETS) {
      const assetReq = new Request(new URL('/marketplace/index.html', request.url), { method: 'GET' });
      const htmlRes = await env.ASSETS.fetch(assetReq);
      if (htmlRes.ok) {
        return applySecurityHeaders(htmlRes, { isHtml: true });
      }
    }

    return errorResponse(404, 'not_found', 'Marketplace frontend assets not built');
  } catch (err) {
    if (err instanceof HttpError) {
      return errorResponse(err.status, err.code, err.message);
    }
    console.error(JSON.stringify({ level: 'error', path: relPath, error: err instanceof Error ? err.message : String(err) }));
    return errorResponse(500, 'internal_error', 'Unexpected internal error');
  }
}
