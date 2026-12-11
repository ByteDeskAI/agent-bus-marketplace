import { describe, expect, it } from 'vitest';
import type { MarketplaceIndexV1, MarketplaceRevocationsV1 } from '../../shared/contracts';
import { hmacSha256Hex, verifyEd25519Detached } from '../../worker/src/crypto/ed25519';
import type { MarketplaceEnv } from '../../worker/src/env';
import type { GitHubClient, GitHubReleasePayload } from '../../worker/src/github/client';
import { handleMarketplaceRequest } from '../../worker/src/router';
import {
  createMemoryR2,
  createSqliteD1,
  createValidExtensionReleaseBundle,
  generateTestEd25519Keypair,
} from './helpers';

describe('End-to-End Marketplace Router, Workflow, Signed Index & Revocations', () => {
  it('completes OAuth -> link repo -> webhook scan -> admin approval -> signed index -> ETag 304 -> auto-publish -> download telemetry -> revocation', async () => {
    const db = createSqliteD1();
    const r2 = createMemoryR2();
    const { privatePem, publicPem } = generateTestEd25519Keypair();
    const webhookSecret = 'whsec_test_123456';
    const telemetryPoints: unknown[] = [];

    const bundleV1 = await createValidExtensionReleaseBundle({ version: '1.0.0' });
    const bundleV11 = await createValidExtensionReleaseBundle({ version: '1.1.0' });
    const bundles = new Map([
      [bundleV1.tag, bundleV1],
      [bundleV11.tag, bundleV11],
    ]);

    const fakeGitHub: GitHubClient = {
      async exchangeOAuthCode() {
        return 'gho_fake_token';
      },
      async fetchOAuthUser() {
        return {
          id: 101,
          login: 'ryanhelms',
          name: 'Ryan Helms',
          bio: 'Agent Bus creator',
          avatar_url: 'https://avatars.githubusercontent.com/u/101',
          blog: 'https://helms.ai',
          html_url: 'https://github.com/ryanhelms',
        };
      },
      async fetchUserInstallations() {
        return [{ id: 777, account_login: 'ryanhelms' }];
      },
      async createInstallationToken() {
        return 'ghs_fake_install_token';
      },
      async listInstallationRepos() {
        return [
          {
            full_name: bundleV1.repo,
            default_branch: 'main',
            private: false,
            html_url: `https://github.com/${bundleV1.repo}`,
            description: 'Discord bridge',
          },
        ];
      },
      async fetchReleaseByTag(_repo, tag): Promise<GitHubReleasePayload> {
        const b = bundles.get(tag);
        if (!b) throw new Error(`Release ${tag} not found`);
        return {
          id: 1,
          tag_name: b.tag,
          name: b.tag,
          body: `Release ${b.tag}`,
          draft: false,
          prerelease: false,
          published_at: new Date().toISOString(),
          assets: [
            {
              id: 11,
              name: 'extension.json',
              size: b.manifestBytes.byteLength,
              browser_download_url: `https://github.com/${b.repo}/releases/download/${b.tag}/extension.json`,
              url: `https://api.github.com/assets/${b.tag}/extension.json`,
            },
            {
              id: 12,
              name: 'checksums.txt',
              size: b.checksumsBytes.byteLength,
              browser_download_url: `https://github.com/${b.repo}/releases/download/${b.tag}/checksums.txt`,
              url: `https://api.github.com/assets/${b.tag}/checksums.txt`,
            },
            {
              id: 13,
              name: b.tarballFilename,
              size: b.tarballBytes.byteLength,
              browser_download_url: `https://github.com/${b.repo}/releases/download/${b.tag}/${b.tarballFilename}`,
              url: `https://api.github.com/assets/${b.tag}/${b.tarballFilename}`,
            },
          ],
        };
      },
      async downloadAsset(asset) {
        const tag = asset.url.split('/assets/')[1]!.split('/')[0]!;
        const b = bundles.get(tag)!;
        if (asset.name === 'extension.json') return b.manifestBytes;
        if (asset.name === 'checksums.txt') return b.checksumsBytes;
        return b.tarballBytes;
      },
    };

    const env: MarketplaceEnv = {
      DB: db,
      ARTIFACTS: r2,
      TELEMETRY: {
        writeDataPoint(dp) {
          telemetryPoints.push(dp);
        },
      },
      MARKETPLACE_PUBLIC_BASE_URL: 'https://agent-bus.helms.ai/marketplace',
      MARKETPLACE_KEY_ID: 'abm-ed25519-test',
      MARKETPLACE_PUBLIC_KEY_PEM: publicPem,
      MARKETPLACE_INDEX_SIGNING_KEY: privatePem,
      ADMIN_GITHUB_HANDLES: 'ryanhelms',
      TURNSTILE_HOSTNAMES: 'agent-bus.helms.ai',
      GITHUB_APP_SLUG: 'agent-bus-marketplace',
      GITHUB_OAUTH_CLIENT_ID: 'client_123',
      GITHUB_OAUTH_CLIENT_SECRET: 'secret_123',
      GITHUB_APP_WEBHOOK_SECRET: webhookSecret,
    };

    const req = (path: string, init?: RequestInit) =>
      handleMarketplaceRequest(new Request(`https://agent-bus.helms.ai/marketplace${path}`, init), env, undefined, {
        github: fakeGitHub,
      });

    // 1. OAuth login flow
    const startAuth = await req('/api/auth/github');
    expect(startAuth.status).toBe(302);
    const state = new URL(startAuth.headers.get('Location')!).searchParams.get('state')!;
    const cb = await req(`/api/auth/callback?code=oauth_code&state=${state}`);
    expect(cb.status).toBe(302);
    const cookie = cb.headers.get('Set-Cookie')!.split(';')[0]!;
    expect(cookie).toContain('abm_session=');

    const meRes = await req('/api/auth/me', { headers: { Cookie: cookie } });
    const me = (await meRes.json()) as { authenticated: boolean; csrf_token: string; contributor: { is_admin: boolean; handle: string } };
    expect(me.authenticated).toBe(true);
    expect(me.contributor.is_admin).toBe(true);

    // 2. CSRF protection enforced on mutating routes
    const badCsrf = await req('/api/repos', {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ repo_full_name: bundleV1.repo, slug: bundleV1.slug, category: 'messaging-bridges' }),
    });
    expect(badCsrf.status).toBe(403);

    // 3. Link repository
    const linkRes = await req('/api/repos', {
      method: 'POST',
      headers: {
        Cookie: cookie,
        'X-CSRF-Token': me.csrf_token,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        repo_full_name: bundleV1.repo,
        slug: bundleV1.slug,
        category: 'messaging-bridges',
        github_installation_id: 777,
      }),
    });
    expect(linkRes.status).toBe(201);

    // 4. Signed GitHub webhook for v1.0.0 (first release -> pending_approval)
    const sendWebhook = async (tag: string) => {
      const payload = JSON.stringify({
        action: 'published',
        repository: { full_name: bundleV1.repo },
        release: { tag_name: tag, draft: false, prerelease: false },
      });
      const sig = `sha256=${await hmacSha256Hex(webhookSecret, payload)}`;
      return req('/webhooks/github', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'release',
          'X-Hub-Signature-256': sig,
        },
        body: payload,
      });
    };

    const wh1 = await sendWebhook('v1.0.0');
    expect(wh1.status).toBe(200);
    const queueRes = await req('/api/admin/queue', { headers: { Cookie: cookie } });
    const queue = (await queueRes.json()) as { pending_releases: Array<{ id: string; version: string }> };
    expect(queue.pending_releases).toHaveLength(1);
    expect(queue.pending_releases[0]!.version).toBe('1.0.0');

    // 5. Admin approves first release -> signed index published
    const approveRes = await req(`/api/admin/releases/${queue.pending_releases[0]!.id}/approve`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': me.csrf_token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: 'Verified clean' }),
    });
    expect(approveRes.status).toBe(200);

    // 6. Verify Ed25519 signature on index.json + ETag/304 caching
    const idxRes = await req('/index.json');
    const sigRes = await req('/index.json.sig');
    expect(idxRes.status).toBe(200);
    expect(sigRes.status).toBe(200);
    const idxText = await idxRes.text();
    const sigText = await sigRes.text();
    expect(await verifyEd25519Detached(idxText, sigText, publicPem)).toBe(true);

    const idxDoc = JSON.parse(idxText) as MarketplaceIndexV1;
    expect(idxDoc.sequence).toBe(1);
    expect(idxDoc.extensions).toHaveLength(1);
    expect(idxDoc.extensions[0]!.latest_version).toBe('1.0.0');

    const etag = idxRes.headers.get('ETag')!;
    const notModified = await req('/index.json', { headers: { 'If-None-Match': etag } });
    expect(notModified.status).toBe(304);
    const weakNotModified = await req('/index.json', { headers: { 'If-None-Match': `W/${etag}` } });
    expect(weakNotModified.status).toBe(304);

    // 7. Subsequent non-breaking v1.1.0 webhook auto-publishes with zero manual review
    const wh2 = await sendWebhook('v1.1.0');
    expect(wh2.status).toBe(200);
    const idx2 = (await (await req('/index.json')).json()) as MarketplaceIndexV1;
    expect(idx2.sequence).toBe(2);
    expect(idx2.extensions[0]!.latest_version).toBe('1.1.0');
    expect(idx2.extensions[0]!.versions).toHaveLength(2);

    // 8. R2 mirrored artifact download increments installs + writes Analytics Engine telemetry
    const artifactRes = await req(`/artifacts/${bundleV11.tarballSha}/${bundleV11.tarballFilename}`);
    expect(artifactRes.status).toBe(200);
    expect(artifactRes.headers.get('Cache-Control')).toContain('immutable');
    expect(telemetryPoints.length).toBeGreaterThanOrEqual(1);

    const detailRes = await req(`/api/extensions/${bundleV1.slug}`);
    const detail = (await detailRes.json()) as { extension: { installs_total: number }; readme_markdown: string };
    expect(detail.extension.installs_total).toBe(1);
    expect(detail.readme_markdown).toContain('Verified Agent Bus extension');

    // 9. Admin promotes badge & revokes v1.0.0 -> signed revocations.json + index updated
    const tierRes = await req(`/api/admin/extensions/${bundleV1.slug}/tier`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': me.csrf_token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ trust_tier: 'official', featured: true }),
    });
    expect(tierRes.status).toBe(200);

    const revokeRes = await req('/api/admin/revocations', {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': me.csrf_token, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        slug: bundleV1.slug,
        version: '1.0.0',
        sha256: bundleV1.tarballSha,
        severity: 'critical',
        action: 'quarantine',
        reason: 'Superseded security patch',
      }),
    });
    expect(revokeRes.status).toBe(201);

    const revRes = await req('/revocations.json');
    const revSig = await req('/revocations.json.sig');
    const revText = await revRes.text();
    expect(await verifyEd25519Detached(revText, await revSig.text(), publicPem)).toBe(true);
    const revDoc = JSON.parse(revText) as MarketplaceRevocationsV1;
    expect(revDoc.revoked_releases).toHaveLength(1);
    expect(revDoc.revoked_releases[0]!.action).toBe('quarantine');

    const idxAfterRevoke = (await (await req('/index.json')).json()) as MarketplaceIndexV1;
    expect(idxAfterRevoke.extensions[0]!.trust_tier).toBe('official');
    expect(idxAfterRevoke.extensions[0]!.featured).toBe(true);
    expect(idxAfterRevoke.extensions[0]!.versions.map((v) => v.version)).toEqual(['1.1.0']);
  });
});
