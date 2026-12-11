/**
 * Canonical Signed Index & Revocations Publisher.
 * Serializes deterministic JSON, increments monotonic D1 sequence, signs raw bytes with Ed25519,
 * stores atomically in R2, and purges Cloudflare Workers Cache immediately on publish/yank.
 */

import {
  DEFAULT_MARKETPLACE_KEY_ID,
  MARKETPLACE_CATEGORIES,
  MARKETPLACE_SCHEMA_VERSION,
  REVOCATIONS_SCHEMA_VERSION,
  type MarketplaceIndexV1,
  type MarketplaceRevocationsV1,
} from '../../../shared/contracts';
import { sha256Hex, signEd25519Detached } from '../crypto/ed25519';
import { getPublicBaseUrl, type MarketplaceEnv } from '../env';
import type { MarketplaceRepository } from './repository';

export const R2_INDEX_KEY = 'index/index.json';
export const R2_INDEX_SIG_KEY = 'index/index.json.sig';
export const R2_REVOCATIONS_KEY = 'index/revocations.json';
export const R2_REVOCATIONS_SIG_KEY = 'index/revocations.json.sig';

export interface PublishedSignedPayload {
  readonly json: string;
  readonly signature: string | null;
  readonly etag: string;
  readonly sequence: number;
}

export class IndexPublisher {
  constructor(
    private readonly env: MarketplaceEnv,
    private readonly repo: MarketplaceRepository,
  ) {}

  async rebuildAndPublishIndex(): Promise<PublishedSignedPayload> {
    const base = getPublicBaseUrl(this.env);
    const keyId = this.env.MARKETPLACE_KEY_ID || DEFAULT_MARKETPLACE_KEY_ID;
    const nowIso = new Date().toISOString();
    const state = await this.repo.getIndexState();
    const nextSequence = state.index_sequence + 1;
    const extensions = await this.repo.buildPublishedIndexEntries(base);

    const doc: MarketplaceIndexV1 = {
      schema_version: MARKETPLACE_SCHEMA_VERSION,
      generated_at: nowIso,
      sequence: nextSequence,
      key_id: keyId,
      index_url: `${base}/index.json`,
      revocations_url: `${base}/revocations.json`,
      categories: MARKETPLACE_CATEGORIES.map((c) => ({ id: c.id, label: c.label })),
      extensions,
    };

    const json = `${JSON.stringify(doc, null, 2)}\n`;
    const bytes = new TextEncoder().encode(json);
    const etag = `"${await sha256Hex(bytes)}"`;
    const signature = this.env.MARKETPLACE_INDEX_SIGNING_KEY
      ? `${await signEd25519Detached(bytes, this.env.MARKETPLACE_INDEX_SIGNING_KEY)}\n`
      : null;

    await this.env.ARTIFACTS.put(R2_INDEX_KEY, bytes, {
      httpMetadata: {
        contentType: 'application/json; charset=utf-8',
        cacheControl: 'public, max-age=60, s-maxage=300',
      },
      customMetadata: {
        sequence: String(nextSequence),
        key_id: keyId,
        etag,
      },
    });

    if (signature) {
      await this.env.ARTIFACTS.put(R2_INDEX_SIG_KEY, signature, {
        httpMetadata: {
          contentType: 'text/plain; charset=utf-8',
          cacheControl: 'public, max-age=60, s-maxage=300',
        },
        customMetadata: {
          sequence: String(nextSequence),
          key_id: keyId,
          etag,
        },
      });
    }

    await this.repo.bumpIndexSequence(etag, nowIso);
    await this.purgeCacheUrls([`${base}/index.json`, `${base}/index.json.sig`]);

    return { json, signature, etag, sequence: nextSequence };
  }

  async rebuildAndPublishRevocations(): Promise<PublishedSignedPayload> {
    const base = getPublicBaseUrl(this.env);
    const keyId = this.env.MARKETPLACE_KEY_ID || DEFAULT_MARKETPLACE_KEY_ID;
    const nowIso = new Date().toISOString();
    const state = await this.repo.getIndexState();
    const nextSequence = state.revocations_sequence + 1;
    const [revokedReleases, suspendedRepos] = await Promise.all([
      this.repo.listRevocations(),
      this.repo.listSuspendedRepos(),
    ]);

    const doc: MarketplaceRevocationsV1 = {
      schema_version: REVOCATIONS_SCHEMA_VERSION,
      generated_at: nowIso,
      sequence: nextSequence,
      key_id: keyId,
      revoked_releases: revokedReleases,
      suspended_repos: suspendedRepos,
    };

    const json = `${JSON.stringify(doc, null, 2)}\n`;
    const bytes = new TextEncoder().encode(json);
    const etag = `"${await sha256Hex(bytes)}"`;
    const signature = this.env.MARKETPLACE_INDEX_SIGNING_KEY
      ? `${await signEd25519Detached(bytes, this.env.MARKETPLACE_INDEX_SIGNING_KEY)}\n`
      : null;

    await this.env.ARTIFACTS.put(R2_REVOCATIONS_KEY, bytes, {
      httpMetadata: {
        contentType: 'application/json; charset=utf-8',
        cacheControl: 'public, max-age=30, s-maxage=120',
      },
      customMetadata: {
        sequence: String(nextSequence),
        key_id: keyId,
        etag,
      },
    });

    if (signature) {
      await this.env.ARTIFACTS.put(R2_REVOCATIONS_SIG_KEY, signature, {
        httpMetadata: {
          contentType: 'text/plain; charset=utf-8',
          cacheControl: 'public, max-age=30, s-maxage=120',
        },
        customMetadata: {
          sequence: String(nextSequence),
          key_id: keyId,
          etag,
        },
      });
    }

    await this.repo.bumpRevocationsSequence(etag, nowIso);
    await this.purgeCacheUrls([`${base}/revocations.json`, `${base}/revocations.json.sig`]);

    return { json, signature, etag, sequence: nextSequence };
  }

  async ensureBootstrapArtifacts(): Promise<void> {
    const [idx, rev] = await Promise.all([
      this.env.ARTIFACTS.head(R2_INDEX_KEY),
      this.env.ARTIFACTS.head(R2_REVOCATIONS_KEY),
    ]);
    if (!idx) {
      await this.rebuildAndPublishIndex();
    }
    if (!rev) {
      await this.rebuildAndPublishRevocations();
    }
  }

  private async purgeCacheUrls(urls: readonly string[]): Promise<void> {
    const cacheStorage = globalThis.caches as (CacheStorage & { default?: Cache }) | undefined;
    const cache = cacheStorage?.default;
    if (!cache) return;
    await Promise.allSettled(urls.map((u) => cache.delete(new Request(u, { method: 'GET' }))));
  }
}
