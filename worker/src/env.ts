import type { ReleaseWorkflowParams } from './workflows/release-security';

export interface MarketplaceEnv {
  readonly DB: D1Database;
  readonly ARTIFACTS: R2Bucket;
  readonly ASSETS?: Fetcher;
  readonly RELEASE_WORKFLOW?: Workflow<ReleaseWorkflowParams>;
  readonly TELEMETRY?: AnalyticsEngineDataset;

  // Non-secret config vars (wrangler.jsonc)
  readonly MARKETPLACE_PUBLIC_BASE_URL: string;
  readonly MARKETPLACE_KEY_ID: string;
  readonly MARKETPLACE_PUBLIC_KEY_PEM: string;
  readonly ADMIN_GITHUB_HANDLES: string;
  readonly TURNSTILE_HOSTNAMES: string;
  readonly TURNSTILE_SITE_KEY?: string;
  readonly GITHUB_APP_SLUG: string;

  // Worker secrets (set via wrangler secret / Cloudflare API / plugin-deploy-vault; never committed)
  readonly MARKETPLACE_INDEX_SIGNING_KEY?: string;
  readonly GITHUB_APP_ID?: string;
  readonly GITHUB_APP_PRIVATE_KEY?: string;
  readonly GITHUB_APP_WEBHOOK_SECRET?: string;
  readonly GITHUB_OAUTH_CLIENT_ID?: string;
  readonly GITHUB_OAUTH_CLIENT_SECRET?: string;
  readonly TURNSTILE_SECRET?: string;
  readonly SESSION_SECRET?: string;
}

export function getPublicBaseUrl(env: MarketplaceEnv): string {
  return (env.MARKETPLACE_PUBLIC_BASE_URL || 'https://agent-bus.helms.ai/marketplace').replace(/\/+$/, '');
}

export function getAdminHandles(env: MarketplaceEnv): ReadonlySet<string> {
  return new Set(
    (env.ADMIN_GITHUB_HANDLES || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
}
