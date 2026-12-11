/**
 * GitHub OAuth & GitHub App API client (pure Fetch + Web Crypto RS256 JWT).
 * Enforces bounded streaming downloads so oversized upstream assets fail closed.
 */

import { signGitHubAppJwt } from '../crypto/ed25519';

const GITHUB_API_BASE = 'https://api.github.com';
const USER_AGENT = 'agent-bus-marketplace/1.0 (+https://agent-bus.helms.ai/marketplace)';

export interface GitHubOAuthUser {
  readonly id: number;
  readonly login: string;
  readonly name: string | null;
  readonly bio: string | null;
  readonly avatar_url: string;
  readonly blog: string | null;
  readonly html_url: string;
}

export interface GitHubReleaseAsset {
  readonly id: number;
  readonly name: string;
  readonly size: number;
  readonly browser_download_url: string;
  readonly url: string;
}

export interface GitHubReleasePayload {
  readonly id: number;
  readonly tag_name: string;
  readonly name: string | null;
  readonly body: string | null;
  readonly draft: boolean;
  readonly prerelease: boolean;
  readonly published_at: string | null;
  readonly assets: readonly GitHubReleaseAsset[];
}

export interface GitHubRepoSummary {
  readonly full_name: string;
  readonly default_branch: string;
  readonly private: boolean;
  readonly html_url: string;
  readonly description: string | null;
}

export async function readResponseBounded(
  response: Response,
  maxBytes: number,
  label: string,
): Promise<Uint8Array> {
  if (!response.body) {
    return new Uint8Array(0);
  }
  const contentLength = response.headers.get('content-length');
  if (contentLength) {
    const parsed = Number(contentLength);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      throw new Error(`${label} exceeds size ceiling (${parsed} > ${maxBytes} bytes)`);
    }
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`${label} exceeds size ceiling (${maxBytes} bytes)`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export interface GitHubClient {
  exchangeOAuthCode(code: string, redirectUri: string): Promise<string>;
  fetchOAuthUser(accessToken: string): Promise<GitHubOAuthUser>;
  createInstallationToken(installationId: number): Promise<string>;
  fetchReleaseByTag(repoFullName: string, tag: string, token?: string): Promise<GitHubReleasePayload>;
  downloadAsset(asset: GitHubReleaseAsset, maxBytes: number, token?: string): Promise<Uint8Array>;
  listInstallationRepos(installationId: number): Promise<readonly GitHubRepoSummary[]>;
  fetchUserInstallations(accessToken: string): Promise<readonly { id: number; account_login: string }[]>;
}

export class FetchGitHubClient implements GitHubClient {
  constructor(
    private readonly config: {
      readonly oauthClientId?: string;
      readonly oauthClientSecret?: string;
      readonly appId?: string;
      readonly appPrivateKeyPem?: string;
    },
  ) {}

  async exchangeOAuthCode(code: string, redirectUri: string): Promise<string> {
    if (!this.config.oauthClientId || !this.config.oauthClientSecret) {
      throw new Error('GitHub OAuth is not configured on this marketplace instance');
    }
    const res = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': USER_AGENT,
      },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({
        client_id: this.config.oauthClientId,
        client_secret: this.config.oauthClientSecret,
        code,
        redirect_uri: redirectUri,
      }),
    });
    if (!res.ok) {
      throw new Error(`GitHub OAuth token exchange failed (${res.status})`);
    }
    const data = (await res.json()) as { access_token?: string; error_description?: string };
    if (!data.access_token) {
      throw new Error(data.error_description || 'GitHub OAuth returned no access token');
    }
    return data.access_token;
  }

  async fetchOAuthUser(accessToken: string): Promise<GitHubOAuthUser> {
    const res = await fetch(`${GITHUB_API_BASE}/user`, {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': USER_AGENT,
      },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw new Error(`GitHub user lookup failed (${res.status})`);
    }
    return (await res.json()) as GitHubOAuthUser;
  }

  async fetchUserInstallations(accessToken: string): Promise<readonly { id: number; account_login: string }[]> {
    const res = await fetch(`${GITHUB_API_BASE}/user/installations`, {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': USER_AGENT,
      },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as {
      installations?: Array<{ id: number; account?: { login?: string } }>;
    };
    return (data.installations ?? []).map((inst) => ({
      id: inst.id,
      account_login: inst.account?.login ?? '',
    }));
  }

  async createInstallationToken(installationId: number): Promise<string> {
    if (!this.config.appId || !this.config.appPrivateKeyPem) {
      throw new Error('GitHub App credentials are not configured');
    }
    const jwt = await signGitHubAppJwt(this.config.appId, this.config.appPrivateKeyPem);
    const res = await fetch(`${GITHUB_API_BASE}/app/installations/${installationId}/access_tokens`, {
      method: 'POST',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${jwt}`,
        'User-Agent': USER_AGENT,
      },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw new Error(`GitHub installation token request failed (${res.status})`);
    }
    const data = (await res.json()) as { token?: string };
    if (!data.token) {
      throw new Error('GitHub installation token response missing token');
    }
    return data.token;
  }

  async listInstallationRepos(installationId: number): Promise<readonly GitHubRepoSummary[]> {
    const token = await this.createInstallationToken(installationId);
    const res = await fetch(`${GITHUB_API_BASE}/installation/repositories?per_page=100`, {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'User-Agent': USER_AGENT,
      },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw new Error(`GitHub installation repositories lookup failed (${res.status})`);
    }
    const data = (await res.json()) as { repositories?: GitHubRepoSummary[] };
    return data.repositories ?? [];
  }

  async fetchReleaseByTag(
    repoFullName: string,
    tag: string,
    token?: string,
  ): Promise<GitHubReleasePayload> {
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': USER_AGENT,
    };
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(
      `${GITHUB_API_BASE}/repos/${repoFullName}/releases/tags/${encodeURIComponent(tag)}`,
      { headers, signal: AbortSignal.timeout(15_000) },
    );
    if (!res.ok) {
      throw new Error(`GitHub release lookup for ${repoFullName}@${tag} failed (${res.status})`);
    }
    return (await res.json()) as GitHubReleasePayload;
  }

  async downloadAsset(
    asset: GitHubReleaseAsset,
    maxBytes: number,
    token?: string,
  ): Promise<Uint8Array> {
    const targetUrl = token ? asset.url : asset.browser_download_url;
    const headers: Record<string, string> = {
      Accept: 'application/octet-stream',
      'User-Agent': USER_AGENT,
    };
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(targetUrl, {
      headers,
      redirect: 'follow',
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) {
      throw new Error(`GitHub asset download failed for ${asset.name} (${res.status})`);
    }
    return readResponseBounded(res, maxBytes, asset.name);
  }
}
