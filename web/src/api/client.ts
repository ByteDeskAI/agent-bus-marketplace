/**
 * Typed HTTP client for /marketplace/api/* with automatic CSRF token injection.
 */

import type {
  AuditLogEntry,
  ContributorProfile,
  ExtensionDetailResponse,
  IndexExtensionEntry,
  LinkedRepoRecord,
  MarketplaceCategory,
  MarketplaceMetaResponse,
  RevocationAction,
  RevocationSeverity,
  RevokedReleaseEntry,
  SecurityRunRecord,
  TrustTier,
} from '../../../shared/contracts';

export interface AuthStateResponse {
  readonly authenticated: boolean;
  readonly contributor: ContributorProfile | null;
  readonly csrf_token: string | null;
}

export interface CatalogResponse {
  readonly categories: readonly MarketplaceCategory[];
  readonly extensions: readonly IndexExtensionEntry[];
  readonly total: number;
}

export interface AdminQueueResponse {
  readonly pending_releases: ReadonlyArray<{
    readonly id: string;
    readonly slug: string;
    readonly version: string;
    readonly release_tag: string;
    readonly repo_full_name: string;
    readonly display_name: string;
    readonly contributor_handle: string;
    readonly tarball_sha256: string;
    readonly capability_escalated: number;
    readonly escalation_reasons_json: string;
    readonly created_at: string;
  }>;
  readonly repos: readonly LinkedRepoRecord[];
  readonly revocations: readonly RevokedReleaseEntry[];
  readonly audit_log: readonly AuditLogEntry[];
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function apiFetch<T>(
  path: string,
  opts?: { method?: string; body?: unknown; csrfToken?: string | null },
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (opts?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (opts?.csrfToken) {
    headers['X-CSRF-Token'] = opts.csrfToken;
  }
  const res = await fetch(`/marketplace${path}`, {
    method: opts?.method ?? 'GET',
    headers,
    credentials: 'same-origin',
    ...(opts?.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
  });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = null;
  }
  if (!res.ok) {
    const errObj = (parsed as { error?: { code?: string; message?: string } } | null)?.error;
    throw new ApiError(res.status, errObj?.code ?? 'http_error', errObj?.message ?? `Request failed (${res.status})`);
  }
  return parsed as T;
}

export const marketplaceApi = {
  getMeta: () => apiFetch<MarketplaceMetaResponse>('/api/meta'),

  getAuthMe: () => apiFetch<AuthStateResponse>('/api/auth/me'),

  logout: (csrfToken: string | null) =>
    apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST', csrfToken }),

  getCatalog: (params: {
    q?: string;
    category?: string;
    runtime?: string;
    tier?: string;
    capability?: string;
    sort?: string;
  }) => {
    const sp = new URLSearchParams();
    if (params.q) sp.set('q', params.q);
    if (params.category) sp.set('category', params.category);
    if (params.runtime) sp.set('runtime', params.runtime);
    if (params.tier) sp.set('tier', params.tier);
    if (params.capability) sp.set('capability', params.capability);
    if (params.sort) sp.set('sort', params.sort);
    const qs = sp.toString();
    return apiFetch<CatalogResponse>(`/api/catalog${qs ? `?${qs}` : ''}`);
  },

  getExtensionDetail: (slug: string) =>
    apiFetch<ExtensionDetailResponse>(`/api/extensions/${encodeURIComponent(slug)}`),

  getContributorProfile: (handle: string) =>
    apiFetch<{
      contributor: Omit<ContributorProfile, 'is_admin'>;
      extensions: readonly IndexExtensionEntry[];
    }>(`/api/contributors/${encodeURIComponent(handle)}`),

  updateProfile: (
    csrfToken: string,
    payload: { display_name: string; bio: string; website_url: string; 'cf-turnstile-response'?: string },
  ) => apiFetch<{ contributor: ContributorProfile }>('/api/profile', { method: 'PATCH', body: payload, csrfToken }),

  listMyRepos: () => apiFetch<{ repos: readonly LinkedRepoRecord[] }>('/api/repos'),

  linkRepo: (
    csrfToken: string,
    payload: {
      repo_full_name: string;
      slug: string;
      category: string;
      github_installation_id?: number;
      'cf-turnstile-response'?: string;
    },
  ) => apiFetch<{ repo: LinkedRepoRecord }>('/api/repos', { method: 'POST', body: payload, csrfToken }),

  updateRepo: (
    csrfToken: string,
    repoId: string,
    payload: { category?: string; auto_publish_enabled?: boolean },
  ) =>
    apiFetch<{ repo: LinkedRepoRecord }>(`/api/repos/${encodeURIComponent(repoId)}`, {
      method: 'PATCH',
      body: payload,
      csrfToken,
    }),

  deleteRepo: (csrfToken: string, repoId: string) =>
    apiFetch<{ deleted: boolean }>(`/api/repos/${encodeURIComponent(repoId)}`, {
      method: 'DELETE',
      csrfToken,
    }),

  triggerRepoScan: (csrfToken: string, repoId: string, releaseTag: string) =>
    apiFetch<{ run_id: string; mode: string }>(`/api/repos/${encodeURIComponent(repoId)}/scan`, {
      method: 'POST',
      body: { release_tag: releaseTag },
      csrfToken,
    }),

  listMyRuns: () => apiFetch<{ runs: readonly SecurityRunRecord[] }>('/api/runs'),

  getAdminQueue: () => apiFetch<AdminQueueResponse>('/api/admin/queue'),

  approveRelease: (csrfToken: string, releaseId: string, note: string) =>
    apiFetch<{ index_sequence: number }>(`/api/admin/releases/${encodeURIComponent(releaseId)}/approve`, {
      method: 'POST',
      body: { note },
      csrfToken,
    }),

  rejectRelease: (csrfToken: string, releaseId: string, note: string) =>
    apiFetch<{ release: unknown }>(`/api/admin/releases/${encodeURIComponent(releaseId)}/reject`, {
      method: 'POST',
      body: { note },
      csrfToken,
    }),

  setExtensionTier: (csrfToken: string, slug: string, trustTier: TrustTier, featured: boolean) =>
    apiFetch<{ index_sequence: number }>(`/api/admin/extensions/${encodeURIComponent(slug)}/tier`, {
      method: 'POST',
      body: { trust_tier: trustTier, featured },
      csrfToken,
    }),

  revokeRelease: (
    csrfToken: string,
    payload: {
      slug: string;
      version: string;
      sha256: string;
      severity: RevocationSeverity;
      action: RevocationAction;
      reason: string;
    },
  ) => apiFetch<{ revocations_sequence: number }>('/api/admin/revocations', { method: 'POST', body: payload, csrfToken }),

  suspendRepo: (csrfToken: string, repoId: string, suspended: boolean, reason: string) =>
    apiFetch<{ revocations_sequence: number }>(`/api/admin/repos/${encodeURIComponent(repoId)}/suspend`, {
      method: 'POST',
      body: { suspended, reason },
      csrfToken,
    }),

  rebuildIndex: (csrfToken: string) =>
    apiFetch<{ index_sequence: number; revocations_sequence: number }>('/api/admin/rebuild-index', {
      method: 'POST',
      body: {},
      csrfToken,
    }),
};
