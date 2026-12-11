/**
 * Parameterized D1 Repository for agent-bus-marketplace.
 * All SQL uses positional `?` bindings — zero string interpolation.
 */

import type {
  AuditLogEntry,
  ContributorProfile,
  ExtensionCapabilities,
  ExtensionFiltersSpec,
  ExtensionManifest,
  ExtensionMode,
  ExtensionRuntimeSummary,
  ExtensionSupervisionSpec,
  IndexExtensionEntry,
  IndexReleaseVersion,
  LinkedRepoRecord,
  ReleaseApprovalStatus,
  RevocationAction,
  RevocationSeverity,
  RevokedReleaseEntry,
  SecurityCheckStepResult,
  SecurityRunRecord,
  SecurityStatus,
  TrustTier,
} from '../../../shared/contracts';
import { compareSemverDesc } from '../security/checks';

export interface IndexStateRow {
  readonly index_sequence: number;
  readonly revocations_sequence: number;
  readonly index_etag: string;
  readonly revocations_etag: string;
  readonly last_published_at: string | null;
}

export interface StoredReleaseRow {
  readonly id: string;
  readonly slug: string;
  readonly version: string;
  readonly release_tag: string;
  readonly approval_status: ReleaseApprovalStatus;
  readonly security_status: SecurityStatus;
  readonly tarball_sha256: string;
  readonly entrypoint_sha256: string;
  readonly size_bytes: number;
  readonly artifact_filename: string;
  readonly artifact_r2_key: string;
  readonly manifest_r2_key: string;
  readonly fallback_url: string;
  readonly manifest_json: string;
  readonly capabilities_hash: string;
  readonly capability_escalated: number;
  readonly escalation_reasons_json: string;
  readonly reviewed_by: string | null;
  readonly reviewed_at: string | null;
  readonly review_note: string | null;
  readonly published_at: string | null;
  readonly created_at: string;
}

export interface StoredExtensionRow {
  readonly slug: string;
  readonly linked_repo_id: string;
  readonly contributor_id: string;
  readonly name: string;
  readonly display_name: string;
  readonly summary: string;
  readonly category: string;
  readonly tags_json: string;
  readonly trust_tier: TrustTier;
  readonly featured: number;
  readonly repository: string;
  readonly homepage: string;
  readonly license: string;
  readonly default_mode: ExtensionMode;
  readonly runtime_json: string;
  readonly capabilities_json: string;
  readonly env_vars_json: string;
  readonly default_filters_json: string;
  readonly supervision_json: string | null;
  readonly latest_version: string;
  readonly readme_r2_key: string;
  readonly changelog_r2_key: string;
  readonly installs_30d: number;
  readonly installs_total: number;
  readonly published: number;
  readonly created_at: string;
  readonly updated_at: string;
}

function parseJsonSafe<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function mapContributor(row: Record<string, unknown>): ContributorProfile {
  return {
    id: String(row['id']),
    github_id: Number(row['github_id']),
    handle: String(row['handle']),
    display_name: String(row['display_name']),
    bio: String(row['bio'] ?? ''),
    avatar_url: String(row['avatar_url'] ?? ''),
    website_url: String(row['website_url'] ?? ''),
    github_url: String(row['github_url'] ?? ''),
    is_admin: Number(row['is_admin']) === 1,
    verified_contributor: Number(row['verified_contributor']) === 1,
    created_at: String(row['created_at']),
    updated_at: String(row['updated_at']),
  };
}

function mapLinkedRepo(row: Record<string, unknown>): LinkedRepoRecord {
  return {
    id: String(row['id']),
    contributor_id: String(row['contributor_id']),
    github_installation_id: Number(row['github_installation_id']),
    repo_full_name: String(row['repo_full_name']),
    slug: String(row['slug']),
    category: String(row['category']),
    default_branch: String(row['default_branch']),
    first_release_approved: Number(row['first_release_approved']) === 1,
    auto_publish_enabled: Number(row['auto_publish_enabled']) === 1,
    suspended: Number(row['suspended']) === 1,
    suspended_reason: row['suspended_reason'] ? String(row['suspended_reason']) : null,
    last_release_tag: row['last_release_tag'] ? String(row['last_release_tag']) : null,
    last_run_status: row['last_run_status'] ? (String(row['last_run_status']) as SecurityStatus) : null,
    created_at: String(row['created_at']),
    updated_at: String(row['updated_at']),
  };
}

function mapSecurityRun(row: Record<string, unknown>): SecurityRunRecord {
  return {
    id: String(row['id']),
    linked_repo_id: String(row['linked_repo_id']),
    repo_full_name: String(row['repo_full_name']),
    slug: String(row['slug']),
    release_tag: String(row['release_tag']),
    version: row['version'] ? String(row['version']) : null,
    workflow_instance_id: row['workflow_instance_id'] ? String(row['workflow_instance_id']) : null,
    status: String(row['status']) as SecurityStatus,
    approval_status: String(row['approval_status']) as ReleaseApprovalStatus,
    capability_escalated: Number(row['capability_escalated']) === 1,
    escalation_reasons: parseJsonSafe<string[]>(row['escalation_reasons_json'] as string, []),
    steps: parseJsonSafe<SecurityCheckStepResult[]>(row['steps_json'] as string, []),
    started_at: String(row['started_at']),
    completed_at: row['completed_at'] ? String(row['completed_at']) : null,
    error_message: row['error_message'] ? String(row['error_message']) : null,
  };
}

export class MarketplaceRepository {
  constructor(private readonly db: D1Database) {}

  // --- Index State ---

  async getIndexState(): Promise<IndexStateRow> {
    const row = await this.db
      .prepare('SELECT index_sequence, revocations_sequence, index_etag, revocations_etag, last_published_at FROM index_state WHERE id = 1')
      .first<IndexStateRow>();
    return (
      row ?? {
        index_sequence: 0,
        revocations_sequence: 0,
        index_etag: '',
        revocations_etag: '',
        last_published_at: null,
      }
    );
  }

  async bumpIndexSequence(etag: string, nowIso: string): Promise<number> {
    await this.db
      .prepare(
        `UPDATE index_state
         SET index_sequence = index_sequence + 1, index_etag = ?, last_published_at = ?
         WHERE id = 1`,
      )
      .bind(etag, nowIso)
      .run();
    const state = await this.getIndexState();
    return state.index_sequence;
  }

  async bumpRevocationsSequence(etag: string, nowIso: string): Promise<number> {
    await this.db
      .prepare(
        `UPDATE index_state
         SET revocations_sequence = revocations_sequence + 1, revocations_etag = ?, last_published_at = ?
         WHERE id = 1`,
      )
      .bind(etag, nowIso)
      .run();
    const state = await this.getIndexState();
    return state.revocations_sequence;
  }

  async getCounts(): Promise<{ extensions: number; contributors: number }> {
    const ext = await this.db
      .prepare('SELECT COUNT(*) AS c FROM extensions WHERE published = 1')
      .first<{ c: number }>();
    const contrib = await this.db
      .prepare('SELECT COUNT(*) AS c FROM contributors')
      .first<{ c: number }>();
    return {
      extensions: Number(ext?.c ?? 0),
      contributors: Number(contrib?.c ?? 0),
    };
  }

  // --- Contributors & Sessions ---

  async upsertContributor(input: {
    github_id: number;
    handle: string;
    display_name: string;
    bio: string;
    avatar_url: string;
    website_url: string;
    github_url: string;
    is_admin: boolean;
  }): Promise<ContributorProfile> {
    const now = new Date().toISOString();
    const existing = await this.db
      .prepare('SELECT * FROM contributors WHERE github_id = ?')
      .bind(input.github_id)
      .first<Record<string, unknown>>();

    if (existing) {
      await this.db
        .prepare(
          `UPDATE contributors
           SET handle = ?, avatar_url = ?, github_url = ?, is_admin = CASE WHEN ? = 1 THEN 1 ELSE is_admin END, updated_at = ?
           WHERE github_id = ?`,
        )
        .bind(input.handle, input.avatar_url, input.github_url, input.is_admin ? 1 : 0, now, input.github_id)
        .run();
      const updated = await this.db
        .prepare('SELECT * FROM contributors WHERE github_id = ?')
        .bind(input.github_id)
        .first<Record<string, unknown>>();
      return mapContributor(updated!);
    }

    const id = crypto.randomUUID();
    await this.db
      .prepare(
        `INSERT INTO contributors
         (id, github_id, handle, display_name, bio, avatar_url, website_url, github_url, is_admin, verified_contributor, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      )
      .bind(
        id,
        input.github_id,
        input.handle,
        input.display_name || input.handle,
        input.bio,
        input.avatar_url,
        input.website_url,
        input.github_url,
        input.is_admin ? 1 : 0,
        now,
        now,
      )
      .run();
    const created = await this.db
      .prepare('SELECT * FROM contributors WHERE id = ?')
      .bind(id)
      .first<Record<string, unknown>>();
    return mapContributor(created!);
  }

  async getContributorByHandle(handle: string): Promise<ContributorProfile | null> {
    const row = await this.db
      .prepare('SELECT * FROM contributors WHERE handle = ? COLLATE NOCASE')
      .bind(handle)
      .first<Record<string, unknown>>();
    return row ? mapContributor(row) : null;
  }

  async getContributorById(id: string): Promise<ContributorProfile | null> {
    const row = await this.db
      .prepare('SELECT * FROM contributors WHERE id = ?')
      .bind(id)
      .first<Record<string, unknown>>();
    return row ? mapContributor(row) : null;
  }

  async updateContributorProfile(
    contributorId: string,
    patch: { display_name?: string; bio?: string; website_url?: string },
  ): Promise<ContributorProfile | null> {
    const existing = await this.getContributorById(contributorId);
    if (!existing) return null;
    const now = new Date().toISOString();
    await this.db
      .prepare(
        `UPDATE contributors
         SET display_name = ?, bio = ?, website_url = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.display_name ?? existing.display_name,
        patch.bio ?? existing.bio,
        patch.website_url ?? existing.website_url,
        now,
        contributorId,
      )
      .run();
    return this.getContributorById(contributorId);
  }

  async createOAuthState(state: string, returnTo: string, ttlSeconds = 600): Promise<void> {
    const now = new Date();
    const expires = new Date(now.getTime() + ttlSeconds * 1000);
    await this.db
      .prepare('INSERT INTO oauth_states (state, return_to, expires_at, created_at) VALUES (?, ?, ?, ?)')
      .bind(state, returnTo, expires.toISOString(), now.toISOString())
      .run();
  }

  async consumeOAuthState(state: string): Promise<string | null> {
    const row = await this.db
      .prepare('SELECT return_to, expires_at FROM oauth_states WHERE state = ?')
      .bind(state)
      .first<{ return_to: string; expires_at: string }>();
    if (!row) return null;
    await this.db.prepare('DELETE FROM oauth_states WHERE state = ?').bind(state).run();
    if (Date.parse(row.expires_at) < Date.now()) return null;
    return row.return_to;
  }

  async createSession(
    contributorId: string,
    tokenHash: string,
    csrfToken: string,
    ttlSeconds = 60 * 60 * 24 * 7,
  ): Promise<void> {
    const now = new Date();
    const expires = new Date(now.getTime() + ttlSeconds * 1000);
    await this.db
      .prepare(
        `INSERT INTO sessions (id, contributor_id, token_hash, csrf_token, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(crypto.randomUUID(), contributorId, tokenHash, csrfToken, expires.toISOString(), now.toISOString())
      .run();
  }

  async getSessionByTokenHash(
    tokenHash: string,
  ): Promise<{ contributor: ContributorProfile; csrf_token: string; session_id: string } | null> {
    const row = await this.db
      .prepare(
        `SELECT s.id AS session_id, s.csrf_token, s.expires_at, c.*
         FROM sessions s
         JOIN contributors c ON c.id = s.contributor_id
         WHERE s.token_hash = ?`,
      )
      .bind(tokenHash)
      .first<Record<string, unknown>>();
    if (!row) return null;
    if (Date.parse(String(row['expires_at'])) < Date.now()) {
      await this.db.prepare('DELETE FROM sessions WHERE id = ?').bind(row['session_id']).run();
      return null;
    }
    return {
      session_id: String(row['session_id']),
      csrf_token: String(row['csrf_token']),
      contributor: mapContributor(row),
    };
  }

  async deleteSessionByTokenHash(tokenHash: string): Promise<void> {
    await this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
  }

  // --- GitHub Installations & Linked Repos ---

  async upsertInstallation(input: {
    installation_id: number;
    account_login: string;
    account_type: string;
    contributor_id?: string | null;
    active: boolean;
  }): Promise<void> {
    const now = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO github_installations (installation_id, account_login, account_type, contributor_id, active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(installation_id) DO UPDATE SET
           account_login = excluded.account_login,
           account_type = excluded.account_type,
           contributor_id = COALESCE(excluded.contributor_id, github_installations.contributor_id),
           active = excluded.active,
           updated_at = excluded.updated_at`,
      )
      .bind(
        input.installation_id,
        input.account_login,
        input.account_type,
        input.contributor_id ?? null,
        input.active ? 1 : 0,
        now,
        now,
      )
      .run();
  }

  async createLinkedRepo(input: {
    contributor_id: string;
    github_installation_id: number;
    repo_full_name: string;
    slug: string;
    category: string;
    default_branch?: string;
    first_release_approved?: boolean;
  }): Promise<LinkedRepoRecord> {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO linked_repos
         (id, contributor_id, github_installation_id, repo_full_name, slug, category, default_branch, first_release_approved, auto_publish_enabled, suspended, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`,
      )
      .bind(
        id,
        input.contributor_id,
        input.github_installation_id,
        input.repo_full_name,
        input.slug.toLowerCase(),
        input.category,
        input.default_branch ?? 'main',
        input.first_release_approved ? 1 : 0,
        now,
        now,
      )
      .run();
    const created = await this.getLinkedRepoById(id);
    return created!;
  }

  async getLinkedRepoById(id: string): Promise<LinkedRepoRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM linked_repos WHERE id = ?')
      .bind(id)
      .first<Record<string, unknown>>();
    return row ? mapLinkedRepo(row) : null;
  }

  async getLinkedRepoByFullName(repoFullName: string): Promise<LinkedRepoRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM linked_repos WHERE repo_full_name = ? COLLATE NOCASE')
      .bind(repoFullName)
      .first<Record<string, unknown>>();
    return row ? mapLinkedRepo(row) : null;
  }

  async listLinkedReposByContributor(contributorId: string): Promise<LinkedRepoRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM linked_repos WHERE contributor_id = ? ORDER BY created_at DESC')
      .bind(contributorId)
      .all<Record<string, unknown>>();
    return (res.results ?? []).map(mapLinkedRepo);
  }

  async listAllLinkedRepos(): Promise<LinkedRepoRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM linked_repos ORDER BY updated_at DESC')
      .all<Record<string, unknown>>();
    return (res.results ?? []).map(mapLinkedRepo);
  }

  async updateLinkedRepoSettings(
    id: string,
    patch: { category?: string; auto_publish_enabled?: boolean },
  ): Promise<LinkedRepoRecord | null> {
    const existing = await this.getLinkedRepoById(id);
    if (!existing) return null;
    const now = new Date().toISOString();
    await this.db
      .prepare('UPDATE linked_repos SET category = ?, auto_publish_enabled = ?, updated_at = ? WHERE id = ?')
      .bind(
        patch.category ?? existing.category,
        patch.auto_publish_enabled !== undefined ? (patch.auto_publish_enabled ? 1 : 0) : existing.auto_publish_enabled ? 1 : 0,
        now,
        id,
      )
      .run();
    return this.getLinkedRepoById(id);
  }

  async setLinkedRepoSuspended(id: string, suspended: boolean, reason: string | null): Promise<LinkedRepoRecord | null> {
    const now = new Date().toISOString();
    await this.db
      .prepare('UPDATE linked_repos SET suspended = ?, suspended_reason = ?, updated_at = ? WHERE id = ?')
      .bind(suspended ? 1 : 0, suspended ? reason : null, now, id)
      .run();
    if (suspended) {
      await this.db
        .prepare('UPDATE extensions SET published = 0, updated_at = ? WHERE linked_repo_id = ?')
        .bind(now, id)
        .run();
    }
    return this.getLinkedRepoById(id);
  }

  async deleteLinkedRepo(id: string): Promise<void> {
    await this.db.prepare('DELETE FROM linked_repos WHERE id = ?').bind(id).run();
  }

  async markLinkedRepoRunStatus(id: string, releaseTag: string, status: SecurityStatus): Promise<void> {
    const now = new Date().toISOString();
    await this.db
      .prepare('UPDATE linked_repos SET last_release_tag = ?, last_run_status = ?, updated_at = ? WHERE id = ?')
      .bind(releaseTag, status, now, id)
      .run();
  }

  async markFirstReleaseApproved(linkedRepoId: string): Promise<void> {
    const now = new Date().toISOString();
    await this.db
      .prepare('UPDATE linked_repos SET first_release_approved = 1, updated_at = ? WHERE id = ?')
      .bind(now, linkedRepoId)
      .run();
  }

  // --- Extensions & Releases ---

  async getExtensionRow(slug: string): Promise<StoredExtensionRow | null> {
    const row = await this.db
      .prepare('SELECT * FROM extensions WHERE slug = ? COLLATE NOCASE')
      .bind(slug)
      .first<StoredExtensionRow>();
    return row ?? null;
  }

  async upsertExtensionFromManifest(input: {
    linkedRepo: LinkedRepoRecord;
    manifest: ExtensionManifest;
    readmeR2Key: string;
    changelogR2Key: string;
    publishNow: boolean;
  }): Promise<void> {
    const now = new Date().toISOString();
    const { manifest, linkedRepo } = input;
    const slug = linkedRepo.slug.toLowerCase();
    const category = manifest.category && manifest.category.trim() ? manifest.category.trim() : linkedRepo.category;
    const runtimeSummary: ExtensionRuntimeSummary = {
      kind: manifest.runtime.kind ?? 'subprocess',
      ...(manifest.runtime.command ? { command: manifest.runtime.command } : {}),
      ...(manifest.runtime.min_version ? { min_version: manifest.runtime.min_version } : {}),
      ipc: manifest.runtime.ipc ?? 'stdio',
    };
    const existing = await this.getExtensionRow(slug);
    const displayName = manifest.display_name?.trim() || existing?.display_name || manifest.name;
    const summary = manifest.summary?.trim() || existing?.summary || `${manifest.name} extension for Agent Bus`;
    const homepage = manifest.homepage?.trim() || existing?.homepage || `https://github.com/${linkedRepo.repo_full_name}`;
    const license = manifest.license?.trim() || existing?.license || 'MIT';
    const tags = manifest.tags ? [...manifest.tags] : parseJsonSafe<string[]>(existing?.tags_json, []);

    if (existing) {
      await this.db
        .prepare(
          `UPDATE extensions
           SET name = ?, display_name = ?, summary = ?, category = ?, tags_json = ?,
               repository = ?, homepage = ?, license = ?, default_mode = ?,
               runtime_json = ?, capabilities_json = ?, env_vars_json = ?,
               default_filters_json = ?, supervision_json = ?,
               latest_version = CASE WHEN ? = 1 THEN ? ELSE latest_version END,
               readme_r2_key = CASE WHEN ? != '' THEN ? ELSE readme_r2_key END,
               changelog_r2_key = CASE WHEN ? != '' THEN ? ELSE changelog_r2_key END,
               published = CASE WHEN ? = 1 THEN 1 ELSE published END,
               updated_at = ?
           WHERE slug = ? COLLATE NOCASE`,
        )
        .bind(
          manifest.name,
          displayName,
          summary,
          category,
          JSON.stringify(tags),
          linkedRepo.repo_full_name,
          homepage,
          license,
          manifest.default_mode,
          JSON.stringify(runtimeSummary),
          JSON.stringify(manifest.capabilities),
          JSON.stringify(manifest.env_vars ?? []),
          JSON.stringify(manifest.default_filters ?? {}),
          manifest.supervision ? JSON.stringify(manifest.supervision) : null,
          input.publishNow ? 1 : 0,
          manifest.version,
          input.readmeR2Key,
          input.readmeR2Key,
          input.changelogR2Key,
          input.changelogR2Key,
          input.publishNow ? 1 : 0,
          now,
          slug,
        )
        .run();
      return;
    }

    await this.db
      .prepare(
        `INSERT INTO extensions
         (slug, linked_repo_id, contributor_id, name, display_name, summary, category, tags_json,
          trust_tier, featured, repository, homepage, license, default_mode, runtime_json,
          capabilities_json, env_vars_json, default_filters_json, supervision_json,
          latest_version, readme_r2_key, changelog_r2_key, installs_30d, installs_total, published, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'community', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`,
      )
      .bind(
        slug,
        linkedRepo.id,
        linkedRepo.contributor_id,
        manifest.name,
        displayName,
        summary,
        category,
        JSON.stringify(tags),
        linkedRepo.repo_full_name,
        homepage,
        license,
        manifest.default_mode,
        JSON.stringify(runtimeSummary),
        JSON.stringify(manifest.capabilities),
        JSON.stringify(manifest.env_vars ?? []),
        JSON.stringify(manifest.default_filters ?? {}),
        manifest.supervision ? JSON.stringify(manifest.supervision) : null,
        input.publishNow ? manifest.version : '',
        input.readmeR2Key,
        input.changelogR2Key,
        input.publishNow ? 1 : 0,
        now,
        now,
      )
      .run();
  }

  async getLatestPublishedManifest(slug: string): Promise<ExtensionManifest | null> {
    const rows = await this.db
      .prepare(
        `SELECT version, manifest_json FROM releases
         WHERE slug = ? COLLATE NOCASE AND approval_status = 'published'`,
      )
      .bind(slug)
      .all<{ version: string; manifest_json: string }>();
    const list = rows.results ?? [];
    if (list.length === 0) return null;
    list.sort((a, b) => compareSemverDesc(a.version, b.version));
    return parseJsonSafe<ExtensionManifest | null>(list[0]?.manifest_json, null);
  }

  async upsertRelease(input: {
    slug: string;
    version: string;
    release_tag: string;
    approval_status: ReleaseApprovalStatus;
    security_status: SecurityStatus;
    tarball_sha256: string;
    entrypoint_sha256: string;
    size_bytes: number;
    artifact_filename: string;
    artifact_r2_key: string;
    manifest_r2_key: string;
    fallback_url: string;
    manifest: ExtensionManifest;
    capabilities_hash: string;
    capability_escalated: boolean;
    escalation_reasons: readonly string[];
  }): Promise<StoredReleaseRow> {
    const now = new Date().toISOString();
    const publishedAt = input.approval_status === 'published' ? now : null;
    const existing = await this.db
      .prepare('SELECT id FROM releases WHERE slug = ? COLLATE NOCASE AND version = ?')
      .bind(input.slug, input.version)
      .first<{ id: string }>();
    const id = existing?.id ?? crypto.randomUUID();
    if (existing) {
      await this.db
        .prepare(
          `UPDATE releases
           SET release_tag = ?, approval_status = ?, security_status = ?, tarball_sha256 = ?,
               entrypoint_sha256 = ?, size_bytes = ?, artifact_filename = ?, artifact_r2_key = ?,
               manifest_r2_key = ?, fallback_url = ?, manifest_json = ?, capabilities_hash = ?,
               capability_escalated = ?, escalation_reasons_json = ?,
               published_at = COALESCE(?, published_at)
           WHERE id = ?`,
        )
        .bind(
          input.release_tag,
          input.approval_status,
          input.security_status,
          input.tarball_sha256,
          input.entrypoint_sha256,
          input.size_bytes,
          input.artifact_filename,
          input.artifact_r2_key,
          input.manifest_r2_key,
          input.fallback_url,
          JSON.stringify(input.manifest),
          input.capabilities_hash,
          input.capability_escalated ? 1 : 0,
          JSON.stringify(input.escalation_reasons),
          publishedAt,
          id,
        )
        .run();
    } else {
      await this.db
        .prepare(
          `INSERT INTO releases
           (id, slug, version, release_tag, approval_status, security_status, tarball_sha256,
            entrypoint_sha256, size_bytes, artifact_filename, artifact_r2_key, manifest_r2_key,
            fallback_url, manifest_json, capabilities_hash, capability_escalated,
            escalation_reasons_json, published_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.slug.toLowerCase(),
          input.version,
          input.release_tag,
          input.approval_status,
          input.security_status,
          input.tarball_sha256,
          input.entrypoint_sha256,
          input.size_bytes,
          input.artifact_filename,
          input.artifact_r2_key,
          input.manifest_r2_key,
          input.fallback_url,
          JSON.stringify(input.manifest),
          input.capabilities_hash,
          input.capability_escalated ? 1 : 0,
          JSON.stringify(input.escalation_reasons),
          publishedAt,
          now,
        )
        .run();
    }
    const row = await this.getReleaseById(id);
    return row!;
  }

  async getReleaseById(id: string): Promise<StoredReleaseRow | null> {
    const row = await this.db
      .prepare('SELECT * FROM releases WHERE id = ?')
      .bind(id)
      .first<StoredReleaseRow>();
    return row ?? null;
  }

  async listPendingReleases(): Promise<
    Array<StoredReleaseRow & { repo_full_name: string; contributor_handle: string; display_name: string }>
  > {
    const res = await this.db
      .prepare(
        `SELECT r.*, e.repository AS repo_full_name, e.display_name, c.handle AS contributor_handle
         FROM releases r
         JOIN extensions e ON e.slug = r.slug
         JOIN contributors c ON c.id = e.contributor_id
         WHERE r.approval_status = 'pending_approval'
         ORDER BY r.created_at ASC`,
      )
      .all<StoredReleaseRow & { repo_full_name: string; contributor_handle: string; display_name: string }>();
    return res.results ?? [];
  }

  async reviewRelease(
    releaseId: string,
    decision: 'published' | 'rejected',
    actorHandle: string,
    note: string,
  ): Promise<StoredReleaseRow | null> {
    const rel = await this.getReleaseById(releaseId);
    if (!rel) return null;
    const now = new Date().toISOString();
    await this.db
      .prepare(
        `UPDATE releases
         SET approval_status = ?, reviewed_by = ?, reviewed_at = ?, review_note = ?,
             published_at = CASE WHEN ? = 'published' THEN COALESCE(published_at, ?) ELSE published_at END
         WHERE id = ?`,
      )
      .bind(decision, actorHandle, now, note, decision, now, releaseId)
      .run();

    if (decision === 'published') {
      const ext = await this.getExtensionRow(rel.slug);
      if (ext) {
        await this.markFirstReleaseApproved(ext.linked_repo_id);
        await this.recomputeLatestExtensionVersion(rel.slug);
      }
    }
    return this.getReleaseById(releaseId);
  }

  async recomputeLatestExtensionVersion(slug: string): Promise<void> {
    const res = await this.db
      .prepare(
        `SELECT version FROM releases
         WHERE slug = ? COLLATE NOCASE AND approval_status = 'published'`,
      )
      .bind(slug)
      .all<{ version: string }>();
    const versions = (res.results ?? []).map((r) => r.version).sort(compareSemverDesc);
    const now = new Date().toISOString();
    if (versions.length === 0) {
      await this.db
        .prepare("UPDATE extensions SET published = 0, latest_version = '', updated_at = ? WHERE slug = ? COLLATE NOCASE")
        .bind(now, slug)
        .run();
    } else {
      await this.db
        .prepare('UPDATE extensions SET published = 1, latest_version = ?, updated_at = ? WHERE slug = ? COLLATE NOCASE')
        .bind(versions[0]!, now, slug)
        .run();
    }
  }

  async setExtensionTrustTier(
    slug: string,
    trustTier: TrustTier,
    featured?: boolean,
  ): Promise<StoredExtensionRow | null> {
    const existing = await this.getExtensionRow(slug);
    if (!existing) return null;
    const now = new Date().toISOString();
    await this.db
      .prepare('UPDATE extensions SET trust_tier = ?, featured = ?, updated_at = ? WHERE slug = ? COLLATE NOCASE')
      .bind(
        trustTier,
        featured !== undefined ? (featured ? 1 : 0) : existing.featured,
        now,
        slug,
      )
      .run();
    return this.getExtensionRow(slug);
  }

  async incrementExtensionDownloads(sha256: string): Promise<string | null> {
    const rel = await this.db
      .prepare('SELECT slug FROM releases WHERE tarball_sha256 = ? LIMIT 1')
      .bind(sha256)
      .first<{ slug: string }>();
    if (!rel) return null;
    await this.db
      .prepare('UPDATE extensions SET installs_30d = installs_30d + 1, installs_total = installs_total + 1 WHERE slug = ?')
      .bind(rel.slug)
      .run();
    return rel.slug;
  }

  async buildPublishedIndexEntries(publicBaseUrl: string): Promise<IndexExtensionEntry[]> {
    const extRes = await this.db
      .prepare(
        `SELECT e.*, c.handle AS author_handle, c.display_name AS author_display_name, c.avatar_url AS author_avatar_url
         FROM extensions e
         JOIN contributors c ON c.id = e.contributor_id
         JOIN linked_repos lr ON lr.id = e.linked_repo_id
         WHERE e.published = 1 AND lr.suspended = 0
         ORDER BY e.featured DESC, e.installs_30d DESC, e.slug ASC`,
      )
      .all<
        StoredExtensionRow & {
          author_handle: string;
          author_display_name: string;
          author_avatar_url: string;
        }
      >();
    const extensions = extRes.results ?? [];
    if (extensions.length === 0) return [];

    const relRes = await this.db
      .prepare("SELECT * FROM releases WHERE approval_status = 'published'")
      .all<StoredReleaseRow>();
    const bySlug = new Map<string, StoredReleaseRow[]>();
    for (const rel of relRes.results ?? []) {
      const list = bySlug.get(rel.slug) ?? [];
      list.push(rel);
      bySlug.set(rel.slug, list);
    }

    const base = publicBaseUrl.replace(/\/+$/, '');
    const entries: IndexExtensionEntry[] = [];
    for (const ext of extensions) {
      const rels = (bySlug.get(ext.slug) ?? []).sort((a, b) => compareSemverDesc(a.version, b.version));
      if (rels.length === 0) continue;
      const versions: IndexReleaseVersion[] = rels.map((r) => ({
        version: r.version,
        release_tag: r.release_tag,
        published_at: r.published_at ?? r.created_at,
        artifact_url: `${base}/artifacts/${r.tarball_sha256}/${encodeURIComponent(r.artifact_filename)}`,
        fallback_url: r.fallback_url,
        manifest_url: `${base}/artifacts/${r.tarball_sha256}/extension.json`,
        sha256: r.tarball_sha256,
        entrypoint_sha256: r.entrypoint_sha256,
        size_bytes: r.size_bytes,
        capabilities_hash: r.capabilities_hash,
        security_status: r.security_status,
        security_report_url: `${base}/extensions/${encodeURIComponent(ext.slug)}/releases/${encodeURIComponent(r.version)}`,
      }));
      entries.push({
        slug: ext.slug,
        name: ext.name,
        display_name: ext.display_name,
        summary: ext.summary,
        category: ext.category,
        tags: parseJsonSafe<string[]>(ext.tags_json, []),
        trust_tier: ext.trust_tier,
        featured: ext.featured === 1,
        author: {
          handle: ext.author_handle,
          display_name: ext.author_display_name,
          avatar_url: ext.author_avatar_url,
          profile_url: `${base}/contributors/${encodeURIComponent(ext.author_handle)}`,
        },
        repository: ext.repository,
        homepage: ext.homepage,
        license: ext.license,
        default_mode: ext.default_mode,
        runtime: parseJsonSafe<ExtensionRuntimeSummary>(ext.runtime_json, { kind: 'subprocess', ipc: 'stdio' }),
        capabilities: parseJsonSafe<ExtensionCapabilities>(ext.capabilities_json, {
          replicate: true,
          ingest: false,
          rooms: true,
          tap: false,
          ui_enhance: false,
        }),
        latest_version: versions[0]!.version,
        installs_30d: ext.installs_30d,
        installs_total: ext.installs_total,
        marketplace_url: `${base}/extensions/${encodeURIComponent(ext.slug)}`,
        versions,
      });
    }
    return entries;
  }

  // --- Security Runs ---

  async createSecurityRun(input: {
    linked_repo_id: string;
    repo_full_name: string;
    slug: string;
    release_tag: string;
    workflow_instance_id?: string | null;
  }): Promise<SecurityRunRecord> {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO security_runs
         (id, linked_repo_id, repo_full_name, slug, release_tag, workflow_instance_id, status, approval_status, steps_json, started_at)
         VALUES (?, ?, ?, ?, ?, ?, 'running', 'scanning', '[]', ?)`,
      )
      .bind(
        id,
        input.linked_repo_id,
        input.repo_full_name,
        input.slug,
        input.release_tag,
        input.workflow_instance_id ?? null,
        now,
      )
      .run();
    const row = await this.getSecurityRunById(id);
    return row!;
  }

  async updateSecurityRun(
    id: string,
    patch: {
      version?: string | null;
      status: SecurityStatus;
      approval_status: ReleaseApprovalStatus;
      capability_escalated: boolean;
      escalation_reasons: readonly string[];
      steps: readonly SecurityCheckStepResult[];
      error_message: string | null;
      completed: boolean;
    },
  ): Promise<void> {
    const completedAt = patch.completed ? new Date().toISOString() : null;
    await this.db
      .prepare(
        `UPDATE security_runs
         SET version = COALESCE(?, version), status = ?, approval_status = ?,
             capability_escalated = ?, escalation_reasons_json = ?, steps_json = ?,
             error_message = ?, completed_at = COALESCE(?, completed_at)
         WHERE id = ?`,
      )
      .bind(
        patch.version ?? null,
        patch.status,
        patch.approval_status,
        patch.capability_escalated ? 1 : 0,
        JSON.stringify(patch.escalation_reasons),
        JSON.stringify(patch.steps),
        patch.error_message,
        completedAt,
        id,
      )
      .run();
  }

  async getSecurityRunById(id: string): Promise<SecurityRunRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM security_runs WHERE id = ?')
      .bind(id)
      .first<Record<string, unknown>>();
    return row ? mapSecurityRun(row) : null;
  }

  async listSecurityRunsByContributor(contributorId: string, limit = 50): Promise<SecurityRunRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT sr.* FROM security_runs sr
         JOIN linked_repos lr ON lr.id = sr.linked_repo_id
         WHERE lr.contributor_id = ?
         ORDER BY sr.started_at DESC
         LIMIT ?`,
      )
      .bind(contributorId, limit)
      .all<Record<string, unknown>>();
    return (res.results ?? []).map(mapSecurityRun);
  }

  async getLatestSecurityRunForExtension(slug: string, version?: string): Promise<SecurityRunRecord | null> {
    const row = version
      ? await this.db
          .prepare(
            'SELECT * FROM security_runs WHERE slug = ? COLLATE NOCASE AND version = ? ORDER BY started_at DESC LIMIT 1',
          )
          .bind(slug, version)
          .first<Record<string, unknown>>()
      : await this.db
          .prepare('SELECT * FROM security_runs WHERE slug = ? COLLATE NOCASE ORDER BY started_at DESC LIMIT 1')
          .bind(slug)
          .first<Record<string, unknown>>();
    return row ? mapSecurityRun(row) : null;
  }

  // --- Revocations ---

  async createRevocation(input: {
    slug: string;
    version: string;
    sha256: string;
    severity: RevocationSeverity;
    action: RevocationAction;
    reason: string;
    revoked_by: string;
  }): Promise<RevokedReleaseEntry> {
    const now = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO revocations (id, slug, version, sha256, severity, action, reason, revoked_by, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(slug, version, sha256) DO UPDATE SET
           severity = excluded.severity,
           action = excluded.action,
           reason = excluded.reason,
           revoked_by = excluded.revoked_by,
           revoked_at = excluded.revoked_at`,
      )
      .bind(
        crypto.randomUUID(),
        input.slug.toLowerCase(),
        input.version,
        input.sha256.toLowerCase(),
        input.severity,
        input.action,
        input.reason,
        input.revoked_by,
        now,
      )
      .run();

    await this.db
      .prepare(
        "UPDATE releases SET approval_status = 'revoked' WHERE slug = ? COLLATE NOCASE AND version = ? AND tarball_sha256 = ?",
      )
      .bind(input.slug, input.version, input.sha256.toLowerCase())
      .run();
    await this.recomputeLatestExtensionVersion(input.slug);

    return {
      slug: input.slug.toLowerCase(),
      version: input.version,
      sha256: input.sha256.toLowerCase(),
      severity: input.severity,
      action: input.action,
      reason: input.reason,
      revoked_at: now,
    };
  }

  async listRevocations(slug?: string): Promise<RevokedReleaseEntry[]> {
    const res = slug
      ? await this.db
          .prepare('SELECT slug, version, sha256, severity, action, reason, revoked_at FROM revocations WHERE slug = ? COLLATE NOCASE ORDER BY revoked_at DESC')
          .bind(slug)
          .all<RevokedReleaseEntry>()
      : await this.db
          .prepare('SELECT slug, version, sha256, severity, action, reason, revoked_at FROM revocations ORDER BY revoked_at DESC')
          .all<RevokedReleaseEntry>();
    return res.results ?? [];
  }

  async listSuspendedRepos(): Promise<string[]> {
    const res = await this.db
      .prepare('SELECT repo_full_name FROM linked_repos WHERE suspended = 1 ORDER BY repo_full_name ASC')
      .all<{ repo_full_name: string }>();
    return (res.results ?? []).map((r) => r.repo_full_name);
  }

  // --- Audit Log ---

  async appendAuditLog(input: {
    actor_handle: string;
    action: string;
    target_type: string;
    target_id: string;
    summary: string;
    metadata?: Readonly<Record<string, unknown>>;
  }): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO audit_log (id, actor_handle, action, target_type, target_id, summary, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        input.actor_handle,
        input.action,
        input.target_type,
        input.target_id,
        input.summary,
        JSON.stringify(input.metadata ?? {}),
        new Date().toISOString(),
      )
      .run();
  }

  async listAuditLog(limit = 100): Promise<AuditLogEntry[]> {
    const res = await this.db
      .prepare('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?')
      .bind(limit)
      .all<Record<string, unknown>>();
    return (res.results ?? []).map((r) => ({
      id: String(r['id']),
      actor_handle: String(r['actor_handle']),
      action: String(r['action']),
      target_type: String(r['target_type']),
      target_id: String(r['target_id']),
      summary: String(r['summary']),
      metadata: parseJsonSafe<Record<string, unknown>>(r['metadata_json'] as string, {}),
      created_at: String(r['created_at']),
    }));
  }

  parseExtensionDetailMeta(ext: StoredExtensionRow): {
    env_vars: string[];
    default_filters: ExtensionFiltersSpec;
    supervision: ExtensionSupervisionSpec | null;
  } {
    return {
      env_vars: parseJsonSafe<string[]>(ext.env_vars_json, []),
      default_filters: parseJsonSafe<ExtensionFiltersSpec>(ext.default_filters_json, {}),
      supervision: parseJsonSafe<ExtensionSupervisionSpec | null>(ext.supervision_json, null),
    };
  }
}
