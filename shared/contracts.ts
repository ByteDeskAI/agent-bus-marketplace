/**
 * Canonical frozen shared contracts for the Agent Bus Extension Marketplace.
 * Shared across Worker API, Cloudflare ReleaseSecurityWorkflow, React SPA,
 * JSON Schemas, and Go agent-bus IndexClient / ExtensionSupervisor (v2.6+).
 */

export const MARKETPLACE_SCHEMA_VERSION = 1 as const;
export const REVOCATIONS_SCHEMA_VERSION = 1 as const;
export const DEFAULT_MARKETPLACE_KEY_ID = 'abm-ed25519-2026-91528cddc0b3';
export const DEFAULT_MARKETPLACE_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA7jYUrme2AN9u+OV8tI78l0m5c4SFkG03Vo3SyiyjeT4=
-----END PUBLIC KEY-----`;

export type TrustTier = 'official' | 'verified' | 'community';
export type RuntimeKind = 'subprocess' | 'wasm' | 'oci';
export type RuntimeIpc = 'stdio' | 'uds';
export type ExtensionMode = 'replicate' | 'bridge' | 'tap';
export type SecurityStatus = 'pending' | 'running' | 'passed' | 'failed';
export type ReleaseApprovalStatus =
  | 'scanning'
  | 'pending_approval'
  | 'published'
  | 'rejected'
  | 'revoked';
export type RevocationSeverity = 'critical' | 'high' | 'yanked';
export type RevocationAction = 'quarantine' | 'warn';
export type AutoUpdatePolicy = 'inherit' | 'off' | 'patch' | 'minor' | 'all';

export interface MarketplaceCategory {
  readonly id: string;
  readonly label: string;
  readonly description: string;
}

export const MARKETPLACE_CATEGORIES: readonly MarketplaceCategory[] = [
  {
    id: 'messaging-bridges',
    label: 'Messaging Bridges',
    description: 'Bidirectional and outbound bridges to Slack, Discord, Teams, Matrix, IRC, and chat surfaces.',
  },
  {
    id: 'observability',
    label: 'Observability & Wiretaps',
    description: 'Read-only wiretaps, OpenTelemetry exporters, audit logs, metrics, and compliance archives.',
  },
  {
    id: 'webhooks-automation',
    label: 'Webhooks & Automation',
    description: 'Signed HTTP event relays, CI/CD triggers, alert routers, and event-driven automation connectors.',
  },
  {
    id: 'security-compliance',
    label: 'Security & Compliance',
    description: 'DLP scanners, policy attestations, cryptographic journaling, and governance monitors.',
  },
  {
    id: 'developer-tools',
    label: 'Developer Tools',
    description: 'Local debugging taps, replay fixtures, protocol inspectors, and UI companion enhancers.',
  },
] as const;

export const MARKETPLACE_CATEGORY_IDS: ReadonlySet<string> = new Set(
  MARKETPLACE_CATEGORIES.map((c) => c.id),
);

export interface ExtensionCapabilities {
  readonly replicate: boolean;
  readonly ingest: boolean;
  readonly rooms: boolean;
  readonly tap: boolean;
  readonly ui_enhance: boolean;
}

export interface ExtensionRuntimeSummary {
  readonly kind: RuntimeKind;
  readonly command?: string;
  readonly min_version?: string;
  readonly ipc: RuntimeIpc;
}

export interface ExtensionRuntimeSpec {
  readonly kind?: RuntimeKind;
  readonly command?: string;
  readonly min_version?: string;
  readonly entrypoint?: string;
  readonly args?: readonly string[];
  readonly image?: string;
  readonly wasm_module?: string;
  readonly ipc?: RuntimeIpc;
}

export interface ExtensionSupervisionSpec {
  readonly restart_policy?: 'permanent' | 'transient' | 'on-failure' | 'never';
  readonly max_restarts_per_minute?: number;
  readonly health_interval_seconds?: number;
  readonly memory_mb?: number;
  readonly network?: 'default' | 'none';
}

export interface ExtensionFiltersSpec {
  readonly rooms?: readonly string[];
  readonly markers?: readonly string[];
}

export interface ExtensionArtifactSpec {
  readonly filename: string;
  readonly sha256: string;
  readonly entrypoint_sha256: string;
  readonly files_sha256?: Readonly<Record<string, string>>;
}

/** Matches Go internal/extensions/packages.go ExtensionManifest v1/v2 contract. */
export interface ExtensionManifest {
  readonly schema_version: 1 | 2;
  readonly name: string;
  readonly version: string;
  readonly protocol_version: 1;
  readonly repository: string;
  readonly release_tag: string;
  readonly type: 'subprocess';
  readonly default_mode: ExtensionMode;
  readonly runtime: ExtensionRuntimeSpec;
  readonly capabilities: ExtensionCapabilities;
  readonly default_filters?: ExtensionFiltersSpec;
  readonly env_vars?: readonly string[];
  readonly supervision?: ExtensionSupervisionSpec;
  readonly artifact: ExtensionArtifactSpec;
  // Optional marketplace enrichment fields inside extension.json
  readonly display_name?: string;
  readonly summary?: string;
  readonly category?: string;
  readonly tags?: readonly string[];
  readonly license?: string;
  readonly homepage?: string;
}

export interface IndexAuthorSummary {
  readonly handle: string;
  readonly display_name: string;
  readonly avatar_url: string;
  readonly profile_url: string;
}

export interface IndexReleaseVersion {
  readonly version: string;
  readonly release_tag: string;
  readonly published_at: string;
  readonly artifact_url: string;
  readonly fallback_url: string;
  readonly manifest_url: string;
  readonly sha256: string;
  readonly entrypoint_sha256: string;
  readonly size_bytes: number;
  readonly capabilities_hash: string;
  readonly security_status: SecurityStatus;
  readonly security_report_url: string;
}

export interface IndexExtensionEntry {
  readonly slug: string;
  readonly name: string;
  readonly display_name: string;
  readonly summary: string;
  readonly category: string;
  readonly tags: readonly string[];
  readonly trust_tier: TrustTier;
  readonly featured: boolean;
  readonly author: IndexAuthorSummary;
  readonly repository: string;
  readonly homepage: string;
  readonly license: string;
  readonly default_mode: ExtensionMode;
  readonly runtime: ExtensionRuntimeSummary;
  readonly capabilities: ExtensionCapabilities;
  readonly latest_version: string;
  readonly installs_30d: number;
  readonly installs_total: number;
  readonly marketplace_url: string;
  readonly versions: readonly IndexReleaseVersion[];
}

/** Contract A: Canonical Ed25519-signed index.json v1. */
export interface MarketplaceIndexV1 {
  readonly schema_version: 1;
  readonly generated_at: string;
  readonly sequence: number;
  readonly key_id: string;
  readonly index_url: string;
  readonly revocations_url: string;
  readonly categories: readonly { readonly id: string; readonly label: string }[];
  readonly extensions: readonly IndexExtensionEntry[];
}

export interface RevokedReleaseEntry {
  readonly slug: string;
  readonly version: string;
  readonly sha256: string;
  readonly severity: RevocationSeverity;
  readonly action: RevocationAction;
  readonly reason: string;
  readonly revoked_at: string;
}

/** Contract B: Canonical Ed25519-signed revocations.json v1. */
export interface MarketplaceRevocationsV1 {
  readonly schema_version: 1;
  readonly generated_at: string;
  readonly sequence: number;
  readonly key_id: string;
  readonly revoked_releases: readonly RevokedReleaseEntry[];
  readonly suspended_repos: readonly string[];
}

// --- API DTOs ---

export interface ContributorProfile {
  readonly id: string;
  readonly github_id: number;
  readonly handle: string;
  readonly display_name: string;
  readonly bio: string;
  readonly avatar_url: string;
  readonly website_url: string;
  readonly github_url: string;
  readonly is_admin: boolean;
  readonly verified_contributor: boolean;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface LinkedRepoRecord {
  readonly id: string;
  readonly contributor_id: string;
  readonly github_installation_id: number;
  readonly repo_full_name: string;
  readonly slug: string;
  readonly category: string;
  readonly default_branch: string;
  readonly first_release_approved: boolean;
  readonly auto_publish_enabled: boolean;
  readonly suspended: boolean;
  readonly suspended_reason: string | null;
  readonly last_release_tag: string | null;
  readonly last_run_status: SecurityStatus | null;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface SecurityCheckStepResult {
  readonly step_index: number;
  readonly key: string;
  readonly label: string;
  readonly status: 'passed' | 'failed' | 'warning' | 'skipped';
  readonly duration_ms: number;
  readonly summary: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

export interface SecurityRunRecord {
  readonly id: string;
  readonly linked_repo_id: string;
  readonly repo_full_name: string;
  readonly slug: string;
  readonly release_tag: string;
  readonly version: string | null;
  readonly workflow_instance_id: string | null;
  readonly status: SecurityStatus;
  readonly approval_status: ReleaseApprovalStatus;
  readonly capability_escalated: boolean;
  readonly escalation_reasons: readonly string[];
  readonly steps: readonly SecurityCheckStepResult[];
  readonly started_at: string;
  readonly completed_at: string | null;
  readonly error_message: string | null;
}

export interface ExtensionDetailResponse {
  readonly extension: IndexExtensionEntry;
  readonly readme_markdown: string;
  readonly changelog_markdown: string;
  readonly env_vars: readonly string[];
  readonly default_filters: ExtensionFiltersSpec;
  readonly supervision: ExtensionSupervisionSpec | null;
  readonly latest_security_run: SecurityRunRecord | null;
  readonly revocations: readonly RevokedReleaseEntry[];
}

export interface AuditLogEntry {
  readonly id: string;
  readonly actor_handle: string;
  readonly action: string;
  readonly target_type: string;
  readonly target_id: string;
  readonly summary: string;
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly created_at: string;
}

export interface MarketplaceMetaResponse {
  readonly version: string;
  readonly key_id: string;
  readonly public_key_pem: string;
  readonly index_url: string;
  readonly index_sig_url: string;
  readonly revocations_url: string;
  readonly revocations_sig_url: string;
  readonly index_sequence: number;
  readonly revocations_sequence: number;
  readonly extension_count: number;
  readonly contributor_count: number;
  readonly turnstile_site_key: string | null;
  readonly github_app_slug: string;
  readonly oauth_configured: boolean;
}
