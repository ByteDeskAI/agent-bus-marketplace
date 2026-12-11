-- Cloudflare D1 initial schema for agent-bus-marketplace
-- Normalized tables with foreign keys, monotonic index sequence tracking,
-- durable security check run logs, approval queues, revocations, and audit logs.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS index_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  index_sequence INTEGER NOT NULL DEFAULT 0,
  revocations_sequence INTEGER NOT NULL DEFAULT 0,
  index_etag TEXT NOT NULL DEFAULT '',
  revocations_etag TEXT NOT NULL DEFAULT '',
  last_published_at TEXT
);

INSERT OR IGNORE INTO index_state (id, index_sequence, revocations_sequence) VALUES (1, 0, 0);

CREATE TABLE IF NOT EXISTS contributors (
  id TEXT PRIMARY KEY,
  github_id INTEGER NOT NULL UNIQUE,
  handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  bio TEXT NOT NULL DEFAULT '',
  avatar_url TEXT NOT NULL DEFAULT '',
  website_url TEXT NOT NULL DEFAULT '',
  github_url TEXT NOT NULL DEFAULT '',
  is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
  verified_contributor INTEGER NOT NULL DEFAULT 0 CHECK (verified_contributor IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contributors_handle ON contributors(handle);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  contributor_id TEXT NOT NULL REFERENCES contributors(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS oauth_states (
  state TEXT PRIMARY KEY,
  return_to TEXT NOT NULL DEFAULT '/marketplace/dashboard',
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_installations (
  installation_id INTEGER PRIMARY KEY,
  account_login TEXT NOT NULL,
  account_type TEXT NOT NULL DEFAULT 'User',
  contributor_id TEXT REFERENCES contributors(id) ON DELETE SET NULL,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS linked_repos (
  id TEXT PRIMARY KEY,
  contributor_id TEXT NOT NULL REFERENCES contributors(id) ON DELETE CASCADE,
  github_installation_id INTEGER NOT NULL,
  repo_full_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  slug TEXT NOT NULL UNIQUE COLLATE NOCASE,
  category TEXT NOT NULL DEFAULT 'developer-tools',
  default_branch TEXT NOT NULL DEFAULT 'main',
  first_release_approved INTEGER NOT NULL DEFAULT 0 CHECK (first_release_approved IN (0, 1)),
  auto_publish_enabled INTEGER NOT NULL DEFAULT 1 CHECK (auto_publish_enabled IN (0, 1)),
  suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0, 1)),
  suspended_reason TEXT,
  last_release_tag TEXT,
  last_run_status TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_linked_repos_contributor ON linked_repos(contributor_id);
CREATE INDEX IF NOT EXISTS idx_linked_repos_slug ON linked_repos(slug);

CREATE TABLE IF NOT EXISTS extensions (
  slug TEXT PRIMARY KEY COLLATE NOCASE,
  linked_repo_id TEXT NOT NULL UNIQUE REFERENCES linked_repos(id) ON DELETE CASCADE,
  contributor_id TEXT NOT NULL REFERENCES contributors(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  display_name TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  trust_tier TEXT NOT NULL DEFAULT 'community' CHECK (trust_tier IN ('official', 'verified', 'community')),
  featured INTEGER NOT NULL DEFAULT 0 CHECK (featured IN (0, 1)),
  repository TEXT NOT NULL,
  homepage TEXT NOT NULL DEFAULT '',
  license TEXT NOT NULL DEFAULT 'MIT',
  default_mode TEXT NOT NULL DEFAULT 'replicate',
  runtime_json TEXT NOT NULL,
  capabilities_json TEXT NOT NULL,
  env_vars_json TEXT NOT NULL DEFAULT '[]',
  default_filters_json TEXT NOT NULL DEFAULT '{}',
  supervision_json TEXT,
  latest_version TEXT NOT NULL DEFAULT '',
  readme_r2_key TEXT NOT NULL DEFAULT '',
  changelog_r2_key TEXT NOT NULL DEFAULT '',
  installs_30d INTEGER NOT NULL DEFAULT 0,
  installs_total INTEGER NOT NULL DEFAULT 0,
  published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_extensions_category ON extensions(category);
CREATE INDEX IF NOT EXISTS idx_extensions_tier ON extensions(trust_tier);
CREATE INDEX IF NOT EXISTS idx_extensions_published ON extensions(published);

CREATE TABLE IF NOT EXISTS releases (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL REFERENCES extensions(slug) ON DELETE CASCADE,
  version TEXT NOT NULL,
  release_tag TEXT NOT NULL,
  approval_status TEXT NOT NULL DEFAULT 'scanning' CHECK (
    approval_status IN ('scanning', 'pending_approval', 'published', 'rejected', 'revoked')
  ),
  security_status TEXT NOT NULL DEFAULT 'pending' CHECK (
    security_status IN ('pending', 'running', 'passed', 'failed')
  ),
  tarball_sha256 TEXT NOT NULL,
  entrypoint_sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  artifact_filename TEXT NOT NULL,
  artifact_r2_key TEXT NOT NULL,
  manifest_r2_key TEXT NOT NULL,
  fallback_url TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  capabilities_hash TEXT NOT NULL,
  capability_escalated INTEGER NOT NULL DEFAULT 0 CHECK (capability_escalated IN (0, 1)),
  escalation_reasons_json TEXT NOT NULL DEFAULT '[]',
  reviewed_by TEXT,
  reviewed_at TEXT,
  review_note TEXT,
  published_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(slug, version)
);

CREATE INDEX IF NOT EXISTS idx_releases_slug_status ON releases(slug, approval_status);
CREATE INDEX IF NOT EXISTS idx_releases_sha256 ON releases(tarball_sha256);

CREATE TABLE IF NOT EXISTS security_runs (
  id TEXT PRIMARY KEY,
  linked_repo_id TEXT NOT NULL REFERENCES linked_repos(id) ON DELETE CASCADE,
  repo_full_name TEXT NOT NULL,
  slug TEXT NOT NULL,
  release_tag TEXT NOT NULL,
  version TEXT,
  workflow_instance_id TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'passed', 'failed')),
  approval_status TEXT NOT NULL DEFAULT 'scanning',
  capability_escalated INTEGER NOT NULL DEFAULT 0 CHECK (capability_escalated IN (0, 1)),
  escalation_reasons_json TEXT NOT NULL DEFAULT '[]',
  steps_json TEXT NOT NULL DEFAULT '[]',
  error_message TEXT,
  started_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_security_runs_repo ON security_runs(linked_repo_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_runs_slug ON security_runs(slug, started_at DESC);

CREATE TABLE IF NOT EXISTS revocations (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL,
  version TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'yanked')),
  action TEXT NOT NULL CHECK (action IN ('quarantine', 'warn')),
  reason TEXT NOT NULL,
  revoked_by TEXT NOT NULL,
  revoked_at TEXT NOT NULL,
  UNIQUE(slug, version, sha256)
);

CREATE INDEX IF NOT EXISTS idx_revocations_slug ON revocations(slug);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  actor_handle TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  summary TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC);
