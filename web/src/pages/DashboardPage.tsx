import { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  Button,
  EmptyState,
  Eyebrow,
  NoticeBar,
  Surface,
  Switch,
  TextArea,
  TextField,
} from '@ryanhelms/ui';
import {
  MARKETPLACE_CATEGORIES,
  type ContributorProfile,
  type LinkedRepoRecord,
  type MarketplaceMetaResponse,
  type SecurityRunRecord,
} from '../../../shared/contracts';
import { marketplaceApi } from '../api/client';
import { ApprovalStatusBadge, SecurityStatusBadge } from '../atoms/MarketplaceBadges';
import { SecurityRunSteps } from '../molecules/SecurityRunSteps';
import { TurnstileBox } from '../molecules/TurnstileBox';

export function DashboardPage({
  meta,
  contributor,
  csrfToken,
  onContributorUpdated,
  onNavigate,
}: {
  meta: MarketplaceMetaResponse | null;
  contributor: ContributorProfile | null;
  csrfToken: string | null;
  onContributorUpdated: (next: ContributorProfile) => void;
  onNavigate: (href: string) => void;
}) {
  const [repos, setRepos] = useState<readonly LinkedRepoRecord[]>([]);
  const [runs, setRuns] = useState<readonly SecurityRunRecord[]>([]);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Profile form state
  const [displayName, setDisplayName] = useState(contributor?.display_name ?? '');
  const [bio, setBio] = useState(contributor?.bio ?? '');
  const [websiteUrl, setWebsiteUrl] = useState(contributor?.website_url ?? '');
  const [profileTurnstile, setProfileTurnstile] = useState('');
  const [profileTurnstileReset, setProfileTurnstileReset] = useState(0);

  // Link repository form state
  const [repoFullName, setRepoFullName] = useState('');
  const [slug, setSlug] = useState('');
  const [category, setCategory] = useState('messaging-bridges');
  const [installationId, setInstallationId] = useState('');
  const [repoTurnstile, setRepoTurnstile] = useState('');
  const [repoTurnstileReset, setRepoTurnstileReset] = useState(0);

  // Manual scan release tag state keyed by repo ID
  const [scanTags, setScanTags] = useState<Record<string, string>>({});

  useEffect(() => {
    if (contributor) {
      setDisplayName(contributor.display_name);
      setBio(contributor.bio);
      setWebsiteUrl(contributor.website_url);
    }
  }, [contributor]);

  const loadDashboard = useCallback(async () => {
    if (!contributor) return;
    try {
      const [repoRes, runRes] = await Promise.all([
        marketplaceApi.listMyRepos(),
        marketplaceApi.listMyRuns(),
      ]);
      setRepos(repoRes.repos);
      setRuns(runRes.runs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load contributor dashboard');
    }
  }, [contributor]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  if (!contributor || !csrfToken) {
    const githubAppUrl = `https://github.com/apps/${meta?.github_app_slug ?? 'agent-bus-marketplace'}/installations/new`;
    return (
      <div className="abm-stack">
        <Surface depth="lit" radius="lg" padding="md" className="abm-stack">
          <Eyebrow>CONTRIBUTOR PORTAL</Eyebrow>
          <h1 style={{ margin: 0, fontSize: 28 }}>Publish Extensions to Agent Bus Marketplace</h1>
          <p style={{ margin: 0, color: 'var(--text-200)', maxWidth: '72ch' }}>
            Sign in with GitHub to create your contributor profile, install the Agent Bus
            Marketplace GitHub App on your extension repositories, and automatically run the 9-step
            fail-closed security scanner on every published GitHub Release.
          </p>
          <div className="abm-row" style={{ marginTop: 8 }}>
            <Button
              variant="primary"
              onClick={() => {
                window.location.assign('/marketplace/api/auth/github?return_to=/marketplace/dashboard');
              }}
            >
              Sign in with GitHub
            </Button>
            <a href={githubAppUrl} target="_blank" rel="noreferrer" className="abm-link">
              Install GitHub App ↗
            </a>
          </div>
          {meta && !meta.oauth_configured && (
            <div className="abm-banner-warn" style={{ marginTop: 8 }}>
              <strong>Setup notice:</strong> GitHub OAuth credentials have not been attached to this
              Cloudflare Worker yet. Complete the GitHub App registration to activate live sign-in.
            </div>
          )}
        </Surface>

        <Surface depth="flat" radius="md" padding="md" className="abm-stack">
          <Eyebrow>HOW AUTO-DEPLOY & SECURITY GATING WORK</Eyebrow>
          <ol style={{ margin: 0, paddingLeft: 20, color: 'var(--text-200)', lineHeight: 1.7 }}>
            <li>Publish a GitHub Release with <code className="abm-mono">extension.json</code>, <code className="abm-mono">&lt;name&gt;-v&lt;version&gt;.tar.gz</code>, and <code className="abm-mono">checksums.txt</code>.</li>
            <li>Cloudflare Workflows verifies the webhook HMAC, schema v1/v2, SHA-256 digests, streaming tarball safety (zero traversal/symlinks/bombs), static secrets, and capability diffs.</li>
            <li>First releases (and major / capability-escalating releases) queue for maintainer approval; subsequent non-breaking releases auto-mirror to R2 and publish into the Ed25519-signed <code className="abm-mono">index.json</code>.</li>
          </ol>
        </Surface>
      </div>
    );
  }

  const handleSaveProfile = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await marketplaceApi.updateProfile(csrfToken, {
        display_name: displayName,
        bio,
        website_url: websiteUrl,
        ...(profileTurnstile ? { 'cf-turnstile-response': profileTurnstile } : {}),
      });
      onContributorUpdated(res.contributor);
      setNotice('Contributor profile saved.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Profile update failed');
    } finally {
      setProfileTurnstileReset((n) => n + 1);
      setBusy(false);
    }
  };

  const handleLinkRepo = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await marketplaceApi.linkRepo(csrfToken, {
        repo_full_name: repoFullName,
        slug,
        category,
        ...(installationId ? { github_installation_id: Number(installationId) } : {}),
        ...(repoTurnstile ? { 'cf-turnstile-response': repoTurnstile } : {}),
      });
      setRepoFullName('');
      setSlug('');
      setInstallationId('');
      setNotice('Repository linked. Publish a GitHub Release or trigger a release scan below.');
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to link repository');
    } finally {
      setRepoTurnstileReset((n) => n + 1);
      setBusy(false);
    }
  };

  const handleToggleAutoPublish = async (repo: LinkedRepoRecord, next: boolean) => {
    setError(null);
    try {
      await marketplaceApi.updateRepo(csrfToken, repo.id, { auto_publish_enabled: next });
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update repository setting');
    }
  };

  const handleTriggerScan = async (repo: LinkedRepoRecord) => {
    const tag = (scanTags[repo.id] ?? '').trim();
    if (!tag) {
      setError('Enter a GitHub release tag (e.g. v0.1.0) to scan.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await marketplaceApi.triggerRepoScan(csrfToken, repo.id, tag);
      setNotice(`Security workflow started (${res.run_id}) for ${repo.repo_full_name}@${tag}.`);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to trigger release scan');
    } finally {
      setBusy(false);
    }
  };

  const githubAppInstallUrl = `https://github.com/apps/${meta?.github_app_slug ?? 'agent-bus-marketplace'}/installations/new`;

  return (
    <div className="abm-stack">
      <div className="abm-row abm-row--between">
        <div>
          <Eyebrow>CONTRIBUTOR DASHBOARD</Eyebrow>
          <h1 style={{ margin: '4px 0 0', fontSize: 26 }}>@{contributor.handle}</h1>
        </div>
        <div className="abm-row">
          <Button
            variant="secondary"
            onClick={() => onNavigate(`/marketplace/contributors/${encodeURIComponent(contributor.handle)}`)}
          >
            View Public Profile
          </Button>
          <a href={githubAppInstallUrl} target="_blank" rel="noreferrer" className="abm-link">
            Configure GitHub App ↗
          </a>
        </div>
      </div>

      {notice && <NoticeBar text={notice} onDismiss={() => setNotice(null)} />}
      {error && (
        <div className="abm-banner-danger" role="alert">
          {error}
        </div>
      )}

      <div className="abm-form-grid">
        <Surface depth="flat" radius="md" padding="md" className="abm-stack">
          <Eyebrow>PUBLIC DEVELOPER PROFILE</Eyebrow>
          <TextField label="Display name" value={displayName} onChange={setDisplayName} />
          <TextArea label="Bio" value={bio} onChange={setBio} rows={3} />
          <TextField
            label="Website URL"
            placeholder="https://example.dev"
            value={websiteUrl}
            onChange={setWebsiteUrl}
          />
          <TurnstileBox
            siteKey={meta?.turnstile_site_key ?? null}
            action="profile_update"
            resetNonce={profileTurnstileReset}
            onToken={setProfileTurnstile}
          />
          <div>
            <Button variant="primary" disabled={busy} onClick={() => void handleSaveProfile()}>
              Save Profile
            </Button>
          </div>
        </Surface>

        <Surface depth="flat" radius="md" padding="md" className="abm-stack">
          <Eyebrow>LINK GITHUB REPOSITORY</Eyebrow>
          <TextField
            label="GitHub repository (owner/repo)"
            placeholder={`${contributor.handle}/agent-bus-ext-example`}
            value={repoFullName}
            onChange={setRepoFullName}
          />
          <TextField
            label="Marketplace extension slug"
            placeholder="example-bridge"
            value={slug}
            onChange={setSlug}
          />
          <div>
            <label htmlFor="abm-link-cat" className="abm-field-label">
              Category
            </label>
            <select
              id="abm-link-cat"
              className="abm-select"
              style={{ width: '100%' }}
              value={category}
              onChange={(e) => setCategory(e.target.value)}
            >
              {MARKETPLACE_CATEGORIES.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label}
                </option>
              ))}
            </select>
          </div>
          <TextField
            label="GitHub App Installation ID (optional for personal repos)"
            placeholder="e.g. 58291044"
            value={installationId}
            onChange={setInstallationId}
          />
          <TurnstileBox
            siteKey={meta?.turnstile_site_key ?? null}
            action="repo_link"
            resetNonce={repoTurnstileReset}
            onToken={setRepoTurnstile}
          />
          <div>
            <Button variant="primary" disabled={busy} onClick={() => void handleLinkRepo()}>
              Link Repository
            </Button>
          </div>
        </Surface>
      </div>

      <Surface depth="flat" radius="md" padding="md" className="abm-stack">
        <Eyebrow>LINKED REPOSITORIES ({repos.length})</Eyebrow>
        {repos.length === 0 ? (
          <EmptyState
            title="No linked repositories"
            body="Link your first GitHub extension repository above to enable automated release scanning and index deployment."
          />
        ) : (
          <div className="abm-stack">
            {repos.map((r) => (
              <Surface key={r.id} depth="quiet" radius="md" padding="md" className="abm-stack">
                <div className="abm-row abm-row--between">
                  <div>
                    <strong className="abm-mono">{r.repo_full_name}</strong>{' '}
                    <span className="abm-mono" style={{ color: 'var(--text-300)', fontSize: 12 }}>
                      → {r.slug} ({r.category})
                    </span>
                  </div>
                  <div className="abm-row">
                    {r.suspended && <Badge tone="crit">Suspended</Badge>}
                    {r.first_release_approved ? (
                      <Badge tone="ok">Approved repo</Badge>
                    ) : (
                      <Badge tone="warn">First release awaits review</Badge>
                    )}
                    {r.last_run_status && <SecurityStatusBadge status={r.last_run_status} />}
                  </div>
                </div>
                <div className="abm-row abm-row--between">
                  <div className="abm-row">
                    <Switch
                      checked={r.auto_publish_enabled}
                      onChange={(next) => void handleToggleAutoPublish(r, next)}
                      label={`Auto-publish verified releases for ${r.slug}`}
                    />
                    <span style={{ fontSize: 13, color: 'var(--text-200)' }}>
                      Auto-publish verified non-breaking releases
                    </span>
                  </div>
                  <div className="abm-row">
                    <input
                      aria-label={`Release tag for ${r.slug}`}
                      placeholder="v0.1.0"
                      value={scanTags[r.id] ?? ''}
                      onChange={(e) =>
                        setScanTags((prev) => ({ ...prev, [r.id]: e.target.value }))
                      }
                      style={{
                        padding: '6px 10px',
                        borderRadius: 6,
                        border: '1px solid var(--line-200)',
                        background: 'var(--bg-100)',
                        color: 'var(--text-100)',
                        width: 110,
                      }}
                    />
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy || r.suspended}
                      onClick={() => void handleTriggerScan(r)}
                    >
                      Scan Release
                    </Button>
                  </div>
                </div>
              </Surface>
            ))}
          </div>
        )}
      </Surface>

      <Surface depth="flat" radius="md" padding="md" className="abm-stack">
        <Eyebrow>SECURITY CHECK RUN LOGS ({runs.length})</Eyebrow>
        {runs.length === 0 ? (
          <EmptyState
            title="No security runs yet"
            body="Publishing a GitHub Release on a linked repository triggers the 9-step Cloudflare Security Workflow automatically."
          />
        ) : (
          <div className="abm-stack">
            {runs.map((run) => (
              <Surface key={run.id} depth="quiet" radius="md" padding="md" className="abm-stack">
                <div className="abm-row abm-row--between">
                  <div>
                    <strong className="abm-mono">
                      {run.slug} @ {run.release_tag}
                    </strong>{' '}
                    <span style={{ fontSize: 12, color: 'var(--text-300)' }}>
                      ({run.repo_full_name} · {new Date(run.started_at).toLocaleString()})
                    </span>
                  </div>
                  <div className="abm-row">
                    {run.capability_escalated && <Badge tone="warn">Capability escalation</Badge>}
                    <SecurityStatusBadge status={run.status} />
                    <ApprovalStatusBadge status={run.approval_status} />
                  </div>
                </div>
                {run.error_message && (
                  <div className="abm-banner-danger">{run.error_message}</div>
                )}
                <SecurityRunSteps steps={run.steps} />
              </Surface>
            ))}
          </div>
        )}
      </Surface>
    </div>
  );
}
