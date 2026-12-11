import { useCallback, useEffect, useState } from 'react';
import { Badge, Button, EmptyState, Eyebrow, NoticeBar, Surface, TextField } from '@ryanhelms/ui';
import type {
  ContributorProfile,
  RevocationAction,
  RevocationSeverity,
  TrustTier,
} from '../../../shared/contracts';
import { type AdminQueueResponse, marketplaceApi } from '../api/client';

export function AdminPage({
  contributor,
  csrfToken,
  onNavigate,
}: {
  contributor: ContributorProfile | null;
  csrfToken: string | null;
  onNavigate: (href: string) => void;
}) {
  const [data, setData] = useState<AdminQueueResponse | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Trust tier form
  const [tierSlug, setTierSlug] = useState('');
  const [tierValue, setTierValue] = useState<TrustTier>('verified');
  const [tierFeatured, setTierFeatured] = useState(false);

  // Revocation form
  const [revSlug, setRevSlug] = useState('');
  const [revVersion, setRevVersion] = useState('');
  const [revSha, setRevSha] = useState('');
  const [revSeverity, setRevSeverity] = useState<RevocationSeverity>('critical');
  const [revAction, setRevAction] = useState<RevocationAction>('quarantine');
  const [revReason, setRevReason] = useState('');

  const loadQueue = useCallback(async () => {
    if (!contributor?.is_admin) return;
    try {
      const res = await marketplaceApi.getAdminQueue();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load admin queue');
    }
  }, [contributor]);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue]);

  if (!contributor?.is_admin || !csrfToken) {
    return (
      <EmptyState
        title="Maintainer access required"
        body="Sign in with an authorized marketplace maintainer GitHub account to access moderation, approval queues, trust badges, and emergency revocations."
        action={
          <Button variant="primary" onClick={() => onNavigate('/marketplace')}>
            Return to Catalog
          </Button>
        }
      />
    );
  }

  const runAction = async (fn: () => Promise<string>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const msg = await fn();
      setNotice(msg);
      await loadQueue();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="abm-stack">
      <div className="abm-row abm-row--between">
        <div>
          <Eyebrow>ADMIN MODERATION CONSOLE</Eyebrow>
          <h1 style={{ margin: '4px 0 0', fontSize: 26 }}>Release Approvals, Trust Tiers & Revocations</h1>
        </div>
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() =>
            void runAction(async () => {
              const r = await marketplaceApi.rebuildIndex(csrfToken);
              return `Rebuilt & signed index #${r.index_sequence} and revocations #${r.revocations_sequence}.`;
            })
          }
        >
          Rebuild Signed Index
        </Button>
      </div>

      {notice && <NoticeBar text={notice} onDismiss={() => setNotice(null)} />}
      {error && (
        <div className="abm-banner-danger" role="alert">
          {error}
        </div>
      )}

      <Surface depth="flat" radius="md" padding="md" className="abm-stack">
        <Eyebrow>PENDING APPROVAL QUEUE ({data?.pending_releases.length ?? 0})</Eyebrow>
        {!data || data.pending_releases.length === 0 ? (
          <p style={{ margin: 0, color: 'var(--text-300)' }}>
            No first releases or capability-escalating releases awaiting review.
          </p>
        ) : (
          <div className="abm-stack">
            {data.pending_releases.map((rel) => (
              <Surface key={rel.id} depth="quiet" radius="md" padding="md" className="abm-stack">
                <div className="abm-row abm-row--between">
                  <div>
                    <strong>{rel.display_name}</strong>{' '}
                    <span className="abm-mono" style={{ color: 'var(--text-300)', fontSize: 12 }}>
                      {rel.slug}@v{rel.version} ({rel.repo_full_name} by @{rel.contributor_handle})
                    </span>
                  </div>
                  <div className="abm-row">
                    {rel.capability_escalated === 1 && <Badge tone="warn">Capability escalation</Badge>}
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() =>
                        void runAction(async () => {
                          const r = await marketplaceApi.approveRelease(csrfToken, rel.id, 'Approved via console');
                          return `Approved ${rel.slug}@${rel.version} -> index sequence #${r.index_sequence}`;
                        })
                      }
                    >
                      Approve & Publish
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      tone="destructive"
                      disabled={busy}
                      onClick={() =>
                        void runAction(async () => {
                          await marketplaceApi.rejectRelease(csrfToken, rel.id, 'Rejected during moderation review');
                          return `Rejected ${rel.slug}@${rel.version}`;
                        })
                      }
                    >
                      Reject
                    </Button>
                  </div>
                </div>
                <div className="abm-mono" style={{ fontSize: 12, color: 'var(--text-300)' }}>
                  SHA-256: {rel.tarball_sha256}
                </div>
              </Surface>
            ))}
          </div>
        )}
      </Surface>

      <div className="abm-form-grid">
        <Surface depth="flat" radius="md" padding="md" className="abm-stack">
          <Eyebrow>TRUST TIER & FEATURED BADGE</Eyebrow>
          <TextField label="Extension slug" value={tierSlug} onChange={setTierSlug} />
          <div>
            <label htmlFor="abm-tier-select" className="abm-field-label">
              Trust tier
            </label>
            <select
              id="abm-tier-select"
              className="abm-select"
              style={{ width: '100%' }}
              value={tierValue}
              onChange={(e) => setTierValue(e.target.value as TrustTier)}
            >
              <option value="official">Official</option>
              <option value="verified">Verified</option>
              <option value="community">Community</option>
            </select>
          </div>
          <label className="abm-row" style={{ fontSize: 13 }}>
            <input
              type="checkbox"
              checked={tierFeatured}
              onChange={(e) => setTierFeatured(e.target.checked)}
            />
            Feature on Marketplace home
          </label>
          <div>
            <Button
              variant="primary"
              disabled={busy || !tierSlug.trim()}
              onClick={() =>
                void runAction(async () => {
                  const r = await marketplaceApi.setExtensionTier(csrfToken, tierSlug.trim(), tierValue, tierFeatured);
                  return `Updated ${tierSlug} to ${tierValue} (index #${r.index_sequence})`;
                })
              }
            >
              Update Badge
            </Button>
          </div>
        </Surface>

        <Surface depth="flat" radius="md" padding="md" className="abm-stack">
          <Eyebrow>EMERGENCY RELEASE REVOCATION / YANK</Eyebrow>
          <TextField label="Extension slug" value={revSlug} onChange={setRevSlug} />
          <TextField label="Version (e.g. 0.1.3)" value={revVersion} onChange={setRevVersion} />
          <TextField label="Tarball SHA-256 (64 hex)" value={revSha} onChange={setRevSha} />
          <div className="abm-row">
            <select
              aria-label="Severity"
              className="abm-select"
              value={revSeverity}
              onChange={(e) => setRevSeverity(e.target.value as RevocationSeverity)}
            >
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="yanked">yanked</option>
            </select>
            <select
              aria-label="Action"
              className="abm-select"
              value={revAction}
              onChange={(e) => setRevAction(e.target.value as RevocationAction)}
            >
              <option value="quarantine">quarantine (auto-stop running fleet)</option>
              <option value="warn">warn</option>
            </select>
          </div>
          <TextField label="Reason" value={revReason} onChange={setRevReason} />
          <div>
            <Button
              variant="primary"
              tone="destructive"
              disabled={busy || !revSlug || !revVersion || !revSha || !revReason}
              onClick={() =>
                void runAction(async () => {
                  const r = await marketplaceApi.revokeRelease(csrfToken, {
                    slug: revSlug,
                    version: revVersion,
                    sha256: revSha,
                    severity: revSeverity,
                    action: revAction,
                    reason: revReason,
                  });
                  setRevReason('');
                  return `Published signed revocation #${r.revocations_sequence} for ${revSlug}@${revVersion}.`;
                })
              }
            >
              Publish Signed Revocation
            </Button>
          </div>
        </Surface>
      </div>

      <Surface depth="flat" radius="md" padding="md" className="abm-stack">
        <Eyebrow>LINKED REPOSITORIES ({data?.repos.length ?? 0})</Eyebrow>
        <div className="abm-stack">
          {(data?.repos ?? []).map((r) => (
            <div key={r.id} className="abm-row abm-row--between">
              <span className="abm-mono">
                {r.repo_full_name} ({r.slug}) {r.suspended ? '· SUSPENDED' : ''}
              </span>
              <Button
                size="sm"
                variant="secondary"
                tone={r.suspended ? 'neutral' : 'destructive'}
                disabled={busy}
                onClick={() =>
                  void runAction(async () => {
                    const res = await marketplaceApi.suspendRepo(
                      csrfToken,
                      r.id,
                      !r.suspended,
                      r.suspended ? '' : 'Suspended by maintainer',
                    );
                    return `${r.suspended ? 'Reinstated' : 'Suspended'} ${r.repo_full_name} (revocations #${res.revocations_sequence})`;
                  })
                }
              >
                {r.suspended ? 'Reinstate' : 'Suspend'}
              </Button>
            </div>
          ))}
        </div>
      </Surface>

      <Surface depth="flat" radius="md" padding="md" className="abm-stack">
        <Eyebrow>IMMUTABLE AUDIT LOG ({data?.audit_log.length ?? 0})</Eyebrow>
        <table className="abm-version-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {(data?.audit_log ?? []).map((entry) => (
              <tr key={entry.id}>
                <td className="abm-mono">{new Date(entry.created_at).toLocaleString()}</td>
                <td className="abm-mono">@{entry.actor_handle}</td>
                <td className="abm-mono">{entry.action}</td>
                <td>{entry.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Surface>
    </div>
  );
}
