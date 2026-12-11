import { useEffect, useState } from 'react';
import { Avatar, Badge, Breadcrumbs, Button, EmptyState, Eyebrow, Surface } from '@ryanhelms/ui';
import type { ContributorProfile, IndexExtensionEntry } from '../../../shared/contracts';
import { marketplaceApi } from '../api/client';
import { initialsFor } from '../atoms/MarketplaceBadges';
import { ExtensionCard } from '../molecules/ExtensionCard';

export function ContributorProfilePage({
  handle,
  onNavigate,
}: {
  handle: string;
  onNavigate: (href: string) => void;
}) {
  const [profile, setProfile] = useState<Omit<ContributorProfile, 'is_admin'> | null>(null);
  const [extensions, setExtensions] = useState<readonly IndexExtensionEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    marketplaceApi
      .getContributorProfile(handle)
      .then((res) => {
        if (!active) return;
        setProfile(res.contributor);
        setExtensions(res.extensions);
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : 'Contributor not found');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [handle]);

  if (loading) {
    return (
      <Surface depth="flat" radius="md" padding="md">
        <p style={{ margin: 0, color: 'var(--text-300)' }}>Loading contributor profile...</p>
      </Surface>
    );
  }

  if (error || !profile) {
    return (
      <EmptyState
        title="Contributor not found"
        body={error || `No profile exists for @${handle}.`}
        action={
          <Button variant="primary" onClick={() => onNavigate('/marketplace')}>
            Back to Catalog
          </Button>
        }
      />
    );
  }

  return (
    <div className="abm-stack">
      <Breadcrumbs
        crumbs={[
          { label: 'Marketplace', href: '/marketplace' },
          { label: 'Contributors', href: '/marketplace' },
          { label: `@${profile.handle}` },
        ]}
      />

      <Surface depth="lit" radius="lg" padding="md" className="abm-row abm-row--between">
        <div className="abm-row" style={{ gap: 16 }}>
          <Avatar
            initials={initialsFor(profile.display_name || profile.handle)}
            src={profile.avatar_url || undefined}
            size="lg"
          />
          <div>
            <div className="abm-row">
              <h1 style={{ margin: 0, fontSize: 24 }}>{profile.display_name}</h1>
              {profile.verified_contributor && <Badge tone="ok">Verified Contributor</Badge>}
            </div>
            <div className="abm-mono" style={{ color: 'var(--text-300)', fontSize: 13 }}>
              @{profile.handle}
            </div>
            {profile.bio && (
              <p style={{ margin: '8px 0 0', color: 'var(--text-200)', maxWidth: '64ch' }}>
                {profile.bio}
              </p>
            )}
            <div className="abm-row" style={{ marginTop: 10 }}>
              {profile.github_url && (
                <a className="abm-link" href={profile.github_url} target="_blank" rel="noreferrer">
                  GitHub ↗
                </a>
              )}
              {profile.website_url && (
                <a className="abm-link" href={profile.website_url} target="_blank" rel="noreferrer">
                  Website ↗
                </a>
              )}
            </div>
          </div>
        </div>
      </Surface>

      <div className="abm-stack">
        <Eyebrow>PUBLISHED EXTENSIONS ({extensions.length})</Eyebrow>
        {extensions.length === 0 ? (
          <EmptyState
            title="No published extensions yet"
            body={`@${profile.handle} has not published an approved extension release yet.`}
          />
        ) : (
          <div className="abm-grid">
            {extensions.map((ext) => (
              <ExtensionCard key={ext.slug} extension={ext} onNavigate={onNavigate} />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
