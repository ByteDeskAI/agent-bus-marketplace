import { useEffect, useState } from 'react';
import { Avatar, Badge, Breadcrumbs, Button, EmptyState, Eyebrow, FactList, Surface, Tag } from '@ryanhelms/ui';
import type { ExtensionDetailResponse } from '../../../shared/contracts';
import { marketplaceApi } from '../api/client';
import {
  CapabilityChips,
  RuntimeChip,
  SecurityStatusBadge,
  TrustTierBadge,
  initialsFor,
} from '../atoms/MarketplaceBadges';
import { InstallSnippets } from '../molecules/InstallSnippets';
import { SecurityRunSteps } from '../molecules/SecurityRunSteps';

type DetailTab = 'readme' | 'versions' | 'security' | 'changelog';

export function ExtensionDetailPage({
  slug,
  onNavigate,
}: {
  slug: string;
  onNavigate: (href: string) => void;
}) {
  const [detail, setDetail] = useState<ExtensionDetailResponse | null>(null);
  const [tab, setTab] = useState<DetailTab>('readme');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    marketplaceApi
      .getExtensionDetail(slug)
      .then((res) => {
        if (active) setDetail(res);
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : 'Extension not found');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [slug]);

  if (loading) {
    return (
      <Surface depth="flat" radius="md" padding="md">
        <p style={{ margin: 0, color: 'var(--text-300)' }}>Loading extension details...</p>
      </Surface>
    );
  }

  if (error || !detail) {
    return (
      <EmptyState
        title="Extension not found"
        body={error || `No published extension matches "${slug}".`}
        action={
          <Button variant="primary" onClick={() => onNavigate('/marketplace')}>
            Back to Catalog
          </Button>
        }
      />
    );
  }

  const ext = detail.extension;
  const latest = ext.versions[0];
  const authorHref = `/marketplace/contributors/${encodeURIComponent(ext.author.handle)}`;

  return (
    <div className="abm-stack">
      <Breadcrumbs
        crumbs={[
          { label: 'Marketplace', href: '/marketplace' },
          { label: ext.category, href: '/marketplace' },
          { label: ext.display_name },
        ]}
      />

      {detail.revocations.length > 0 && (
        <div className="abm-banner-danger" role="alert">
          <strong>Security Notice:</strong> {detail.revocations.length} older version(s) of this
          extension have been revoked ({detail.revocations[0]?.reason}). Ensure your fleet runs{' '}
          <code className="abm-mono">v{ext.latest_version}</code>.
        </div>
      )}

      <Surface depth="lit" radius="lg" padding="md" className="abm-stack">
        <div className="abm-row abm-row--between">
          <div>
            <div className="abm-row" style={{ marginBottom: 6 }}>
              <TrustTierBadge tier={ext.trust_tier} />
              {ext.featured && <Badge tone="warn">Featured</Badge>}
              {latest && <SecurityStatusBadge status={latest.security_status} />}
              <RuntimeChip runtime={ext.runtime} />
            </div>
            <h1 style={{ margin: '4px 0', fontSize: 28 }}>{ext.display_name}</h1>
            <div className="abm-mono" style={{ fontSize: 13, color: 'var(--text-300)' }}>
              {ext.slug} · v{ext.latest_version} · {ext.repository}
            </div>
          </div>

          <a
            href={authorHref}
            className="abm-author-inline"
            onClick={(e) => {
              e.preventDefault();
              onNavigate(authorHref);
            }}
          >
            <Avatar
              initials={initialsFor(ext.author.display_name || ext.author.handle)}
              src={ext.author.avatar_url || undefined}
              size="md"
            />
            <div>
              <div style={{ fontWeight: 600 }}>{ext.author.display_name}</div>
              <div style={{ fontSize: 12, color: 'var(--text-300)' }}>@{ext.author.handle}</div>
            </div>
          </a>
        </div>
        <p style={{ margin: 0, color: 'var(--text-200)', maxWidth: '80ch' }}>{ext.summary}</p>
      </Surface>

      <div className="abm-detail-grid">
        <div className="abm-stack">
          <InstallSnippets slug={ext.slug} version={ext.latest_version} repository={ext.repository} />

          <Surface depth="flat" radius="md" padding="md" className="abm-stack">
            <div className="abm-tabs" role="tablist">
              <Button
                size="sm"
                variant={tab === 'readme' ? 'primary' : 'secondary'}
                onClick={() => setTab('readme')}
              >
                README
              </Button>
              <Button
                size="sm"
                variant={tab === 'versions' ? 'primary' : 'secondary'}
                onClick={() => setTab('versions')}
              >
                Versions ({ext.versions.length})
              </Button>
              <Button
                size="sm"
                variant={tab === 'security' ? 'primary' : 'secondary'}
                onClick={() => setTab('security')}
              >
                Security Checks
              </Button>
              <Button
                size="sm"
                variant={tab === 'changelog' ? 'primary' : 'secondary'}
                onClick={() => setTab('changelog')}
              >
                Changelog
              </Button>
            </div>

            {tab === 'readme' && (
              <div className="abm-markdown">
                {detail.readme_markdown || `${ext.summary}\n\nRepository: https://github.com/${ext.repository}`}
              </div>
            )}

            {tab === 'versions' && (
              <table className="abm-version-table">
                <thead>
                  <tr>
                    <th>Version</th>
                    <th>Published</th>
                    <th>SHA-256</th>
                    <th>Size</th>
                    <th>Mirror</th>
                  </tr>
                </thead>
                <tbody>
                  {ext.versions.map((v) => (
                    <tr key={v.version}>
                      <td className="abm-mono">
                        <strong>v{v.version}</strong> ({v.release_tag})
                      </td>
                      <td>{new Date(v.published_at).toLocaleDateString()}</td>
                      <td className="abm-mono" title={v.sha256}>
                        {v.sha256.slice(0, 16)}…
                      </td>
                      <td className="abm-mono">{Math.ceil(v.size_bytes / 1024)} KiB</td>
                      <td>
                        <a className="abm-link" href={v.artifact_url}>
                          R2 tarball
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {tab === 'security' && (
              <div className="abm-stack">
                {detail.latest_security_run ? (
                  <>
                    <div className="abm-row abm-row--between">
                      <Eyebrow>
                        LATEST WORKFLOW RUN · {detail.latest_security_run.release_tag}
                      </Eyebrow>
                      <SecurityStatusBadge status={detail.latest_security_run.status} />
                    </div>
                    <SecurityRunSteps steps={detail.latest_security_run.steps} />
                  </>
                ) : (
                  <p style={{ margin: 0, color: 'var(--text-300)' }}>
                    No security workflow telemetry recorded yet for this release.
                  </p>
                )}
              </div>
            )}

            {tab === 'changelog' && (
              <div className="abm-markdown">
                {detail.changelog_markdown || 'No changelog bundled with the latest release.'}
              </div>
            )}
          </Surface>
        </div>

        <aside className="abm-stack">
          <Surface depth="flat" radius="md" padding="md" className="abm-stack">
            <Eyebrow>EXTENSION METADATA</Eyebrow>
            <FactList
              dense
              facts={[
                { term: 'Latest version', value: `v${ext.latest_version}`, mono: true },
                { term: 'Default mode', value: ext.default_mode, mono: true },
                { term: 'License', value: ext.license },
                { term: '30d installs', value: ext.installs_30d.toLocaleString(), mono: true },
                { term: 'Total installs', value: ext.installs_total.toLocaleString(), mono: true },
                {
                  term: 'Repository',
                  value: (
                    <a
                      className="abm-link"
                      href={`https://github.com/${ext.repository}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {ext.repository}
                    </a>
                  ),
                },
                ...(latest
                  ? [
                      {
                        term: 'Tarball SHA-256',
                        value: `${latest.sha256.slice(0, 20)}…`,
                        mono: true,
                      },
                      {
                        term: 'Entrypoint SHA-256',
                        value: `${latest.entrypoint_sha256.slice(0, 20)}…`,
                        mono: true,
                      },
                    ]
                  : []),
              ]}
            />
          </Surface>

          <Surface depth="flat" radius="md" padding="md" className="abm-stack">
            <Eyebrow>DECLARED CAPABILITIES</Eyebrow>
            <div className="abm-row">
              <CapabilityChips capabilities={ext.capabilities} />
            </div>
            {detail.env_vars.length > 0 && (
              <div className="abm-stack" style={{ gap: 6 }}>
                <span className="abm-field-label" style={{ marginBottom: 0 }}>
                  Required environment variables (names only)
                </span>
                <div className="abm-row">
                  {detail.env_vars.map((v) => (
                    <Tag key={v} tone="neutral">
                      <span className="abm-mono">{v}</span>
                    </Tag>
                  ))}
                </div>
              </div>
            )}
            {detail.supervision && (
              <FactList
                dense
                facts={[
                  ...(detail.supervision.restart_policy
                    ? [{ term: 'Restart policy', value: detail.supervision.restart_policy, mono: true }]
                    : []),
                  ...(detail.supervision.network
                    ? [{ term: 'Network mode', value: detail.supervision.network, mono: true }]
                    : []),
                  ...(detail.supervision.memory_mb
                    ? [{ term: 'Memory hint', value: `${detail.supervision.memory_mb} MB`, mono: true }]
                    : []),
                ]}
              />
            )}
          </Surface>
        </aside>
      </div>
    </div>
  );
}
