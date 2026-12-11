import { useEffect, useState } from 'react';
import { Badge, Button, EmptyState, Eyebrow, Surface, TextField } from '@ryanhelms/ui';
import {
  MARKETPLACE_CATEGORIES,
  type IndexExtensionEntry,
  type MarketplaceMetaResponse,
} from '../../../shared/contracts';
import { marketplaceApi } from '../api/client';
import { ExtensionCard } from '../molecules/ExtensionCard';

export function CatalogPage({
  meta,
  onNavigate,
}: {
  meta: MarketplaceMetaResponse | null;
  onNavigate: (href: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('');
  const [runtime, setRuntime] = useState('');
  const [tier, setTier] = useState('');
  const [sort, setSort] = useState('popular');
  const [extensions, setExtensions] = useState<readonly IndexExtensionEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    marketplaceApi
      .getCatalog({ q: query, category, runtime, tier, sort })
      .then((res) => {
        if (!active) return;
        setExtensions(res.extensions);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Failed to load marketplace catalog');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [query, category, runtime, tier, sort]);

  const featured = !query && !category && !runtime && !tier
    ? extensions.filter((e) => e.featured)
    : [];

  return (
    <div className="abm-stack">
      <section className="abm-hero">
        <div>
          <Eyebrow>AGENT BUS ECOSYSTEM · ED25519-SIGNED INDEX</Eyebrow>
          <h1 className="abm-hero__title">Extension Marketplace</h1>
          <p className="abm-hero__lead">
            Install verified messaging bridges, observability wiretaps, and automation sidecars over
            NATS JetStream via CLI, MCP, or TOC UI — mirrored immutably on Cloudflare R2 with
            opt-in auto-updates and fail-closed security scanning.
          </p>
          <div className="abm-trust-strip">
            <span>
              <Badge tone="ok">Ed25519 Signed</Badge>
            </span>
            <span className="abm-mono">
              {meta?.index_url ?? 'https://agent-bus.helms.ai/marketplace/index.json'}
            </span>
            <span className="abm-mono">seq #{meta?.index_sequence ?? 0}</span>
            <span>{meta?.extension_count ?? extensions.length} published extensions</span>
          </div>
        </div>
        <div className="abm-hero__actions">
          <Button variant="primary" onClick={() => onNavigate('/marketplace/dashboard')}>
            Publish an Extension
          </Button>
          <a
            href="/marketplace/index.json"
            className="abm-link abm-mono"
            style={{ fontSize: 13 }}
          >
            View signed index.json →
          </a>
        </div>
      </section>

      <div className="abm-catalog-layout">
        <aside className="abm-sidebar" aria-label="Categories">
          <Surface depth="quiet" radius="md" padding="md" className="abm-stack">
            <Eyebrow>CATEGORIES</Eyebrow>
            <ul className="abm-category-list">
              <li>
                <button
                  type="button"
                  className="abm-category-btn"
                  data-active={category === ''}
                  onClick={() => setCategory('')}
                >
                  <span>All Categories</span>
                </button>
              </li>
              {MARKETPLACE_CATEGORIES.map((cat) => (
                <li key={cat.id}>
                  <button
                    type="button"
                    className="abm-category-btn"
                    data-active={category === cat.id}
                    onClick={() => setCategory(cat.id)}
                  >
                    <span>{cat.label}</span>
                  </button>
                </li>
              ))}
            </ul>
          </Surface>

          <Surface depth="quiet" radius="md" padding="md" className="abm-stack">
            <Eyebrow>AUTO-UPDATE POLICY</Eyebrow>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--text-200)' }}>
              Instances poll the signed index with ETag/304 caching. Auto-updates are opt-in per
              extension or globally, and revoked artifacts auto-quarantine immediately.
            </p>
            <code className="abm-mono" style={{ fontSize: 11, color: 'var(--accent-text)' }}>
              agent-bus extension auto-update --global minor
            </code>
          </Surface>
        </aside>

        <section className="abm-stack" aria-label="Extension catalog">
          <div className="abm-toolbar">
            <TextField
              label="Search extensions"
              placeholder="Search by name, slug, author, or tag..."
              value={query}
              onChange={setQuery}
            />
            <div>
              <label htmlFor="abm-runtime-filter" className="abm-field-label">
                Runtime
              </label>
              <select
                id="abm-runtime-filter"
                className="abm-select"
                value={runtime}
                onChange={(e) => setRuntime(e.target.value)}
              >
                <option value="">All runtimes</option>
                <option value="subprocess">Subprocess</option>
                <option value="node">Node.js</option>
                <option value="python3">Python 3</option>
                <option value="wasm">WebAssembly</option>
                <option value="oci">OCI Container</option>
              </select>
            </div>
            <div>
              <label htmlFor="abm-tier-filter" className="abm-field-label">
                Trust Tier
              </label>
              <select
                id="abm-tier-filter"
                className="abm-select"
                value={tier}
                onChange={(e) => setTier(e.target.value)}
              >
                <option value="">All tiers</option>
                <option value="official">Official</option>
                <option value="verified">Verified</option>
                <option value="community">Community</option>
              </select>
            </div>
            <div>
              <label htmlFor="abm-sort-filter" className="abm-field-label">
                Sort
              </label>
              <select
                id="abm-sort-filter"
                className="abm-select"
                value={sort}
                onChange={(e) => setSort(e.target.value)}
              >
                <option value="popular">Popular (30d)</option>
                <option value="newest">Recently updated</option>
                <option value="name">Name (A–Z)</option>
              </select>
            </div>
          </div>

          {error && (
            <div className="abm-banner-danger" role="alert">
              {error}
            </div>
          )}

          {featured.length > 0 && (
            <div className="abm-stack">
              <Eyebrow>FEATURED EXTENSIONS</Eyebrow>
              <div className="abm-grid">
                {featured.map((ext) => (
                  <ExtensionCard key={ext.slug} extension={ext} onNavigate={onNavigate} />
                ))}
              </div>
            </div>
          )}

          {loading ? (
            <Surface depth="flat" radius="md" padding="md">
              <p style={{ margin: 0, color: 'var(--text-300)' }}>Loading marketplace catalog...</p>
            </Surface>
          ) : extensions.length === 0 ? (
            <EmptyState
              title="No matching extensions yet"
              body="No published extensions match your active filters. Link your GitHub repository in the Contributor Portal to publish the first release."
              action={
                <Button variant="primary" onClick={() => onNavigate('/marketplace/dashboard')}>
                  Link a Repository
                </Button>
              }
            />
          ) : (
            <div className="abm-stack">
              <div className="abm-row abm-row--between">
                <Eyebrow>{extensions.length} EXTENSION{extensions.length === 1 ? '' : 'S'}</Eyebrow>
                {(query || category || runtime || tier) && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      setQuery('');
                      setCategory('');
                      setRuntime('');
                      setTier('');
                    }}
                  >
                    Clear filters
                  </Button>
                )}
              </div>
              <div className="abm-grid">
                {extensions.map((ext) => (
                  <ExtensionCard key={ext.slug} extension={ext} onNavigate={onNavigate} />
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
