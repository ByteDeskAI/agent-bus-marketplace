import { Avatar, Badge, Chip, Surface } from '@ryanhelms/ui';
import type { IndexExtensionEntry } from '../../../shared/contracts';
import { RuntimeChip, TrustTierBadge, initialsFor } from '../atoms/MarketplaceBadges';

export function ExtensionCard({
  extension,
  onNavigate,
}: {
  extension: IndexExtensionEntry;
  onNavigate: (href: string) => void;
}) {
  const detailHref = `/marketplace/extensions/${encodeURIComponent(extension.slug)}`;
  const authorHref = `/marketplace/contributors/${encodeURIComponent(extension.author.handle)}`;

  return (
    <Surface
      as="article"
      depth="flat"
      radius="md"
      padding="md"
      className="abm-card"
      role="link"
      tabIndex={0}
      onClick={() => onNavigate(detailHref)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onNavigate(detailHref);
        }
      }}
    >
      <div className="abm-card__top">
        <div>
          <h3 className="abm-card__title">{extension.display_name}</h3>
          <div className="abm-card__slug abm-mono">
            {extension.slug} · v{extension.latest_version}
          </div>
        </div>
        <div className="abm-row">
          {extension.featured && <Badge tone="warn">Featured</Badge>}
          <TrustTierBadge tier={extension.trust_tier} />
        </div>
      </div>

      <p className="abm-card__summary">{extension.summary}</p>

      <div className="abm-card__meta">
        <RuntimeChip runtime={extension.runtime} />
        <Chip quiet>{extension.default_mode}</Chip>
        {extension.tags.slice(0, 3).map((tag) => (
          <Chip key={tag} quiet>
            #{tag}
          </Chip>
        ))}
      </div>

      <div className="abm-card__footer">
        <a
          className="abm-author-inline"
          href={authorHref}
          onClick={(e) => {
            e.stopPropagation();
            e.preventDefault();
            onNavigate(authorHref);
          }}
        >
          <Avatar
            initials={initialsFor(extension.author.display_name || extension.author.handle)}
            src={extension.author.avatar_url || undefined}
            size="sm"
            ring="none"
          />
          <span>@{extension.author.handle}</span>
        </a>
        <span className="abm-mono" title={`${extension.installs_total} total installs`}>
          {extension.installs_30d.toLocaleString()} / 30d
        </span>
      </div>
    </Surface>
  );
}
