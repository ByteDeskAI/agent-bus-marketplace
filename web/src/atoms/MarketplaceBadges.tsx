import { Badge, Chip, Tag, type BadgeTone } from '@ryanhelms/ui';
import type {
  ExtensionCapabilities,
  ExtensionRuntimeSummary,
  ReleaseApprovalStatus,
  SecurityStatus,
  TrustTier,
} from '../../../shared/contracts';

const TIER_META: Readonly<Record<TrustTier, { label: string; tone: BadgeTone }>> = {
  official: { label: 'Official', tone: 'brand' },
  verified: { label: 'Verified', tone: 'ok' },
  community: { label: 'Community', tone: 'neutral' },
};

const SEC_META: Readonly<Record<SecurityStatus, { label: string; tone: BadgeTone }>> = {
  passed: { label: 'Checks passed', tone: 'ok' },
  running: { label: 'Scanning', tone: 'brand' },
  pending: { label: 'Queued', tone: 'neutral' },
  failed: { label: 'Blocked', tone: 'crit' },
};

const APPROVAL_META: Readonly<Record<ReleaseApprovalStatus, { label: string; tone: BadgeTone }>> = {
  published: { label: 'Published', tone: 'ok' },
  pending_approval: { label: 'Pending review', tone: 'warn' },
  scanning: { label: 'Scanning', tone: 'brand' },
  rejected: { label: 'Rejected', tone: 'crit' },
  revoked: { label: 'Revoked', tone: 'crit' },
};

export function TrustTierBadge({ tier }: { tier: TrustTier }) {
  const meta = TIER_META[tier];
  return <Badge tone={meta.tone}>{meta.label}</Badge>;
}

export function SecurityStatusBadge({ status }: { status: SecurityStatus }) {
  const meta = SEC_META[status];
  return <Badge tone={meta.tone}>{meta.label}</Badge>;
}

export function ApprovalStatusBadge({ status }: { status: ReleaseApprovalStatus }) {
  const meta = APPROVAL_META[status];
  return <Badge tone={meta.tone}>{meta.label}</Badge>;
}

export function RuntimeChip({ runtime }: { runtime: ExtensionRuntimeSummary }) {
  const label = runtime.command ? `${runtime.kind} · ${runtime.command}` : runtime.kind;
  return <Chip title={`Runtime: ${label} (${runtime.ipc})`}>{label}</Chip>;
}

export function CapabilityChips({ capabilities }: { capabilities: ExtensionCapabilities }) {
  const active: Array<{ key: string; label: string; tone: 'neutral' | 'warn' | 'ok' }> = [];
  if (capabilities.replicate) active.push({ key: 'replicate', label: 'replicate', tone: 'neutral' });
  if (capabilities.ingest) active.push({ key: 'ingest', label: 'ingest', tone: 'warn' });
  if (capabilities.rooms) active.push({ key: 'rooms', label: 'rooms', tone: 'neutral' });
  if (capabilities.tap) active.push({ key: 'tap', label: 'tap', tone: 'ok' });
  if (capabilities.ui_enhance) active.push({ key: 'ui_enhance', label: 'ui_enhance', tone: 'neutral' });
  return (
    <>
      {active.map((c) => (
        <Tag key={c.key} tone={c.tone}>
          {c.label}
        </Tag>
      ))}
    </>
  );
}

export function initialsFor(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return `${parts[0]![0]!}${parts[1]![0]!}`.toUpperCase();
  return name.trim().slice(0, 2).toUpperCase() || 'AB';
}
