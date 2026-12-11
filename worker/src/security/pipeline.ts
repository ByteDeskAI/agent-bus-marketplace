/**
 * GoF Chain of Responsibility: 9-step fail-closed release verification & publication pipeline.
 * Designed so Cloudflare ReleaseSecurityWorkflow invokes each step inside durable `step.do(...)`
 * while Vitest exercises the exact same logic deterministically.
 */

import type {
  ExtensionManifest,
  ReleaseApprovalStatus,
  SecurityCheckStepResult,
} from '../../../shared/contracts';
import {
  auditCapabilityEscalation,
  makeStep,
  scanArchiveContents,
  validateExtensionManifest,
  verifyChecksums,
  verifyTarballEntriesAgainstManifest,
} from './checks';
import {
  type InspectedTarball,
  MAX_METADATA_BYTES,
  MAX_TARBALL_BYTES,
  TarballSecurityError,
  inspectTarGz,
} from './tar';

export interface ReleaseBundleInput {
  readonly repoFullName: string;
  readonly expectedSlug: string;
  readonly releaseTag: string;
  readonly isDraft: boolean;
  readonly isPrerelease: boolean;
  readonly repoSuspended: boolean;
  readonly firstReleaseApproved: boolean;
  readonly autoPublishEnabled: boolean;
  readonly previousManifest: ExtensionManifest | null;
  readonly manifestBytes: Uint8Array;
  readonly checksumsBytes: Uint8Array;
  readonly tarballBytes: Uint8Array;
  readonly tarballFilename: string;
}

export interface PipelineEvaluationResult {
  readonly ok: boolean;
  readonly approvalStatus: ReleaseApprovalStatus;
  readonly manifest: ExtensionManifest | null;
  readonly inspected: InspectedTarball | null;
  readonly tarballSha256: string | null;
  readonly capabilitiesHash: string | null;
  readonly capabilityEscalated: boolean;
  readonly escalationReasons: readonly string[];
  readonly steps: readonly SecurityCheckStepResult[];
  readonly errorMessage: string | null;
}

/**
 * Evaluates Steps 1–7 (authorization, bounds, manifest schema, checksums,
 * streaming tar inspection, static secret/pattern scan, capability escalation diff)
 * and computes the approval gate decision for Step 8.
 */
export async function evaluateReleaseSecurityPipeline(
  input: ReleaseBundleInput,
): Promise<PipelineEvaluationResult> {
  const steps: SecurityCheckStepResult[] = [];

  const fail = (errorMessage: string): PipelineEvaluationResult => ({
    ok: false,
    approvalStatus: 'rejected',
    manifest: null,
    inspected: null,
    tarballSha256: null,
    capabilitiesHash: null,
    capabilityEscalated: false,
    escalationReasons: [],
    steps,
    errorMessage,
  });

  // Step 1: Repo authorization & release status
  {
    const t0 = Date.now();
    if (input.repoSuspended) {
      steps.push(makeStep(1, 'repo_auth', 'Repository authorization', 'failed', t0, 'Repository is suspended by marketplace moderation.'));
      return fail('Repository is suspended');
    }
    if (input.isDraft || input.isPrerelease) {
      steps.push(makeStep(1, 'repo_auth', 'Repository authorization', 'failed', t0, 'Draft and pre-release tags are not indexed automatically.'));
      return fail('Draft or pre-release tag ignored');
    }
    steps.push(
      makeStep(
        1,
        'repo_auth',
        'Repository authorization',
        'passed',
        t0,
        `Verified active linked repo ${input.repoFullName} for release ${input.releaseTag}.`,
      ),
    );
  }

  // Step 2: Release asset presence & size ceilings
  {
    const t0 = Date.now();
    if (input.manifestBytes.byteLength === 0 || input.manifestBytes.byteLength > MAX_METADATA_BYTES) {
      steps.push(makeStep(2, 'asset_bounds', 'Asset presence & bounds', 'failed', t0, 'extension.json missing or exceeds 1 MiB ceiling.'));
      return fail('extension.json out of bounds');
    }
    if (input.checksumsBytes.byteLength === 0 || input.checksumsBytes.byteLength > MAX_METADATA_BYTES) {
      steps.push(makeStep(2, 'asset_bounds', 'Asset presence & bounds', 'failed', t0, 'checksums.txt missing or exceeds 1 MiB ceiling.'));
      return fail('checksums.txt out of bounds');
    }
    if (input.tarballBytes.byteLength === 0 || input.tarballBytes.byteLength > MAX_TARBALL_BYTES) {
      steps.push(makeStep(2, 'asset_bounds', 'Asset presence & bounds', 'failed', t0, 'Tarball missing or exceeds 64 MiB ceiling.'));
      return fail('Tarball out of bounds');
    }
    steps.push(
      makeStep(
        2,
        'asset_bounds',
        'Asset presence & bounds',
        'passed',
        t0,
        `Verified extension.json (${input.manifestBytes.byteLength} B), checksums.txt, and ${input.tarballFilename} (${input.tarballBytes.byteLength} B).`,
      ),
    );
  }

  // Step 3: extension.json v1/v2 schema validation
  let manifest: ExtensionManifest;
  {
    const t0 = Date.now();
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(input.manifestBytes));
    } catch (err) {
      const msg = `extension.json is not valid JSON: ${err instanceof Error ? err.message : String(err)}`;
      steps.push(makeStep(3, 'manifest_schema', 'Manifest schema (v1/v2)', 'failed', t0, msg));
      return fail(msg);
    }
    const check = validateExtensionManifest(
      parsed,
      input.repoFullName,
      input.releaseTag,
      input.expectedSlug,
    );
    if (!check.ok) {
      const msg = check.errors.join('; ');
      steps.push(makeStep(3, 'manifest_schema', 'Manifest schema (v1/v2)', 'failed', t0, msg, { errors: check.errors }));
      return fail(msg);
    }
    manifest = check.manifest;
    if (manifest.artifact.filename !== input.tarballFilename) {
      const msg = `Asset filename "${input.tarballFilename}" does not match manifest artifact.filename "${manifest.artifact.filename}"`;
      steps.push(makeStep(3, 'manifest_schema', 'Manifest schema (v1/v2)', 'failed', t0, msg));
      return fail(msg);
    }
    steps.push(
      makeStep(
        3,
        'manifest_schema',
        'Manifest schema (v1/v2)',
        'passed',
        t0,
        `Valid extension.json v${manifest.schema_version} for ${manifest.name}@${manifest.version}.`,
      ),
    );
  }

  // Step 4: Cryptographic checksum verification
  let tarballSha256: string;
  {
    const t0 = Date.now();
    const checksumsText = new TextDecoder().decode(input.checksumsBytes);
    const res = await verifyChecksums(
      checksumsText,
      input.manifestBytes,
      input.tarballBytes,
      manifest.artifact.filename,
      manifest.artifact.sha256,
    );
    if (!res.ok) {
      steps.push(makeStep(4, 'checksum_verify', 'SHA-256 integrity', 'failed', t0, res.error));
      return fail(res.error);
    }
    tarballSha256 = res.tarballSha256;
    steps.push(
      makeStep(
        4,
        'checksum_verify',
        'SHA-256 integrity',
        'passed',
        t0,
        `Verified SHA-256 for extension.json and ${manifest.artifact.filename} (${tarballSha256.slice(0, 12)}...).`,
      ),
    );
  }

  // Step 5: Streaming tarball safety & file hash verification
  let inspected: InspectedTarball;
  {
    const t0 = Date.now();
    try {
      inspected = await inspectTarGz(input.tarballBytes);
    } catch (err) {
      const msg = err instanceof TarballSecurityError ? `[${err.code}] ${err.message}` : String(err);
      steps.push(makeStep(5, 'tarball_safety', 'Tarball safety & file hashes', 'failed', t0, msg));
      return fail(msg);
    }
    const entryCheck = verifyTarballEntriesAgainstManifest(inspected, manifest);
    if (!entryCheck.ok) {
      const msg = entryCheck.errors.join('; ');
      steps.push(makeStep(5, 'tarball_safety', 'Tarball safety & file hashes', 'failed', t0, msg, { errors: entryCheck.errors }));
      return fail(msg);
    }
    steps.push(
      makeStep(
        5,
        'tarball_safety',
        'Tarball safety & file hashes',
        entryCheck.warnings.length > 0 ? 'warning' : 'passed',
        t0,
        `Inspected ${inspected.files.size} files (${inspected.totalUncompressedBytes} B uncompressed); entrypoint and manifest hashes verified.`,
        entryCheck.warnings.length > 0 ? { warnings: entryCheck.warnings } : undefined,
      ),
    );
  }

  // Step 6: Static secret & dangerous pattern scan
  {
    const t0 = Date.now();
    const scan = scanArchiveContents(inspected);
    if (scan.secrets.length > 0 || scan.dangerousFails.length > 0) {
      const details = {
        secrets: scan.secrets.slice(0, 20),
        dangerous: scan.dangerousFails.slice(0, 20),
      };
      const summary = [
        scan.secrets.length > 0 ? `${scan.secrets.length} secret-like string(s)` : '',
        scan.dangerousFails.length > 0 ? `${scan.dangerousFails.length} dangerous pattern(s)` : '',
      ]
        .filter(Boolean)
        .join(' and ');
      steps.push(makeStep(6, 'secret_scan', 'Secret & static security scan', 'failed', t0, `Blocked: detected ${summary}.`, details));
      return fail(`Security scan blocked release: ${summary}`);
    }
    steps.push(
      makeStep(
        6,
        'secret_scan',
        'Secret & static security scan',
        scan.warnings.length > 0 ? 'warning' : 'passed',
        t0,
        scan.warnings.length > 0
          ? `Zero leaked secrets; ${scan.warnings.length} advisory warning(s) recorded.`
          : 'Zero leaked secrets or forbidden command patterns detected.',
        scan.warnings.length > 0 ? { warnings: scan.warnings.slice(0, 20) } : undefined,
      ),
    );
  }

  // Step 7: Capability escalation & diff audit
  const capAudit = await auditCapabilityEscalation(input.previousManifest, manifest);
  {
    const t0 = Date.now();
    steps.push(
      makeStep(
        7,
        'capability_audit',
        'Capability & permission diff',
        capAudit.escalated ? 'warning' : 'passed',
        t0,
        capAudit.escalated
          ? `Escalation detected: ${capAudit.reasons.join('; ')}`
          : 'No capability escalation relative to prior published release.',
        {
          capabilities_hash: capAudit.capabilitiesHash,
          escalated: capAudit.escalated,
          reasons: capAudit.reasons,
        },
      ),
    );
  }

  // Step 8 gate decision: first release OR capability escalation OR auto_publish disabled -> pending_approval
  const requiresHumanApproval =
    !input.firstReleaseApproved || capAudit.escalated || !input.autoPublishEnabled;

  return {
    ok: true,
    approvalStatus: requiresHumanApproval ? 'pending_approval' : 'published',
    manifest,
    inspected,
    tarballSha256,
    capabilitiesHash: capAudit.capabilitiesHash,
    capabilityEscalated: capAudit.escalated,
    escalationReasons: capAudit.reasons,
    steps,
    errorMessage: null,
  };
}
